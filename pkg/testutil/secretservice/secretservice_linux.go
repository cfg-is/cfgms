// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package secretservice

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"hash/fnv"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
)

// Fixture is a stand-in for the host's Secret Service: a unix-socket session bus
// that answers the calls the oskeychain provider makes, and a secret-tool script
// on PATH that keeps items as files. The bus and the script share their state
// through the files in dir, so they always agree.
type Fixture struct {
	t   *testing.T
	dir string
	ln  net.Listener

	locked          atomic.Bool // Locked property of the default collection
	secondExists    atomic.Bool // the locked second collection is present
	hideLocked      atomic.Bool // SearchItems leaves locked items out
	searchCalls     atomic.Int64
	collectionCalls atomic.Int64

	mu    sync.Mutex
	conns []net.Conn
}

// toolScript is the fake secret-tool. Items live in $FAKE_SECRET_TOOL_DIR/items
// (unlocked) and $FAKE_SECRET_TOOL_DIR/locked-items (in a locked collection).
const toolScript = `#!/bin/sh
dir="$FAKE_SECRET_TOOL_DIR"
printf '%s\n' "$*" >> "$dir/argv.log"
# Only the variables the tests look at are recorded, never the whole environment,
# so no credential from the test host's environment is written to disk.
{
	[ -n "${G_MESSAGES_DEBUG+x}" ] && echo "G_MESSAGES_DEBUG=$G_MESSAGES_DEBUG"
	[ -n "${G_DBUS_DEBUG+x}" ] && echo "G_DBUS_DEBUG=$G_DBUS_DEBUG"
	[ -n "${G_DEBUG+x}" ] && echo "G_DEBUG=$G_DEBUG"
	[ -n "${DEBUG_INVOCATION+x}" ] && echo "DEBUG_INVOCATION=$DEBUG_INVOCATION"
	[ -n "${CFGMS_KEEP_ME+x}" ] && echo "CFGMS_KEEP_ME=$CFGMS_KEEP_ME"
} > "$dir/env.log"
mkdir -p "$dir/items" "$dir/locked-items"
name() { printf '%s' "$1" | tr '/' '_'; }
case "$1" in
lookup)
	key="$5"
	mode=""
	[ -f "$dir/mode" ] && mode="$(cat "$dir/mode")"
	if [ "$mode" = "lookup-fails" ]; then
		echo "secret-tool: Cannot get secret of a locked object" >&2
		exit 1
	fi
	if [ "$mode" = "lookup-silent" ]; then
		exit 1
	fi
	if [ "$mode" = "lookup-noisy" ]; then
		echo "debug: unexpected output"
		exit 1
	fi
	if [ "$mode" = "lookup-blank-stderr" ]; then
		echo "" >&2
	fi
	f="$dir/items/$(name "$key")"
	if [ -f "$f" ]; then
		cat "$f"
		exit 0
	fi
	# An item in a locked collection: libsecret ignores the failed unlock and
	# exits 1 without any output, exactly as for an absent item.
	exit 1
	;;
store)
	cat > "$dir/items/$(name "$6")"
	exit 0
	;;
clear)
	rm -f "$dir/items/$(name "$5")"
	exit 0
	;;
esac
echo "fake secret-tool: unsupported command" >&2
exit 2
`

// Start brings up the fixture and points the process at it: a fake secret-tool
// first on PATH, DBUS_SESSION_BUS_ADDRESS at the fake bus, and
// FAKE_SECRET_TOOL_DIR at the shared state. The default collection starts
// unlocked. Everything is undone by t.Cleanup.
func Start(t *testing.T) *Fixture {
	t.Helper()
	f := &Fixture{t: t, dir: t.TempDir()}
	f.installTool()
	f.listen()
	return f
}

// installTool writes the fake secret-tool and puts it first on PATH.
func (f *Fixture) installTool() {
	t := f.t
	t.Helper()
	binDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "secret-tool"), []byte(toolScript), 0o700)) // #nosec G306 -- the test script must be executable
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("FAKE_SECRET_TOOL_DIR", f.dir)
	require.NoError(t, os.MkdirAll(filepath.Join(f.dir, "items"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(f.dir, "locked-items"), 0o700))
}

// listen opens the bus socket, points DBUS_SESSION_BUS_ADDRESS at it and serves
// every connection until cleanup.
func (f *Fixture) listen() {
	t := f.t
	t.Helper()
	// os.MkdirTemp, not t.TempDir: unix socket paths are limited to about 100
	// bytes and t.TempDir paths include the test name.
	sockDir, err := os.MkdirTemp("", "cfgsb")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "bus")
	f.ln, err = net.Listen("unix", sock)
	require.NoError(t, err)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+sock)

	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = f.ln.Close()
		f.closeConns()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		f.acceptLoop(&wg)
	}()
}

// acceptLoop serves each accepted connection in its own goroutine.
func (f *Fixture) acceptLoop(wg *sync.WaitGroup) {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		f.conns = append(f.conns, c)
		f.mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.serve(c)
		}()
	}
}

func (f *Fixture) closeConns() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.conns {
		_ = c.Close()
	}
}

// SetLocked sets the Locked property the bus reports for the default collection.
func (f *Fixture) SetLocked(locked bool) { f.locked.Store(locked) }

// PutItem places an item in the unlocked default collection.
func (f *Fixture) PutItem(key, value string) {
	f.t.Helper()
	require.NoError(f.t, os.WriteFile(f.itemFile("items", key), []byte(value), 0o600))
}

// Item reads an item back; ok is false when it does not exist.
func (f *Fixture) Item(key string) (string, bool) {
	f.t.Helper()
	b, err := os.ReadFile(f.itemFile("items", key))
	if os.IsNotExist(err) {
		return "", false
	}
	require.NoError(f.t, err)
	return string(b), true
}

// PutLockedItem places an item in a locked collection. The bus lists it under
// the locked result of SearchItems; the fake secret-tool lookup exits 1 without
// any output for it, as real secret-tool does.
func (f *Fixture) PutLockedItem(key, value string) {
	f.t.Helper()
	require.NoError(f.t, os.WriteFile(f.itemFile("locked-items", key), []byte(value), 0o600))
}

// AddLockedCollection adds a second collection,
// /org/freedesktop/secrets/collection/second, whose Locked property is true.
func (f *Fixture) AddLockedCollection() { f.secondExists.Store(true) }

// HideLockedItems makes SearchItems leave items in locked collections out of
// both of its results, as a Secret Service backed by a locked password-manager
// database does.
func (f *Fixture) HideLockedItems() { f.hideLocked.Store(true) }

// SilentLookups makes secret-tool lookup exit 1 without any output even for an
// item the bus lists as unlocked.
func (f *Fixture) SilentLookups() { f.setMode("lookup-silent") }

// FailLookups makes every secret-tool lookup fail with a locked-object message
// on stderr.
func (f *Fixture) FailLookups() { f.setMode("lookup-fails") }

// NoisyLookups makes every secret-tool lookup print to stdout and exit 1.
func (f *Fixture) NoisyLookups() { f.setMode("lookup-noisy") }

// BlankStderrLookups makes a lookup of an absent item write only a newline to
// stderr before its silent exit 1.
func (f *Fixture) BlankStderrLookups() { f.setMode("lookup-blank-stderr") }

func (f *Fixture) setMode(mode string) {
	f.t.Helper()
	require.NoError(f.t, os.WriteFile(filepath.Join(f.dir, "mode"), []byte(mode), 0o600))
}

// ArgvLog returns one line per secret-tool invocation: its arguments.
func (f *Fixture) ArgvLog() []string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, "argv.log"))
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(f.t, err)
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

// ToolEnv returns, as NAME=value lines, which of G_MESSAGES_DEBUG, G_DBUS_DEBUG,
// G_DEBUG and CFGMS_KEEP_ME the last secret-tool invocation saw. No other
// variable is recorded.
func (f *Fixture) ToolEnv() []string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, "env.log"))
	require.NoError(f.t, err)
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

// SearchCalls is how many SearchItems calls the bus has answered.
func (f *Fixture) SearchCalls() int { return int(f.searchCalls.Load()) }

// CollectionListReads is how many reads of the Service Collections property the
// bus has answered.
func (f *Fixture) CollectionListReads() int { return int(f.collectionCalls.Load()) }

func fileName(key string) string { return strings.ReplaceAll(key, "/", "_") }

func (f *Fixture) itemFile(kind, key string) string {
	return filepath.Join(f.dir, kind, fileName(key))
}

// itemPath is the stable object path of an item.
func itemPath(kind, key string) dbus.ObjectPath {
	h := fnv.New32a()
	_, _ = h.Write([]byte(kind + "/" + key))
	return dbus.ObjectPath(loginPath + "/" + strconv.FormatUint(uint64(h.Sum32()), 10))
}

// search answers SearchItems from the shared state files.
func (f *Fixture) search(attrs map[string]string) (unlocked, locked []dbus.ObjectPath) {
	unlocked, locked = []dbus.ObjectPath{}, []dbus.ObjectPath{}
	if attrs["service"] != "cfgms" || attrs["account"] == "" {
		return unlocked, locked
	}
	key := attrs["account"]
	if _, err := os.Stat(f.itemFile("items", key)); err == nil {
		unlocked = append(unlocked, itemPath("items", key))
	}
	if _, err := os.Stat(f.itemFile("locked-items", key)); err == nil && !f.hideLocked.Load() {
		locked = append(locked, itemPath("locked-items", key))
	}
	return unlocked, locked
}

// serve runs the SASL handshake and then answers method calls on one connection.
func (f *Fixture) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	rd := bufio.NewReader(c)
	if !handshake(rd, c) {
		return
	}
	var serial uint32
	for {
		call, err := dbus.DecodeMessage(rd)
		if err != nil {
			return
		}
		if call.Type != dbus.TypeMethodCall || call.Flags&dbus.FlagNoReplyExpected != 0 {
			continue
		}
		serial++
		reply, err := f.reply(call, serial)
		if err != nil {
			f.t.Errorf("fake session bus: encode reply: %v", err)
			return
		}
		if _, err := c.Write(reply); err != nil {
			return
		}
	}
}

// handshake runs the server side of the SASL exchange up to BEGIN. It reports
// false when the connection ends first.
func handshake(rd *bufio.Reader, c net.Conn) bool {
	if _, err := rd.ReadByte(); err != nil { // the initial NUL byte
		return false
	}
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return false
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "BEGIN" {
			return true
		}
		if _, err := c.Write([]byte(saslReply(line))); err != nil {
			return false
		}
	}
}

// saslReply is the server's answer to one SASL line other than BEGIN.
func saslReply(line string) string {
	switch {
	case line == "AUTH":
		return "REJECTED EXTERNAL\r\n"
	case strings.HasPrefix(line, "AUTH"):
		id := make([]byte, 16)
		_, _ = rand.Read(id)
		return "OK " + hex.EncodeToString(id) + "\r\n"
	case line == "NEGOTIATE_UNIX_FD":
		return "AGREE_UNIX_FD\r\n"
	default:
		return "ERROR\r\n"
	}
}

// reply answers one method call, encoded with the given reply serial.
func (f *Fixture) reply(call *dbus.Message, serial uint32) ([]byte, error) {
	msg := replyMessage(call, f.replyBody(call))
	var buf bytes.Buffer
	if err := msg.EncodeTo(&buf, binary.LittleEndian); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	// Message.serial is unexported and EncodeTo leaves it 0, and the D-Bus
	// specification does not allow a zero serial. Patch a non-zero per-connection
	// counter into the fixed header (bytes 8..11).
	binary.LittleEndian.PutUint32(b[8:12], serial)
	return b, nil
}

const (
	secretsDest     = "org.freedesktop.secrets"
	servicePath     = "/org/freedesktop/secrets"
	serviceIface    = "org.freedesktop.Secret.Service"
	collectionIface = "org.freedesktop.Secret.Collection"
	propsIface      = "org.freedesktop.DBus.Properties"
	loginPath       = "/org/freedesktop/secrets/collection/login"
	secondPath      = "/org/freedesktop/secrets/collection/second"
)

// route is what a method call addresses: where it goes and what it passes.
type route struct{ dest, path, iface, member, sig string }

var helloRoute = route{"org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", ""}

// headerString is the string form of a header field, "" when it is absent.
func headerString(call *dbus.Message, field dbus.HeaderField) string {
	v, ok := call.Headers[field]
	if !ok {
		return ""
	}
	switch x := v.Value().(type) {
	case string:
		return x
	case dbus.ObjectPath:
		return string(x)
	case dbus.Signature:
		return x.String()
	}
	return ""
}

func routeOf(call *dbus.Message) route {
	return route{
		dest:   headerString(call, dbus.FieldDestination),
		path:   headerString(call, dbus.FieldPath),
		iface:  headerString(call, dbus.FieldInterface),
		member: headerString(call, dbus.FieldMember),
		sig:    headerString(call, dbus.FieldSignature),
	}
}

// replyBody is the body of the answer to call, or nil for a call that does not
// match, in destination, path, interface, member and signature, what a real bus
// or Secret Service answers.
func (f *Fixture) replyBody(call *dbus.Message) []interface{} {
	r := routeOf(call)
	switch {
	case r == helloRoute:
		return []interface{}{":1.1"}
	case r.dest == secretsDest && r.path == servicePath && r.iface == serviceIface:
		return f.serviceCall(r.member, r.sig, call.Body)
	case r.dest == secretsDest && r.iface == propsIface && r.member == "Get" && r.sig == "ss":
		return f.getProperty(r.path, call.Body)
	}
	return nil
}

// serviceCall answers the Service methods the provider uses.
func (f *Fixture) serviceCall(member, sig string, args []interface{}) []interface{} {
	switch {
	case member == "ReadAlias" && sig == "s":
		return []interface{}{dbus.ObjectPath(loginPath)}
	case member == "SearchItems" && sig == "a{ss}" && len(args) == 1:
		attrs, _ := args[0].(map[string]string)
		f.searchCalls.Add(1)
		unlocked, locked := f.search(attrs)
		return []interface{}{unlocked, locked}
	}
	return nil
}

// getProperty answers Properties.Get for the Service Collections property and a
// known collection's Locked property.
func (f *Fixture) getProperty(path string, args []interface{}) []interface{} {
	if len(args) != 2 {
		return nil
	}
	iface, _ := args[0].(string)
	name, _ := args[1].(string)
	switch {
	case iface == serviceIface && name == "Collections" && path == servicePath:
		f.collectionCalls.Add(1)
		return []interface{}{dbus.MakeVariant(f.collectionPaths())}
	case iface == collectionIface && name == "Locked":
		if locked, ok := f.collectionLocked(path); ok {
			return []interface{}{dbus.MakeVariant(locked)}
		}
	}
	return nil
}

func (f *Fixture) collectionPaths() []dbus.ObjectPath {
	paths := []dbus.ObjectPath{loginPath}
	if f.secondExists.Load() {
		paths = append(paths, secondPath)
	}
	return paths
}

// collectionLocked is the Locked property of a known collection.
func (f *Fixture) collectionLocked(path string) (locked, known bool) {
	switch {
	case path == loginPath:
		return f.locked.Load(), true
	case path == secondPath && f.secondExists.Load():
		return true, true
	}
	return false, false
}

// replyMessage is a method return carrying body, or an UnknownMethod error when
// body is nil.
func replyMessage(call *dbus.Message, body []interface{}) *dbus.Message {
	msg := &dbus.Message{
		Type: dbus.TypeMethodReply,
		Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldReplySerial: dbus.MakeVariant(call.Serial()),
		},
	}
	if body == nil {
		msg.Type = dbus.TypeError
		msg.Headers[dbus.FieldErrorName] = dbus.MakeVariant("org.freedesktop.DBus.Error.UnknownMethod")
	} else {
		msg.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(body...))
		msg.Body = body
	}
	if v, ok := call.Headers[dbus.FieldSender]; ok {
		msg.Headers[dbus.FieldDestination] = v
	}
	return msg
}
