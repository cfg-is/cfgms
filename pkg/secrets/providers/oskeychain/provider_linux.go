// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package oskeychain

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	// defaultProbeTimeout bounds the Secret Service availability probe.
	defaultProbeTimeout = 3 * time.Second
	// defaultToolTimeout bounds each secret-tool invocation. A locked keyring
	// makes secret-tool wait forever on a prompt a terminal session cannot show.
	defaultToolTimeout = 5 * time.Second
)

// Package variables so tests can shorten them.
var (
	probeTimeout = defaultProbeTimeout
	toolTimeout  = defaultToolTimeout
)

// keyringType is the kernel keyring key type used for session tokens.
const keyringType = "user"

// keyringProbePrefix starts the description of the throwaway key the kernel
// keyring availability probe adds and unlinks. A random suffix follows it, so a
// probe key never shares a description with another probe's key or with a key
// a caller stores.
const keyringProbePrefix = "cfgms/probe/"

// addKey is the add_key(2) call behind both the kernel keyring availability
// probe and keyringBackend.set. It is a package variable so that a test can
// make the kernel refuse the write; the probe and the store go through the same
// call, so such a test covers both.
var addKey = unix.AddKey

// keyctlSearch is the keyctl(KEYCTL_SEARCH) call behind keyringBackend.get. It
// is a package variable so that a test can make the kernel refuse the lookup.
var keyctlSearch = unix.KeyctlSearch

// platformNewBackend selects the Linux backend in fallback order: the Secret
// Service (libsecret) if a session bus exposes one, otherwise the kernel
// session keyring (headless-safe). Returns an unavailable backend if neither is
// usable, so Provider.Available reports (false, nil).
func platformNewBackend() (backend, error) {
	if ss := newSecretServiceBackend(); ss.available() {
		return ss, nil
	}
	if kr := newKeyringBackend(); kr.available() {
		return kr, nil
	}
	return unavailableBackend{}, nil
}

// unavailableBackend is returned on Linux hosts with no Secret Service and no
// usable kernel keyring (e.g. a minimal container, or a runtime whose seccomp
// filter lets the keyring be looked up but refuses writes to it). Its operations
// error; the provider reports it as unavailable so callers fall back to the
// --bundle path.
type unavailableBackend struct{}

func (unavailableBackend) name() string    { return "none" }
func (unavailableBackend) available() bool { return false }
func (unavailableBackend) set(string, []byte) error {
	return errors.New("no OS keychain backend available")
}
func (unavailableBackend) get(string) ([]byte, error) {
	return nil, errors.New("no OS keychain backend available")
}
func (unavailableBackend) del(string) error { return errors.New("no OS keychain backend available") }

// ---- Secret Service (libsecret via secret-tool) ----

// secretServiceBackend stores secrets in the freedesktop Secret Service
// (gnome-keyring, KWallet, etc.) via the libsecret `secret-tool` CLI.
type secretServiceBackend struct {
	bin string // resolved path to secret-tool, "" when unavailable
}

func newSecretServiceBackend() *secretServiceBackend {
	bin, err := exec.LookPath("secret-tool")
	if err != nil {
		return &secretServiceBackend{}
	}
	return &secretServiceBackend{bin: bin}
}

func (b *secretServiceBackend) name() string { return "linux-secret-service" }

// available reports the Secret Service usable: the secret-tool binary is present,
// a session bus answers, and the default collection is unlocked. A locked
// collection needs a graphical prompt that would hang secret-tool, so it counts
// as unavailable and selection falls through to the kernel keyring. Any dial
// error, bus error or timeout also reports false.
func (b *secretServiceBackend) available() bool {
	if b.bin == "" || os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	return defaultCollectionUnlocked(ctx)
}

// withSessionBus opens a private session bus connection, authenticates and
// says Hello, then runs fn on it. The whole sequence is bounded by ctx: when ctx
// ends first, the connection is closed (which also unblocks a silent bus), the
// sequence is waited for, so fn never runs on after the return, and ctx.Err()
// is returned, joined with the sequence's own error. Every failure is an error.
func withSessionBus(ctx context.Context, fn func(ctx context.Context, conn *dbus.Conn) error) error {
	// SessionBusPrivateNoAutoStartup: a missing bus address is an error here, not
	// a reason to launch dbus-launch, a helper binary this code does not declare.
	conn, err := dbus.SessionBusPrivateNoAutoStartup(dbus.WithContext(ctx))
	if err != nil {
		return err
	}
	// Closing the connection also unblocks the goroutine below if the bus is silent.
	defer func() { _ = conn.Close() }()

	result := make(chan error, 1)
	go func() {
		if err := conn.Auth(nil); err != nil {
			result <- err
			return
		}
		if err := conn.Hello(); err != nil {
			result <- err
			return
		}
		result <- fn(ctx, conn)
	}()

	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		_ = conn.Close()
		return errors.Join(ctx.Err(), <-result)
	}
}

const secretServiceName = "org.freedesktop.secrets"

// defaultCollectionUnlocked reads the Locked property of the default collection
// over D-Bus. Reading the property never triggers an unlock prompt.
func defaultCollectionUnlocked(ctx context.Context) bool {
	unlocked := false
	err := withSessionBus(ctx, func(ctx context.Context, conn *dbus.Conn) error {
		var alias dbus.ObjectPath
		svc := conn.Object(secretServiceName, "/org/freedesktop/secrets")
		if err := svc.CallWithContext(ctx, "org.freedesktop.Secret.Service.ReadAlias", 0, "default").Store(&alias); err != nil {
			return err
		}
		if alias == "/" || alias == "" {
			return errors.New("no default collection")
		}
		prop, err := conn.Object(secretServiceName, alias).
			GetProperty("org.freedesktop.Secret.Collection.Locked")
		if err != nil {
			return err
		}
		locked, ok := prop.Value().(bool)
		unlocked = ok && !locked
		return nil
	})
	return err == nil && unlocked
}

// confirmAbsent returns nil only when the Secret Service shows the item absent:
// SearchItems lists it neither as unlocked nor as locked, and no collection is
// locked. The second condition is there because some Secret Service
// implementations (a password manager with a locked database, for one) leave
// the items of a locked collection out of SearchItems entirely. Nothing here
// triggers an unlock prompt. Every D-Bus failure is an error.
func confirmAbsent(ctx context.Context, attrs map[string]string) error {
	return withSessionBus(ctx, func(ctx context.Context, conn *dbus.Conn) error {
		svc := conn.Object(secretServiceName, "/org/freedesktop/secrets")
		var unlocked, locked []dbus.ObjectPath
		call := svc.CallWithContext(ctx, "org.freedesktop.Secret.Service.SearchItems", 0, attrs)
		if err := call.Store(&unlocked, &locked); err != nil {
			return err
		}
		switch {
		case len(locked) > 0:
			return errors.New("the item is in a locked collection; unlock the collection and try again")
		case len(unlocked) > 0:
			return errors.New("secret-tool returned no value for an item the Secret Service lists")
		}
		return noLockedCollection(ctx, conn, svc)
	})
}

// noLockedCollection errors unless every collection the Service lists reports
// Locked false.
func noLockedCollection(ctx context.Context, conn *dbus.Conn, svc dbus.BusObject) error {
	var collections []dbus.ObjectPath
	call := svc.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0,
		"org.freedesktop.Secret.Service", "Collections")
	var v dbus.Variant
	if err := call.Store(&v); err != nil {
		return err
	}
	if err := v.Store(&collections); err != nil {
		return err
	}
	for _, path := range collections {
		prop, err := conn.Object(secretServiceName, path).
			GetProperty("org.freedesktop.Secret.Collection.Locked")
		if err != nil {
			return err
		}
		if locked, ok := prop.Value().(bool); !ok || locked {
			return errors.New("a locked collection could hold the item; unlock it and try again")
		}
	}
	return nil
}

// toolEnv is the parent environment without the GLib debug switches. secret-tool
// is a GLib program: with G_MESSAGES_DEBUG, G_DBUS_DEBUG or G_DEBUG set it writes
// debug output to stdout or stderr, which would corrupt a secret value or turn
// an absent item into a failed lookup. Newer GLib also enables debug output when
// DEBUG_INVOCATION is set, which systemd does.
func toolEnv() []string {
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "G_MESSAGES_DEBUG", "G_DBUS_DEBUG", "G_DEBUG", "DEBUG_INVOCATION":
			continue
		}
		env = append(env, kv)
	}
	return env
}

// runTool runs secret-tool under toolTimeout, killing the child on expiry. A
// timeout returns an error wrapping context.DeadlineExceeded.
func (b *secretServiceBackend) runTool(op string, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	// #nosec G204 -- b.bin is resolved by LookPath for secret-tool, command
	// structure is fixed, the key is a discrete attribute value, and no shell runs.
	cmd := exec.CommandContext(ctx, b.bin, args...)
	cmd.WaitDelay = time.Second
	cmd.Env = toolEnv()
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("secret-tool %s: timed out after %s: %w", op, toolTimeout, ctxErr)
		}
		return stdout.Bytes(), &toolError{op: op, err: err, stderr: stderr.String()}
	}
	return stdout.Bytes(), nil
}

// toolError is a secret-tool failure that is not a timeout.
type toolError struct {
	op     string
	err    error
	stderr string
}

func (e *toolError) Error() string {
	return fmt.Sprintf("secret-tool %s: %v: %s", e.op, e.err, e.stderr)
}
func (e *toolError) Unwrap() error { return e.err }

func (b *secretServiceBackend) set(key string, value []byte) error {
	// secret-tool store reads the secret from stdin; attributes come from argv.
	// Non-nil stdin even for an empty value so the child never inherits ours.
	if value == nil {
		value = []byte{}
	}
	_, err := b.runTool("store", value, "store", "--label=CFGMS secret",
		"service", serviceName, "account", key)
	return err
}

func (b *secretServiceBackend) get(key string) ([]byte, error) {
	out, err := b.runTool("lookup", nil, "lookup", "service", serviceName, "account", key)
	if err == nil {
		return out, nil
	}
	// secret-tool exits 1 with nothing on stdout and nothing but whitespace on
	// stderr when no unlocked item matches, but that is also what it does for an
	// item in a locked collection it could not unlock. Only that silent exit 1
	// is checked further; a stderr reason, any other exit status, a timeout or a
	// start failure stays an error. errSecretNotFound is returned only when
	// confirmAbsent finds the item neither listed as unlocked nor as locked and
	// no collection locked; any other outcome, a D-Bus failure included, is an
	// error.
	var te *toolError
	var ee *exec.ExitError
	silentExit1 := errors.As(err, &te) && errors.As(err, &ee) && ee.ExitCode() == 1 &&
		len(out) == 0 && strings.TrimSpace(te.stderr) == ""
	if !silentExit1 {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	if err := confirmAbsent(ctx, map[string]string{"service": serviceName, "account": key}); err != nil {
		return nil, fmt.Errorf("secret-tool lookup found nothing and the Secret Service did not confirm the item is absent: %w", err)
	}
	return nil, errSecretNotFound
}

func (b *secretServiceBackend) del(key string) error {
	_, err := b.runTool("clear", nil, "clear", "service", serviceName, "account", key)
	return err
}

// ---- Kernel session keyring (keyctl) ----

// keyringBackend stores secrets in the kernel session keyring. It is
// headless-safe and the token dies with the login session — acceptable for a
// short-lived session token.
type keyringBackend struct{}

func newKeyringBackend() *keyringBackend { return &keyringBackend{} }

func (b *keyringBackend) name() string { return "linux-kernel-keyring" }

// sessionScoped reports that the session keyring is lost at logout and reboot.
func (b *keyringBackend) sessionScoped() bool { return true }

// available probes whether the kernel keyring is usable: it materializes the
// session keyring, adds a one-byte throwaway key to it and unlinks that key
// again. It returns true only when all three steps succeed. A keyring that can
// be looked up but refuses writes counts as unusable: a store on it could not
// take a new secret. Every error is treated alike, so it returns false on
// kernels without keyctl or add_key support (ENOSYS, from the kernel or from a
// seccomp filter), where access is denied (EPERM, EACCES), where the user's key
// quota is full (EDQUOT), and when the throwaway key cannot be removed.
//
// Every call runs its own probe under a fresh random key description, so
// concurrent probes never touch each other's key or a stored one. The answer is
// not cached: it describes the host at the time of the call.
func (b *keyringBackend) available() bool {
	if _, err := unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, true); err != nil {
		return false
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return false
	}
	// A "user" key needs a non-empty payload.
	id, err := addKey(keyringType, keyringProbePrefix+hex.EncodeToString(suffix), []byte{'1'}, unix.KEY_SPEC_SESSION_KEYRING)
	if err != nil {
		return false
	}
	_, err = unix.KeyctlInt(unix.KEYCTL_UNLINK, id, unix.KEY_SPEC_SESSION_KEYRING, 0, 0)
	return err == nil
}

func (b *keyringBackend) set(key string, value []byte) error {
	// add_key updates the payload in place when a "user" key with this
	// description already exists in the session keyring.
	if _, err := addKey(keyringType, key, value, unix.KEY_SPEC_SESSION_KEYRING); err != nil {
		return fmt.Errorf("add_key: %w", err)
	}
	return nil
}

func (b *keyringBackend) get(key string) ([]byte, error) {
	id, err := keyctlSearch(unix.KEY_SPEC_SESSION_KEYRING, keyringType, key, 0)
	if err != nil {
		// Only ENOKEY means the key is absent. Any other error (access denied, a
		// refused syscall, a revoked or expired key) is a failed lookup.
		if errors.Is(err, unix.ENOKEY) {
			return nil, errSecretNotFound
		}
		return nil, fmt.Errorf("keyctl search: %w", err)
	}

	// First call sizes the payload, second reads it.
	size, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("keyctl read (size): %w", err)
	}
	buf := make([]byte, size)
	n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf, 0)
	if err != nil {
		return nil, fmt.Errorf("keyctl read: %w", err)
	}
	if n > len(buf) {
		n = len(buf)
	}
	return buf[:n], nil
}

func (b *keyringBackend) del(key string) error {
	id, err := unix.KeyctlSearch(unix.KEY_SPEC_SESSION_KEYRING, keyringType, key, 0)
	if err != nil {
		// Absent key is not an error.
		return nil
	}
	if _, err := unix.KeyctlInt(unix.KEYCTL_UNLINK, id, unix.KEY_SPEC_SESSION_KEYRING, 0, 0); err != nil {
		return fmt.Errorf("keyctl unlink: %w", err)
	}
	return nil
}
