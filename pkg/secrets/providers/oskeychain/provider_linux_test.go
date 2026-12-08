// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package oskeychain

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestUnavailableBackendRejectsOperations exercises the backend
// platformNewBackend really selects on a Linux host with neither a Secret
// Service nor a usable kernel keyring. It must report itself unavailable and
// fail every operation with a wrapped error, so a caller that ignores
// Provider.Available and stores anyway is told the token was not persisted
// rather than silently losing it.
func TestUnavailableBackendRejectsOperations(t *testing.T) {
	b := unavailableBackend{}
	assert.False(t, b.available(), "no-backend host must report unavailable")
	assert.Equal(t, "none", b.name())

	store := newStore(b)
	ctx := context.Background()
	key := "cfgms/session/unavailable-" + randHex(t, 6)

	err := store.StoreSecret(ctx, &interfaces.SecretRequest{Key: key, Value: "tok"})
	require.Error(t, err, "StoreSecret must fail with no usable keychain")
	assert.Contains(t, err.Error(), "oskeychain")

	_, err = store.GetSecret(ctx, key)
	require.Error(t, err, "GetSecret must fail with no usable keychain")
	assert.NotErrorIs(t, err, interfaces.ErrSecretNotFound,
		"a missing backend is a failure, not a missing secret")

	require.Error(t, store.DeleteSecret(ctx, key), "DeleteSecret must fail with no usable keychain")
}

// TestLinuxKeyringFallback is the [REQUIRED TEST]: with the Secret Service
// unavailable, the provider must store/load via the kernel session keyring and
// still round-trip.
func TestLinuxKeyringFallback(t *testing.T) {
	// Force the Secret Service backend to report unavailable by removing the
	// session bus address. With no bus, libsecret/secret-tool cannot be used.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	require.False(t, newSecretServiceBackend().available(),
		"Secret Service must report unavailable without a session bus")

	kr := newKeyringBackend()
	if !kr.available() {
		// Justified skip: the kernel keyring (keyctl) is a host/kernel
		// capability, not something the test controls. GitHub-hosted Linux
		// runners support the session keyring; a kernel built without
		// CONFIG_KEYS (ENOSYS), or a runtime whose filter lets the keyring be
		// looked up but refuses add_key, cannot exercise this path.
		t.Skip("kernel session keyring unavailable (no CONFIG_KEYS, or the keyring refuses writes); cannot exercise keyring fallback")
	}

	// With Secret Service unavailable, backend selection must fall through to
	// the kernel keyring.
	b, err := platformNewBackend()
	require.NoError(t, err)
	require.Equal(t, "linux-kernel-keyring", b.name(),
		"with Secret Service unavailable, the keyring must be selected")

	store := newStore(b)
	ctx := context.Background()
	key := "cfgms/session/keyring-fallback-" + randHex(t, 6)
	token := "keyring-tok-" + randHex(t, 16)

	t.Cleanup(func() { _ = store.DeleteSecret(ctx, key) })

	require.NoError(t, store.StoreSecret(ctx, &interfaces.SecretRequest{Key: key, Value: token}))

	got, err := store.GetSecret(ctx, key)
	require.NoError(t, err)
	assert.Equal(t, token, got.Value, "keyring round-trip must preserve the token")

	require.NoError(t, store.DeleteSecret(ctx, key))
	_, err = store.GetSecret(ctx, key)
	assert.Error(t, err, "secret must be gone after delete")
}

// sessionKeyringContents returns the raw key-ID listing of the kernel session
// keyring, and false when the keyring cannot be read on this host.
func sessionKeyringContents(t *testing.T) ([]byte, bool) {
	t.Helper()
	id, err := unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, true)
	if err != nil {
		return nil, false
	}
	size, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, nil, 0)
	if err != nil || size == 0 {
		return nil, err == nil
	}
	buf := make([]byte, size)
	n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf, 0)
	if err != nil {
		return nil, false
	}
	// KEYCTL_READ answers with the full size even when the buffer is smaller,
	// which happens when another process adds a key between the two calls.
	if n > len(buf) {
		n = len(buf)
	}
	return buf[:n], true
}

// TestNativeOnlyNeverUsesKernelKeyring is the [REQUIRED TEST] that an
// authenticator key (which asks for native_only) is never written to the kernel
// session keyring: with the Secret Service unavailable, the provider returns an
// error and no store, and the keyring is unchanged. It needs no Secret Service.
func TestNativeOnlyNeverUsesKernelKeyring(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	require.False(t, newSecretServiceBackend().available())

	p := &Provider{}

	unchanged, readable := sessionKeyringUnchangedBy(t, func() {
		store, err := p.CreateSecretStore(map[string]interface{}{ConfigNativeOnly: true})
		require.Error(t, err, "native_only must refuse when only the kernel keyring remains")
		assert.Contains(t, err.Error(), "oskeychain: no ", "no keyring-backed store is handed out")
		assert.Nil(t, store)
	})

	if readable {
		assert.True(t, unchanged, "the kernel session keyring must be unchanged")
	}
}

// TestSessionCallersKeepKeyringFallback pins that a config without native_only
// (what openSessionStore passes) still gets the kernel keyring when the Secret
// Service is unavailable, so session-token behaviour is unchanged.
func TestSessionCallersKeepKeyringFallback(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	p := &Provider{}
	store, err := p.CreateSecretStore(map[string]interface{}{})
	if !newKeyringBackend().available() {
		// With no kernel keyring either, there is no fallback to pin: the
		// provider reports no backend, as TestUnavailableBackendRejectsOperations
		// expects.
		require.Error(t, err)
		return
	}
	require.NoError(t, err)
	s, ok := store.(*Store)
	require.True(t, ok)
	assert.Equal(t, "linux-kernel-keyring", s.backend.name())
}

// probeKeyPrefix is the description prefix of the availability probe's
// throwaway key. Written out here, not taken from the production code, so the
// test pins the name.
const probeKeyPrefix = "cfgms/probe/"

// refuseAddKey makes every add_key call of this package fail with errno until
// the test ends. This is fault injection at the kernel syscall boundary: the
// backend, store and provider under test stay the real ones. It returns a
// counter of the refused calls.
func refuseAddKey(t *testing.T, errno unix.Errno) *int {
	t.Helper()
	calls := 0
	old := addKey
	addKey = func(string, string, []byte, int) (int, error) {
		calls++
		return -1, errno
	}
	t.Cleanup(func() { addKey = old })
	return &calls
}

// keyringCompareAttempts bounds sessionKeyringUnchangedBy.
const keyringCompareAttempts = 5

// sessionKeyringUnchangedBy runs op and reports whether the session keyring
// held the same keys before and after it. readable is false when the keyring
// cannot be listed on this host; op has still run at least once then.
//
// The session keyring is shared with every other process of the login session.
// Other test binaries of the same `go test` call (the secrets contract tests)
// store keys in it and probe it while this one runs, so one before/after pair
// can see a foreign key come or go. The comparison therefore repeats op up to
// keyringCompareAttempts times and must hold once. An op that leaves a key
// behind changes the listing on every attempt, so it is still caught.
func sessionKeyringUnchangedBy(t *testing.T, op func()) (unchanged, readable bool) {
	t.Helper()
	for i := 0; i < keyringCompareAttempts; i++ {
		before, beforeOK := sessionKeyringContents(t)
		op()
		after, afterOK := sessionKeyringContents(t)
		if !beforeOK || !afterOK {
			return false, false
		}
		if slices.Equal(sortedKeyIDs(before), sortedKeyIDs(after)) {
			return true, true
		}
	}
	return false, true
}

// sortedKeyIDs splits a raw session-keyring listing (an array of 4-byte key
// serials) into its serials, sorted, so two listings compare by content and
// not by the order the kernel happened to return.
func sortedKeyIDs(raw []byte) []string {
	ids := make([]string, 0, len(raw)/4)
	for i := 0; i+4 <= len(raw); i += 4 {
		ids = append(ids, string(raw[i:i+4]))
	}
	sort.Strings(ids)
	return ids
}

// TestKeyringAvailable_RefusedAddKeyIsUnavailable is the [REQUIRED TEST] that a
// kernel keyring which can be looked up but refuses add_key (a seccomp filter
// that answers ENOSYS) counts as unavailable. A backend whose every write fails
// cannot be used.
func TestKeyringAvailable_RefusedAddKeyIsUnavailable(t *testing.T) {
	refused := refuseAddKey(t, unix.ENOSYS)
	kr := newKeyringBackend()

	assert.False(t, kr.available(), "a keyring that refuses add_key must report unavailable")

	if _, err := unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, true); err == nil {
		// Where the lookup succeeds, the answer above can only come from the
		// write probe.
		assert.Equal(t, 1, *refused, "the probe must try exactly one write")
	}

	// The store's write goes through the same call the probe uses, so the
	// refusal injected here is the one a real store would meet.
	*refused = 0
	err := kr.set("cfgms/session/refused-"+randHex(t, 6), []byte("tok"))
	require.ErrorIs(t, err, unix.ENOSYS)
	assert.Equal(t, 1, *refused, "set must write through the same add_key call as the probe")
}

// TestKeyringAvailable_EveryAddKeyErrorIsUnavailable pins that the probe treats
// every add_key error alike: a denied call and a full key quota count as
// unavailable just as a missing syscall does. On a host where the keyring
// lookup itself fails the answer is false before add_key is reached, so the
// errno only decides the outcome where the lookup succeeds.
func TestKeyringAvailable_EveryAddKeyErrorIsUnavailable(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EPERM, unix.EACCES, unix.EDQUOT} {
		t.Run(errno.Error(), func(t *testing.T) {
			refuseAddKey(t, errno)
			assert.False(t, newKeyringBackend().available(),
				"add_key failing with %v must report unavailable", errno)
		})
	}
}

// TestKeyringAvailable_UnlinkFailureIsUnavailable pins the last step of the
// probe: when the add succeeds but the key cannot be unlinked again, the
// keyring counts as unavailable. add_key is made to answer with serial 0, which
// is never a key, so the real KEYCTL_UNLINK that follows fails. On a host where
// the keyring lookup itself fails the probe stops before the unlink, so the
// unlink only decides the outcome where the lookup succeeds.
func TestKeyringAvailable_UnlinkFailureIsUnavailable(t *testing.T) {
	old := addKey
	addKey = func(string, string, []byte, int) (int, error) { return 0, nil }
	t.Cleanup(func() { addKey = old })

	assert.False(t, newKeyringBackend().available(),
		"a probe key that cannot be unlinked must report unavailable")
}

// addKeyCall is one add_key call seen by the recording wrapper in
// TestKeyringAvailable_ProbeWritesAndLeavesNoKey.
type addKeyCall struct {
	keyType     string
	description string
	payloadLen  int
	ringID      int
}

// TestKeyringAvailable_ProbeWritesAndLeavesNoKey is the [REQUIRED TEST] that on
// a host whose session keyring takes a write, the probe answers true by really
// adding one throwaway "user" key, and leaves the keyring as it found it.
func TestKeyringAvailable_ProbeWritesAndLeavesNoKey(t *testing.T) {
	// The test's own throwaway key, through the unwrapped syscall, decides
	// whether this host can run the success path at all.
	own := "cfgms/test/probe-precheck-" + randHex(t, 8)
	id, err := unix.AddKey(keyringType, own, []byte{'1'}, unix.KEY_SPEC_SESSION_KEYRING)
	if err != nil {
		// Justified skip: whether the kernel session keyring takes a write is a
		// property of the host and its seccomp filter, not of the test. The
		// GitHub-hosted Linux runners take the write and run this test; the
		// refusal path is covered on every host by the two tests around it.
		t.Skipf("kernel session keyring takes no write on this host (add_key: %v); cannot exercise the write probe's success path", err)
	}
	_, err = unix.KeyctlInt(unix.KEYCTL_UNLINK, id, unix.KEY_SPEC_SESSION_KEYRING, 0, 0)
	require.NoError(t, err, "the test's own throwaway key must unlink")

	var calls []addKeyCall
	old := addKey
	addKey = func(keyType, description string, payload []byte, ringID int) (int, error) {
		calls = append(calls, addKeyCall{keyType, description, len(payload), ringID})
		return unix.AddKey(keyType, description, payload, ringID)
	}
	t.Cleanup(func() { addKey = old })

	kr := newKeyringBackend()

	// The checks on the probe's own key are exact on every attempt; only the
	// whole-listing comparison tolerates a foreign key (see
	// sessionKeyringUnchangedBy).
	unchanged, readable := sessionKeyringUnchangedBy(t, func() {
		calls = nil
		require.True(t, kr.available(), "a keyring that takes a write must report available")

		require.Len(t, calls, 1, "one probe is exactly one add_key call")
		probe := calls[0]
		assert.Equal(t, "user", probe.keyType)
		assert.True(t, strings.HasPrefix(probe.description, probeKeyPrefix),
			"probe key %q must be named %s<random>", probe.description, probeKeyPrefix)
		assert.Greater(t, len(probe.description), len(probeKeyPrefix), "probe key needs a random suffix")
		assert.Positive(t, probe.payloadLen, "a user key needs a non-empty payload")
		assert.Equal(t, unix.KEY_SPEC_SESSION_KEYRING, probe.ringID)

		_, err := unix.KeyctlSearch(unix.KEY_SPEC_SESSION_KEYRING, keyringType, probe.description, 0)
		require.ErrorIs(t, err, unix.ENOKEY, "the probe key must be gone from the session keyring")
	})
	require.True(t, readable, "the session keyring must be readable where it takes a write")
	assert.True(t, unchanged, "the session keyring must hold the same keys before and after the probe")
}

// TestKeyringAvailable_ProbeNamesAreUnique pins that two probes never share a
// key description, so concurrent probes cannot unlink each other's key.
func TestKeyringAvailable_ProbeNamesAreUnique(t *testing.T) {
	if _, err := unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, true); err != nil {
		// Justified skip: the probe stops at the lookup on a host without a
		// session keyring, so it never names a key there.
		t.Skipf("kernel session keyring cannot be looked up on this host (%v); the probe never reaches add_key", err)
	}
	seen := map[string]bool{}
	old := addKey
	addKey = func(_, description string, _ []byte, _ int) (int, error) {
		seen[description] = true
		return -1, unix.ENOSYS
	}
	t.Cleanup(func() { addKey = old })

	kr := newKeyringBackend()
	const probes = 16
	for i := 0; i < probes; i++ {
		assert.False(t, kr.available())
	}
	assert.Len(t, seen, probes, "every probe must use its own key description")
}

// TestProviderUnavailableWhenKeyringRefusesWrites is the [REQUIRED TEST] of the
// provider-level outcome: with no Secret Service and a kernel keyring that
// refuses writes, the provider reports (false, nil) and hands out no store, so
// callers take the --bundle path instead of a store whose every write fails.
func TestProviderUnavailableWhenKeyringRefusesWrites(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	refuseAddKey(t, unix.ENOSYS)
	p := &Provider{}

	ok, err := p.Available()
	require.NoError(t, err, "no usable backend is an answer, not an error")
	assert.False(t, ok, "a keyring that refuses writes is not a usable backend")

	b, err := platformNewBackend()
	require.NoError(t, err)
	assert.Equal(t, "none", b.name(), "selection must not stop at the kernel keyring")

	store, err := p.CreateSecretStore(nil)
	require.Error(t, err, "no store may be handed out when every write would fail")
	assert.Nil(t, store)
}

// TestKeyringBackend_RoundTripAcrossThreadsWithOwnSessionKeyrings is the
// [REQUIRED TEST] that a secret stored from one goroutine is found from another
// even when the two calling threads have different session keyrings: set is
// called from a thread that joined a session keyring of its own, and get and
// del from the test's thread.
func TestKeyringBackend_RoundTripAcrossThreadsWithOwnSessionKeyrings(t *testing.T) {
	// Locked so the precheck's add and unlink, and the session keyring compared
	// below, all belong to one thread. Its credentials change only through
	// keyring lookups, as any keyring caller's do, so it may be unlocked again.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	own := "cfgms/test/thread-precheck-" + randHex(t, 8)
	id, err := unix.AddKey(keyringType, own, []byte{'1'}, unix.KEY_SPEC_SESSION_KEYRING)
	if err != nil {
		// Justified skip: whether the kernel session keyring takes a write is a
		// property of the host and its seccomp filter, not of the test. The
		// GitHub-hosted Linux runners take the write and run this test.
		t.Skipf("kernel session keyring takes no write on this host (add_key: %v); cannot exercise a keyring round trip", err)
	}
	_, err = unix.KeyctlInt(unix.KEYCTL_UNLINK, id, unix.KEY_SPEC_SESSION_KEYRING, 0, 0)
	require.NoError(t, err, "the test's own throwaway key must unlink")

	testRing, err := unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, false)
	require.NoError(t, err)

	kr := newKeyringBackend()
	key := "cfgms/session/thread-roundtrip-" + randHex(t, 8)
	value := []byte("thread-tok-" + randHex(t, 16))
	t.Cleanup(func() { _ = kr.del(key) })

	// The other thread reports what it saw; the test goroutine asserts on it.
	type otherThread struct {
		joinErr  error
		ringErr  error
		ring     int
		setErr   error
		ownErr   error
		finished bool
	}
	res := make(chan otherThread, 1)
	go func() {
		// Locked and never unlocked: the goroutine returns still locked, so the
		// runtime ends this thread and its changed session keyring never serves
		// another goroutine.
		runtime.LockOSThread()
		var o otherThread
		defer func() { res <- o }()
		if _, o.joinErr = unix.KeyctlJoinSessionKeyring(""); o.joinErr != nil {
			return
		}
		if o.ring, o.ringErr = unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, false); o.ringErr != nil {
			return
		}
		o.setErr = kr.set(key, value)
		_, o.ownErr = unix.KeyctlSearch(unix.KEY_SPEC_SESSION_KEYRING, keyringType, key, 0)
		o.finished = true
	}()
	o := <-res

	if o.joinErr != nil {
		// Justified skip: joining a new session keyring is refused by some
		// kernels and seccomp filters; without it the two threads share one
		// session keyring and the test cannot show anything.
		t.Skipf("cannot join a new session keyring on this host (keyctl join: %v)", o.joinErr)
	}
	require.NoError(t, o.ringErr, "the joined session keyring must be readable")
	require.True(t, o.finished)
	require.NotEqual(t, testRing, o.ring, "the other thread must have a session keyring of its own")
	require.NoError(t, o.setErr, "set from the other thread must succeed")
	require.ErrorIs(t, o.ownErr, unix.ENOKEY,
		"the value must not land in the calling thread's own session keyring")

	got, err := kr.get(key)
	require.NoError(t, err, "a value set from another thread must be found")
	assert.Equal(t, value, got)

	require.NoError(t, kr.del(key))
	_, err = kr.get(key)
	assert.ErrorIs(t, err, errSecretNotFound, "the value must be gone after del")
}

// TestKeyringBackend_EveryCallRunsOnOneThread is the [REQUIRED TEST] that every
// kernel keyring call runs on the one keyring worker thread, never on the
// caller's thread. add_key is replaced by a recorder that refuses the write, so
// it needs no working keyring and runs on every Linux host.
func TestKeyringBackend_EveryCallRunsOnOneThread(t *testing.T) {
	var mu sync.Mutex
	var tids []int
	old := addKey
	addKey = func(string, string, []byte, int) (int, error) {
		mu.Lock()
		tids = append(tids, unix.Gettid())
		mu.Unlock()
		return -1, unix.ENOSYS
	}
	t.Cleanup(func() { addKey = old })

	kr := newKeyringBackend()
	key := "cfgms/session/one-thread-" + randHex(t, 6)

	require.ErrorIs(t, kr.set(key, []byte("tok")), unix.ENOSYS)

	type lockedCall struct {
		tid int
		err error
	}
	res := make(chan lockedCall, 1)
	go func() {
		// Returns still locked, so the runtime ends this thread.
		runtime.LockOSThread()
		c := lockedCall{tid: unix.Gettid()}
		c.err = kr.set(key, []byte("tok"))
		res <- c
	}()
	c := <-res
	require.ErrorIs(t, c.err, unix.ENOSYS)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, tids, 2, "each set is one add_key call")
	for _, tid := range tids {
		assert.Equal(t, tids[0], tid, "every add_key call must run on the same thread")
		assert.NotEqual(t, c.tid, tid, "add_key must not run on the caller's locked thread")
	}
}

// helperEnv switches the re-executed test binary into the never-exiting
// secret-tool stand-in used by the timeout tests.
const helperEnv = "CFGMS_OSKEYCHAIN_HANG_HELPER"

// TestMain lets the test binary double as a secret-tool that never answers: the
// standard Go helper-process pattern. It is a real child process, so the
// timeout path really kills a real process.
func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		time.Sleep(time.Hour)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func shortTimeouts(t *testing.T) {
	t.Helper()
	oldProbe, oldTool := probeTimeout, toolTimeout
	probeTimeout, toolTimeout = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { probeTimeout, toolTimeout = oldProbe, oldTool })
}

func hangingBackend(t *testing.T) *secretServiceBackend {
	t.Helper()
	t.Setenv(helperEnv, "1")
	exe, err := os.Executable()
	require.NoError(t, err)
	return &secretServiceBackend{bin: exe}
}

// TestSecretServiceAvailable_SilentBus: a bus socket that accepts connections
// and never replies must make available() return false within the probe
// timeout, not hang.
func TestSecretServiceAvailable_SilentBus(t *testing.T) {
	shortTimeouts(t)
	sock := filepath.Join(t.TempDir(), "bus.sock")
	l, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+sock)

	b := &secretServiceBackend{bin: "/bin/true"}
	start := time.Now()
	assert.False(t, b.available())
	assert.Less(t, time.Since(start), probeTimeout+time.Second)
}

func TestSecretServiceAvailable_NothingListening(t *testing.T) {
	shortTimeouts(t)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "absent.sock"))
	b := &secretServiceBackend{bin: "/bin/true"}
	assert.False(t, b.available())
}

// TestSecretToolTimeouts: a secret-tool that never exits is killed at the
// timeout; every call returns an error and get never reports "not found".
func TestSecretToolTimeouts(t *testing.T) {
	shortTimeouts(t)
	b := hangingBackend(t)

	start := time.Now()
	err := b.set("k", []byte("v"))
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)

	_, err = b.get("k")
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.False(t, errors.Is(err, errSecretNotFound), "a timed-out lookup is not 'not found'")

	err = b.del("k")
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 3*toolTimeout+2*time.Second)
}

func TestSecretServiceGet_StartFailureIsNotNotFound(t *testing.T) {
	b := &secretServiceBackend{bin: filepath.Join(t.TempDir(), "missing")}
	_, err := b.get("k")
	require.Error(t, err)
	assert.False(t, errors.Is(err, errSecretNotFound))
}

func TestSecretServiceGet_CleanExitNoOutputIsNotFound(t *testing.T) {
	b := &secretServiceBackend{bin: "/bin/false"}
	_, err := b.get("k")
	assert.ErrorIs(t, err, errSecretNotFound)
}

// TestCompareAndSwap_TimedOutLookupIsNotVersionZero: a version lookup that
// timed out must fail the swap rather than be read as version 0.
func TestCompareAndSwap_TimedOutLookupIsNotVersionZero(t *testing.T) {
	shortTimeouts(t)
	store := newStore(hangingBackend(t))
	v, ok, err := store.CompareAndSwapSecret(context.Background(), "cfgms/session/cas-hang",
		0, &interfaces.SecretRequest{Key: "cfgms/session/cas-hang", Value: "v"})
	require.Error(t, err)
	assert.False(t, ok)
	assert.Equal(t, 0, v)
}
