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
	"github.com/cfgis/cfgms/pkg/testutil/secretservice"
	"github.com/godbus/dbus/v5"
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

// workerSessionKeyringID looks up the session keyring of the keyring worker
// thread, the keyring the backend really uses. Session keyrings are per thread,
// so the same lookup from a test goroutine could see another keyring.
func workerSessionKeyringID(create bool) (int, error) {
	var id int
	var err error
	onKeyringThread(func() { id, err = unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, create) })
	return id, err
}

// workerKeyringSearch searches the keyring worker's session keyring for a
// "user" key with description.
func workerKeyringSearch(description string) error {
	var err error
	onKeyringThread(func() {
		_, err = unix.KeyctlSearch(unix.KEY_SPEC_SESSION_KEYRING, keyringType, description, 0)
	})
	return err
}

// skipUnlessKeyringTakesWrite adds and unlinks a test-owned throwaway key in the
// keyring worker's session keyring, through the unwrapped syscall, and skips the
// test when the add is refused. Both steps run as one job on the worker, so they
// address the keyring the backend writes to.
func skipUnlessKeyringTakesWrite(t *testing.T, purpose string) {
	t.Helper()
	own := "cfgms/test/write-precheck-" + randHex(t, 8)
	var addErr, unlinkErr error
	onKeyringThread(func() {
		var id int
		if id, addErr = unix.AddKey(keyringType, own, []byte{'1'}, unix.KEY_SPEC_SESSION_KEYRING); addErr != nil {
			return
		}
		_, unlinkErr = unix.KeyctlInt(unix.KEYCTL_UNLINK, id, unix.KEY_SPEC_SESSION_KEYRING, 0, 0)
	})
	if addErr != nil {
		// Justified skip: whether the kernel session keyring takes a write is a
		// property of the host and its seccomp filter (the agent containers
		// refuse add_key), not of the test. The GitHub-hosted Linux runners take
		// the write and run the test.
		t.Skipf("kernel session keyring takes no write on this host (add_key: %v); cannot exercise %s", addErr, purpose)
	}
	require.NoError(t, unlinkErr, "the test's own throwaway key must unlink")
}

// sessionKeyringContents returns the raw key-ID listing of the keyring worker's
// session keyring, and false when the keyring cannot be read on this host.
func sessionKeyringContents(t *testing.T) ([]byte, bool) {
	t.Helper()
	var raw []byte
	var ok bool
	onKeyringThread(func() { raw, ok = readSessionKeyringListing() })
	return raw, ok
}

// readSessionKeyringListing is the body of sessionKeyringContents; it runs on
// the keyring worker and must not call t.FailNow or onKeyringThread.
func readSessionKeyringListing() ([]byte, bool) {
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

	if _, err := workerSessionKeyringID(true); err == nil {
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
	// whether this host can run the success path at all. The refusal path is
	// covered on every host by the two tests around this one.
	skipUnlessKeyringTakesWrite(t, "the write probe's success path")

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

		err := workerKeyringSearch(probe.description)
		require.ErrorIs(t, err, unix.ENOKEY, "the probe key must be gone from the session keyring")
	})
	require.True(t, readable, "the session keyring must be readable where it takes a write")
	assert.True(t, unchanged, "the session keyring must hold the same keys before and after the probe")
}

// TestKeyringAvailable_ProbeNamesAreUnique pins that two probes never share a
// key description, so concurrent probes cannot unlink each other's key.
func TestKeyringAvailable_ProbeNamesAreUnique(t *testing.T) {
	if _, err := workerSessionKeyringID(true); err != nil {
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

// joinAnonymousSessionKeyring makes the calling thread join a new anonymous
// session keyring and returns its serial: KEYCTL_JOIN_SESSION_KEYRING with a
// NULL name. unix.KeyctlJoinSessionKeyring cannot do this: it always passes a
// name pointer, and the kernel refuses an empty name with EINVAL.
func joinAnonymousSessionKeyring() (int, error) {
	id, _, errno := unix.Syscall(unix.SYS_KEYCTL, unix.KEYCTL_JOIN_SESSION_KEYRING, 0, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(id), nil
}

// TestKeyringBackend_RoundTripAcrossThreadsWithOwnSessionKeyrings is the
// [REQUIRED TEST] that a secret stored from one goroutine is found from another
// even when the two calling threads have different session keyrings: set is
// called from a thread that joined a new anonymous session keyring of its own,
// and get and del from the test's thread.
func TestKeyringBackend_RoundTripAcrossThreadsWithOwnSessionKeyrings(t *testing.T) {
	skipUnlessKeyringTakesWrite(t, "a keyring round trip")

	// Locked and never unlocked. On a thread with no session keyring, even a
	// lookup that may not create installs the per-user session keyring on it,
	// so the test goroutine returns still locked and the runtime ends its
	// thread rather than handing the changed credentials to another goroutine.
	runtime.LockOSThread()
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
		if _, o.joinErr = joinAnonymousSessionKeyring(); o.joinErr != nil {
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
		// Justified skip: a host may refuse KEYCTL_JOIN_SESSION_KEYRING (a
		// seccomp filter, or a key quota that is full); without the join the two
		// threads share one session keyring and the test cannot show anything.
		t.Skipf("cannot join a new anonymous session keyring on this host (keyctl join: %v)", o.joinErr)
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
	switch os.Getenv(lookupHelperEnv) {
	case lookupHelperFails:
		// What secret-tool does when the lookup itself fails: the reason on
		// stderr, exit status 1, nothing on stdout.
		_, _ = os.Stderr.WriteString("secret-tool: Cannot get secret of a locked object\n")
		os.Exit(1)
	case lookupHelperOtherStatus:
		os.Exit(2)
	}
	os.Exit(m.Run())
}

// lookupHelperEnv switches the re-executed test binary into a secret-tool
// stand-in that ends a lookup the way its value names.
const (
	lookupHelperEnv         = "CFGMS_OSKEYCHAIN_LOOKUP_HELPER"
	lookupHelperFails       = "fails"
	lookupHelperOtherStatus = "other-status"
)

func lookupHelperBackend(t *testing.T, mode string) *secretServiceBackend {
	t.Helper()
	t.Setenv(lookupHelperEnv, mode)
	exe, err := os.Executable()
	require.NoError(t, err)
	return &secretServiceBackend{bin: exe}
}

// TestSecretServiceGet_FailedLookupIsNotNotFound: a lookup that fails with a
// reason on stderr, or ends with an exit status other than 1, is an error. Only a
// silent exit 1 means the item is absent, so a caller that checks for an item
// before it writes never reads a failure as "absent".
func TestSecretServiceGet_FailedLookupIsNotNotFound(t *testing.T) {
	for _, mode := range []string{lookupHelperFails, lookupHelperOtherStatus} {
		t.Run(mode, func(t *testing.T) {
			b := lookupHelperBackend(t, mode)
			_, err := b.get("cfgms/api-key/lookup-fails")
			require.Error(t, err)
			assert.False(t, errors.Is(err, errSecretNotFound), "a failed lookup is not 'not found'")
			var te *toolError
			require.ErrorAs(t, err, &te)
			if mode == lookupHelperFails {
				assert.Contains(t, err.Error(), "locked object", "the error carries secret-tool's reason")
			}

			_, err = newStore(b).GetSecret(context.Background(), "cfgms/api-key/lookup-fails")
			require.Error(t, err)
			assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound), "the store must not report a failed lookup as not found")

			v, ok, err := newStore(b).CompareAndSwapSecret(context.Background(), "cfgms/session/cas-fails",
				0, &interfaces.SecretRequest{Key: "cfgms/session/cas-fails", Value: "v"})
			require.Error(t, err, "a failed version lookup must fail the swap, not read as version 0")
			assert.False(t, ok)
			assert.Equal(t, 0, v)
		})
	}
}

// refuseKeyctlSearch makes keyringBackend's lookup answer errno.
func refuseKeyctlSearch(t *testing.T, errno unix.Errno) {
	t.Helper()
	orig := keyctlSearch
	t.Cleanup(func() { keyctlSearch = orig })
	keyctlSearch = func(int, string, string, int) (int, error) { return 0, errno }
}

// TestKeyringGet_OnlyENOKEYIsNotFound: the kernel keyring reports an absent key
// with ENOKEY. Every other search error is a failed lookup and must not read as
// "not found".
func TestKeyringGet_OnlyENOKEYIsNotFound(t *testing.T) {
	t.Run("ENOKEY", func(t *testing.T) {
		refuseKeyctlSearch(t, unix.ENOKEY)
		_, err := newKeyringBackend().get("cfgms/session/absent")
		assert.ErrorIs(t, err, errSecretNotFound)
		_, err = newStore(newKeyringBackend()).GetSecret(context.Background(), "cfgms/session/absent")
		assert.ErrorIs(t, err, interfaces.ErrSecretNotFound)
	})
	for _, errno := range []unix.Errno{unix.EACCES, unix.EPERM, unix.ENOSYS, unix.EKEYREVOKED, unix.EKEYEXPIRED, unix.ENOMEM} {
		t.Run(unix.ErrnoName(errno), func(t *testing.T) {
			refuseKeyctlSearch(t, errno)
			_, err := newKeyringBackend().get("cfgms/session/refused")
			require.Error(t, err)
			assert.ErrorIs(t, err, errno)
			assert.False(t, errors.Is(err, errSecretNotFound), "a refused search is not 'not found'")

			_, err = newStore(newKeyringBackend()).GetSecret(context.Background(), "cfgms/session/refused")
			require.Error(t, err)
			assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound))
		})
	}
}

// TestKeyringDel_OnlyENOKEYIsAbsent: del treats only ENOKEY as an absent key.
// Every other search error means the key may still be in the session keyring,
// so del and Store.DeleteSecret must report it instead of claiming the delete.
func TestKeyringDel_OnlyENOKEYIsAbsent(t *testing.T) {
	t.Run("ENOKEY", func(t *testing.T) {
		refuseKeyctlSearch(t, unix.ENOKEY)
		assert.NoError(t, newKeyringBackend().del("cfgms/session/absent"))
		assert.NoError(t, newStore(newKeyringBackend()).DeleteSecret(context.Background(), "cfgms/session/absent"))
	})
	for _, errno := range []unix.Errno{unix.EACCES, unix.EPERM, unix.ENOSYS, unix.EKEYREVOKED, unix.EKEYEXPIRED, unix.ENOMEM} {
		t.Run(unix.ErrnoName(errno), func(t *testing.T) {
			refuseKeyctlSearch(t, errno)
			err := newKeyringBackend().del("cfgms/session/refused")
			require.Error(t, err, "a refused search must not read as a completed delete")
			assert.ErrorIs(t, err, errno)

			err = newStore(newKeyringBackend()).DeleteSecret(context.Background(), "cfgms/session/refused")
			require.Error(t, err, "DeleteSecret must pass the refused search on")
			assert.ErrorIs(t, err, errno)
		})
	}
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

// fixtureStore is the store over the real Secret Service backend, which
// newSecretServiceBackend finds on the fixture's PATH.
func fixtureStore(t *testing.T) (*secretservice.Fixture, *Store) {
	t.Helper()
	fx := secretservice.Start(t)
	b := newSecretServiceBackend()
	require.True(t, b.available(), "the fixture's bus and secret-tool must be selected")
	return fx, newStore(b)
}

const fixtureKey = "cfgms/api-key/fixture"

// TestSecretServiceGet_AbsentItemIsNotFound replaces a test that read a clean
// exit without output as not found with no bus: not found now needs the Secret
// Service to confirm the item is absent.
func TestSecretServiceGet_AbsentItemIsNotFound(t *testing.T) {
	fx, store := fixtureStore(t)
	_, err := store.GetSecret(context.Background(), fixtureKey)
	require.ErrorIs(t, err, interfaces.ErrSecretNotFound)
	assert.Equal(t, 1, fx.SearchCalls(), "the absence was confirmed over D-Bus")
	assert.Equal(t, 1, fx.CollectionListReads(), "every collection was checked")
}

func TestSecretServiceGet_WhitespaceStderrAndAbsentIsNotFound(t *testing.T) {
	fx, store := fixtureStore(t)
	fx.BlankStderrLookups()
	_, err := store.GetSecret(context.Background(), fixtureKey)
	require.ErrorIs(t, err, interfaces.ErrSecretNotFound)
}

func TestSecretServiceGet_PresentItemReturnsValue(t *testing.T) {
	fx, store := fixtureStore(t)
	fx.PutItem(fixtureKey, "the-value")
	got, err := store.GetSecret(context.Background(), fixtureKey)
	require.NoError(t, err)
	assert.Equal(t, "the-value", got.Value)
	assert.Zero(t, fx.SearchCalls(), "a found item needs no confirmation")
}

func TestSecretServiceGet_LockedCollectionItemIsAnError(t *testing.T) {
	fx, store := fixtureStore(t)
	fx.PutLockedItem(fixtureKey, "hidden")
	_, err := store.GetSecret(context.Background(), fixtureKey)
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound), "an item in a locked collection is not absent")
	assert.Contains(t, err.Error(), "locked collection")
	assert.NotContains(t, err.Error(), "hidden")
	assert.Equal(t, 1, fx.SearchCalls())

	// A swap reads the version record; one in a locked collection is not version 0.
	fx.PutLockedItem(fixtureKey+casVersionKeySuffix, "3")
	_, ok, err := store.CompareAndSwapSecret(context.Background(), fixtureKey, 0,
		&interfaces.SecretRequest{Key: fixtureKey, Value: "v"})
	require.Error(t, err, "a swap must not treat a locked version record as version 0")
	assert.False(t, ok)
}

func TestSecretServiceGet_ListedUnlockedButSilentIsAnError(t *testing.T) {
	fx, store := fixtureStore(t)
	fx.PutItem(fixtureKey, "v")
	fx.SilentLookups()
	_, err := store.GetSecret(context.Background(), fixtureKey)
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound))
	assert.Contains(t, err.Error(), "returned no value for an item the Secret Service lists")
}

// A Secret Service backed by a locked password-manager database leaves the
// locked items out of SearchItems; the locked collection is the only sign.
func TestSecretServiceGet_HiddenLockedItemIsAnError(t *testing.T) {
	fx, store := fixtureStore(t)
	fx.AddLockedCollection()
	fx.HideLockedItems()
	fx.PutLockedItem(fixtureKey, "hidden")
	_, err := store.GetSecret(context.Background(), fixtureKey)
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound))
	assert.Contains(t, err.Error(), "a locked collection could hold the item")
}

func TestSecretServiceGet_AbsentItemWithLockedSecondCollectionIsAnError(t *testing.T) {
	fx, store := fixtureStore(t)
	fx.AddLockedCollection()
	_, err := store.GetSecret(context.Background(), fixtureKey)
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound))
	assert.Contains(t, err.Error(), "a locked collection could hold the item")
	assert.Equal(t, 1, fx.CollectionListReads())
}

// TestFixtureRoutesStrictly: the fixture answers a call only when destination,
// path, interface and signature match what a real Secret Service expects.
func TestFixtureRoutesStrictly(t *testing.T) {
	secretservice.Start(t)
	conn, err := dbus.SessionBusPrivateNoAutoStartup()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.Auth(nil))
	require.NoError(t, conn.Hello())

	attrs := map[string]string{"service": serviceName, "account": fixtureKey}
	var unlocked, locked []dbus.ObjectPath
	good := conn.Object("org.freedesktop.secrets", "/org/freedesktop/secrets")
	require.NoError(t, good.Call("org.freedesktop.Secret.Service.SearchItems", 0, attrs).Store(&unlocked, &locked))

	for name, call := range map[string]*dbus.Call{
		"wrong interface":   good.Call("org.freedesktop.Secret.Collection.SearchItems", 0, attrs),
		"wrong path":        conn.Object("org.freedesktop.secrets", "/org/freedesktop/other").Call("org.freedesktop.Secret.Service.SearchItems", 0, attrs),
		"wrong destination": conn.Object("org.example.other", "/org/freedesktop/secrets").Call("org.freedesktop.Secret.Service.SearchItems", 0, attrs),
		"wrong signature":   good.Call("org.freedesktop.Secret.Service.SearchItems", 0, "service"),
		"unknown property":  good.Call("org.freedesktop.DBus.Properties.Get", 0, "org.freedesktop.Secret.Service", "Nope"),
		"unknown collection": conn.Object("org.freedesktop.secrets", "/org/freedesktop/secrets/collection/none").
			Call("org.freedesktop.DBus.Properties.Get", 0, "org.freedesktop.Secret.Collection", "Locked"),
	} {
		assert.Error(t, call.Err, name)
	}
}

func TestSecretServiceGet_LookupFailureOnStderrIsAnError(t *testing.T) {
	fx, store := fixtureStore(t)
	fx.FailLookups()
	_, err := store.GetSecret(context.Background(), fixtureKey)
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound))
	assert.Contains(t, err.Error(), "locked object")
	assert.Zero(t, fx.SearchCalls(), "a failed lookup is not confirmed as absent")
}

func TestSecretServiceGet_StdoutWithExit1IsAnError(t *testing.T) {
	fx, store := fixtureStore(t)
	fx.NoisyLookups()
	_, err := store.GetSecret(context.Background(), fixtureKey)
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound))
	assert.Zero(t, fx.SearchCalls())
}

func TestSecretServiceGet_BusGoneAfterLookupIsAnError(t *testing.T) {
	_, store := fixtureStore(t)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "gone.sock"))
	_, err := store.GetSecret(context.Background(), fixtureKey)
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound), "an unconfirmed absence is not 'not found'")
}

func TestSecretServiceGet_SilentBusAfterLookupIsAnError(t *testing.T) {
	_, store := fixtureStore(t)
	shortTimeouts(t)
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "silent.sock"))
	require.NoError(t, err)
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
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+l.Addr().String())
	start := time.Now()
	_, err = store.GetSecret(context.Background(), fixtureKey)
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound))
	assert.Less(t, time.Since(start), 3*time.Second)
}

func TestSecretServiceStoredValueRoundTrips(t *testing.T) {
	fx, store := fixtureStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreSecret(ctx, &interfaces.SecretRequest{Key: fixtureKey, Value: "round-trip value"}))
	got, err := store.GetSecret(ctx, fixtureKey)
	require.NoError(t, err)
	assert.Equal(t, "round-trip value", got.Value)
	stored, ok := fx.Item(fixtureKey)
	require.True(t, ok)
	assert.Equal(t, "round-trip value", stored)
	for _, line := range fx.ArgvLog() {
		assert.NotContains(t, line, "round-trip value", "the value goes over stdin, never argv")
	}
}

func TestSecretToolRunsWithoutGLibDebugVariables(t *testing.T) {
	for _, name := range []string{"G_MESSAGES_DEBUG", "G_DBUS_DEBUG", "G_DEBUG", "DEBUG_INVOCATION"} {
		t.Setenv(name, "all")
	}
	t.Setenv("CFGMS_KEEP_ME", "yes")
	fx, store := fixtureStore(t)
	fx.PutItem(fixtureKey, "v")
	_, err := store.GetSecret(context.Background(), fixtureKey)
	require.NoError(t, err)

	env := fx.ToolEnv()
	assert.Contains(t, env, "CFGMS_KEEP_ME=yes", "the rest of the environment is kept")
	for _, kv := range env {
		for _, name := range []string{"G_MESSAGES_DEBUG=", "G_DBUS_DEBUG=", "G_DEBUG=", "DEBUG_INVOCATION="} {
			assert.False(t, strings.HasPrefix(kv, name), "%s must not reach secret-tool", name)
		}
	}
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
