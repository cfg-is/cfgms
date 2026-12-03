// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package oskeychain

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// lockedLookupBound is the bound the locked-keychain test puts on each
	// lookup. In a session with a desktop the `security` tool answers a locked
	// keychain with the system unlock dialog and waits for a person; a test run
	// has nobody to answer it, so the lookup is ended at this bound. In a
	// session without a desktop the tool fails at once and the bound is never
	// reached. Either way the lookup has failed and must not read as "absent".
	lockedLookupBound = 5 * time.Second

	// lockedLookupGuard is how long the test waits for a lookup to return
	// before it fails instead of hanging.
	lockedLookupGuard = 30 * time.Second

	// setupToolBound bounds each `security` call the tests make for setup and
	// cleanup, so a call that blocks fails the test instead of the whole run.
	setupToolBound = 30 * time.Second
)

// securityOutput runs the real `security` tool for test setup or cleanup under
// setupToolBound and returns its combined output.
func securityOutput(bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), setupToolBound)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // test setup: fixed tool, discrete args, no shell
	cmd.WaitDelay = time.Second
	return cmd.CombinedOutput()
}

// runSecurity runs the real `security` tool for test setup and fails the test
// when it does not succeed. The output is shown only on failure, and no call
// site passes a secret the tool would echo.
func runSecurity(t *testing.T, bin string, args ...string) {
	t.Helper()
	out, err := securityOutput(bin, args...)
	require.NoErrorf(t, err, "security %s: %s", args[0], out)
}

// newTestKeychain creates an unlocked, empty keychain at a path under
// t.TempDir() and returns a real keychainBackend pointed at it, both as the
// keychain lookups address and as the default keychain a "not found" answer is
// confirmed against. The keychain is removed again when the test ends. The
// user's login keychain and default keychain are never touched. A test run that
// is killed before its cleanup leaves the file, holding random test values
// only, and its entry in the user's search list; `security delete-keychain
// <path>` removes both.
func newTestKeychain(t *testing.T) *keychainBackend {
	t.Helper()
	bin, err := exec.LookPath("security")
	require.NoError(t, err, "the macOS `security` tool must be on PATH")

	path := filepath.Join(t.TempDir(), "cfgms-test.keychain-db")
	password := randHex(t, 16)
	runSecurity(t, bin, "create-keychain", "-p", password, path)
	t.Cleanup(func() {
		// delete-keychain removes the file and takes the keychain out of the
		// user's search list again.
		out, delErr := securityOutput(bin, "delete-keychain", path)
		if delErr != nil {
			t.Logf("security delete-keychain %s: %v: %s", path, delErr, out)
		}
	})
	runSecurity(t, bin, "unlock-keychain", "-p", password, path)

	return &keychainBackend{bin: bin, keychain: path, defaultKeychain: path}
}

// addTestItem stores value under key in the test keychain with the `security`
// tool itself, so these tests do not depend on the backend's write path.
func addTestItem(t *testing.T, b *keychainBackend, key, value string) {
	t.Helper()
	runSecurity(t, b.bin, "add-generic-password", "-s", serviceName, "-a", key, "-w", value, b.keychain)
}

// within runs fn in a goroutine and fails the test when it has not returned
// after lockedLookupGuard, so a lookup that blocks is a failure, not a hang.
func within(t *testing.T, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(lockedLookupGuard):
		t.Fatalf("%s did not return within %s", what, lockedLookupGuard)
		return nil
	}
}

// TestKeychainGet_LockedKeychainIsNotNotFound is the [REQUIRED TEST]: a lookup
// of an item that exists in a locked keychain fails with an error that is not
// "not found", from the backend and through the store, and the error does not
// carry the stored value.
func TestKeychainGet_LockedKeychainIsNotNotFound(t *testing.T) {
	b := newTestKeychain(t)
	key := "cfgms/session/locked-" + randHex(t, 6)
	value := "LOCKED-" + randHex(t, 24)
	addTestItem(t, b, key, value)

	// The item is there and readable while the keychain is unlocked, so the
	// failure below is caused by the lock and by nothing else.
	got, err := b.get(key)
	require.NoError(t, err, "the item must be readable before the keychain is locked")
	require.Equal(t, value, string(got))

	runSecurity(t, b.bin, "lock-keychain", b.keychain)
	b.timeout = lockedLookupBound

	err = within(t, "get on a locked keychain", func() error {
		_, getErr := b.get(key)
		return getErr
	})
	require.Error(t, err, "a lookup in a locked keychain must fail")
	t.Logf("backend error for a locked keychain: %v", err)
	assert.False(t, errors.Is(err, errSecretNotFound),
		"a locked keychain is not an absent item")
	assert.NotContains(t, err.Error(), value, "the error must not carry the stored value")
	assert.Contains(t, err.Error(), "macOS keychain",
		"the error must say the macOS keychain is unavailable or the lookup failed")
	var exitErr *exec.ExitError
	assert.ErrorAs(t, err, &exitErr, "the error must wrap the error of the `security` run")

	err = within(t, "GetSecret on a locked keychain", func() error {
		_, getErr := newStore(b).GetSecret(context.Background(), key)
		return getErr
	})
	require.Error(t, err, "GetSecret on a locked keychain must fail")
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must not report a locked keychain as a missing secret")
	assert.NotContains(t, err.Error(), value, "the error must not carry the stored value")
}

// TestKeychainGet_StartFailureIsNotNotFound is the [REQUIRED TEST]: a
// `security` binary that cannot be started is a failure, not an absent item.
func TestKeychainGet_StartFailureIsNotNotFound(t *testing.T) {
	b := &keychainBackend{bin: filepath.Join(t.TempDir(), "missing")}
	_, err := b.get("k")
	require.Error(t, err)
	assert.False(t, errors.Is(err, errSecretNotFound))
	assert.ErrorIs(t, err, fs.ErrNotExist, "the error must wrap the start error of the tool")
	assert.Contains(t, err.Error(), "macOS keychain lookup failed")
	assert.Equal(t, strings.TrimRight(err.Error(), ": "), err.Error(),
		"a tool that printed nothing must not leave an empty tail on the message")

	_, err = newStore(b).GetSecret(context.Background(), "k")
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must not report a tool that cannot start as a missing secret")
}

// TestKeychainGet_AbsentKeyIsNotFound is the [REQUIRED TEST]: in an unlocked
// keychain a key that was never stored is "not found", from the backend and
// through the store.
func TestKeychainGet_AbsentKeyIsNotFound(t *testing.T) {
	b := newTestKeychain(t)
	key := "cfgms/session/absent-" + randHex(t, 6)

	_, err := b.get(key)
	require.Error(t, err)
	assert.True(t, errors.Is(err, errSecretNotFound),
		"a key that was never stored must be 'not found', got: %v", err)

	_, err = newStore(b).GetSecret(context.Background(), key)
	require.Error(t, err)
	assert.True(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must report a key that was never stored as a missing secret, got: %v", err)
}

// TestKeychainDel_AbsentKeyIsNotAnError pins that del keeps its behaviour on
// the shared not-found rule: it removes an item that exists, the item is then
// "not found", and removing it again (or a key that never existed) is not an
// error.
func TestKeychainDel_AbsentKeyIsNotAnError(t *testing.T) {
	b := newTestKeychain(t)
	key := "cfgms/session/del-" + randHex(t, 6)
	addTestItem(t, b, key, "DEL-"+randHex(t, 24))

	require.NoError(t, b.del(key), "del must remove an item that exists")

	_, err := b.get(key)
	assert.True(t, errors.Is(err, errSecretNotFound),
		"a removed item must be 'not found', got: %v", err)

	assert.NoError(t, b.del(key), "del of an item that is already gone is not an error")
	assert.NoError(t, b.del("cfgms/session/never-"+randHex(t, 6)),
		"del of a key that never existed is not an error")
}

// TestKeychainGet_MissingDefaultKeychainIsNotNotFound: the lookup searches a
// keychain that works and finds nothing, but the default keychain, the one the
// provider writes to, does not exist. That is an unavailable keychain, not a
// free name: the lookup fails with an error that is not "not found", from the
// backend and through the store, and the error carries no stored value.
func TestKeychainGet_MissingDefaultKeychainIsNotNotFound(t *testing.T) {
	b := newTestKeychain(t)
	otherKey := "cfgms/session/other-" + randHex(t, 6)
	otherValue := "OTHER-" + randHex(t, 24)
	addTestItem(t, b, otherKey, otherValue)
	key := "cfgms/session/nodefault-" + randHex(t, 6)

	// With a usable default keychain the key is plainly "not found".
	_, err := b.get(key)
	require.True(t, errors.Is(err, errSecretNotFound),
		"with a usable default keychain an absent key must be 'not found', got: %v", err)

	b.defaultKeychain = filepath.Join(t.TempDir(), "missing.keychain-db")
	b.timeout = lockedLookupBound

	_, err = b.get(key)
	require.Error(t, err)
	t.Logf("backend error for a missing default keychain: %v", err)
	assert.False(t, errors.Is(err, errSecretNotFound),
		"a default keychain that does not exist is not an absent item")
	assert.Contains(t, err.Error(), "macOS keychain unavailable")
	assert.NotErrorIs(t, err, context.DeadlineExceeded,
		"the lookup must fail because the keychain is missing, not because the tool gave no answer")
	assert.NotContains(t, err.Error(), otherValue, "the error must not carry a stored value")

	_, err = newStore(b).GetSecret(context.Background(), key)
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must not report an unavailable keychain as a missing secret")
	assert.NotContains(t, err.Error(), otherValue, "the error must not carry a stored value")

	// An item the search does find is still returned: the confirmation runs
	// only for a "not found" answer.
	got, err := b.get(otherKey)
	require.NoError(t, err)
	assert.Equal(t, otherValue, string(got))
}

// TestKeychainDel_MissingDefaultKeychainIsAnError: del must not report "nothing
// to delete" when the keychain the provider writes to does not exist.
func TestKeychainDel_MissingDefaultKeychainIsAnError(t *testing.T) {
	b := newTestKeychain(t)
	key := "cfgms/session/nodefault-del-" + randHex(t, 6)
	require.NoError(t, b.del(key), "with a usable default keychain an absent key is not an error")

	b.defaultKeychain = filepath.Join(t.TempDir(), "missing.keychain-db")
	b.timeout = lockedLookupBound

	err := b.del(key)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "macOS keychain unavailable")
	assert.NotErrorIs(t, err, context.DeadlineExceeded,
		"del must fail because the keychain is missing, not because the tool gave no answer")
}

// TestKeychainGet_DefaultKeychainNotAbsolute: a default keychain name that is
// not an absolute path is refused, not handed to the tool as an argument.
func TestKeychainGet_DefaultKeychainNotAbsolute(t *testing.T) {
	b := newTestKeychain(t)
	key := "cfgms/session/relative-" + randHex(t, 6)
	for _, name := range []string{"-w", "login.keychain-db"} {
		b.defaultKeychain = name
		_, err := b.get(key)
		require.Error(t, err)
		assert.False(t, errors.Is(err, errSecretNotFound), "default keychain %q: got %v", name, err)
		assert.Contains(t, err.Error(), "not an absolute path")
	}
}

// TestKeychainGet_ItemOnlyInDefaultKeychain: the search list does not hold the
// item but the default keychain does (the default keychain is not part of the
// search list). The default keychain is usable, so the answer of the search,
// "not found", stands.
func TestKeychainGet_ItemOnlyInDefaultKeychain(t *testing.T) {
	b := newTestKeychain(t)
	other := newTestKeychain(t)
	key := "cfgms/session/elsewhere-" + randHex(t, 6)
	addTestItem(t, other, key, "ELSEWHERE-"+randHex(t, 24))
	b.defaultKeychain = other.keychain

	_, err := b.get(key)
	assert.True(t, errors.Is(err, errSecretNotFound),
		"the search list does not hold the item, got: %v", err)
}

// TestKeychainFileExists pins which files count as "the keychain is there".
func TestKeychainFileExists(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "a.keychain-db")
	require.NoError(t, os.WriteFile(plain, nil, 0o600))
	legacy := filepath.Join(dir, "b.keychain")
	require.NoError(t, os.WriteFile(legacy+"-db", nil, 0o600))

	assert.True(t, keychainFileExists(plain))
	assert.True(t, keychainFileExists(legacy), "x.keychain is kept in the file x.keychain-db")
	assert.False(t, keychainFileExists(filepath.Join(dir, "c.keychain-db")))
	assert.False(t, keychainFileExists(filepath.Join(dir, "no-such-dir", "d.keychain-db")))
}

// TestDefaultKeychainPath_FromTheTool: on a host with a default keychain the
// real backend gets its path from `security default-keychain` as one absolute
// path with no quotes or padding left on it.
func TestDefaultKeychainPath_FromTheTool(t *testing.T) {
	bin, err := exec.LookPath("security")
	require.NoError(t, err)
	b := &keychainBackend{bin: bin}

	ctx, cancel := context.WithTimeout(context.Background(), setupToolBound)
	defer cancel()
	path, err := b.defaultKeychainPath(ctx)
	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(path), "want an absolute path, got %q", path)
	assert.Equal(t, strings.TrimSpace(path), path)
	assert.NotContains(t, path, `"`)
}

// TestParseDefaultKeychain pins how the output of `security default-keychain`
// is read.
func TestParseDefaultKeychain(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want string
	}{
		{"quoted and indented, as the tool prints it", "    \"/Users/op/Library/Keychains/login.keychain-db\"\n", "/Users/op/Library/Keychains/login.keychain-db"},
		{"a space in the path is kept", "    \"/Users/op name/Library/Keychains/login.keychain-db\"\n", "/Users/op name/Library/Keychains/login.keychain-db"},
		{"not quoted", "/Library/Keychains/System.keychain\n", "/Library/Keychains/System.keychain"},
		{"only the first line is read", "    \"/a/first.keychain-db\"\n    \"/a/second.keychain-db\"\n", "/a/first.keychain-db"},
		{"no output", "", ""},
		{"blank output", "  \n", ""},
		{"empty quotes", "    \"\"\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, parseDefaultKeychain([]byte(tc.out)))
		})
	}
}

// TestKeychainDel_StartFailureIsAnError: a `security` binary that cannot be
// started must not read as "nothing to delete".
func TestKeychainDel_StartFailureIsAnError(t *testing.T) {
	b := &keychainBackend{bin: filepath.Join(t.TempDir(), "missing")}
	require.Error(t, b.del("k"))
}

// TestIsItemNotFound pins the one rule get and del share for "the item is
// absent": the tool's item-not-found result, and nothing else.
func TestIsItemNotFound(t *testing.T) {
	cases := []struct {
		name   string
		status int
		stderr string
		want   bool
	}{
		{
			name:   "item not found: status and message",
			status: securityItemNotFoundStatus,
			stderr: "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n",
			want:   true,
		},
		{
			name:   "item not found: status alone, message in another wording",
			status: securityItemNotFoundStatus,
			stderr: "security: SecKeychainSearchCopyNext: (another wording)\n",
			want:   true,
		},
		{
			name:   "item not found: message alone",
			status: 1,
			stderr: "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n",
			want:   true,
		},
		{
			name:   "the keychain itself is missing",
			status: 50,
			stderr: "security: SecKeychainSearchCopyNext: The specified keychain could not be found.\n",
			want:   false,
		},
		{
			name:   "no default keychain",
			status: 37,
			stderr: "security: SecKeychainSearchCopyNext: A default keychain could not be found.\n",
			want:   false,
		},
		{
			name:   "locked keychain, no desktop session",
			status: 36,
			stderr: "security: SecKeychainItemCopyContent: User interaction is not allowed.\n",
			want:   false,
		},
		{
			name:   "unlock dialog cancelled",
			status: 128,
			stderr: "security: SecKeychainItemCopyContent: User canceled the operation.\n",
			want:   false,
		},
		{
			name:   "wrong keychain password",
			status: 51,
			stderr: "security: SecKeychainItemCopyContent: The user name or passphrase you entered is not correct.\n",
			want:   false,
		},
		{
			name:   "usage error",
			status: 2,
			stderr: "Usage: find-generic-password [-a account] [-s service] [options...] [-g] [keychain...]\n",
			want:   false,
		},
		{
			name:   "tool did not exit on its own (not started, or killed)",
			status: -1,
			stderr: "",
			want:   false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isItemNotFound(tc.status, []byte(tc.stderr)))
		})
	}
}
