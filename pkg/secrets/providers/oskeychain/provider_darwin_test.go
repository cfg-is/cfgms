// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package oskeychain

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// lockedLookupBound is the bound the locked-keychain test puts on each
	// lookup and delete. The `security` tool can answer a locked keychain with
	// the system unlock dialog and then waits for a person; a test run has
	// nobody to answer it, so the call is ended at this bound. Where the tool
	// refuses at once the bound is never reached. Either way the call has
	// failed and must not read as "absent".
	lockedLookupBound = 5 * time.Second

	// lockedLookupGuard is how long the test waits for a lookup to return
	// before it fails instead of hanging.
	lockedLookupGuard = 30 * time.Second

	// setupToolBound bounds each `security` call the tests make for setup and
	// cleanup, so a call that blocks fails the test instead of the whole run.
	setupToolBound = 30 * time.Second

	// probeBound bounds the look into a keychain after a call that may have
	// left it waiting for an unlock; no answer within it means "not known".
	probeBound = 10 * time.Second

	// annotationLimit caps the failure output that TestMain repeats as an
	// annotation.
	annotationLimit = 12000
)

// TestMain runs the tests. On GitHub Actions a failed run also repeats its
// failure output as an error annotation on the check run. The native macOS
// legs run `go test` without -v, these tests cannot run anywhere else, and the
// job log is not readable to everyone who has to act on a failure; the
// annotations are. The failure is written twice: as a workflow command, and as
// one line in the file:line:column form that the workflow's Go problem matcher
// turns into an annotation. Nothing changes for a passing run or outside
// GitHub Actions.
func TestMain(m *testing.M) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		os.Exit(m.Run())
	}
	stdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		os.Exit(m.Run())
	}
	// The testing package writes its report to os.Stdout as it is when the
	// tests start, so the report is copied to the real stdout and kept.
	os.Stdout = w
	var report bytes.Buffer
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, _ = io.Copy(io.MultiWriter(stdout, &report), r)
	}()
	code := m.Run()
	_ = w.Close()
	<-copied
	os.Stdout = stdout
	if code != 0 {
		command, line := failureAnnotation(report.Bytes())
		_, _ = fmt.Fprintln(stdout, command)
		_, _ = fmt.Fprintln(stdout, line)
	}
	os.Exit(code)
}

// failureAnnotation returns the failure part of a test report in the two
// forms TestMain prints: the workflow command for an error annotation, and one
// problem-matcher line. Both carry the names of the failed tests and then the
// report from its first failed test on, cut to annotationLimit. The command
// has the characters a workflow command reserves escaped; the line has its
// line breaks replaced.
func failureAnnotation(report []byte) (command, line string) {
	text := string(report)
	var failed []string
	for _, reportLine := range strings.Split(text, "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(reportLine), "--- FAIL: "); ok {
			failed = append(failed, name)
		}
	}
	if i := strings.Index(text, "--- FAIL"); i >= 0 {
		text = text[i:]
	}
	if len(text) > annotationLimit {
		text = text[:annotationLimit] + "\n[cut]"
	}
	text = fmt.Sprintf("%d failed: %s\n%s", len(failed), strings.Join(failed, "; "), text)
	command = "::error title=oskeychain macOS tests::" +
		strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(text)
	line = "pkg/secrets/providers/oskeychain/provider_darwin_test.go:1:1: oskeychain macOS tests: " +
		strings.NewReplacer("\r", "", "\n", " | ").Replace(text)
	return command, line
}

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
// user's login keychain, default keychain and search list are never touched:
// `security create-keychain` with an explicit path that does not contain
// "/login.keychain" changes neither the search list nor the default keychain. A
// test run that is killed before its cleanup leaves the file, holding random
// test values only; `security delete-keychain <path>` removes it.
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

// TestKeychainGet_ItemOnlyInDefaultKeychain: the default keychain holds the
// item but the keychain the lookup searches does not (the default keychain is
// not in the search list). What set writes would never be read back, so the
// lookup fails with an error that names the default keychain and is not "not
// found", from the backend and through the store, and no error carries the
// stored value.
func TestKeychainGet_ItemOnlyInDefaultKeychain(t *testing.T) {
	b := newTestKeychain(t)
	other := newTestKeychain(t)
	key := "cfgms/session/elsewhere-" + randHex(t, 6)
	value := "ELSEWHERE-" + randHex(t, 24)
	addTestItem(t, other, key, value)
	b.defaultKeychain = other.keychain

	_, err := b.get(key)
	require.Error(t, err, "an item the search list cannot see must not read as absent")
	t.Logf("backend error for an item only in the default keychain: %v", err)
	assert.False(t, errors.Is(err, errSecretNotFound), "the default keychain holds the item")
	assert.Contains(t, err.Error(), "not in the keychain search list")
	assert.Contains(t, err.Error(), other.keychain, "the error must name the default keychain")
	assert.NotContains(t, err.Error(), value, "the error must not carry the stored value")

	_, err = newStore(b).GetSecret(context.Background(), key)
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must not report an item the search list cannot see as a missing secret")
	assert.NotContains(t, err.Error(), value, "the error must not carry the stored value")
}

// TestKeychainDel_ItemOnlyInDefaultKeychain: del must not report "nothing to
// delete" for an item the default keychain holds but the searched keychain does
// not, and it leaves that item in place.
func TestKeychainDel_ItemOnlyInDefaultKeychain(t *testing.T) {
	b := newTestKeychain(t)
	other := newTestKeychain(t)
	key := "cfgms/session/elsewhere-del-" + randHex(t, 6)
	value := "ELSEWHERE-" + randHex(t, 24)
	addTestItem(t, other, key, value)
	b.defaultKeychain = other.keychain

	err := b.del(key)
	require.Error(t, err, "del must not report nothing to delete for an item the search list cannot see")
	t.Logf("backend error for del of an item only in the default keychain: %v", err)
	assert.Contains(t, err.Error(), "not in the keychain search list")

	got, err := other.get(key)
	require.NoError(t, err, "the item must still be in the default keychain")
	assert.Equal(t, value, string(got))
}

// TestKeychainGet_ItemStoredBetweenSearchesIsReturned: the search does not find
// the item, the confirmation finds it in the default keychain, and by the time
// the search list is searched again the item is there too (stored in between).
// An item the confirmation has seen must not read as absent: get looks once
// more and returns the value the search list holds.
func TestKeychainGet_ItemStoredBetweenSearchesIsReturned(t *testing.T) {
	b := newTestKeychain(t)
	other := newTestKeychain(t)
	key := "cfgms/session/between-" + randHex(t, 6)
	listValue := "LIST-" + randHex(t, 24)
	addTestItem(t, other, key, "DEFAULT-"+randHex(t, 24))
	b.defaultKeychain = other.keychain

	// The hook runs on the goroutine of within, so it records its result for
	// the test goroutine instead of failing the test there.
	stored := 0
	var storeErr error
	b.betweenSearches = func() {
		stored++
		_, storeErr = securityOutput(b.bin, "add-generic-password", "-s", serviceName, "-a", key, "-w", listValue, b.keychain)
	}

	got, err := getWithin(t, b, key)
	require.NoError(t, storeErr, "storing the item between the searches")
	require.NoError(t, err, "an item that is in the search list when it is searched again must be returned")
	assert.Equal(t, listValue, string(got))
	assert.Equal(t, 1, stored, "the second lookup finds the item, so nothing is confirmed twice")
}

// TestKeychainDel_ItemStoredBetweenSearchesIsRemoved: the same sequence for
// del. The item that is in the search list when it is searched again is
// removed, not reported as "nothing to delete"; the default keychain's own item
// is left alone.
func TestKeychainDel_ItemStoredBetweenSearchesIsRemoved(t *testing.T) {
	b := newTestKeychain(t)
	other := newTestKeychain(t)
	key := "cfgms/session/between-del-" + randHex(t, 6)
	defaultValue := "DEFAULT-" + randHex(t, 24)
	addTestItem(t, other, key, defaultValue)
	b.defaultKeychain = other.keychain

	listValue := "LIST-" + randHex(t, 24)
	stored := 0
	var storeErr error
	b.betweenSearches = func() {
		stored++
		_, storeErr = securityOutput(b.bin, "add-generic-password", "-s", serviceName, "-a", key, "-w", listValue, b.keychain)
	}

	delErr := within(t, "del", func() error { return b.del(key) })
	require.NoError(t, storeErr, "storing the item between the searches")
	require.NoError(t, delErr, "del must remove the item that is in the search list when it is searched again")
	assert.Equal(t, 1, stored)
	assert.False(t, itemExists(t, b.bin, b.keychain, key), "the item must be gone from the searched keychain")

	got, err := other.get(key)
	require.NoError(t, err, "the default keychain's item is not what del addressed")
	assert.Equal(t, defaultValue, string(got))
}

// TestKeychainDel_LockedKeychainIsBounded: del of an item in a locked keychain
// returns within the bound: with an error that says the macOS keychain failed,
// or with nil and the item removed.
func TestKeychainDel_LockedKeychainIsBounded(t *testing.T) {
	b := newTestKeychain(t)
	key := "cfgms/session/locked-del-" + randHex(t, 6)
	value := "LOCKED-" + randHex(t, 24)
	addTestItem(t, b, key, value)

	runSecurity(t, b.bin, "lock-keychain", b.keychain)
	b.timeout = lockedLookupBound

	err := within(t, "del on a locked keychain", func() error { return b.del(key) })
	assertDelOutcome(t, err, b.bin, b.keychain, key, value)
}

// TestKeychainGet_UnopenableDefaultKeychainIsNotNotFound: the searched keychain
// works and does not hold the key, but the default keychain file cannot be
// opened or is not a keychain file. That is an unavailable keychain, not an
// absent item, for get, GetSecret and del. An item the search finds is still
// returned: the confirmation runs only for a "not found" answer.
func TestKeychainGet_UnopenableDefaultKeychainIsNotNotFound(t *testing.T) {
	b := newTestKeychain(t)
	otherKey := "cfgms/session/other-" + randHex(t, 6)
	otherValue := "OTHER-" + randHex(t, 24)
	addTestItem(t, b, otherKey, otherValue)
	b.timeout = lockedLookupBound

	cases := []struct {
		name  string
		build func(t *testing.T, file string)
		perm  bool
	}{
		{"not a keychain file", func(t *testing.T, file string) { writeNotKeychain(t, file) }, false},
		{"empty file", func(t *testing.T, file string) { require.NoError(t, os.WriteFile(file, nil, 0o600)) }, false},
		{"a directory", func(t *testing.T, file string) { require.NoError(t, os.Mkdir(file, 0o700)) }, false},
		{"a named pipe", func(t *testing.T, file string) { require.NoError(t, syscall.Mkfifo(file, 0o600)) }, false},
		{"a keychain file of another format version", func(t *testing.T, file string) {
			require.NoError(t, os.WriteFile(file, []byte("kych\x00\x02\x00\x00"+randHex(t, 32)), 0o600))
		}, false},
		{"no read permission", func(t *testing.T, file string) {
			require.NoError(t, os.WriteFile(file, []byte(keychainFileHeader+randHex(t, 32)), 0o600))
			makeUnreadable(t, file)
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "broken.keychain-db")
			tc.build(t, file)
			b.defaultKeychain = file
			absentKey := "cfgms/session/absent-" + randHex(t, 6)

			assertUnavailable(t, b, absentKey, "macOS keychain unavailable", otherValue)
			// The searched keychain works, so the failure comes from the file
			// check and not from a tool that gave no answer.
			_, err := getWithin(t, b, absentKey)
			assert.NotErrorIs(t, err, context.DeadlineExceeded)
			if tc.perm {
				assert.ErrorIs(t, err, fs.ErrPermission, "the error must wrap the open error of the file")
			}

			got, err := getWithin(t, b, otherKey)
			require.NoError(t, err, "an item the search finds must still be returned")
			assert.Equal(t, otherValue, string(got))
		})
	}
}

// TestCheckKeychainFile pins which files count as a usable keychain file: a
// regular file that opens and starts with the keychain file header, and nothing
// else. A named pipe in the keychain's place is refused without blocking.
func TestCheckKeychainFile(t *testing.T) {
	dir := t.TempDir()
	write := func(content string) func(string) error {
		return func(file string) error { return os.WriteFile(file, []byte(content), 0o600) }
	}
	cases := []struct {
		name  string
		build func(file string) error
		ok    bool
	}{
		{"header and more bytes", write(keychainFileHeader + "more"), true},
		{"exactly the header", write(keychainFileHeader), true},
		{"signature with another format version", write("kych\x00\x02\x00\x00more"), false},
		{"signature only", write("kych"), false},
		{"empty", write(""), false},
		{"other bytes", write("bplist00rest"), false},
		{"missing file", func(string) error { return nil }, false},
		{"a directory", func(file string) error { return os.Mkdir(file, 0o700) }, false},
		{"a named pipe", func(file string) error { return syscall.Mkfifo(file, 0o600) }, false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(dir, fmt.Sprintf("case-%d.keychain-db", i))
			require.NoError(t, tc.build(file))
			// Under the guard: a check that blocks on the file is a failure.
			err := within(t, "checkKeychainFile", func() error { return checkKeychainFile(file) })
			if tc.ok {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.True(t, strings.HasPrefix(err.Error(), "cannot be opened") ||
				strings.HasPrefix(err.Error(), "is not a keychain file"), "got %v", err)
		})
	}
}

// TestCheckKeychainFile_RealKeychains: a keychain the tool just created and the
// host's own default keychain both pass checkKeychainFile, so a healthy keychain
// is never refused.
func TestCheckKeychainFile_RealKeychains(t *testing.T) {
	b := newTestKeychain(t)
	file, ok := keychainFile(b.keychain)
	require.True(t, ok, "the keychain the tool created must be there")
	assert.NoError(t, checkKeychainFile(file), "a keychain the tool created must pass")

	host := &keychainBackend{bin: b.bin}
	ctx, cancel := context.WithTimeout(context.Background(), setupToolBound)
	defer cancel()
	path, err := host.defaultKeychainPath(ctx)
	require.NoError(t, err, "the host must have a default keychain")
	file, ok = keychainFile(path)
	require.True(t, ok, "the host's default keychain %q must be there", path)
	assert.NoError(t, checkKeychainFile(file), "the host's default keychain must pass")
}

// TestKeychainFile pins which file holds the keychain named path, by the
// tool's own rule, and when the keychain counts as missing.
func TestKeychainFile(t *testing.T) {
	touch := func(file string) string {
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		return file
	}
	// A user's keychain directory: "x.keychain" is kept in "x.keychain-db"
	// once that file exists.
	userDir := filepath.Join(t.TempDir(), "Library", "Keychains")
	plain := touch(filepath.Join(userDir, "a.keychain-db"))
	legacy := filepath.Join(userDir, "b.keychain")
	touch(legacy + "-db")
	both := touch(filepath.Join(userDir, "c.keychain"))
	touch(both + "-db")
	old := touch(filepath.Join(userDir, "d.keychain"))
	named := touch(filepath.Join(userDir, "i.keychain-db"))
	touch(named + "-db")

	// Anywhere else the tool opens exactly the file it was given.
	elsewhere := t.TempDir()
	outside := touch(filepath.Join(elsewhere, "e.keychain"))
	touch(outside + "-db")
	onlyDB := filepath.Join(elsewhere, "f.keychain")
	touch(onlyDB + "-db")

	cases := []struct {
		name string
		path string
		want string
		ok   bool
	}{
		{"the named file", plain, plain, true},
		{"user directory: the -db file holds a keychain named without it", legacy, legacy + "-db", true},
		{"user directory: the -db file wins when both are there", both, both + "-db", true},
		{"user directory: no -db file, the named file", old, old, true},
		{"user directory: a name that ends in -db gets no second -db", named, named, true},
		{"user directory: nothing there", filepath.Join(userDir, "g.keychain"), "", false},
		{"elsewhere: the named file, also beside a -db file", outside, outside, true},
		{"elsewhere: a -db file alone does not hold a keychain named without it", onlyDB, "", false},
		{"elsewhere: no such directory", filepath.Join(elsewhere, "no-such-dir", "h.keychain-db"), "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file, ok := keychainFile(tc.path)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, file)
		})
	}

	assert.False(t, inUserKeychainDir("/Library/Keychains/System.keychain"), "the system keychain directory")
	assert.False(t, inUserKeychainDir("/System/Library/Keychains/SystemRootCertificates.keychain"))
	assert.True(t, inUserKeychainDir("/Users/op/Library/Keychains/login.keychain-db"))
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

// getWithin runs b.get(key) under the within guard.
func getWithin(t *testing.T, b *keychainBackend, key string) ([]byte, error) {
	t.Helper()
	var got []byte
	err := within(t, "get", func() error {
		var getErr error
		got, getErr = b.get(key)
		return getErr
	})
	return got, err
}

// assertUnavailable checks the end behaviour for a keychain that cannot be
// used: get, GetSecret and del of key all fail under the within guard, none
// reads as "not found", the get and del errors contain want,
// and no get or GetSecret error carries any of values.
func assertUnavailable(t *testing.T, b *keychainBackend, key, want string, values ...string) {
	t.Helper()
	_, getErr := getWithin(t, b, key)
	require.Error(t, getErr, "get must fail")
	t.Logf("backend error for get: %v", getErr)
	assert.False(t, errors.Is(getErr, errSecretNotFound), "an unusable keychain is not an absent item")
	assert.Contains(t, getErr.Error(), want)
	for _, value := range values {
		assert.NotContains(t, getErr.Error(), value, "the error must not carry a stored value")
	}

	err := within(t, "GetSecret", func() error {
		_, storeErr := newStore(b).GetSecret(context.Background(), key)
		return storeErr
	})
	require.Error(t, err, "GetSecret must fail")
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must not report an unusable keychain as a missing secret")
	for _, value := range values {
		assert.NotContains(t, err.Error(), value, "the error must not carry a stored value")
	}

	err = within(t, "del", func() error { return b.del(key) })
	require.Error(t, err, "del must not report nothing to delete")
	t.Logf("backend error for del: %v", err)
	assert.Contains(t, err.Error(), want)
}

// assertNeverAbsent checks the end behaviour for a key that was stored with
// value before its keychain was broken: get and GetSecret never read as "not
// found". Whether the tool still returns the value or the lookup fails is not
// pinned; a failure says the macOS keychain failed and does not carry value.
func assertNeverAbsent(t *testing.T, b *keychainBackend, key, value string) {
	t.Helper()
	got, err := getWithin(t, b, key)
	if err == nil {
		t.Log("get still returned the stored value")
		assert.Equal(t, value, string(got))
	} else {
		t.Logf("backend error for the stored key: %v", err)
		assert.False(t, errors.Is(err, errSecretNotFound), "a stored item in a broken keychain is not an absent item")
		assert.Contains(t, err.Error(), "macOS keychain")
		assert.NotContains(t, err.Error(), value, "the error must not carry the stored value")
	}

	err = within(t, "GetSecret", func() error {
		_, storeErr := newStore(b).GetSecret(context.Background(), key)
		return storeErr
	})
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must not report a stored item in a broken keychain as a missing secret")
	if err != nil {
		assert.NotContains(t, err.Error(), value, "the error must not carry the stored value")
	}
}

// assertDelOutcome checks what del reported. An error must say the macOS
// keychain failed, must not repeat the tool's "deleted" line and must not carry
// value. A reported success must have removed the item from the keychain at
// keychainPath. The look into the keychain may get no answer when the keychain
// was left waiting for an unlock; the item's state is then not known and only
// logged. A reported failure with the item gone is logged, not failed: whether
// the tool can fail after it removed the item is not pinned here.
func assertDelOutcome(t *testing.T, delErr error, bin, keychainPath, key, value string) {
	t.Helper()
	exists, known := itemState(bin, keychainPath, key)
	if delErr != nil {
		t.Logf("del reported a failure (item still there: %t, known: %t): %v", exists, known, delErr)
		assert.Contains(t, delErr.Error(), "macOS keychain")
		assert.NotContains(t, delErr.Error(), "has been deleted",
			"a failed delete must not repeat the tool's line that the password has been deleted")
		assert.NotContains(t, delErr.Error(), value, "the error must not carry the stored value")
		return
	}
	t.Logf("del reported success (item still there: %t, known: %t)", exists, known)
	if known {
		assert.False(t, exists, "a delete that reports success must remove the item")
	}
}

// itemState looks whether the keychain at keychainPath holds an item for key.
// The search is attribute-only (no -w, no -g), so it never reads the value.
// known is false when the tool gave no answer within probeBound or an answer
// other than found or "item not found".
func itemState(bin, keychainPath, key string) (exists, known bool) {
	ctx, cancel := context.WithTimeout(context.Background(), probeBound)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "find-generic-password", "-s", serviceName, "-a", key, keychainPath) //nolint:gosec // test probe: fixed tool, discrete args, no shell
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if err == nil {
		return true, true
	}
	if ctx.Err() == nil && isItemNotFound(exitStatus(err), out) {
		return false, true
	}
	return false, false
}

// itemExists reports whether the unlocked keychain at keychainPath holds an
// item for key, and fails the test when the tool cannot say.
func itemExists(t *testing.T, bin, keychainPath, key string) bool {
	t.Helper()
	exists, known := itemState(bin, keychainPath, key)
	require.True(t, known, "security find-generic-password in %s gave no usable answer", keychainPath)
	return exists
}

// writeNotKeychain writes 4096 random bytes to file that do not start with the
// keychain file header.
func writeNotKeychain(t *testing.T, file string) {
	t.Helper()
	buf := make([]byte, 4096)
	_, err := rand.Read(buf)
	require.NoError(t, err)
	if buf[0] == keychainFileHeader[0] {
		buf[0] ^= 0xff
	}
	require.NoError(t, os.WriteFile(file, buf, 0o600))
}

// makeUnreadable takes every permission bit off file and restores 0o600 when
// the test ends.
func makeUnreadable(t *testing.T, file string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root can read a file with no permission bits, so this case cannot be built")
	}
	require.NoError(t, os.Chmod(file, 0))
	t.Cleanup(func() {
		if err := os.Chmod(file, 0o600); err != nil {
			t.Logf("restore mode of %s: %v", file, err)
		}
	})
}

// ---------------------------------------------------------------------------
// Shipped configuration
//
// These tests run the backend exactly as platformNewBackend builds it: no
// keychain named, so lookups and deletes use the user's keychain search list,
// and a "not found" answer is confirmed against the default keychain the tool
// reports. They run against a throwaway home directory, so the real search list
// and default keychain of the machine are never changed:
//
//   - The `security` tool reads the user's search list and default keychain
//     from $HOME/Library/Preferences/com.apple.security.plist and takes the
//     home directory from HOME. isolateHome points HOME at a fresh temporary
//     directory and proves, before any call that writes, that the tool follows
//     it; otherwise the test stops.
//   - The default keychain of the throwaway home is a keychain the test
//     creates there and names as default keychain and as the whole user search
//     list (newShippedBackend), so every setting written lands in the
//     throwaway plist.
//   - That keychain is never named like a login keychain. The system ties any
//     keychain whose path contains "login.keychain" to the password of the
//     login session: such a keychain cannot be unlocked with its own password,
//     and creating one touches state that belongs to the user's real login.
//
// None of these tests is parallel: t.Setenv forbids it.
// ---------------------------------------------------------------------------

// isolateHome points HOME at a fresh empty home directory for the rest of the
// test and proves that the `security` tool follows it. It returns the tool and
// the home directory.
func isolateHome(t *testing.T) (bin, home string) {
	t.Helper()
	bin, err := exec.LookPath("security")
	require.NoError(t, err, "the macOS `security` tool must be on PATH")

	realOut, realErr := securityOutput(bin, "default-keychain")
	require.NoError(t, realErr,
		"the test needs a host with a default keychain to prove that the throwaway HOME is honoured: %s", realOut)
	realDefault := parseDefaultKeychain(realOut)

	home, err = filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for _, dir := range []string{
		filepath.Join(home, "Library", "Preferences"),
		filepath.Join(home, "Library", "Keychains"),
	} {
		require.NoError(t, os.MkdirAll(dir, 0o700))
	}
	t.Setenv("HOME", home)

	// The host has a default keychain (checked above). In the empty home the
	// tool must either name one inside that home or run to its end and report
	// that there is none. Anything else (the host's keychain, no answer, a tool
	// that was ended) proves nothing, and the test stops before any call that
	// writes a setting.
	out, err := securityOutput(bin, "default-keychain")
	if err == nil {
		named := parseDefaultKeychain(out)
		if !strings.HasPrefix(named, home+string(filepath.Separator)) || named == realDefault {
			t.Fatalf("the security tool does not follow HOME (it names the default keychain %q with HOME=%q); "+
				"the test refuses to change keychain settings", named, home)
		}
	} else if exitStatus(err) <= 0 {
		t.Fatalf("security default-keychain gave no usable answer in the throwaway home (%v: %s); "+
			"the test refuses to change keychain settings", err, out)
	}
	return bin, home
}

// newHomeKeychain creates an unlocked keychain named name in the throwaway
// home and returns its path. It is removed again when the test ends, while
// HOME still points at the throwaway home.
func newHomeKeychain(t *testing.T, bin, home, name string) string {
	t.Helper()
	dir := filepath.Join(home, "keychains")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	path := filepath.Join(dir, name)
	require.NotContains(t, strings.ToLower(path), "login.keychain",
		"a test keychain must not be named like a login keychain")
	password := randHex(t, 16)
	runSecurity(t, bin, "create-keychain", "-p", password, path)
	t.Cleanup(func() {
		out, delErr := securityOutput(bin, "delete-keychain", path)
		if delErr != nil {
			t.Logf("security delete-keychain %s: %v: %s", path, delErr, out)
		}
	})
	runSecurity(t, bin, "unlock-keychain", "-p", password, path)
	return path
}

// newShippedBackend sets up a throwaway home with one keychain that is its
// default keychain and its whole user search list, and returns the backend as
// platformNewBackend builds it, the tool, the home and that keychain's path.
func newShippedBackend(t *testing.T) (b *keychainBackend, bin, home, def string) {
	t.Helper()
	bin, home = isolateHome(t)
	def = newHomeKeychain(t, bin, home, "cfgms-default.keychain-db")
	runSecurity(t, bin, "default-keychain", "-d", "user", "-s", def)
	runSecurity(t, bin, "list-keychains", "-d", "user", "-s", def)

	b = shippedBackend(t)
	requireDefaultKeychain(t, b, def)
	return b, bin, home, def
}

// requireDefaultKeychain stops the test unless the tool reports the keychain
// at want as the default keychain.
func requireDefaultKeychain(t *testing.T, b *keychainBackend, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), setupToolBound)
	defer cancel()
	path, err := b.defaultKeychainPath(ctx)
	require.NoError(t, err, "the throwaway home must have a default keychain")
	got, err := filepath.EvalSymlinks(path)
	require.NoError(t, err, "the default keychain the tool reports must be there: %s", path)
	wantResolved, err := filepath.EvalSymlinks(want)
	require.NoError(t, err)
	require.Equal(t, wantResolved, got, "the default keychain must be the throwaway home's keychain")
}

// shippedBackend returns the backend exactly as platformNewBackend builds it.
func shippedBackend(t *testing.T) *keychainBackend {
	t.Helper()
	got, err := platformNewBackend()
	require.NoError(t, err)
	b, ok := got.(*keychainBackend)
	require.True(t, ok, "platformNewBackend must return a *keychainBackend")
	require.True(t, b.available(), "the macOS `security` tool must be on PATH")
	require.Empty(t, b.keychain, "the shipped backend names no keychain")
	require.Empty(t, b.defaultKeychain, "the shipped backend asks the tool for the default keychain")
	return b
}

// pinned returns a backend that looks into the one keychain file at path.
func pinned(bin, path string) *keychainBackend {
	return &keychainBackend{bin: bin, keychain: path, defaultKeychain: path}
}

// storeHealthy stores value under key with the shipped backend and reads it
// back while the keychain is healthy.
func storeHealthy(t *testing.T, b *keychainBackend, key, value string) {
	t.Helper()
	require.NoError(t, b.set(key, []byte(value)))
	got, err := getWithin(t, b, key)
	require.NoError(t, err, "the item must be readable while the keychain is healthy")
	require.Equal(t, value, string(got))
}

// TestShippedConfig_NoDefaultKeychainIsNotNotFound: with the shipped
// configuration and a home that has no default keychain at all, a lookup is an
// unavailable keychain, never "not found", and del does not report "nothing to
// delete".
func TestShippedConfig_NoDefaultKeychainIsNotNotFound(t *testing.T) {
	isolateHome(t)
	b := shippedBackend(t)
	b.timeout = lockedLookupBound

	key := "cfgms/session/shipped-nodefault-" + randHex(t, 6)
	_, err := getWithin(t, b, key)
	require.Error(t, err, "with no default keychain a lookup must fail")
	t.Logf("backend error with no default keychain: %v", err)
	assert.False(t, errors.Is(err, errSecretNotFound), "no default keychain is not an absent item")
	assert.Contains(t, err.Error(), "macOS keychain")

	err = within(t, "GetSecret", func() error {
		_, storeErr := newStore(b).GetSecret(context.Background(), key)
		return storeErr
	})
	require.Error(t, err, "with no default keychain GetSecret must fail")
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must not report a missing default keychain as a missing secret")

	err = within(t, "del", func() error { return b.del(key) })
	require.Error(t, err, "with no default keychain del must not report nothing to delete")
	t.Logf("backend error for del with no default keychain: %v", err)
}

// TestShippedConfig_RoundTrip: with the shipped configuration an absent key is
// "not found", a stored value is read back from the default keychain, and after
// del the key is "not found" again; deleting it twice is not an error.
func TestShippedConfig_RoundTrip(t *testing.T) {
	b, bin, _, def := newShippedBackend(t)
	key := "cfgms/session/shipped-" + randHex(t, 6)
	value := "SHIPPED-" + randHex(t, 24)

	_, err := getWithin(t, b, key)
	assert.True(t, errors.Is(err, errSecretNotFound), "a key that was never stored must be 'not found', got: %v", err)
	err = within(t, "GetSecret", func() error {
		_, storeErr := newStore(b).GetSecret(context.Background(), key)
		return storeErr
	})
	assert.True(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must report a key that was never stored as a missing secret, got: %v", err)

	storeHealthy(t, b, key, value)
	got, err := getWithin(t, pinned(bin, def), key)
	require.NoError(t, err, "set must write to the default keychain")
	assert.Equal(t, value, string(got))

	require.NoError(t, within(t, "del", func() error { return b.del(key) }))
	_, err = getWithin(t, b, key)
	assert.True(t, errors.Is(err, errSecretNotFound), "a removed item must be 'not found', got: %v", err)
	assert.NoError(t, within(t, "del again", func() error { return b.del(key) }),
		"del of an item that is already gone is not an error")
}

// TestShippedConfig_LockedKeychainIsNotNotFound: with the shipped configuration
// a stored item in the locked default keychain never reads as absent, the error
// does not carry the value, and del reports what it did.
func TestShippedConfig_LockedKeychainIsNotNotFound(t *testing.T) {
	b, bin, _, def := newShippedBackend(t)
	key := "cfgms/session/shipped-locked-" + randHex(t, 6)
	value := "LOCKED-" + randHex(t, 24)
	storeHealthy(t, b, key, value)

	runSecurity(t, bin, "lock-keychain", def)
	b.timeout = lockedLookupBound

	_, err := getWithin(t, b, key)
	require.Error(t, err, "a lookup in a locked keychain must fail")
	t.Logf("backend error for a locked keychain: %v", err)
	assert.False(t, errors.Is(err, errSecretNotFound), "a locked keychain is not an absent item")
	assert.Contains(t, err.Error(), "macOS keychain")
	assert.NotContains(t, err.Error(), value, "the error must not carry the stored value")

	err = within(t, "GetSecret on a locked keychain", func() error {
		_, storeErr := newStore(b).GetSecret(context.Background(), key)
		return storeErr
	})
	require.Error(t, err)
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must not report a locked keychain as a missing secret")
	assert.NotContains(t, err.Error(), value, "the error must not carry the stored value")

	err = within(t, "del on a locked keychain", func() error { return b.del(key) })
	assertDelOutcome(t, err, bin, def, key, value)
}

// TestShippedConfig_RemovedKeychainIsNotNotFound: with the shipped
// configuration a default keychain whose file is gone is an unavailable
// keychain for a key that was never stored, and a key that was stored never
// reads as "not found".
func TestShippedConfig_RemovedKeychainIsNotNotFound(t *testing.T) {
	b, _, _, def := newShippedBackend(t)
	key := "cfgms/session/shipped-removed-" + randHex(t, 6)
	value := "REMOVED-" + randHex(t, 24)
	storeHealthy(t, b, key, value)

	require.NoError(t, os.Remove(def))
	b.timeout = lockedLookupBound

	assertNeverAbsent(t, b, key, value)
	assertUnavailable(t, b, "cfgms/session/never-"+randHex(t, 6), "macOS keychain", value)
}

// TestShippedConfig_UnopenableKeychainIsNotNotFound: with the shipped
// configuration a default keychain file that is not a keychain file, is empty, or
// cannot be read is an unavailable keychain for a key that was never stored, and
// a key that was stored never reads as "not found".
func TestShippedConfig_UnopenableKeychainIsNotNotFound(t *testing.T) {
	cases := []struct {
		name      string
		breakFile func(t *testing.T, def string)
	}{
		{"not a keychain file", writeNotKeychain},
		{"empty file", func(t *testing.T, def string) { require.NoError(t, os.Truncate(def, 0)) }},
		{"no read permission", makeUnreadable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _, _, def := newShippedBackend(t)
			key := "cfgms/session/shipped-broken-" + randHex(t, 6)
			value := "BROKEN-" + randHex(t, 24)
			storeHealthy(t, b, key, value)

			tc.breakFile(t, def)
			b.timeout = lockedLookupBound

			assertNeverAbsent(t, b, key, value)
			assertUnavailable(t, b, "cfgms/session/never-"+randHex(t, 6), "macOS keychain", value)
		})
	}
}

// TestShippedConfig_DefaultKeychainOutsideSearchList: with the shipped
// configuration, a stored item in a default keychain that was then taken out of
// the search list never reads as absent: get returns the value or an error
// that names the default keychain, and del reports what it did.
func TestShippedConfig_DefaultKeychainOutsideSearchList(t *testing.T) {
	b, bin, home, def := newShippedBackend(t)
	other := newHomeKeychain(t, bin, home, "cfgms-other.keychain-db")
	key := "cfgms/session/shipped-outside-" + randHex(t, 6)
	value := "OUTSIDE-" + randHex(t, 24)

	require.NoError(t, b.set(key, []byte(value)))
	got, err := getWithin(t, pinned(bin, def), key)
	require.NoError(t, err, "set must write to the default keychain")
	require.Equal(t, value, string(got))

	runSecurity(t, bin, "list-keychains", "-d", "user", "-s", other)

	// The search list changed; the default keychain must still be the one set
	// writes to, or this test would not be about a default keychain outside
	// the list.
	requireDefaultKeychain(t, b, def)

	got, err = getWithin(t, b, key)
	if err == nil {
		t.Log("get still returned the value")
		assert.Equal(t, value, string(got))
	} else {
		t.Logf("backend error for a default keychain outside the search list: %v", err)
		assert.False(t, errors.Is(err, errSecretNotFound), "the default keychain holds the item")
		assert.Contains(t, err.Error(), "macOS keychain")
		assert.NotContains(t, err.Error(), value, "the error must not carry the stored value")
		if strings.Contains(err.Error(), "not in the keychain search list") {
			assert.Contains(t, err.Error(), filepath.Base(def), "the error must name the default keychain")
		}
	}

	err = within(t, "GetSecret", func() error {
		_, storeErr := newStore(b).GetSecret(context.Background(), key)
		return storeErr
	})
	assert.False(t, errors.Is(err, interfaces.ErrSecretNotFound),
		"the store must not report the stored item as a missing secret")
	if err != nil {
		assert.NotContains(t, err.Error(), value, "the error must not carry the stored value")
	}

	err = within(t, "del", func() error { return b.del(key) })
	assertDelOutcome(t, err, bin, def, key, value)
}

// setWithin runs b.set(key, value) under the within guard.
func setWithin(t *testing.T, b *keychainBackend, key string, value []byte) error {
	t.Helper()
	return within(t, "set", func() error { return b.set(key, value) })
}

// TestKeychainSet_RoundTripsQuotedValue checks that values and keys that need
// quoting on the tool's command line are stored and read back byte for byte.
func TestKeychainSet_RoundTripsQuotedValue(t *testing.T) {
	b := newTestKeychain(t)

	printable := make([]byte, 0, 95)
	for c := byte(0x20); c <= 0x7E; c++ {
		printable = append(printable, c)
	}

	cases := []struct {
		name  string
		key   string
		value string
	}{
		{"epic value", "", ` lead "dq" 'sq' back\slash $HOME #hash ;semi ` + randHex(t, 8) + ` trail `},
		{"every printable byte", "", string(printable)},
		{"quotes and backslashes at the ends", "", `"\` + randHex(t, 8) + `\"`},
		{"only spaces", "", "   "},
		{"key with a quote and a space", `cfgms/session/q "k" \x-` + randHex(t, 6), "plain-" + randHex(t, 12)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key := tc.key
			if key == "" {
				key = "cfgms/session/" + strings.ReplaceAll(tc.name, " ", "-") + "-" + randHex(t, 6)
			}
			require.NoError(t, setWithin(t, b, key, []byte(tc.value)))
			got, err := getWithin(t, b, key)
			require.NoError(t, err)
			assert.Equal(t, []byte(tc.value), got)
		})
	}
}

// TestKeychainSet_RoundTripsMaxSizeValue checks that a value of maxSecretSize
// bytes is stored, read back, and updated in place under the same key.
func TestKeychainSet_RoundTripsMaxSizeValue(t *testing.T) {
	b := newTestKeychain(t)
	key := "cfgms/session/max-" + randHex(t, 6)

	maxValue := func() string {
		raw := make([]byte, 1920)
		_, err := rand.Read(raw)
		require.NoError(t, err)
		value := base64.StdEncoding.EncodeToString(raw)
		require.Len(t, value, maxSecretSize)
		return value
	}

	first := maxValue()
	require.NoError(t, setWithin(t, b, key, []byte(first)))
	got, err := getWithin(t, b, key)
	require.NoError(t, err)
	assert.Equal(t, []byte(first), got)

	second := maxValue()
	require.NotEqual(t, first, second)
	require.NoError(t, setWithin(t, b, key, []byte(second)))
	got, err = getWithin(t, b, key)
	require.NoError(t, err)
	assert.Equal(t, []byte(second), got)
}

// TestKeychainSet_FailureIsReported checks that a write to a named keychain
// that is not a keychain is an error that does not carry the value, and that
// the value is not stored in another keychain instead.
func TestKeychainSet_FailureIsReported(t *testing.T) {
	cases := []struct {
		name  string
		build func(t *testing.T, path string)
	}{
		{"file that is not a keychain", writeNotKeychain},
		{"missing file", func(*testing.T, string) {}},
		{"directory", func(t *testing.T, path string) { require.NoError(t, os.Mkdir(path, 0o700)) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "not-a-keychain.keychain-db")
			tc.build(t, path)
			bin, err := exec.LookPath("security")
			require.NoError(t, err)
			b := &keychainBackend{bin: bin, keychain: path, defaultKeychain: path}
			marker := "MARK" + randHex(t, 12)
			value := "secret-" + marker
			key := "cfgms/session/fail-" + randHex(t, 6)

			err = setWithin(t, b, key, []byte(value))
			require.Error(t, err)
			t.Logf("backend error for set: %v", err)
			assert.NotContains(t, err.Error(), value)
			assert.NotContains(t, err.Error(), marker)

			// Given a keychain it cannot open, the tool writes to the user's
			// default keychain. An attribute-only search of the user's search
			// list shows whether that happened; a stray item is removed again.
			// A search list that cannot be searched proves nothing either way.
			out, findErr := securityOutput(bin, "find-generic-password", "-s", serviceName, "-a", key)
			switch {
			case findErr == nil:
				_, _ = securityOutput(bin, "delete-generic-password", "-s", serviceName, "-a", key)
				t.Error("the item was stored in a keychain of the user's search list although the named keychain is not a keychain")
			case !isItemNotFound(exitStatus(findErr), out):
				t.Logf("the user's search list could not be searched for a stray item: %v: %s", findErr, out)
			}
		})
	}
}

// TestKeychainSet_OptionLikeValuesRoundTrip checks that values that look like
// options of the tool are stored as values.
func TestKeychainSet_OptionLikeValuesRoundTrip(t *testing.T) {
	b := newTestKeychain(t)
	for _, value := range []string{"-w", "--", "-U -s other -a x", "-" + randHex(t, 8)} {
		t.Run(value, func(t *testing.T) {
			key := "cfgms/session/option-" + randHex(t, 6)
			require.NoError(t, setWithin(t, b, key, []byte(value)))
			got, err := getWithin(t, b, key)
			require.NoError(t, err)
			assert.Equal(t, []byte(value), got)
		})
	}
}

// TestKeychainSet_RefusedBeforeTheToolStarts checks that a key or value the
// tool cannot take is refused without starting the tool.
func TestKeychainSet_RefusedBeforeTheToolStarts(t *testing.T) {
	b := &keychainBackend{bin: filepath.Join(t.TempDir(), "no-such-tool")}

	for _, tc := range []struct{ name, key, value string }{
		{"value with a line break", "cfgms/session/k", "line1\nline2"},
		{"key with a line break", "cfgms/session/k\n", "v"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := b.set(tc.key, []byte(tc.value))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "printable ASCII")
			assert.NotContains(t, err.Error(), "no-such-tool", "a start failure would name the tool")
		})
	}
}

// TestKeychainSet_StartFailureIsAnError checks that a tool that cannot be
// started is an error that does not carry the value.
func TestKeychainSet_StartFailureIsAnError(t *testing.T) {
	b := &keychainBackend{bin: filepath.Join(t.TempDir(), "no-such-tool")}
	value := "secret-" + randHex(t, 12)

	err := b.set("cfgms/session/k", []byte(value))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no-such-tool")
	assert.NotContains(t, err.Error(), value)
}

// TestKeychainSet_WritesToTheNamedKeychain checks that set writes to the
// keychain the backend names and to no other.
func TestKeychainSet_WritesToTheNamedKeychain(t *testing.T) {
	a := newTestKeychain(t)
	c := newTestKeychain(t)
	key := "cfgms/session/named-" + randHex(t, 6)
	value := "NAMED-" + randHex(t, 24)

	require.NoError(t, setWithin(t, a, key, []byte(value)))
	got, err := getWithin(t, a, key)
	require.NoError(t, err)
	assert.Equal(t, []byte(value), got)

	_, err = getWithin(t, c, key)
	assert.True(t, errors.Is(err, errSecretNotFound), "the other keychain must not hold the item, got: %v", err)
}
