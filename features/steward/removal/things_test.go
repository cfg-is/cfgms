// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func script(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("runs a POSIX shell script in place of the system tool")
	}
	path := filepath.Join(t.TempDir(), "tool")
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700)) //nolint:gosec // test: an executable script
	return path
}

func lookupUID(uid string) func(string) (*user.User, error) {
	return func(name string) (*user.User, error) {
		if uid == "" {
			return nil, user.UnknownUserError(name)
		}
		return &user.User{Username: name, Uid: uid}, nil
	}
}

func TestServiceAccountPresence(t *testing.T) {
	for uid, want := range map[string]bool{"998": true, "1": true, "0": false, "1000": false, "": false} {
		present, err := accountThing("cfgms", "unused", lookupUID(uid)).Present()
		require.NoError(t, err)
		assert.Equal(t, want, present, "uid %q", uid)
	}
}

func TestServiceAccountRemovalRunsUserdelWithTheNameOnly(t *testing.T) {
	out := filepath.Join(t.TempDir(), "args")
	tool := script(t, `echo "$@" > "`+out+`"`)
	require.NoError(t, accountThing("cfgms", tool, lookupUID("998")).Remove())
	data, err := os.ReadFile(out) //nolint:gosec // test file
	require.NoError(t, err)
	assert.Equal(t, "cfgms\n", string(data))
}

func TestServiceAccountAlreadyGoneIsSuccess(t *testing.T) {
	assert.NoError(t, accountThing("cfgms", script(t, "exit 6"), lookupUID("998")).Remove())
	assert.ErrorContains(t, accountThing("cfgms", script(t, "echo busy >&2; exit 8"), lookupUID("998")).Remove(), "busy")
}

func TestPkgReceipt(t *testing.T) {
	present, err := receiptThing(script(t, "exit 0"), "com.cfgms.steward").Present()
	require.NoError(t, err)
	assert.True(t, present)
	present, err = receiptThing(script(t, "exit 1"), "com.cfgms.steward").Present()
	require.NoError(t, err)
	assert.False(t, present)
	assert.Error(t, receiptThing(script(t, "exit 1"), "com.cfgms.steward").Remove())
	_, err = receiptThing(filepath.Join(t.TempDir(), "missing"), "x").Present()
	assert.Error(t, err)
}

func TestDeviceKeysThingRemovesStoredKeys(t *testing.T) {
	dir := t.TempDir()
	seed(t, dir, []string{"/device_identity.enc"})
	thing := deviceKeysThing([]Entry{{Base: dir, Rel: ".", Kind: KindTree}})
	assert.Nil(t, thing.Present, "hardware key stores cannot be queried")
	require.NoError(t, thing.Remove())
	assert.NoFileExists(t, filepath.Join(dir, "device_identity.enc"))
}

func TestMSIExitCodes(t *testing.T) {
	for code, ok := range map[int]bool{0: true, 1605: true, 3010: true, 1603: false, 1618: false} {
		assert.Equal(t, ok, msiExitOK(code), "exit %d", code)
	}
}

func TestMSIUpgradeCodeMatchesTheInstaller(t *testing.T) {
	wxs, err := os.ReadFile(filepath.Join("..", "..", "..", "build", "windows", "cfgms-steward.wxs"))
	require.NoError(t, err)
	assert.Contains(t, string(wxs), `UpgradeCode="`+msiUpgradeCode+`"`)
}
