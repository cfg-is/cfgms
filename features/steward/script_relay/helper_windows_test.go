// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package scriptrelay

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/testutil/winacct"
)

// allowACEMasks returns the allow ACEs of path's DACL as SID string to mask.
func allowACEMasks(t *testing.T, path string) map[string]uint32 {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	acl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NotNil(t, acl)
	masks := map[string]uint32{}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		require.NoError(t, windows.GetAce(acl, i, &ace))
		require.Equal(t, uint8(windows.ACCESS_ALLOWED_ACE_TYPE), ace.Header.AceType, "%s: only allow ACEs are expected", path)
		masks[(*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()] = uint32(ace.Mask)
	}
	return masks
}

// TestInstallHelper_LoggedInUserWindows proves the PowerShell helper of a
// logged_in_user script is installed in the user staging base
// (%ProgramData%\cfgms\script-user-staging), that the session user may read
// and execute the helper directory and module and nothing more, and that Stop
// removes the directory. The base is the one the steward computes from
// %ProgramData%, pointed at a temporary directory: the real
// %ProgramData%\cfgms is secured only by the steward's start check
// (security.AdoptStewardDataDir), and a test must neither change it nor depend
// on it. Created by os.MkdirAll it carries the inherited %ProgramData% ACL,
// which lets BUILTIN\Users add entries, so the base check
// (security.VerifyAdminOnlyPath) rightly refuses it.
func TestInstallHelper_LoggedInUserWindows(t *testing.T) {
	ciReportOnFailure(t)
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated administrator: securing the user staging base assigns BUILTIN\\Administrators as owner")
	}
	programData := t.TempDir()
	t.Setenv("ProgramData", programData)
	runAs := &script.ExecutionUser{Name: "Guest", UID: -1, GID: -1, SID: winacct.StandardUser(t).String()}
	id := fmt.Sprintf("exec-helper-user-%d-%d", os.Getpid(), atomic.AddInt64(&helperTestCounter, 1))
	r, err := NewRelay(id, "steward-1", runAs, func(context.Context, *cpTypes.Event) {}, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(r.Stop)

	env, err := r.InstallHelper(script.ShellPowerShell, "", []string{`PSModulePath=C:\m`})
	require.NoError(t, err)
	dir := firstListEntry(env[envKey(t, env, "PSModulePath")])
	assert.True(t, strings.EqualFold(filepath.Dir(filepath.Dir(dir)), filepath.Join(programData, "cfgms", "script-user-staging")),
		"helper directory %q must be in this process's subdirectory of the user staging base", dir)

	want := map[string]uint32{"S-1-5-18": 0x1F01FF, "S-1-5-32-544": 0x1F01FF, runAs.SID: 0x1200A9}
	for _, p := range []string{
		dir,
		filepath.Join(dir, "CfgmsApi"),
		filepath.Join(dir, "CfgmsApi", "CfgmsApi.psm1"),
		filepath.Join(dir, "CfgmsApi", "CfgmsApi.psd1"),
	} {
		assert.Equal(t, want, allowACEMasks(t, p), "ACEs of %s", p)
	}

	r.Stop()
	_, err = os.Lstat(dir)
	assert.True(t, os.IsNotExist(err), "Stop must remove the helper directory %q", dir)
}
