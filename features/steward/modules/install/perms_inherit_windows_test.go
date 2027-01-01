// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build windows

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/pkg/testutil/winacct"
)

// inheritOnlyCreatorOwner matches the entry a directory inherits from the
// CREATOR OWNER entry of %ProgramFiles%.
const inheritOnlyCreatorOwner = `\(A;OICIIOID;[^;]+;;;CO\)`

// inheritedTree is a module tree that has only the permissions it inherited
// from a directory with the owner and DACL of %ProgramFiles%.
type inheritedTree struct {
	root, module, bin string // directories
	manifest, exe     string // files
}

func (tr inheritedTree) dirs() []string  { return []string{tr.root, tr.module, tr.bin} }
func (tr inheritedTree) files() []string { return []string{tr.manifest, tr.exe} }

// newInheritedTree creates <Program Files>\CFGMS\modules\widget as an
// administrator does who copies a module there: Administrators own every entry
// and nothing sets a DACL.
func newInheritedTree(t *testing.T) inheritedTree {
	t.Helper()
	pf := winacct.ProgramFilesDir(t)
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	require.NoError(t, err)
	winacct.SetDefaultOwner(t, admins)

	root := filepath.Join(pf, "CFGMS", "modules")
	module := filepath.Join(root, "widget")
	bin := filepath.Join(module, "bin")
	tr := inheritedTree{
		root: root, module: module, bin: bin,
		manifest: filepath.Join(module, "module.yaml"),
		exe:      filepath.Join(bin, "widget.exe"),
	}
	require.NoError(t, os.MkdirAll(bin, 0o755)) // #nosec G301 -- Windows ignores the mode
	for _, f := range tr.files() {
		require.NoError(t, os.WriteFile(f, []byte("content"), 0o644)) // #nosec G306 -- Windows ignores the mode
	}
	return tr
}

// daclSDDL returns the owner and DACL of path in SDDL form.
func daclSDDL(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	return sd.String()
}

// allowEffective adds an effective allow entry (SDDL rights and principal) to
// the DACL of path and to nothing below it. The descriptor is written as it is:
// SetNamedSecurityInfo would recompute the inherited entries and may replace
// CREATOR OWNER by the owner. AR makes Windows keep the auto-inherited state
// (AI) of the DACL.
func allowEffective(t *testing.T, path, rights, sid string) {
	t.Helper()
	sddl := strings.Replace(daclSDDL(t, path), "D:AI(", "D:ARAI(", 1)
	sd, err := windows.SecurityDescriptorFromString(sddl + "(A;;" + rights + ";;;" + sid + ")")
	require.NoError(t, err)
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	require.NoError(t, err)
	defer func() { _ = windows.CloseHandle(h) }()
	require.NoError(t, windows.SetKernelObjectSecurity(h, windows.DACL_SECURITY_INFORMATION, sd))
	// Reading the DACL back may mark the entry inherited (ID); it is effective
	// either way.
	require.Regexp(t, `\(A;(ID)?;`+rights+`;;;`+sid+`\)`, daclSDDL(t, path), "effective entry on %s", path)
}

// [REQUIRED TEST] a tree with the inherited permissions of Program Files passes.
func TestCheckProtectedTree_AcceptsInheritedProgramFilesPermissions(t *testing.T) {
	tr := newInheritedTree(t)
	for _, dir := range tr.dirs() {
		require.Regexp(t, inheritOnlyCreatorOwner, daclSDDL(t, dir), "%s must carry the inherited entry", dir)
	}
	assert.NoError(t, CheckProtectedTree(tr.root))
}

// [REQUIRED TEST] an account that is not an administrator can read the accepted
// tree and cannot change it.
func TestCheckProtectedTree_AcceptedTreeRefusesStandardUserWrites(t *testing.T) {
	tr := newInheritedTree(t)
	require.NoError(t, CheckProtectedTree(tr.root))

	// A directory the same account may write to: the attempts below fail for
	// the permissions of the tree, not for the way they are made.
	open := filepath.Join(filepath.Dir(tr.root), "open")
	require.NoError(t, os.Mkdir(open, 0o755)) // #nosec G301 -- Windows ignores the mode
	allowEffective(t, open, "0x1301bf", "BU")

	readErr, createErr, mkdirErr, writeErr := map[string]error{}, map[string]error{}, map[string]error{}, map[string]error{}
	attempt := func(dir string) {
		_, readErr[dir] = os.ReadDir(dir)
		createErr[dir] = os.WriteFile(filepath.Join(dir, "planted.exe"), []byte("x"), 0o600)
		mkdirErr[dir] = os.Mkdir(filepath.Join(dir, "planted"), 0o755) // #nosec G301 -- Windows ignores the mode
	}
	winacct.RunAs(t, winacct.LogonUsersMember(t), func() {
		attempt(open)
		for _, dir := range tr.dirs() {
			attempt(dir)
		}
		for _, f := range tr.files() {
			_, readErr[f] = os.ReadFile(f) // #nosec G304 -- test fixture
			writeErr[f] = os.WriteFile(f, []byte("x"), 0o600)
		}
	})

	for p, err := range readErr {
		assert.NoError(t, err, "read %s", p)
	}
	assert.NoError(t, createErr[open], "create a file in a directory Users may write")
	assert.NoError(t, mkdirErr[open], "create a directory in a directory Users may write")
	for _, dir := range tr.dirs() {
		assert.ErrorIs(t, createErr[dir], windows.ERROR_ACCESS_DENIED, "create a file in %s", dir)
		assert.ErrorIs(t, mkdirErr[dir], windows.ERROR_ACCESS_DENIED, "create a directory in %s", dir)
	}
	for _, f := range tr.files() {
		assert.ErrorIs(t, writeErr[f], windows.ERROR_ACCESS_DENIED, "write %s", f)
	}
}

// [REQUIRED TEST] the same tree is refused when any entry in it can be changed
// by someone who is not an administrator.
func TestCheckProtectedTree_RefusesInheritedTreeWithUnsafeEntry(t *testing.T) {
	defects := map[string]func(t *testing.T, path string){
		"Users may write":         func(t *testing.T, path string) { allowEffective(t, path, "0x1301bf", "BU") },
		"effective CREATOR OWNER": func(t *testing.T, path string) { allowEffective(t, path, "FA", "CO") },
		"untrusted owner": func(t *testing.T, path string) {
			winacct.SetOwner(t, path, winacct.StandardUser(t))
		},
	}
	targets := map[string]func(inheritedTree) string{
		"root":           func(tr inheritedTree) string { return tr.root },
		"subdirectory":   func(tr inheritedTree) string { return tr.bin },
		"manifest":       func(tr inheritedTree) string { return tr.manifest },
		"nested program": func(tr inheritedTree) string { return tr.exe },
	}
	for defect, apply := range defects {
		for target, pathOf := range targets {
			t.Run(defect+"/"+target, func(t *testing.T) {
				tr := newInheritedTree(t)
				require.NoError(t, CheckProtectedTree(tr.root))
				apply(t, pathOf(tr))
				assert.ErrorIs(t, CheckProtectedTree(tr.root), ErrTreeNotProtected)
			})
		}
	}
}
