// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cfgis/cfgms/pkg/gitsync"
)

var _ gitsync.DocumentGuard = GitSyncGuard{}

func roleDocument(selector string) string {
	return `{"name": "web", "selector": "` + selector + `", "fragment": {"resources": []}}`
}

// A role document whose selector carries a tenant path is refused on import, whichever
// tenant the path names; the other files of the same sync are stored as the repository
// holds them.
func TestGitSyncRoleSelector_TenantPathRefused(t *testing.T) {
	refused := map[string]string{
		"child.json":     roleDocument(`tenant-a/client-1/os:linux`),
		"backslash.json": roleDocument(`tenant-a\\client-1\\os:linux`),
		"other.json":     roleDocument(`tenant-b/os:linux`),
		"own.json":       roleDocument(`tenant-a/os:linux`),
		"bad-term.json":  roleDocument(`tenant-a/client-1/nosuch:linux`),
		"key-case.json":  `{"name": "web", "SELECTOR": "tenant-b/os:linux"}`,
		// The role code reads the content as JSON whatever the file extension is.
		"extension.yaml": roleDocument(`tenant-b/os:linux`),
	}
	stored := map[string]string{
		"plain.json":      roleDocument(`os:linux`),
		"bad-syntax.json": roleDocument(`nosuch:linux`),
		"not-json.yaml":   "name: web\nselector: tenant-b/os:linux\n",
	}
	files := map[string]string{}
	for name, doc := range refused {
		files[name] = doc
	}
	for name, doc := range stored {
		files[name] = doc
	}
	f := newGitSyncFixture(t, "tenant-a", "role-policies", files)
	f.sync()

	want := map[string]string{}
	for _, name := range []string{"child", "backslash", "other", "own", "bad-term", "key-case", "extension"} {
		want[name] = ErrRoleSelectorTenantPath.Error()
		f.requireNotStored(name)
	}
	assert.Equal(t, want, f.refused())
	assert.Len(t, f.auditActions("git_sync_config_refused"), len(want))
	assert.Equal(t, stored["plain.json"], string(f.entry("plain").Data))
	assert.Equal(t, stored["bad-syntax.json"], string(f.entry("bad-syntax").Data))
	assert.Equal(t, stored["not-json.yaml"], string(f.entry("not-json").Data))
}

// A refused change keeps the role that is stored, a corrected file replaces it, and a
// role file removed at the origin is still pruned.
func TestGitSyncRoleSelector_RefusalKeepsStoredRole(t *testing.T) {
	f := newGitSyncFixture(t, "tenant-a", "role-policies", map[string]string{"web.json": roleDocument(`os:linux`)})
	f.sync()

	f.push(map[string]string{"web.json": roleDocument(`tenant-a/client-1/os:linux`)})
	f.sync()
	assert.Equal(t, roleDocument(`os:linux`), string(f.entry("web").Data))
	assert.Contains(t, f.refused(), "web")

	f.push(map[string]string{"web.json": roleDocument(`os:windows`)})
	f.sync()
	assert.Equal(t, roleDocument(`os:windows`), string(f.entry("web").Data))
	assert.Empty(t, f.refused())

	f.remove("web.json")
	f.sync()
	f.requireNotStored("web")
}

// The namespace is matched without regard to case.
func TestGitSyncRoleSelector_NamespaceCaseIgnored(t *testing.T) {
	f := newGitSyncFixture(t, "tenant-a", "Role-Policies", map[string]string{"web.json": roleDocument(`tenant-b/os:linux`)})
	f.sync()
	assert.Contains(t, f.refused(), "web")
	f.requireNotStored("web")
}

// A document outside the role namespace is not judged as a role.
func TestGitSyncRoleSelector_OtherNamespaceNotJudged(t *testing.T) {
	doc := roleDocument(`tenant-b/os:linux`)
	f := newGitSyncFixture(t, "tenant-a", "firewall", map[string]string{"web.json": doc})
	f.sync()
	assert.Equal(t, doc, string(f.entry("web").Data))
	assert.Empty(t, f.refused())
}
