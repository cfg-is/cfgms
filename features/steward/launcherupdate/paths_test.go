// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"errors"
	"path/filepath"
	"testing"
)

// TestVersionDir_AcceptsSemanticVersionsOnly: a launcher version names a
// directory under launchers/, so only a semantic version (with or without a
// leading v) is accepted. Every name that could collide with a fixed entry
// (previous, aside, the marker files) or misbehave as a path is refused.
func TestVersionDir_AcceptsSemanticVersionsOnly(t *testing.T) {
	p := Paths{Root: t.TempDir(), LauncherName: "cfgms-steward-launcher"}
	for _, ok := range []string{"1.2.3", "v1.2.3", "0.0.1", "1.2.3-beta.1", "v1.2.3-rc.1+build.5", "10.20.30"} {
		dir, err := p.VersionDir(ok)
		if err != nil {
			t.Errorf("VersionDir(%q) = %v, want accepted", ok, err)
			continue
		}
		if dir != filepath.Join(p.Dir(), ok) {
			t.Errorf("VersionDir(%q) = %q", ok, dir)
		}
	}
	for _, bad := range []string{
		"", "previous", "PREVIOUS", "aside", "pending.json", "commit.json", "result.json", "guard.lock",
		"..", ".", "1.2.3/..", "../1.2.3", `1.2.3\x`, "1.2.3/x", "1.2.3.", "1.2.3 ", " 1.2.3", "1.2.3\n",
		"1.2.3\x00", "1.2.3\t", "1.2", "1.2.3.4", "01.2.3", "vv1.2.3", "V1.2.3", "1.2.3-", "1.2.3-a..b",
	} {
		if _, err := p.VersionDir(bad); !errors.Is(err, ErrInvalidVersion) {
			t.Errorf("VersionDir(%q) = %v, want ErrInvalidVersion", bad, err)
		}
		if _, err := p.StagedPath(bad); !errors.Is(err, ErrInvalidVersion) {
			t.Errorf("StagedPath(%q) = %v, want ErrInvalidVersion", bad, err)
		}
	}
}
