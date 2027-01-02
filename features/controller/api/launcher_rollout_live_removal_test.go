// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	stewardservice "github.com/cfgis/cfgms/cmd/steward/service"
)

// The full removal part of TestLiveStewardLauncherRollout.

// liveScanDepth is how far below a scan root liveNamedPaths looks. A folder
// named after CFGMS is found itself, so what lies in it needs no depth. The deepest
// CFGMS-named path outside such a folder, the systemd wants link, lies four below /etc.
const liveScanDepth = 4

// liveNamedPaths returns every path at most liveScanDepth below the system folders an install and a
// steward write to (liveScanRoots) that is named after CFGMS, whatever the
// removal's own list says. What lies in such a folder is not listed.
func liveNamedPaths(env []string) map[string]bool {
	found := map[string]bool{}
	for _, root := range liveScanRoots(env) {
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			root = resolved
		}
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || p == root {
				return nil // unreadable or vanished: nothing to list there
			}
			if liveCFGMSName(d.Name()) {
				found[p] = true
				return skipDir(d)
			}
			if strings.Count(p[len(root):], string(filepath.Separator)) >= liveScanDepth {
				return skipDir(d)
			}
			return nil
		})
	}
	return found
}

func skipDir(d fs.DirEntry) error {
	if d.IsDir() {
		return fs.SkipDir
	}
	return nil
}

func liveCFGMSName(name string) bool {
	return strings.Contains(strings.ToLower(name), "cfgms")
}

// requireIdentityOnDisk fails the test unless the running steward keeps its
// identity in one of liveStewardDataDirs, so its absence later means something.
func (r *liveRollout) requireIdentityOnDisk(t *testing.T) {
	t.Helper()
	dirs := liveStewardDataDirs(r.h.env)
	for _, dir := range dirs {
		if entries, err := os.ReadDir(filepath.Join(dir, "certs")); err == nil && len(entries) > 0 {
			return
		}
	}
	r.fatalf(t, "the registered steward has no certificates below %s", strings.Join(dirs, " or "))
}

// phaseFullRemoval: `uninstall --purge --all` removes the running steward and
// everything CFGMS-named that was not there before the install, and running it
// again on the clean host succeeds.
func (r *liveRollout) phaseFullRemoval(t *testing.T, before map[string]bool) {
	t.Helper()
	for _, run := range []string{"first", "second"} {
		out, err := r.h.run(r.h.stewardExe, "uninstall", "--purge", "--all")
		t.Logf("%s cfgms-steward uninstall --purge --all: err=%v\n%s", run, err, out)
		if err != nil {
			r.fatalf(t, "the %s uninstall --purge --all: %v\n%s", run, err, out)
		}
		r.requireNothingLeft(t, before)
	}
}

// requireNothingLeft fails the test when the removal left a path of the scan, a
// known production path, the service, the guard or one of liveLeftovers. It looks for
// a short time: Windows drops a deleted service once its last handle is closed.
func (r *liveRollout) requireNothingLeft(t *testing.T, before map[string]bool) {
	t.Helper()
	r.waitFor(t, 30*time.Second, "the device to hold nothing of the steward", func() (bool, string) {
		left := append(r.leftPaths(before), liveLeftovers()...)
		if st, err := stewardservice.New("").Status(); err != nil {
			left = append(left, "service status unknown: "+err.Error())
		} else if st.Installed {
			left = append(left, "service "+st.ServiceName)
		}
		if ok, why := liveGuardSettled(); !ok {
			left = append(left, why)
		}
		sort.Strings(left)
		return len(left) == 0, strings.Join(left, "; ")
	})
}

// leftPaths are the CFGMS-named and the known production paths that exist now
// and did not before the install.
func (r *liveRollout) leftPaths(before map[string]bool) []string {
	var left []string
	for p := range liveNamedPaths(r.h.env) {
		if !before[p] {
			left = append(left, p)
		}
	}
	for _, p := range r.h.removals {
		if _, err := os.Lstat(p); err == nil && !r.h.preexisting[p] {
			left = append(left, p)
		}
	}
	return left
}
