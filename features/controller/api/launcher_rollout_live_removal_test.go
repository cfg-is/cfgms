// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api_test

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	stewardservice "github.com/cfgis/cfgms/cmd/steward/service"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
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
		r.requireNothingLeft(t, 30*time.Second, before)
	}
}

// phaseRemoteRemoval: the steward is installed again on the clean host, a person asks
// the controller to remove its agent, and with no command on the device the removal is
// reported as finished, the identity is retired and the device is clean.
func (r *liveRollout) phaseRemoteRemoval(t *testing.T, before map[string]bool) {
	t.Helper()
	r.install(t)
	r.waitRegistered(t)
	r.waitFor(t, 2*time.Minute, "the steward to connect", func() (bool, string) {
		return r.driver.StewardConnected(r.stewardID), "no control channel"
	})
	r.requireIdentityOnDisk(t)
	r.moreDiagnostics = r.removalDiagnostics

	if rec := r.driver.RequestAgentRemoval(r.stewardID); rec.Code != http.StatusAccepted {
		r.fatalf(t, "request the removal of the agent: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	r.waitFor(t, 5*time.Minute, "the removal to finish and the identity to be retired", func() (bool, string) {
		rec, err := r.driver.StewardRecord(r.stewardID)
		if err != nil {
			return false, err.Error()
		}
		if rec.Removal == nil {
			return false, "the record has no removal"
		}
		if rec.Removal.State == business.StewardRemovalFailed {
			r.fatalf(t, "the removal failed: %s; left: %s", rec.Removal.Reason, strings.Join(rec.Removal.Left, "; "))
		}
		return rec.Removal.State == business.StewardRemovalFinished && rec.Status == business.StewardStatusDeregistered,
			"removal " + string(rec.Removal.State) + ", steward " + string(rec.Status)
	})

	// The job removes the identity and itself after its last report.
	allowed := maps.Clone(before)
	if kept := liveRemovalRemainder; kept != "" {
		allowed[filepath.Clean(kept)] = true
	}
	r.requireNothingLeft(t, 2*time.Minute, allowed)
	r.requireRemainder(t)
}

// requireRemainder fails the test when the folder of the removal job holds more than
// the program that the job ran from. Only Windows keeps it, until the next restart.
func (r *liveRollout) requireRemainder(t *testing.T) {
	t.Helper()
	if liveRemovalRemainder == "" {
		return
	}
	entries, err := os.ReadDir(liveRemovalRemainder)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		r.fatalf(t, "read %s: %v", liveRemovalRemainder, err)
	}
	if len(entries) > 1 {
		r.fatalf(t, "%s holds more than one file: %s", liveRemovalRemainder, liveListDir(liveRemovalRemainder))
	}
}

// removalDiagnostics are the controller's record of the removal and the job on the
// device.
func (r *liveRollout) removalDiagnostics() [][2]string {
	var record string
	if rec, err := r.driver.StewardRecord(r.stewardID); err != nil {
		record = err.Error()
	} else {
		record = fmt.Sprintf("steward %s, removal %+v", rec.Status, rec.Removal)
	}
	folder := liveRemovalFolder + ": " + liveListDir(liveRemovalFolder) + "\nmarker: " +
		liveFileText(filepath.Join(liveRemovalFolder, "removal.json"))
	return append([][2]string{{"agent removal", record + "\n" + folder}}, liveRemovalJobDiagnostics()...)
}

// requireNothingLeft fails the test when the removal left a path of the scan, a
// known production path, the service, the guard or one of liveLeftovers. It looks for
// at most limit: Windows drops a deleted service once its last handle is closed, and
// the job of a remote removal ends after its last report.
func (r *liveRollout) requireNothingLeft(t *testing.T, limit time.Duration, before map[string]bool) {
	t.Helper()
	r.waitFor(t, limit, "the device to hold nothing of the steward", func() (bool, string) {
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
