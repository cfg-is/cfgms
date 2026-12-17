// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Helpers for the real-mechanism tests (TestRealSystemd*, TestRealLaunchd*,
// TestRealWindows*), which hand a guard executable to the real OS mechanism.
// The executable is a copy of this test binary: run as `<exe> launcher-guard`
// next to a file guard-mode, it acts as the guard program in the mode that
// file names (runTestGuardProgram). On Linux and macOS an init dispatches it
// (realguard_posix_test.go); on Windows TestMain does (helper_windows_test.go).

package launcherupdate

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Modes of the test guard program (the content of guard-mode). Any other
// content, such as guardModeExit (realguard_posix_test.go), records the run
// and exits 0.
const (
	// guardModeHold records the run and waits (at most a minute) until a file
	// named release sits next to the executable, then exits 0.
	guardModeHold = "hold"
	// guardModeFailOnce records the run and exits 1 on its first run, 0 after.
	guardModeFailOnce = "fail-once"
	// guardModeGuard records the run and runs the real Guard on the launcher
	// root the executable sits in (<root>/versions/<v>/), with the real
	// registration of the OS (realGuardRegistration), and writes how it ended
	// to exit.txt.
	guardModeGuard = "guard"
	// guardModeE2E records the run and runs the real Guard like
	// guardModeGuard, but restarts the throwaway service named in the file
	// service next to the executable through the real service controller of
	// the OS (e2eServiceController, in rollout_e2e_<os>_test.go) and waits
	// rolloutCommitTimeout for the commit marker. The end-to-end rollout
	// tests use it (rollout_e2e_test.go).
	guardModeE2E = "e2e"
	// guardModeRemoveSelf records the run, removes its own registration
	// through the real registration of the OS and writes the result to
	// removed.txt, then waits removeSelfLinger and writes lingered.txt: the
	// second file shows whether the process outlived its own removal.
	guardModeRemoveSelf = "remove-self"
)

// removeSelfLinger is how long guardModeRemoveSelf stays up after it removed
// its own registration.
const removeSelfLinger = 3 * time.Second

// runTestGuardProgram is the guard program's main; it returns the exit code.
func runTestGuardProgram() int {
	exe, err := os.Executable()
	if err != nil {
		return 2
	}
	dir := filepath.Dir(exe)
	mode, _ := os.ReadFile(filepath.Join(dir, "guard-mode")) // #nosec G304 -- test program: next to its own executable
	runs, err := recordGuardRun(dir)
	if err != nil {
		return 3
	}
	root := filepath.Dir(filepath.Dir(dir))
	switch strings.TrimSpace(string(mode)) {
	case guardModeHold:
		awaitFile(filepath.Join(dir, "release"), time.Minute)
	case guardModeFailOnce:
		if runs == 1 {
			return 1
		}
	case guardModeGuard:
		return runTestGuard(dir, failingService{dir: dir}, 30*time.Second)
	case guardModeE2E:
		name, err := os.ReadFile(filepath.Join(dir, "service")) // #nosec G304 -- test program: next to its own executable
		if err != nil {
			return 5
		}
		return runTestGuard(dir, e2eServiceController(strings.TrimSpace(string(name))), rolloutCommitTimeout)
	case guardModeRemoveSelf:
		err := realGuardRegistration(root).Remove(context.Background())
		_ = os.WriteFile(filepath.Join(dir, "removed.txt"), []byte(fmt.Sprintf("err=%v", err)), 0o600)
		time.Sleep(removeSelfLinger)
		_ = os.WriteFile(filepath.Join(dir, "lingered.txt"), []byte("still running"), 0o600)
	}
	return 0
}

// recordGuardRun appends one line per run to runs.txt (guardRunLine: the
// account, parent PID and, on Linux, the cgroup) and returns how many runs it
// holds now.
func recordGuardRun(dir string) (int, error) {
	path := filepath.Join(dir, "runs.txt")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- test program: next to its own executable
	if err != nil {
		return 0, err
	}
	if _, err := f.WriteString(guardRunLine() + "\n"); err != nil {
		_ = f.Close()
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- see above
	return strings.Count(string(data), "\n"), err
}

// awaitFile waits, at most limit, until path exists.
func awaitFile(path string, limit time.Duration) {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// failingService is the test guard's service controller: the real-mechanism
// tests never let it restart a real steward service. It records each call.
type failingService struct{ dir string }

func (s failingService) Restart(context.Context) error {
	_ = os.WriteFile(filepath.Join(s.dir, "restarted.txt"), []byte("restart\n"), 0o600)
	return fmt.Errorf("test guard: no steward service to restart")
}

// runTestGuard runs the real Guard like `cfgms-steward launcher-guard` does,
// on the launcher root two levels above dir, restarting svc and waiting
// commitTimeout for the commit marker.
func runTestGuard(dir string, svc ServiceController, commitTimeout time.Duration) int {
	root := filepath.Dir(filepath.Dir(dir))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log, err := os.OpenFile(filepath.Join(dir, "guard.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- test program: next to its own executable
	if err != nil {
		return 4
	}
	defer func() { _ = log.Close() }()
	g := &Guard{
		Paths:         realGuardPaths(root),
		Service:       svc,
		Registration:  realGuardRegistration(root),
		CommitTimeout: commitTimeout,
		PollInterval:  100 * time.Millisecond,
		Log:           log,
	}
	state, err := g.Run(ctx)
	_ = os.WriteFile(filepath.Join(dir, "exit.txt"), []byte(fmt.Sprintf("state=%s err=%v", state, err)), 0o600)
	// The same exit status as `cfgms-steward launcher-guard`.
	return GuardExitStatus(err)
}

// realGuardPaths are the launcher paths of a real-mechanism test root; the
// launcher's file names are those of the OS (testLauncherFile,
// testLauncherName).
func realGuardPaths(root string) Paths {
	return Paths{Root: root, LauncherPath: filepath.Join(root, "bin", testLauncherFile), LauncherName: testLauncherName}
}

// installTestGuard copies this test binary to
// <root>/versions/test/<testStewardFile> under a fresh real-mechanism root,
// writes its guard-mode and makes the launcher directories (trustDirs) and
// the guard executable with every directory from versions/ down to it
// (trustGuardExe) pass the trust check Spawn makes on every OS
// (checkGuardRegistrationTrusted). On Windows a fresh directory under the
// real-mechanism root does not pass by inheritance: what the test creates is
// owned by the test account (on a CI runner the runner account, not
// Administrators), so trustGuardExe sets the owner and DACL of versions\test
// and of the executable explicitly.
func installTestGuard(t *testing.T, mode string) (root, exe string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root = realMechanismRoot(t)
	// #nosec G302 -- launcher roots are traversable, as in production.
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	exe = filepath.Join(root, "versions", "test", testStewardFile)
	writeFile(t, exe, readFile(t, self))
	writeFile(t, filepath.Join(filepath.Dir(exe), "guard-mode"), []byte(mode))
	trustDirs(t, guardPaths(root))
	trustGuardExe(t, root, exe)
	// Cleanups run last-registered first: this one runs after every unit
	// cleanup the test registers later (the files stay) and before the
	// root's removal, registered earlier.
	// On Windows, where only annotations can be read, each file's tail is
	// also annotated.
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(guardFilesReport(root, exe, 0))
			ciAnnotate(t, guardFilesReport(root, exe, guardFilesAnnotateLimit))
		}
	})
	return root, exe
}

// guardFilesAnnotateLimit bounds each file in the annotated guard files
// report, so that the whole fits one CI annotation.
const guardFilesAnnotateLimit = 1000

// guardFilesReport collects what the test guard program and the change left
// under root: runs.txt, guard.log and exit.txt next to exe, and the pending,
// commit and result markers. A limit above zero keeps only the last limit
// bytes of each file.
func guardFilesReport(root, exe string, limit int) string {
	var b strings.Builder
	p := realGuardPaths(root)
	for _, path := range []string{
		filepath.Join(filepath.Dir(exe), "runs.txt"), filepath.Join(filepath.Dir(exe), "guard.log"),
		filepath.Join(filepath.Dir(exe), "exit.txt"), p.PendingPath(), p.CommitPath(), p.ResultPath(),
	} {
		data, err := os.ReadFile(path) // #nosec G304 -- test temp path
		if err != nil {
			fmt.Fprintf(&b, "--- %s: %v\n", path, err)
			continue
		}
		if limit > 0 && len(data) > limit {
			data = data[len(data)-limit:]
		}
		fmt.Fprintf(&b, "--- %s ---\n%s\n", path, data)
	}
	return b.String()
}

// placePendingChange leaves a change under root as a re-spawned guard finds
// it: the new launcher at the fixed path, the old one as previous and
// pending.json with RestartedAt set, so a guard waits for the commit marker
// without restarting a service.
func placePendingChange(t *testing.T, root string) (p Paths, newBytes []byte, placed time.Time) {
	t.Helper()
	p = realGuardPaths(root)
	newBytes, oldBytes := []byte("new launcher"), []byte("old launcher")
	writeFile(t, p.LauncherPath, newBytes)
	writeFile(t, p.PreviousPath(), oldBytes)
	trustDirs(t, p)
	placed = time.Now().Add(-time.Minute)
	if err := WritePending(p, Pending{Version: "1.1.0", SHA256: sha256Hex(newBytes), PreviousSHA256: sha256Hex(oldBytes),
		PlacedAt: placed, RestartedAt: placed.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	return p, newBytes, placed
}

// placeCommittedChange is placePendingChange after the new launcher
// committed: a guard finishes it at once, without a restart.
func placeCommittedChange(t *testing.T, root string) Paths {
	t.Helper()
	p, newBytes, placed := placePendingChange(t, root)
	if err := WriteCommit(p, Commit{SHA256: sha256Hex(newBytes), CommittedAt: placed.Add(2 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	return p
}

// guardRuns returns the lines the test guard program recorded next to exe.
func guardRuns(exe string) []string {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "runs.txt")) // #nosec G304 -- test temp path
	if err != nil || len(data) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func fileGone(path string) bool {
	_, err := os.Lstat(path)
	return os.IsNotExist(err)
}
