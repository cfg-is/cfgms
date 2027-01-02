// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// The TestRealLaunchd* tests register, run and remove the real guard
// LaunchDaemon (guardLaunchdLabel from guardPlistPath). They are named so that
// a privileged CI step selects them with -run '^TestRealLaunchd'. The guard
// program is this test binary (realguard_posix_test.go).

const guardTarget = "system/" + guardLaunchdLabel

// requireRealLaunchd skips unless the test runs as root, and refuses to run on
// a host where the guard is already registered or loaded.
func requireRealLaunchd(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		skipRealMechanism(t, "real launchd test: bootstrapping a system LaunchDaemon requires root; run with sudo on macOS")
	}
	// A job the previous test booted out may still be unloading.
	deadline := time.Now().Add(leftoverJobWait)
	for !fileGone(guardPlistPath) || guardJobPrintCode() != detachedjob.LaunchctlNotFound {
		if time.Now().After(deadline) {
			if !fileGone(guardPlistPath) {
				t.Fatalf("%s already exists on this host; the test does not replace it", guardPlistPath)
			}
			t.Fatalf("%s is already loaded on this host (launchctl print exit %d after %s)", guardTarget, guardJobPrintCode(), leftoverJobWait)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// realMechanismReport is launchd's view of the job label for a failure
// message: `launchctl print system/<label>`.
func realMechanismReport(label string) string {
	out, err := detachedjob.RunLaunchctl(context.Background(), "print", "system/"+label)
	return fmt.Sprintf("launchctl print system/%s (%v):\n%s", label, err, out)
}

// leftoverJobWait is how long requireRealLaunchd waits for a guard job that
// is still unloading before it refuses to run.
const leftoverJobWait = 10 * time.Second

// waitLaunchdJobGone waits until launchd no longer has target loaded
// (`launchctl print` exits 113). Every real-launchd cleanup ends with it, so
// the next test does not meet a job that is still unloading.
func waitLaunchdJobGone(t *testing.T, target string) {
	t.Helper()
	waitUntil(t, 30*time.Second, target+" to be unloaded", func() bool {
		_, err := detachedjob.RunLaunchctl(context.Background(), "print", target)
		return detachedjob.LaunchctlExitCode(err) == detachedjob.LaunchctlNotFound
	})
}

// cleanRealLaunchdGuard returns the production guard spawner for root and
// registers cleanup that releases a holding test guard, removes the
// registration and waits until the job is unloaded.
func cleanRealLaunchdGuard(t *testing.T, root, exe string) launchdGuard {
	t.Helper()
	g := launchdGuard{root: root, label: guardLaunchdLabel, plistPath: guardPlistPath}
	t.Cleanup(func() {
		logMechanismOnFailure(t, guardLaunchdLabel)
		writeFile(t, filepath.Join(filepath.Dir(exe), "release"), nil)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := g.stop(ctx); err != nil {
			t.Errorf("cleanup: remove the guard registration: %v", err)
		}
		waitLaunchdJobGone(t, guardTarget)
	})
	return g
}

// guardJobPrintCode is the exit status of `launchctl print system/<guard
// label>`: 0 while the job is loaded, 113 when it is not.
func guardJobPrintCode() int {
	_, err := detachedjob.RunLaunchctl(context.Background(), "print", guardTarget)
	if err == nil {
		return 0
	}
	return detachedjob.LaunchctlExitCode(err)
}

// TestNewServiceController_KickstartsStewardLabel: the production controller
// restarts com.cfgms.steward with the fixed argv.
func TestNewServiceController_KickstartsStewardLabel(t *testing.T) {
	s, ok := NewServiceController().(launchdService)
	if !ok || s.label != stewardServiceLabel {
		t.Fatalf("NewServiceController = %#v, want launchdService for %s", NewServiceController(), stewardServiceLabel)
	}
	if got := kickstartArgv(s.label); !reflect.DeepEqual(got, restartServiceArgv()) {
		t.Fatalf("controller argv = %v, want %v", got, restartServiceArgv())
	}
}

// realGuardRegistration is the production registration of the guard job, with
// the legacy plist under the test's launcher root.
func realGuardRegistration(root string) GuardRegistration {
	return launchdGuard{root: root, label: guardLaunchdLabel, plistPath: guardPlistPath}.registration()
}

// spawnRealLaunchdGuard installs the test guard program in mode, registers
// cleanup that ends the guard and removes its registration, and spawns it
// through the production spawner code (only the launcher root differs).
func spawnRealLaunchdGuard(t *testing.T, mode string) (launchdGuard, string) {
	t.Helper()
	root, exe := installTestGuard(t, mode)
	return spawnLaunchdGuardAt(t, root, exe), exe
}

func spawnLaunchdGuardAt(t *testing.T, root, exe string) launchdGuard {
	t.Helper()
	g := cleanRealLaunchdGuard(t, root, exe)
	if err := g.Spawn(context.Background(), exe); err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	return g
}

// requireLaunchdRegistrationGone waits until the plist is gone and launchd no
// longer has the job loaded.
func requireLaunchdRegistrationGone(t *testing.T) {
	t.Helper()
	waitUntil(t, 30*time.Second, "the guard plist and job to be removed", func() bool {
		return fileGone(guardPlistPath) && guardJobPrintCode() == detachedjob.LaunchctlNotFound
	})
}

// TestRealLaunchdSpawn_RegistersAtFixedPathAndRunsAsRoot: Spawn leaves the
// plist at its fixed path in /Library/LaunchDaemons (root:wheel 0644, the
// fixed content) and the job loaded, and the guard runs as root under launchd
// (parent PID 1). A second Spawn while it runs is ErrGuardRunning.
func TestRealLaunchdSpawn_RegistersAtFixedPathAndRunsAsRoot(t *testing.T) {
	requireRealLaunchd(t)
	g, exe := spawnRealLaunchdGuard(t, guardModeHold)
	waitUntil(t, 20*time.Second, "the guard to run", func() bool { return len(guardRuns(exe)) > 0 })
	if run := guardRuns(exe)[0]; !strings.HasPrefix(run, "uid=0 ppid=1 ") {
		t.Errorf("guard is not root under launchd (PID 1): %s", run)
	}
	want, err := g.job(exe).Plist()
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, guardPlistPath); string(got) != string(want) {
		t.Fatalf("plist:\n%s\nwant:\n%s", got, want)
	}
	fi, err := os.Lstat(guardPlistPath)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || fi.Mode().Perm() != 0o644 || st.Uid != 0 || st.Gid != 0 {
		t.Fatalf("plist mode %s owner %v; want root:wheel 0644", fi.Mode(), fi.Sys())
	}
	if code := guardJobPrintCode(); code != 0 {
		t.Fatalf("guard job not loaded (launchctl print exit %d)", code)
	}
	if err := g.Spawn(context.Background(), exe); !errors.Is(err, ErrGuardRunning) {
		t.Fatalf("second spawn while running = %v, want ErrGuardRunning", err)
	}
}

// TestRealLaunchdFinishedGuardIsReplaced: a guard job that ran and exited
// without removing its registration is booted out and loaded again.
func TestRealLaunchdFinishedGuardIsReplaced(t *testing.T) {
	requireRealLaunchd(t)
	g, exe := spawnRealLaunchdGuard(t, guardModeExit)
	waitUntil(t, 20*time.Second, "the guard to run", func() bool { return len(guardRuns(exe)) > 0 })
	waitUntil(t, 20*time.Second, "the guard job to finish", func() bool {
		out, err := detachedjob.RunLaunchctl(context.Background(), "print", guardTarget)
		return err == nil && detachedjob.LaunchdJobState(string(out)) == "not running"
	})
	if err := g.Spawn(context.Background(), exe); err != nil {
		t.Fatalf("spawn after a finished guard: %v", err)
	}
	waitUntil(t, 20*time.Second, "the second guard to run", func() bool { return len(guardRuns(exe)) > 1 })
}

// TestRealLaunchdGuard_NoPendingRemovesRegistration: a guard that starts (as
// at boot) with no pending.json removes its plist, the legacy plist, and boots
// its own job out.
func TestRealLaunchdGuard_NoPendingRemovesRegistration(t *testing.T) {
	requireRealLaunchd(t)
	root, exe := installTestGuard(t, guardModeGuard)
	legacy := legacyGuardPlistPath(root)
	writeFile(t, legacy, []byte("legacy"))
	spawnLaunchdGuardAt(t, root, exe)
	requireLaunchdRegistrationGone(t)
	if !fileGone(legacy) {
		t.Fatalf("legacy plist %s still exists", legacy)
	}
}

// TestRealLaunchdGuard_FinishedChangeRemovesRegistration: a guard that commits
// the change removes its registration as its last step.
func TestRealLaunchdGuard_FinishedChangeRemovesRegistration(t *testing.T) {
	requireRealLaunchd(t)
	root, exe := installTestGuard(t, guardModeGuard)
	p := placeCommittedChange(t, root)
	spawnLaunchdGuardAt(t, root, exe)
	requireLaunchdRegistrationGone(t)
	requireNoPending(t, p)
	requireResult(t, p, StateCommitted, "1.1.0")
}

// TestRealLaunchdSpawn_WaitsForGuardToTakeLock: with a change pending whose
// RestartedAt was set before the spawn, Spawn returns only once the guard
// launchd started holds guard.lock.
func TestRealLaunchdSpawn_WaitsForGuardToTakeLock(t *testing.T) {
	requireRealLaunchd(t)
	root, exe := installTestGuard(t, guardModeGuard)
	p, _, _ := placePendingChange(t, root)
	spawnLaunchdGuardAt(t, root, exe)
	requireGuardHoldsLock(t, p)
	requirePending(t, p)
}

// TestRealLaunchdStopGuard_StopsAndRemovesRegistration: the install and
// uninstall cancel path ends a running guard and removes its registration.
func TestRealLaunchdStopGuard_StopsAndRemovesRegistration(t *testing.T) {
	requireRealLaunchd(t)
	g, exe := spawnRealLaunchdGuard(t, guardModeHold)
	waitUntil(t, 20*time.Second, "the guard to run", func() bool { return len(guardRuns(exe)) > 0 })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := g.stop(ctx); err != nil {
		t.Fatalf("stop: %v", err)
	}
	requireLaunchdRegistrationGone(t)
	if err := g.stop(ctx); err != nil {
		t.Fatalf("second stop: %v", err)
	}
}

// TestLaunchdGuard_IsWithdrawer: Place can withdraw the macOS guard's
// registration after a failed Spawn.
func TestLaunchdGuard_IsWithdrawer(t *testing.T) {
	var sp GuardSpawner = productionLaunchdGuard()
	if _, ok := sp.(GuardWithdrawer); !ok {
		t.Fatal("the macOS spawner does not withdraw its registration")
	}
}

// TestLaunchdSpawn_UntrustedGuardExe_WritesNothing: a guard executable
// another account could replace (here group-writable) is refused with
// ErrUntrustedDir before the plist is written or launchctl runs.
func TestLaunchdSpawn_UntrustedGuardExe_WritesNothing(t *testing.T) {
	root := t.TempDir()
	trustDirs(t, guardPaths(root))
	exe := trustedGuardExe(t, root, filepath.Join("v2", "cfgms-steward"))
	if err := os.Chmod(exe, 0o775); err != nil { //nolint:gosec // test: a group-writable guard executable
		t.Fatal(err)
	}
	plist := filepath.Join(t.TempDir(), guardLaunchdLabel+".plist")
	g := launchdGuard{root: root, label: "com.cfgms.test-untrusted-" + strconv.Itoa(os.Getpid()), plistPath: plist}
	if err := g.Spawn(context.Background(), exe); !errors.Is(err, ErrUntrustedDir) {
		t.Fatalf("Spawn = %v, want ErrUntrustedDir", err)
	}
	if _, err := os.Lstat(plist); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plist written for an untrusted guard executable (stat: %v)", err)
	}
}

// TestLaunchdSpawn_UntrustedPreviousDir_WritesNothing: Spawn checks
// launchers/previous/ itself, not only launchers/: a group-writable
// launchers/previous/ is refused with ErrUntrustedDir before the plist is
// written or launchctl runs.
func TestLaunchdSpawn_UntrustedPreviousDir_WritesNothing(t *testing.T) {
	root := t.TempDir()
	trustDirs(t, guardPaths(root))
	exe := trustedGuardExe(t, root, filepath.Join("v2", "cfgms-steward"))
	previous := filepath.Join(root, "launchers", "previous")
	if err := os.Chmod(previous, 0o775); err != nil { //nolint:gosec // test: a group-writable previous directory
		t.Fatal(err)
	}
	plist := filepath.Join(t.TempDir(), guardLaunchdLabel+".plist")
	g := launchdGuard{root: root, label: "com.cfgms.test-untrusted-" + strconv.Itoa(os.Getpid()), plistPath: plist}
	if err := g.Spawn(context.Background(), exe); !errors.Is(err, ErrUntrustedDir) {
		t.Fatalf("Spawn = %v, want ErrUntrustedDir", err)
	}
	if _, err := os.Lstat(plist); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plist written for an untrusted launchers/previous (stat: %v)", err)
	}
}

// TestPlace_UntrustedGuardExe_RefusedBeforeAnythingIsWritten: the launchd
// Preflight refuses a guard executable another account could replace, so
// Place writes no pending.json, leaves the running launcher at the fixed path
// and writes no plist.
func TestPlace_UntrustedGuardExe_RefusedBeforeAnythingIsWritten(t *testing.T) {
	f := newPlaceFixture(t)
	exe := trustedGuardExe(t, f.p.Root, filepath.Join("v1.5.0", "cfgms-steward"))
	if err := os.Chmod(exe, 0o775); err != nil { //nolint:gosec // test: a group-writable guard executable
		t.Fatal(err)
	}
	plist := filepath.Join(t.TempDir(), guardLaunchdLabel+".plist")
	g := launchdGuard{root: f.p.Root, label: "com.cfgms.test-untrusted-" + strconv.Itoa(os.Getpid()), plistPath: plist}
	if err := g.Preflight(exe); !errors.Is(err, ErrUntrustedDir) {
		t.Fatalf("Preflight = %v, want ErrUntrustedDir", err)
	}
	req := f.request("v1.1.0", "v1.0.0")
	req.StewardExe = exe
	if err := Place(context.Background(), f.p, req, g, fixedNow); !errors.Is(err, ErrUntrustedDir) {
		t.Fatalf("Place = %v, want ErrUntrustedDir", err)
	}
	if got := readFile(t, f.p.LauncherPath); string(got) != string(f.oldBytes) {
		t.Fatal("the fixed path changed although the guard executable is untrusted")
	}
	if _, err := os.Stat(f.p.Dir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("launchers/ was written (stat: %v)", err)
	}
	if _, err := os.Lstat(plist); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plist written for an untrusted guard executable (stat: %v)", err)
	}
}
