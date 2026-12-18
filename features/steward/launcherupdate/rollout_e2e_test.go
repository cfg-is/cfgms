// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// The end-to-end launcher rollout flow of the TestRealSystemdE2E_* (Linux),
// TestRealLaunchdE2E_* (macOS) and TestRealWindowsE2E_* (Windows) tests. A
// real launcher runs from its fixed path under a throwaway service of the real
// OS service manager (the installed launcher, rolloutBaseline: one built from
// cmd/cfgms-steward-launcher stamped 1.0.0, or, in the FromFloorLauncher
// variants, the floor release's launcher, which predates the launcher
// rollout), defined like the production steward service, and supervises a
// steward stand-in (testdata/standin) that reports to a test controller over
// HTTPS. The real Place replaces the launcher and starts the guard through the
// real spawner and registration of the OS; the guard is a copy of this test
// binary running the real Guard against the throwaway service (guardModeE2E).
// Only the service manager part differs per OS: rolloutService and
// e2eServiceController are implemented in rollout_e2e_linux_test.go
// (systemd), rollout_e2e_darwin_test.go (launchd) and
// rollout_e2e_windows_test.go (the Service Control Manager).

package launcherupdate

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/testutil"
)

const (
	// rolloutCommitTimeout is the e2e guard's CommitTimeout: the restart plus
	// the launcher's 1 s startup window, with room for a slow CI runner.
	rolloutCommitTimeout = 40 * time.Second
	// rolloutStartupWindow is the --startup-window of the service's launcher.
	rolloutStartupWindow = "1s"
	// rolloutPoll is how often the flow polls the service manager.
	rolloutPoll = 250 * time.Millisecond
)

// rolloutSeq makes the throwaway service names unique within a test binary.
var rolloutSeq atomic.Int64

// rolloutService is the per-OS part of the flow: a throwaway service of the
// real service manager, and the guard's real registration.
type rolloutService interface {
	// name is the systemd unit or launchd label the e2e guard restarts.
	name() string
	// start defines the service running argv, kept alive like the production
	// steward service, and starts it. t.Cleanup stops and removes it.
	start(t *testing.T, argv []string)
	// mainPID is the service's main process ID, or 0 while none runs.
	mainPID(t *testing.T) int
	// requireExecutes fails unless process pid executes the launcher whose
	// SHA-256 is want, the bytes now at fixedPath, which have been there
	// since notBefore.
	requireExecutes(t *testing.T, pid int, fixedPath, want string, notBefore time.Time)
	// guardSpawner is the production guard spawner for the launcher root and
	// the guard executable guardExe; t.Cleanup stops the guard and removes
	// its registration.
	guardSpawner(t *testing.T, root, guardExe string) GuardSpawner
	// requireGuardEnded waits until the guard of guardExe ended the change
	// in state want and its OS registration is gone.
	requireGuardEnded(t *testing.T, guardExe string, want State)
}

// standinReport is one report of the steward stand-in (testdata/standin) as
// the test controller received it.
type standinReport struct {
	PID             int       `json:"pid"`
	PPID            int       `json:"ppid"`
	LauncherVersion string    `json:"launcher_version"`
	At              time.Time `json:"-"`
}

// testController records the stand-in's reports. It serves HTTPS with a
// certificate generated for this test; the stand-in trusts only its CA.
type testController struct {
	url   string
	caPEM []byte
	mu    sync.Mutex
	got   []standinReport
}

func startTestController(t *testing.T) *testController {
	t.Helper()
	certDir := filepath.Join(t.TempDir(), "certs")
	_, cleanup := testutil.SetupTestCertsWithConfig(t, &testutil.CertConfig{
		CertDir: certDir, ServerName: "cfgms-controller", ClientName: "cfgms-steward", ValidityPeriod: time.Hour,
	})
	t.Cleanup(cleanup)
	cert, err := tls.LoadX509KeyPair(filepath.Join(certDir, "server.crt"), filepath.Join(certDir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	c := &testController{caPEM: readFile(t, filepath.Join(certDir, "ca.crt"))}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(c.handle))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c.url = srv.URL + "/report"
	return c
}

func (c *testController) handle(w http.ResponseWriter, r *http.Request) {
	var rep standinReport
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&rep); err != nil {
		http.Error(w, "bad report", http.StatusBadRequest)
		return
	}
	rep.At = time.Now()
	c.mu.Lock()
	c.got = append(c.got, rep)
	c.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// reports returns the reports received after since.
func (c *testController) reports(since time.Time) []standinReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []standinReport
	for _, r := range c.got {
		if r.At.After(since) {
			out = append(out, r)
		}
	}
	return out
}

// summary counts the reports by launcher version and parent PID.
func (c *testController) summary() string {
	counts := map[string]int{}
	for _, r := range c.reports(time.Time{}) {
		counts[fmt.Sprintf("launcher=%s ppid=%d", r.LauncherVersion, r.PPID)]++
	}
	return fmt.Sprint(counts)
}

// rolloutPrograms are the programs of the rollout tests: the stand-in, the
// launcher stamped 1.1.0, and fakeproc as a launcher that cannot start.
// newRolloutFixture builds them in parallel, once per test binary.
var rolloutPrograms = []binarySpec{
	{name: "standin", pkg: "./testdata/standin"},
	{name: "launcher-1.1.0", pkg: launcherPkg, stampVersion: "1.1.0"},
	{name: "fakeproc", pkg: "./testdata/fakeproc"},
}

// rolloutBaseline is the launcher a steward was installed with: the program
// the service runs before the rollout, and the launcher version it puts in
// its steward's environment (version.EnvLauncherVersion), which the steward
// passes to Place as RunningVersion.
type rolloutBaseline struct {
	launcher string
	version  string
}

// currentBaseline is the launcher built from this source, stamped 1.0.0.
func currentBaseline(t *testing.T) rolloutBaseline {
	t.Helper()
	return rolloutBaseline{launcher: buildBinary(t, "launcher-1.0.0", launcherPkg, "1.0.0"), version: "v1.0.0"}
}

// floorBaseline is the floor release's launcher (floorLauncher). It predates
// version.EnvLauncherVersion, so its steward reports no launcher version and
// passes Place an empty RunningVersion.
func floorBaseline(t *testing.T) rolloutBaseline {
	t.Helper()
	return rolloutBaseline{launcher: floorLauncher(t), version: ""}
}

// rolloutFixture is a launcher root installed like a steward with the old
// launcher: the stand-in as steward version v1, the baseline launcher at the
// fixed path and the e2e guard program under versions/test/.
type rolloutFixture struct {
	svc      rolloutService
	p        Paths
	guardExe string
	ctrl     *testController
	base     rolloutBaseline
	oldBytes []byte
	// newLauncher (1.1.0) and brokenLauncher (fakeproc) are the built
	// candidates a test rolls out.
	newLauncher, brokenLauncher string
	// reported is set once the diagnostics of a failed test were printed.
	reported bool
}

func newRolloutFixture(t *testing.T, svc rolloutService, base rolloutBaseline) *rolloutFixture {
	t.Helper()
	bins := buildBinaries(t, rolloutPrograms...)
	root, guardExe := installTestGuard(t, guardModeE2E)
	writeFile(t, filepath.Join(filepath.Dir(guardExe), "service"), []byte(svc.name()))
	f := &rolloutFixture{svc: svc, p: realGuardPaths(root), guardExe: guardExe, ctrl: startTestController(t),
		base: base, newLauncher: bins[1], brokenLauncher: bins[2]}
	stewardDir := filepath.Join(root, "versions", "v1")
	writeFile(t, filepath.Join(stewardDir, testStewardFile), readFile(t, bins[0]))
	writeFile(t, filepath.Join(stewardDir, "controller-url"), []byte(f.ctrl.url))
	writeFile(t, filepath.Join(stewardDir, "controller-ca.pem"), f.ctrl.caPEM)
	if err := os.WriteFile(filepath.Join(root, "state.json"), []byte(`{"current":"v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.oldBytes = readFile(t, base.launcher)
	writeFile(t, f.p.LauncherPath, f.oldBytes)
	trustDirs(t, f.p)
	return f
}

// startOldLauncher starts the service and waits until the stand-in under the
// old launcher reaches the controller; it returns that report.
func (f *rolloutFixture) startOldLauncher(t *testing.T) standinReport {
	t.Helper()
	since := time.Now()
	f.svc.start(t, []string{f.p.LauncherPath, "run",
		"--root", f.p.Root,
		"--startup-window", rolloutStartupWindow,
		"--cert-store-dir", filepath.Join(f.p.Root, "certs")})
	f.reportOnFailure(t)
	r := f.awaitReport(t, f.base.version, time.Time{})
	f.svc.requireExecutes(t, r.PPID, f.p.LauncherPath, sha256Hex(f.oldBytes), since)
	return r
}

// place rolls launcher out as version 1.1.0 through the real Place and the
// real guard spawner, and returns its SHA-256. RunningVersion is what the
// steward under the old launcher passes: the launcher version in its
// environment, as old reported it.
func (f *rolloutFixture) place(t *testing.T, launcher string, old standinReport) string {
	t.Helper()
	sum, err := FileSHA256(launcher)
	if err != nil {
		f.fatalf(t, "hash %s: %v", launcher, err)
	}
	spawner := f.svc.guardSpawner(t, f.p.Root, f.guardExe)
	// Before the spawner's cleanup removes the guard's registration.
	f.reportOnFailure(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	req := PlaceRequest{Version: "1.1.0", SHA256: sum, SourcePath: launcher, RunningVersion: old.LauncherVersion, StewardExe: f.guardExe}
	if err := Place(ctx, f.p, req, spawner, time.Now); err != nil {
		f.fatalf(t, "Place: %v", err)
	}
	return sum
}

// awaitEnd waits until the guard recorded how the change ended and removed
// its registration, then checks the change ended in want with nothing left
// pending, and returns the result.
func (f *rolloutFixture) awaitEnd(t *testing.T, want State, limit time.Duration) *Result {
	t.Helper()
	f.waitFor(t, limit, "the guard to record how the launcher change ended", func() bool {
		r, err := ReadResult(f.p)
		return err == nil && r != nil
	})
	f.svc.requireGuardEnded(t, f.guardExe, want)
	requireNoPending(t, f.p)
	return requireResult(t, f.p, want, "1.1.0")
}

// awaitReport waits until the controller received, after since, a report
// carrying launcherVersion from a stand-in whose parent is the service's main
// process, and returns it.
func (f *rolloutFixture) awaitReport(t *testing.T, launcherVersion string, since time.Time) standinReport {
	t.Helper()
	var got standinReport
	f.waitFor(t, time.Minute, fmt.Sprintf("a report with launcher version %s from a child of the service's main process", launcherVersion), func() bool {
		pid := f.svc.mainPID(t)
		for _, r := range f.ctrl.reports(since) {
			if pid != 0 && r.PPID == pid && r.LauncherVersion == launcherVersion {
				got = r
				return true
			}
		}
		return false
	})
	return got
}

// waitFor polls cond every rolloutPoll until it holds or limit passes.
func (f *rolloutFixture) waitFor(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			f.fatalf(t, "timed out after %s waiting for %s", limit, what)
		}
		time.Sleep(rolloutPoll)
	}
}

// requireFixedPath fails unless the fixed path holds want byte for byte.
func (f *rolloutFixture) requireFixedPath(t *testing.T, want []byte, what string) {
	t.Helper()
	if !bytes.Equal(readFile(t, f.p.LauncherPath), want) {
		f.fatalf(t, "the fixed path %s does not hold %s byte for byte", f.p.LauncherPath, what)
	}
}

// reportOnFailure registers a cleanup that prints the diagnostics (also as a
// CI annotation) when the test failed. Cleanups run last-registered first, so
// the one registered last reports while everything registered before it (the
// service, the guard registration) still exists; the others then do nothing.
func (f *rolloutFixture) reportOnFailure(t *testing.T) {
	t.Cleanup(func() {
		if !t.Failed() || f.reported {
			return
		}
		f.reported = true
		diag := f.diagnostics(t)
		ciAnnotate(t, diag)
		t.Log(diag)
	})
}

// fatalf fails the test with the message, which it also prints as a CI
// annotation where the job log is not readable (Windows).
func (f *rolloutFixture) fatalf(t *testing.T, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	ciAnnotate(t, msg)
	t.Fatal(msg)
}

// diagnostics is what only the rollout flow knows for a failure message:
// the service's main PID and the reports the controller received, and, from
// a service that keeps one (rolloutServiceLog, Windows), the service manager's
// view. The guard's files and markers (installTestGuard) and the Linux and
// macOS service managers' view of the guard and the service (their cleanups)
// are logged by the helpers that own them. Each part keeps its last diagLimit
// bytes.
func (f *rolloutFixture) diagnostics(t *testing.T) string {
	out := fmt.Sprintf("--- service %s: main PID %d; controller reports ---\n%s\n",
		f.svc.name(), f.svc.mainPID(t), f.ctrl.summary())
	if l, ok := f.svc.(rolloutServiceLog); ok {
		out += fmt.Sprintf("--- service %s ---\n%s\n", f.svc.name(), diagTail([]byte(l.log(t))))
	}
	return out
}

// rolloutServiceLog is a rolloutService that reports the service manager's
// view of the service and the guard for a failure message; the Windows one
// does, because there only annotations can be read.
type rolloutServiceLog interface {
	log(t *testing.T) string
}

// diagLimit bounds each part of the diagnostics, so that the whole fits one
// CI annotation.
const diagLimit = 3000

// diagTail returns the last diagLimit bytes of data.
func diagTail(data []byte) string {
	if len(data) > diagLimit {
		data = data[len(data)-diagLimit:]
	}
	return string(data)
}

// runRolloutCommits is criterion 3: on a steward installed with an older
// launcher (base), a rollout of a newer launcher replaces the bytes at the
// fixed path, the guard commits, and the service then runs the new launcher,
// under which the steward reaches the controller and reports the new
// launcher version.
func runRolloutCommits(t *testing.T, svc rolloutService, base rolloutBaseline) {
	f := newRolloutFixture(t, svc, base)
	old := f.startOldLauncher(t)
	placed := time.Now()
	newSHA := f.place(t, f.newLauncher, old)

	result := f.awaitEnd(t, StateCommitted, rolloutCommitTimeout+time.Minute)
	f.requireFixedPath(t, readFile(t, f.newLauncher), "the new launcher")
	c, err := ReadCommit(f.p)
	if err != nil || c == nil || c.SHA256 != newSHA || c.Version != "v1.1.0" {
		f.fatalf(t, "commit marker = %+v, %v; want the new launcher's hash %s and version v1.1.0", c, err, newSHA)
	}
	rep := f.awaitReport(t, "v1.1.0", result.At)
	if rep.PPID == old.PPID {
		f.fatalf(t, "the service's main process is still PID %d, the old launcher's", old.PPID)
	}
	f.svc.requireExecutes(t, rep.PPID, f.p.LauncherPath, newSHA, placed)
}

// runRolloutRollsBack is criterion 4: a rollout whose new launcher cannot
// start (fakeproc exits 1 when run with arguments) ends with the previous
// launcher (base) back at the fixed path byte for byte, the service running
// it, and the steward under it reaching the controller again, reporting the
// previous launcher's version.
func runRolloutRollsBack(t *testing.T, svc rolloutService, base rolloutBaseline) {
	f := newRolloutFixture(t, svc, base)
	old := f.startOldLauncher(t)
	f.place(t, f.brokenLauncher, old)

	result := f.awaitEnd(t, StateRolledBack, rolloutCommitTimeout+time.Minute)
	if !strings.Contains(result.Reason, "no commit marker") {
		f.fatalf(t, "rollback reason = %q", result.Reason)
	}
	f.requireFixedPath(t, f.oldBytes, "the previous launcher")
	rep := f.awaitReport(t, f.base.version, result.At)
	if rep.PPID == old.PPID {
		f.fatalf(t, "the service's main process is still PID %d from before the rollout", old.PPID)
	}
	// The guard put the previous launcher back before it recorded the result
	// and restarted the service.
	f.svc.requireExecutes(t, rep.PPID, f.p.LauncherPath, sha256Hex(f.oldBytes), result.At)
}
