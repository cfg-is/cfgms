// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api_test

// TestLiveStewardLauncherRollout runs the launcher rollout (ADR-013 Amendment 1) with
// the real steward installed as the production service. The steward binary
// (cmd/steward, with the test publisher key baked in at build time the way a release
// build bakes the CFGMS key) installs itself with its own `install` command at the
// production paths, under the production OS service (systemd cfgms-steward.service,
// launchd com.cfgms.steward, SCM CFGMSSteward), supervised by a launcher built from
// cmd/cfgms-steward-launcher stamped v1.0.0. It registers with a registration token
// at a real controller running in this process and connects over gRPC-over-QUIC with
// mTLS. Through the controller's real launcher routes (the driver in export_test.go)
// the test then:
//
//  1. installed: sees the steward report launcher v1.0.0 to the controller;
//  2. rollout: publishes, approves and declares launcher v1.5.0; the steward downloads
//     it over mTLS, verifies the publisher signature with its baked key and places
//     it; its guard restarts the service. The fixed path holds the v1.5.0 bytes, the
//     guard commits, and the controller receives a report made after the placement
//     with launcher v1.5.0 and change state committed for v1.5.0;
//  3. fallback: publishes, approves and declares v1.6.0, a program that exits 1 at
//     once at the launcher's argv (features/steward/launcherupdate/testdata/fakeproc).
//     The guard finds no commit within its commit timeout and puts v1.5.0 back; the
//     controller receives a report dated after the restore with launcher v1.5.0 and
//     change state rolled_back for v1.6.0;
//  4. rollback: publishes and approves the installed launcher's own bytes (v1.0.0) and
//     calls the launcher rollback route (POST /api/v1/launcher-rollout/rollback) for
//     the steward. The declared v1.6.0 is newer, so v1.0.0 is admitted and carries the
//     downgrade authorization; the steward, which runs v1.5.0, places the older
//     launcher, the guard commits it and the controller receives a report made after
//     the placement with launcher v1.0.0 and change state committed for v1.0.0;
//  5. full removal: runs `cfgms-steward uninstall --purge --all` twice from the install
//     bundle. The first run leaves no service, no guard, no service account and no
//     CFGMS-named path that was not there before the install (liveNamedPaths); the
//     second finds nothing to do and succeeds (launcher_rollout_live_removal_test.go).
//
// Gate: it installs the production service and writes production paths, so it runs
// only with CFGMS_LIVE_STEWARD_INSTALL=1, on a disposable CI runner (jobs
// linux-launcher-guard-live, macos-launcher-guard-live and
// windows-launcher-guard-live). With the variable it fails unless it runs as root
// (elevated Administrator on Windows) and when a steward install already exists. Its
// cleanup uninstalls with --purge, stops the guard and removes what the install left
// at the production paths. The per-OS parts are in launcher_rollout_live_linux_test.go,
// _darwin_test.go, _windows_test.go and _posix_test.go.

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	stewardservice "github.com/cfgis/cfgms/cmd/steward/service"
	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/testutil/buildinputs"
	"github.com/cfgis/cfgms/pkg/version"
)

const (
	// liveInstallEnv enables the test; see the gate above.
	liveInstallEnv = "CFGMS_LIVE_STEWARD_INSTALL"

	// liveStewardVersion is stamped into the steward; install stages it as
	// <root>/versions/v1.2.3.
	liveStewardVersion = "1.2.3"
	// The installed launcher, the one rolled out and the one that cannot start.
	liveInstalledLauncher = "v1.0.0"
	liveRolledOutLauncher = "v1.5.0"
	liveBrokenLauncher    = "v1.6.0"

	// liveLauncherStartupWindow is the launcher's default --startup-window
	// (cmd/cfgms-steward-launcher), which the production service uses: the new
	// launcher writes its commit marker once its steward stayed up this long.
	liveLauncherStartupWindow = 30 * time.Second
	// liveHeartbeatEvery bounds the steward's heartbeat interval (20 s plus up to
	// 10 s jitter); every heartbeat carries the launcher identity and change.
	liveHeartbeatEvery = 30 * time.Second

	// livePoll is how often the waits look at the files and the controller.
	livePoll = 500 * time.Millisecond
	// liveBuildTimeout bounds one go build (a cold build cache on a CI runner).
	liveBuildTimeout = 10 * time.Minute
	// liveCommandTimeout bounds install and uninstall.
	liveCommandTimeout = 3 * time.Minute
	// liveCleanupReserve is kept free before the test binary's deadline, so a
	// wait fails the test (and the cleanup uninstalls) before the binary panics.
	liveCleanupReserve = 3 * time.Minute
	// liveDiagLimit bounds each part of the failure diagnostics (one CI
	// annotation each).
	liveDiagLimit = 6000
)

// Package paths of the programs the test builds, relative to this package.
const (
	liveStewardPkg  = "../../../cmd/steward"
	liveLauncherPkg = "../../../cmd/cfgms-steward-launcher"
	liveBrokenPkg   = "../../steward/launcherupdate/testdata/fakeproc"
)

func TestLiveStewardLauncherRollout(t *testing.T) {
	if os.Getenv(liveInstallEnv) != "1" {
		t.Skip("skipping: installs the production steward service at its production paths; set " + liveInstallEnv + "=1 on a disposable CI runner only")
	}
	r := setupLiveRollout(t, flowAnyHTTPPort, nil)
	r.fail.enter("build")
	r.build(t)
	r.fail.enter("prepare host")
	before := liveNamedPaths(r.h.env)
	livePrepareHost(t, r.h)
	r.reportOnFailure(t)
	r.fail.enter("install")
	r.install(t)

	r.fail.enter("installed")
	r.phaseInstalled(t)
	r.requireIdentityOnDisk(t)
	r.fail.enter("rollout")
	r.phaseRollout(t)
	r.fail.enter("fallback")
	r.phaseFallback(t)
	r.fail.enter("rollback")
	r.phaseRollback(t)
	r.fail.enter("full removal")
	r.phaseFullRemoval(t, before)
}

// setupLiveRollout checks the host (privilege, no existing install, then check
// when it is set), registers the cleanup that removes the install, and starts
// the controller with its HTTPS API on httpAddr, LauncherFlowTenant created and
// the route driver wired. The phases it ran report as "check host" and "setup
// controller".
func setupLiveRollout(t *testing.T, httpAddr string, check func(*liveHost)) *liveRollout {
	t.Helper()
	fail := newLiveFail(t)
	// TestMain moves ProgramData (Windows) for the in-process controllers, while the
	// steward service runs with the machine's: the checks, install and uninstall
	// use that one.
	programData, set := controllerapi.MachineProgramData()
	t.Setenv("ProgramData", programData)
	if !set {
		require.NoError(t, os.Unsetenv("ProgramData"))
	}
	// The launcher under test sets these for its own steward; TestMain's values are for
	// the in-process stewards.
	for _, name := range []string{version.EnvStewardLauncherManaged, version.EnvLauncherVersion} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	h := newLiveHost(os.Environ(), fail)
	fail.enter("check host")
	h.requirePrivileged(t)
	h.requireNoInstall(t)
	if check != nil {
		check(h)
	}
	// The bundle outlives the uninstall cleanup, which runs its steward:
	// registered first, its removal runs last.
	h.makeBundle(t)
	t.Cleanup(func() { h.removeInstall(t) })

	fail.enter("setup controller")
	ctrlLog := &liveControllerLog{Logger: logging.NewNoopLogger()}
	// The controller keeps its tree, and the rest of the test runs, under a
	// ProgramData of its own.
	t.Setenv("ProgramData", t.TempDir())
	ctrl := startFlowControllerLogged(t, ctrlLog, httpAddr)
	ctrl.createTenant(t, controllerapi.LauncherFlowTenant)
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	return &liveRollout{h: h, fail: fail, ctrl: ctrl, ctrlLog: ctrlLog, driver: driver, names: map[string]string{}}
}

// liveMaxAnnotations bounds the error annotations of the test: GitHub Actions
// shows at most 10 error annotations of a step.
const liveMaxAnnotations = 10

// liveFail makes every failure of the test readable from the check run's
// annotations, where the job log is not: fatalf annotates its message with the
// phase the test reached, the diagnostics annotate their parts, and a failure
// that fatalf did not report (a require inside a shared helper) is annotated
// with the phase, before the diagnostics or, without them, at the end.
type liveFail struct {
	t           *testing.T
	mu          sync.Mutex
	phase       string
	annotations int
	reported    bool
}

func newLiveFail(t *testing.T) *liveFail {
	f := &liveFail{t: t, phase: "start"}
	t.Cleanup(f.reportPhase)
	return f
}

// reportPhase annotates the phase of a failure fatalf did not report, once.
func (f *liveFail) reportPhase() {
	f.mu.Lock()
	report := f.t.Failed() && !f.reported
	f.reported = f.reported || report
	f.mu.Unlock()
	if report {
		f.annotate("", "failed in phase "+f.currentPhase()+"; the first error is in the test log")
	}
}

// enter records the phase the test reached.
func (f *liveFail) enter(phase string) {
	f.mu.Lock()
	f.phase = phase
	f.mu.Unlock()
}

func (f *liveFail) currentPhase() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.phase
}

// annotate prints msg (its tail) as an error annotation titled with the test
// name and part, while fewer than liveMaxAnnotations were printed.
func (f *liveFail) annotate(part, msg string) {
	f.mu.Lock()
	ok := f.annotations < liveMaxAnnotations
	if ok {
		f.annotations++
	}
	f.mu.Unlock()
	if ok {
		controllerapi.CIError(strings.TrimSpace(f.t.Name()+" "+part), liveTail(msg))
	}
}

// fatalf fails the test with the message, annotated with the phase.
func (f *liveFail) fatalf(format string, args ...any) {
	f.t.Helper()
	msg := fmt.Sprintf(format, args...)
	f.mu.Lock()
	f.reported = true
	f.mu.Unlock()
	f.annotate("", "phase "+f.currentPhase()+": "+msg)
	f.t.Fatal(msg)
}

// liveControllerLog is the in-process controller's logger: it keeps the last
// liveControllerLogLines Warn and Error lines for the diagnostics and drops the
// rest.
type liveControllerLog struct {
	logging.Logger
	mu    sync.Mutex
	lines []string
}

const liveControllerLogLines = 200

func (l *liveControllerLog) keep(level, msg string, kv []interface{}) {
	line := fmt.Sprintf("%s %s %s %v", time.Now().Format(time.RFC3339Nano), level, msg, kv)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
	if len(l.lines) > liveControllerLogLines {
		l.lines = l.lines[len(l.lines)-liveControllerLogLines:]
	}
}

func (l *liveControllerLog) Warn(msg string, kv ...interface{})  { l.keep("WARN", msg, kv) }
func (l *liveControllerLog) Error(msg string, kv ...interface{}) { l.keep("ERROR", msg, kv) }
func (l *liveControllerLog) WarnCtx(_ context.Context, msg string, kv ...interface{}) {
	l.keep("WARN", msg, kv)
}
func (l *liveControllerLog) ErrorCtx(_ context.Context, msg string, kv ...interface{}) {
	l.keep("ERROR", msg, kv)
}

func (l *liveControllerLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// liveHost is the host the steward is installed on: its environment and the
// production paths the install writes.
type liveHost struct {
	fail *liveFail
	// env is the machine environment install and uninstall run with.
	env []string
	// paths are the production launcher paths (launcherupdate.DefaultPaths).
	paths launcherupdate.Paths
	// bundle is the install bundle directory (makeBundle); stewardExe is its
	// steward binary once built, which uninstall runs.
	bundle     string
	stewardExe string
	// removals are the production paths the cleanup removes, and preexisting
	// those of them that existed before the test (left alone).
	removals    []string
	preexisting map[string]bool
}

func newLiveHost(env []string, fail *liveFail) *liveHost {
	h := &liveHost{fail: fail, env: env, paths: launcherupdate.DefaultPaths(), preexisting: map[string]bool{}}
	h.removals = append(append(liveProductionPaths(env), liveStewardDataDirs(env)...), h.paths.IncomingPath())
	for _, p := range h.removals {
		if _, err := os.Lstat(p); err == nil {
			h.preexisting[p] = true
		}
	}
	return h
}

// requirePrivileged fails the test unless the process may install the service,
// with the steward installer's own check.
func (h *liveHost) requirePrivileged(t *testing.T) {
	t.Helper()
	if !stewardservice.New("").IsElevated() {
		h.fail.fatalf("%s must run as %s: it installs the production steward service", t.Name(), livePrivilege)
	}
}

// requireNoInstall fails the test when a steward install exists on this host,
// so the test never overwrites or removes one.
func (h *liveHost) requireNoInstall(t *testing.T) {
	t.Helper()
	st, err := stewardservice.New("").Status()
	if err != nil {
		h.fail.fatalf("query the steward service: %v", err)
	}
	var found []string
	if st.Installed {
		found = append(found, "service "+st.ServiceName+" is registered")
	}
	for _, p := range append([]string{h.paths.LauncherPath, h.paths.Root}, liveStewardDataDirs(h.env)...) {
		if _, err := os.Lstat(p); err == nil {
			found = append(found, p+" exists")
		}
	}
	if len(found) > 0 {
		h.fail.fatalf("a steward install already exists on this host (%s); refusing to overwrite it", strings.Join(found, "; "))
	}
}

// makeBundle creates the install bundle directory and registers its removal.
// It is not a t.TempDir: those are removed before cleanups registered after
// them run, and the uninstall cleanup runs the bundle's steward.
func (h *liveHost) makeBundle(t *testing.T) {
	t.Helper()
	dir, err := os.MkdirTemp("", "cfgms-live-bundle-")
	if err != nil {
		h.fail.fatalf("create the install bundle directory: %v", err)
	}
	h.bundle = dir
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Logf("cleanup: remove %s: %v", dir, err)
		}
	})
}

// run runs exe with args in the machine environment, bounded, and returns its
// combined output.
func (h *liveHost) run(exe string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), liveCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...) // #nosec G204 -- test: the steward binary this test built, fixed subcommands
	cmd.Env = h.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// removeInstall uninstalls the steward with --purge, stops the guard and removes
// what is left at the production paths that did not exist before the test. It
// logs and never fails: the runner is disposable, the evidence is the test result.
func (h *liveHost) removeInstall(t *testing.T) {
	if h.stewardExe != "" {
		out, err := h.run(h.stewardExe, "uninstall", "--purge")
		t.Logf("cleanup: cfgms-steward uninstall --purge: err=%v\n%s", err, out)
	}
	if err := launcherupdate.StopGuard(); err != nil {
		t.Logf("cleanup: stop the launcher guard: %v", err)
	}
	liveForceRemoveServices(t)
	for _, p := range h.removals {
		if h.preexisting[p] {
			t.Logf("cleanup: %s existed before the test; left alone", p)
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			t.Logf("cleanup: remove %s: %v", p, err)
		}
	}
	liveAfterRemove(t)
}

// liveBinaries are the programs the test built.
type liveBinaries struct {
	steward   string
	installed []byte // launcher v1.0.0, in the install bundle
	rolledOut []byte // launcher v1.5.0
	broken    []byte // fakeproc as v1.6.0
}

// liveReport is the controller's live view of the steward
// (ControllerService.GetStewardInfo), updated by every heartbeat.
type liveReport struct {
	LastHeartbeat   time.Time
	Status          string
	StewardVersion  string
	LauncherVersion string
	ChangeState     string
	ChangeVersion   string
	// DeclaredVersion, PlacementState and PlacementError are the declared
	// launcher version and whether placing it failed, as the steward reports.
	DeclaredVersion string
	PlacementState  string
	PlacementError  string
}

func (r liveReport) String() string {
	return fmt.Sprintf("last_heartbeat=%s status=%s steward=%s launcher=%s change=%s/%s declared=%s placement=%s error=%q",
		r.LastHeartbeat.Format(time.RFC3339Nano), r.Status, r.StewardVersion, r.LauncherVersion, r.ChangeState, r.ChangeVersion,
		r.DeclaredVersion, r.PlacementState, r.PlacementError)
}

// liveRollout drives the phases and keeps what the diagnostics print.
type liveRollout struct {
	h       *liveHost
	fail    *liveFail
	ctrl    *flowController
	ctrlLog *liveControllerLog
	driver  *controllerapi.LauncherRolloutDriver
	bins    liveBinaries
	// names maps a SHA-256 to the build it belongs to, for the diagnostics.
	names      map[string]string
	stewardID  string
	installOut string
	// secret is a value the diagnostics never print (a registration token
	// written into the service definition); they show liveSecretMask instead.
	secret string
	// moreDiagnostics, when set, adds parts to the failure diagnostics, after
	// the controller view and launcher markers.
	moreDiagnostics func() [][2]string

	mu sync.Mutex
	// seen are the distinct controller views observed, oldest first.
	seen []liveObserved
}

type liveObserved struct {
	at  time.Time
	rep liveReport
}

// build builds, in parallel, the steward (version-stamped, the driver's publisher
// key baked in) and the v1.0.0 launcher into an install bundle, and the v1.5.0
// launcher and the broken v1.6.0 program next to it.
func (r *liveRollout) build(t *testing.T) {
	t.Helper()
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	bundle, other := r.h.bundle, t.TempDir()
	stamp := func(v string) string { return "-X github.com/cfgis/cfgms/pkg/version.Version=" + v }
	specs := []liveBuild{
		{out: filepath.Join(bundle, "cfgms-steward"+exe), pkg: liveStewardPkg, ldflags: "-s -w " + stamp(liveStewardVersion) +
			" -X github.com/cfgis/cfgms/pkg/modules/trust.cfgmsPublisherPublicKey=" + r.driver.PublisherPublicKeyBase64()},
		{out: filepath.Join(bundle, r.h.paths.LauncherName), pkg: liveLauncherPkg, ldflags: stamp(strings.TrimPrefix(liveInstalledLauncher, "v"))},
		{out: filepath.Join(other, "launcher-1.5.0"+exe), pkg: liveLauncherPkg, ldflags: stamp(strings.TrimPrefix(liveRolledOutLauncher, "v"))},
		{out: filepath.Join(other, "broken"+exe), pkg: liveBrokenPkg},
	}
	buildLive(t, r.fail, specs)
	r.h.stewardExe = specs[0].out
	r.bins = liveBinaries{steward: specs[0].out, installed: r.read(specs[1].out), rolledOut: r.read(specs[2].out), broken: r.read(specs[3].out)}
	r.names[sha256Hex(r.bins.installed)] = "launcher " + liveInstalledLauncher
	r.names[sha256Hex(r.bins.rolledOut)] = "launcher " + liveRolledOutLauncher
	r.names[sha256Hex(r.bins.broken)] = "broken " + liveBrokenLauncher
}

// liveBuild is one go build of the test.
type liveBuild struct {
	out, pkg, ldflags string
}

// buildLive runs the builds in parallel and fails t with the output of any that
// failed. go test's result cache does not see the sources a go build subprocess
// reads; the tracker keys this test's cached result on them.
func buildLive(t *testing.T, fail *liveFail, specs []liveBuild) {
	t.Helper()
	pkgs := map[string]bool{}
	for _, s := range specs {
		pkgs[s.pkg] = true
	}
	list := make([]string, 0, len(pkgs))
	for p := range pkgs {
		list = append(list, p)
	}
	sort.Strings(list)
	buildinputs.NewTracker(list...).Track(t)

	errs := make([]string, len(specs))
	var wg sync.WaitGroup
	for i, s := range specs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), liveBuildTimeout)
			defer cancel()
			args := []string{"build", "-trimpath", "-o", s.out}
			if s.ldflags != "" {
				args = append(args, "-ldflags", s.ldflags)
			}
			// #nosec G204 -- the go tool with fixed in-repo package paths.
			if out, err := exec.CommandContext(ctx, "go", append(args, s.pkg)...).CombinedOutput(); err != nil {
				errs[i] = fmt.Sprintf("go build %s (bound %s): %v\n%s", s.pkg, liveBuildTimeout, err, out)
			}
		}()
	}
	wg.Wait()
	for _, e := range errs {
		if e != "" {
			t.Log(e)
			fail.fatalf("%s", liveTail(e))
		}
	}
}

// read returns the content of a binary the test built.
func (r *liveRollout) read(path string) []byte {
	b, err := os.ReadFile(path) //nolint:gosec // test: a binary this test built
	if err != nil {
		r.fail.fatalf("read %s: %v", path, err)
	}
	return b
}

// install runs `cfgms-steward install` from the bundle with a registration token
// for LauncherFlowTenant, the controller URL and the controller CA (install-pinned).
func (r *liveRollout) install(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tok := r.ctrl.createRegistrationToken(ctx, t, controllerapi.LauncherFlowTenant, "launcher-live")
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "registration-token")
	writeLiveTokenFile(t, tokenFile, tok.Token)
	caFile := filepath.Join(dir, "controller-ca.crt")
	require.NoError(t, os.WriteFile(caFile, r.ctrl.caPEM(t), 0o600))

	out, err := r.h.run(r.bins.steward, "install", "--regtoken-file", tokenFile, "--controller-url", r.ctrl.base, "--controller-ca", caFile)
	r.installOut = out
	t.Logf("cfgms-steward install --controller-url %s:\n%s", r.ctrl.base, out)
	if err != nil {
		r.fatalf(t, "cfgms-steward install: %v\n%s", err, out)
	}
}

// phaseInstalled: the installed steward registers and reports launcher v1.0.0.
func (r *liveRollout) phaseInstalled(t *testing.T) {
	t.Helper()
	r.waitRegistered(t)
	rep := r.waitReport(t, 2*time.Minute, "a report with launcher version "+liveInstalledLauncher, func(rep liveReport) bool {
		return rep.LauncherVersion == liveInstalledLauncher
	})
	r.requireFixedPath(t, r.bins.installed, "the installed launcher "+liveInstalledLauncher)
	t.Logf("phase installed: controller view %s", rep)
}

// waitRegistered waits until the installed steward registered in
// LauncherFlowTenant and records its ID.
func (r *liveRollout) waitRegistered(t *testing.T) {
	t.Helper()
	r.waitFor(t, 4*time.Minute, "the installed steward to register in tenant "+controllerapi.LauncherFlowTenant, func() (bool, string) {
		ids := r.tenantStewards()
		if len(ids) > 0 {
			r.stewardID = ids[0]
			return true, ""
		}
		return false, "no steward in tenant " + controllerapi.LauncherFlowTenant
	})
	t.Logf("installed steward registered as %s", r.stewardID)
}

// tenantStewards returns the IDs of the stewards the controller's fleet holds
// in LauncherFlowTenant.
func (r *liveRollout) tenantStewards() []string {
	var ids []string
	for _, s := range r.ctrl.ctrl.GetControllerService().ListFleetStewards(ctxkeys.WithSystem(context.Background())) {
		if s.TenantID == controllerapi.LauncherFlowTenant {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// phaseRollout: v1.5.0 is published, approved and declared; the steward places it,
// the guard commits it and the steward reports it from a process started after
// the placement.
func (r *liveRollout) phaseRollout(t *testing.T) {
	t.Helper()
	r.publishApproveDeclare(t, liveRolledOutLauncher, r.bins.rolledOut)
	want := sha256Hex(r.bins.rolledOut)
	placed := r.waitFixedPath(t, 3*time.Minute, want, "the steward to place "+liveRolledOutLauncher+" at the fixed path")
	// The new launcher commits one startup window after the guard's restart; the
	// guard gives up after its commit timeout.
	res := r.waitResult(t, liveLauncherStartupWindow+launcherupdate.DefaultCommitTimeout+time.Minute, launcherupdate.StateCommitted, liveRolledOutLauncher)
	if res.SHA256 != want {
		r.fatalf(t, "the guard committed SHA-256 %s; want the published %s (%s)", res.SHA256, want, liveRolledOutLauncher)
	}
	r.requireFixedPath(t, r.bins.rolledOut, "the committed launcher "+liveRolledOutLauncher)
	// "ok" comes from a launcher convergence run that judged the declaration:
	// the placing process's (if a heartbeat left before the guard's restart)
	// or that of the process the guard restarted, which reports no placement
	// status until its run from the config apply on connect, once it has run
	// client.LauncherPlacementSettle (startup window + 15 s), finds v1.5.0
	// running (the test config sets no converge_interval, so no tick runs).
	// The commit above already waited one startup window from that restart,
	// so the limit leaves the remaining 15 s, two heartbeat intervals and a
	// minute.
	rep := r.waitReport(t, 2*liveHeartbeatEvery+time.Minute,
		fmt.Sprintf("a report after the placement (%s) with launcher %s, change committed/%s and placement ok/%s", placed.Format(time.RFC3339Nano), liveRolledOutLauncher, liveRolledOutLauncher, liveRolledOutLauncher),
		func(rep liveReport) bool {
			return rep.LastHeartbeat.After(placed) && rep.LauncherVersion == liveRolledOutLauncher &&
				rep.ChangeState == string(launcherupdate.StateCommitted) && rep.ChangeVersion == liveRolledOutLauncher &&
				rep.DeclaredVersion == liveRolledOutLauncher && rep.PlacementState == "ok"
		})
	t.Logf("phase rollout: placed by %s, guard committed at %s, controller view %s", placed.Format(time.RFC3339Nano), res.At.Format(time.RFC3339Nano), rep)
	r.waitGuardSettled(t)
}

// phaseFallback: v1.6.0 cannot start; the guard restores v1.5.0 and the steward
// reaches the controller again under it.
func (r *liveRollout) phaseFallback(t *testing.T) {
	t.Helper()
	r.publishApproveDeclare(t, liveBrokenLauncher, r.bins.broken)
	placed := r.waitFixedPath(t, 3*time.Minute, sha256Hex(r.bins.broken), "the steward to place "+liveBrokenLauncher+" at the fixed path")
	res := r.waitResult(t, launcherupdate.DefaultCommitTimeout+3*time.Minute, launcherupdate.StateRolledBack, liveBrokenLauncher)
	r.requireFixedPath(t, r.bins.rolledOut, "the previous launcher "+liveRolledOutLauncher+" the guard restored")
	rep := r.waitReport(t, 2*liveHeartbeatEvery+2*time.Minute,
		fmt.Sprintf("a report after the restore (%s) with launcher %s and change rolled_back/%s", res.At.Format(time.RFC3339Nano), liveRolledOutLauncher, liveBrokenLauncher),
		func(rep liveReport) bool {
			return rep.LastHeartbeat.After(res.At) && rep.LauncherVersion == liveRolledOutLauncher &&
				rep.ChangeState == string(launcherupdate.StateRolledBack) && rep.ChangeVersion == liveBrokenLauncher
		})
	// The steward process the guard restarted under the restored launcher still
	// has v1.6.0 declared and does not place it again; it reports the placement
	// as failed. Until a run judged the declaration it reports no placement
	// status (the controller keeps the "ok" the placing process may have
	// sent). It acts on the declaration once it has run
	// client.LauncherPlacementSettle, from the config apply on connect (the test
	// config sets no converge_interval, so the steward's 30-minute default never
	// ticks within the test), and the next heartbeat carries it. The limit adds
	// to that wait two heartbeat intervals and three minutes for the restart and
	// reconnect on a slow runner.
	failed := r.waitReport(t, client.LauncherPlacementSettle+2*liveHeartbeatEvery+3*time.Minute,
		fmt.Sprintf("a report declaring %s with placement failed", liveBrokenLauncher),
		func(rep liveReport) bool {
			return rep.DeclaredVersion == liveBrokenLauncher && rep.PlacementState == "failed"
		})
	t.Logf("phase fallback: placed by %s, guard rolled back at %s (%s), controller view %s, then %s",
		placed.Format(time.RFC3339Nano), res.At.Format(time.RFC3339Nano), res.Reason, rep, failed)
}

// phaseRollback: the installed launcher's own bytes (v1.0.0) are published and
// approved, and the rollback route declares v1.0.0 under the declared v1.6.0; the
// steward, running v1.5.0, places the older launcher under the downgrade
// authorization, the guard commits it and the steward reports it from a process
// started after the placement.
func (r *liveRollout) phaseRollback(t *testing.T) {
	t.Helper()
	r.publishApproveThen(t, liveInstalledLauncher, r.bins.installed, "rollback", r.driver.RollbackLauncher)
	want := sha256Hex(r.bins.installed)
	placed := r.waitFixedPath(t, 3*time.Minute, want, "the steward to place the older "+liveInstalledLauncher+" at the fixed path")
	res := r.waitResult(t, liveLauncherStartupWindow+launcherupdate.DefaultCommitTimeout+time.Minute, launcherupdate.StateCommitted, liveInstalledLauncher)
	if res.SHA256 != want {
		r.fatalf(t, "the guard committed SHA-256 %s; want the published %s (%s)", res.SHA256, want, liveInstalledLauncher)
	}
	r.requireFixedPath(t, r.bins.installed, "the committed launcher "+liveInstalledLauncher)
	// "ok" as in phaseRollout: the restarted process reports it once its run
	// from the config apply on connect, after client.LauncherPlacementSettle,
	// finds v1.0.0 running.
	rep := r.waitReport(t, 2*liveHeartbeatEvery+time.Minute,
		fmt.Sprintf("a report after the placement (%s) with launcher %s, change committed/%s and placement ok/%s", placed.Format(time.RFC3339Nano), liveInstalledLauncher, liveInstalledLauncher, liveInstalledLauncher),
		func(rep liveReport) bool {
			return rep.LastHeartbeat.After(placed) && rep.LauncherVersion == liveInstalledLauncher &&
				rep.ChangeState == string(launcherupdate.StateCommitted) && rep.ChangeVersion == liveInstalledLauncher &&
				rep.DeclaredVersion == liveInstalledLauncher && rep.PlacementState == "ok"
		})
	t.Logf("phase rollback: placed by %s, guard committed at %s, controller view %s", placed.Format(time.RFC3339Nano), res.At.Format(time.RFC3339Nano), rep)
	r.waitGuardSettled(t)
}

// publishApproveDeclare publishes content as launcher version for this host's
// platform and arch, approves it and declares it for the steward.
func (r *liveRollout) publishApproveDeclare(t *testing.T, version string, content []byte) {
	t.Helper()
	r.publishApproveThen(t, version, content, "declare", r.driver.StartLauncherRollout)
}

// publishApproveThen publishes and approves content as launcher version, then makes
// the final call for the steward: the start route ("declare") or the rollback route
// ("rollback"); what names that step in the failure message.
func (r *liveRollout) publishApproveThen(t *testing.T, version string, content []byte, what string, declare func(stewardID, version string) *httptest.ResponseRecorder) {
	t.Helper()
	platform, arch := runtime.GOOS, runtime.GOARCH
	for _, step := range []struct {
		what string
		call func() (int, string)
	}{
		{"publish", func() (int, string) {
			rec := r.driver.PublishLauncher(version, platform, arch, content)
			return rec.Code, rec.Body.String()
		}},
		{"approve", func() (int, string) {
			rec := r.driver.ApproveLauncher(version, platform, arch, content)
			return rec.Code, rec.Body.String()
		}},
		{what, func() (int, string) {
			rec := declare(r.stewardID, version)
			return rec.Code, rec.Body.String()
		}},
	} {
		if code, body := step.call(); code != http.StatusOK {
			r.fatalf(t, "%s launcher %s for %s/%s: HTTP %d: %s", step.what, version, platform, arch, code, body)
		}
	}
	t.Logf("launcher %s published, approved and sent through the %s route for steward %s", version, what, r.stewardID)
}

// waitFor polls cond until it holds or limit passes (capped so the cleanup still
// runs before the test binary's deadline), then fails with what was last seen.
func (r *liveRollout) waitFor(t *testing.T, limit time.Duration, what string, cond func() (bool, string)) {
	t.Helper()
	start := time.Now()
	deadline := start.Add(limit)
	if dl, ok := t.Deadline(); ok && dl.Add(-liveCleanupReserve).Before(deadline) {
		deadline = dl.Add(-liveCleanupReserve)
	}
	for {
		ok, seen := cond()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			r.fatalf(t, "timed out after %s waiting for %s; last seen: %s", time.Since(start).Round(time.Second), what, seen)
		}
		time.Sleep(livePoll)
	}
}

// observe reads the controller's live view of the steward and records it when it
// changed.
func (r *liveRollout) observe() (liveReport, bool) {
	info, ok := r.ctrl.ctrl.GetControllerService().GetStewardInfo(r.stewardID)
	if !ok {
		return liveReport{}, false
	}
	rep := liveReport{
		LastHeartbeat: info.LastHeartbeat, Status: info.Status, StewardVersion: info.Version,
		LauncherVersion: info.LauncherVersion, ChangeState: info.LauncherChangeState, ChangeVersion: info.LauncherChangeVersion,
		DeclaredVersion: info.LauncherDeclaredVersion, PlacementState: info.LauncherPlacementState, PlacementError: info.LauncherPlacementError,
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.seen); n == 0 || r.seen[n-1].rep != rep {
		r.seen = append(r.seen, liveObserved{at: time.Now(), rep: rep})
		if len(r.seen) > 40 {
			r.seen = r.seen[len(r.seen)-40:]
		}
	}
	return rep, true
}

// waitReport waits until the controller's view of the steward satisfies cond.
func (r *liveRollout) waitReport(t *testing.T, limit time.Duration, what string, cond func(liveReport) bool) liveReport {
	t.Helper()
	var got liveReport
	r.waitFor(t, limit, what, func() (bool, string) {
		rep, ok := r.observe()
		if !ok {
			return false, "the steward " + r.stewardID + " is not in the controller's live registry"
		}
		got = rep
		return cond(rep), rep.String()
	})
	return got
}

// waitFixedPath waits until the launcher fixed path holds the bytes with SHA-256
// want and returns when that was first seen.
func (r *liveRollout) waitFixedPath(t *testing.T, limit time.Duration, want, what string) time.Time {
	t.Helper()
	r.waitFor(t, limit, what, func() (bool, string) {
		got := r.fixedPathSHA()
		return got == want, "fixed path " + r.h.paths.LauncherPath + " holds " + r.describeSHA(got)
	})
	return time.Now()
}

func (r *liveRollout) fixedPathSHA() string {
	sum, err := launcherupdate.FileSHA256(r.h.paths.LauncherPath)
	if err != nil {
		return "error: " + err.Error()
	}
	return sum
}

func (r *liveRollout) describeSHA(sum string) string {
	if name, ok := r.names[sum]; ok {
		return name + " (" + sum + ")"
	}
	return sum
}

func (r *liveRollout) requireFixedPath(t *testing.T, want []byte, what string) {
	t.Helper()
	if got := r.fixedPathSHA(); got != sha256Hex(want) {
		r.fatalf(t, "the fixed path %s holds %s; want %s (%s)", r.h.paths.LauncherPath, r.describeSHA(got), what, sha256Hex(want))
	}
}

// waitResult waits until the guard recorded that the change to version ended in
// state, and returns that result.
func (r *liveRollout) waitResult(t *testing.T, limit time.Duration, state launcherupdate.State, version string) *launcherupdate.Result {
	t.Helper()
	var got *launcherupdate.Result
	r.waitFor(t, limit, fmt.Sprintf("the guard to record %s for %s in %s", state, version, r.h.paths.ResultPath()), func() (bool, string) {
		res, err := launcherupdate.ReadResult(r.h.paths)
		if err != nil || res == nil {
			return false, fmt.Sprintf("result %v, %v; pending %s", res, err, liveFileText(r.h.paths.PendingPath()))
		}
		got = res
		return res.State == state && res.Version == version, fmt.Sprintf("result %+v", *res)
	})
	return got
}

// waitGuardSettled waits until the guard of the committed change has ended and
// its OS registration is gone, so the next placement can start a new guard.
func (r *liveRollout) waitGuardSettled(t *testing.T) {
	t.Helper()
	r.waitFor(t, time.Minute, "the launcher guard to end and its registration to go", func() (bool, string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := launcherupdate.WaitGuardStopped(ctx, r.h.paths); err != nil {
			return false, "guard.lock: " + err.Error()
		}
		return liveGuardSettled()
	})
}

// fatalf fails the test with the message, also as a CI annotation.
func (r *liveRollout) fatalf(t *testing.T, format string, args ...any) {
	t.Helper()
	r.fail.fatalf(format, args...)
}

// reportOnFailure registers the cleanup that prints the diagnostics when the
// test failed. It runs before the uninstall cleanup (registered earlier), while
// the service, its logs and the markers still exist.
func (r *liveRollout) reportOnFailure(t *testing.T) {
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		r.fail.reportPhase()
		for _, part := range r.diagnostics() {
			text := r.masked(part[1])
			t.Logf("--- %s ---\n%s", part[0], text)
			r.fail.annotate(part[0], text)
		}
	})
}

// diagnostics are the named parts printed for a failed test.
func (r *liveRollout) diagnostics() [][2]string {
	var view strings.Builder
	if r.stewardID == "" {
		view.WriteString("no steward of tenant " + controllerapi.LauncherFlowTenant + " registered\n")
	} else if rep, ok := r.observe(); ok {
		fmt.Fprintf(&view, "steward %s now: %s\n", r.stewardID, rep)
	} else {
		fmt.Fprintf(&view, "steward %s is not in the live registry\n", r.stewardID)
	}
	r.mu.Lock()
	for _, o := range r.seen {
		fmt.Fprintf(&view, "seen at %s: %s\n", o.at.Format(time.RFC3339Nano), o.rep)
	}
	r.mu.Unlock()

	p := r.h.paths
	var markers strings.Builder
	fmt.Fprintf(&markers, "fixed path %s: %s\n", p.LauncherPath, r.describeSHA(r.fixedPathSHA()))
	for _, f := range []string{p.PendingPath(), p.CommitPath(), p.ResultPath(), filepath.Join(p.Root, "state.json")} {
		fmt.Fprintf(&markers, "%s: %s\n", f, liveFileText(f))
	}
	fmt.Fprintf(&markers, "%s: %s\n", p.Dir(), liveListDir(p.Dir()))

	// Most telling first: the annotations stop at liveMaxAnnotations.
	parts := [][2]string{{"controller view and launcher markers", view.String() + markers.String()}}
	if r.moreDiagnostics != nil {
		parts = append(parts, r.moreDiagnostics()...)
	}
	parts = append(parts, liveServiceDiagnostics()...)
	parts = append(parts, [2]string{"guard log " + launcherupdate.GuardLogPath(p), liveFileText(launcherupdate.GuardLogPath(p))})
	for _, l := range liveNewestLogs(liveLogPaths(r.h.env), liveLogFiles) {
		parts = append(parts, [2]string{"steward log " + l, liveFileText(l)})
	}
	return append(parts,
		[2]string{"controller warnings and errors", r.ctrlLog.String()},
		[2]string{"install output", r.installOut})
}

// liveSecretMask replaces a secret in the diagnostics and the test log.
const liveSecretMask = "***"

// masked is s with every occurrence of the rollout's secret replaced by
// liveSecretMask.
func (r *liveRollout) masked(s string) string {
	if r.secret == "" {
		return s
	}
	return strings.ReplaceAll(s, r.secret, liveSecretMask)
}

// liveLogFiles is how many steward log files the diagnostics print.
const liveLogFiles = 3

// liveNewestLogs returns the n most recently modified regular files among paths
// (files) and the files under them (directories).
func liveNewestLogs(paths []string, n int) []string {
	type logFile struct {
		path string
		mod  time.Time
	}
	var files []logFile
	for _, root := range paths {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			if info, err := d.Info(); err == nil {
				files = append(files, logFile{p, info.ModTime()})
			}
			return nil
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	out := make([]string, 0, n)
	for i := 0; i < len(files) && i < n; i++ {
		out = append(out, files[i].path)
	}
	return out
}

// liveTail keeps the last liveDiagLimit bytes of s.
func liveTail(s string) string {
	if len(s) > liveDiagLimit {
		return "..." + s[len(s)-liveDiagLimit:]
	}
	return s
}

// liveFileText is the (tail of the) content of path, or why it cannot be read.
func liveFileText(path string) string {
	b, err := os.ReadFile(path) //nolint:gosec // test: production marker and log paths
	if err != nil {
		return "(" + err.Error() + ")"
	}
	return liveTail(string(b))
}

// liveListDir lists the entries of dir.
func liveListDir(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "(" + err.Error() + ")"
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return strings.Join(names, " ")
}

// liveCommandOutput runs a diagnostic command, bounded, and returns the command
// line and the tail of its output.
func liveCommandOutput(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() // #nosec G204 -- test: fixed diagnostic commands
	s := fmt.Sprintf("$ %s %s\n%s", name, strings.Join(args, " "), out)
	if err != nil {
		s += fmt.Sprintf("(%v)\n", err)
	}
	return s
}
