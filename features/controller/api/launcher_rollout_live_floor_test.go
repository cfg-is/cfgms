// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api_test

// TestLiveFloorStewardFirstLauncherRollout runs, on a real host with the real OS
// service manager (systemd, launchd or the Windows SCM), the path a steward
// installed by the support-floor release (`floor:` in
// test/compat/steward-support.yaml) takes to its first rolled-out launcher. The
// floor steward and its launcher are built from the floor tag's tree
// (liveBuildFloor), with the test publisher key baked in, and installed with the
// floor steward's own `install --regtoken`: the floor writes the registration
// token into the service definition (systemd unit, launchd plist, SCM binary
// path) as `<launcher> run --root <root> --child-args "--regtoken <token>
// --controller-url <url>"`. Through the controller's real routes (the driver in
// export_test.go) the test then:
//
//  1. floor installed: the floor steward registers and reports its version and
//     no launcher version; the fixed path holds the floor launcher and the
//     service definition holds the token (the starting state the last phase
//     changes);
//  2. declaration ignored: launcher v1.5.0 (cmd/cfgms-steward-launcher stamped
//     v1.5.0) is published, approved and declared for the steward; the floor
//     steward predates launcher artifacts, keeps reporting and places nothing;
//  3. steward upgrade: the current steward (cmd/steward stamped v1.2.3) is
//     published, approved and dispatched through POST /api/v1/stewards/upgrade;
//     the floor steward takes the push, its launcher swaps to v1.2.3, the upgrade
//     record ends committed and the same steward reports v1.2.3, now running
//     under the floor launcher with the floor service definition;
//  4. first launcher: the current steward places the declared v1.5.0 once it
//     has run client.LauncherPlacementSettle; its guard restarts the service, the
//     guard commits, the steward binary stays v1.2.3, and the controller receives
//     a report made after the placement with launcher v1.5.0 and change state
//     committed for v1.5.0;
//  5. token removed: the service definition holds liveLegacyTokenPlaceholder and
//     not the token, the service's main process runs the v1.5.0 bytes, and the
//     steward it started is given no --regtoken. On Linux and Windows the main
//     process's argv holds the placeholder too. On macOS it does not have to:
//     the guard restarts the loaded job, and launchd keeps the arguments a job
//     was loaded with until it next loads the plist, normally at the next boot
//     (cmd/steward/service/legacy_regtoken_darwin.go).
//
// A test that passed, cleanup included, prints one line that starts with
// liveFloorPassedLine as its last act. A CI step must require that line as well
// as exit status 0: a -test.run pattern that matches no test exits 0.
//
// Gate: as TestLiveStewardLauncherRollout (CFGMS_LIVE_STEWARD_INSTALL=1, root or
// elevated Administrator, no existing install), and it also needs
// CFGMS_FLOOR_SRC, the floor tag's tree extracted before the test (root may not
// run git on the checkout, and the checkout has no tags); with the gate variable
// set and CFGMS_FLOOR_SRC missing it fails. The token is registered as a secret
// with GitHub Actions and the diagnostics print *** in its place. Its cleanup
// uninstalls with the current steward's uninstall --purge, stops the guard and
// removes what the floor install left. The per-OS parts are in
// launcher_rollout_live_floor_linux_test.go, _darwin_test.go, _windows_test.go
// and _posix_test.go.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	stewardservice "github.com/cfgis/cfgms/cmd/steward/service"
	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

const (
	// liveFloorSrcEnv names the directory holding the floor tag's tree.
	liveFloorSrcEnv = "CFGMS_FLOOR_SRC"
	// liveFloorManifest is relative to this package.
	liveFloorManifest = "../../../test/compat/steward-support.yaml"

	// liveFloorPassedLine starts the line the test prints once it passed; the
	// rest names the platform, the floor tag and the launcher.
	liveFloorPassedLine = "CFGMS-LIVE-FLOOR-ROLLOUT-PASSED"

	// liveLegacyTokenPlaceholder is what a registered launcher-managed steward
	// writes over the registration token in its service definition.
	liveLegacyTokenPlaceholder = stewardservice.LegacyTokenPlaceholder

	// liveFloorUpgradeWindow bounds the steward upgrade: the controller fails the
	// push command after 2 minutes without a completion; the rest is download,
	// verification and the swap.
	liveFloorUpgradeWindow = 4 * time.Minute
)

// liveFloorTagRE is the characters a release tag may have before it reaches a
// make variable (the rule scripts/compat/build-tag-steward.sh applies).
var liveFloorTagRE = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)

func TestLiveFloorStewardFirstLauncherRollout(t *testing.T) {
	if os.Getenv(liveInstallEnv) != "1" {
		t.Skip("skipping: installs the floor release's steward as the production service at its production paths; set " +
			liveInstallEnv + "=1 and " + liveFloorSrcEnv + " on a disposable CI runner only")
	}
	f := &liveFloorRollout{}
	// Registered first, so it runs after every other cleanup.
	t.Cleanup(func() {
		if !t.Failed() {
			fmt.Printf("%s platform=%s/%s floor=%s launcher=%s\n", liveFloorPassedLine, runtime.GOOS, runtime.GOARCH, f.tag, liveRolledOutLauncher)
		}
	})
	f.liveRollout = setupLiveRollout(t, freeLoopbackTCPAddr(t), f.checkFloorSource)
	f.moreDiagnostics = f.floorDiagnostics
	f.fail.enter("build")
	f.build(t)
	f.fail.enter("prepare host")
	livePrepareHost(t, f.h)
	f.reportOnFailure(t)
	f.fail.enter("install floor")
	f.installFloor(t)

	f.fail.enter("floor installed")
	f.phaseFloorInstalled(t)
	f.fail.enter("declaration ignored")
	f.phaseDeclarationIgnored(t)
	f.fail.enter("steward upgrade")
	f.phaseStewardUpgrade(t)
	f.fail.enter("first launcher")
	f.phaseFirstLauncher(t)
	f.fail.enter("token removed")
	f.phaseTokenRemoved(t)
}

// liveFloorRollout is a liveRollout whose install is the floor release's.
type liveFloorRollout struct {
	*liveRollout
	// src is the floor tag's tree and tag the floor tag.
	src, tag string
	// floorLauncher is the floor launcher's content; current the current
	// steward's.
	floorLauncher, current []byte
	// floorPID is the service's main process under the floor launcher.
	floorPID int
	// upgradeID is the steward upgrade record, once dispatched.
	upgradeID string
}

// freeLoopbackTCPAddr reserves a loopback TCP port for the controller's HTTPS
// API: the steward upgrade's download URL is built from the controller's
// external URL, which must therefore carry the concrete port.
func freeLoopbackTCPAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

// checkFloorSource fails the test unless CFGMS_FLOOR_SRC names a tree with a
// Makefile, and reads the floor tag from the support manifest.
func (f *liveFloorRollout) checkFloorSource(h *liveHost) {
	src := os.Getenv(liveFloorSrcEnv)
	if src == "" {
		h.fail.fatalf("%s=1 needs %s, the floor tag's tree extracted with git archive (root may not run git on the checkout)", liveInstallEnv, liveFloorSrcEnv)
	}
	if _, err := os.Stat(filepath.Join(src, "Makefile")); err != nil {
		h.fail.fatalf("%s=%s holds no tag tree: %v", liveFloorSrcEnv, src, err)
	}
	data, err := os.ReadFile(liveFloorManifest)
	if err != nil {
		h.fail.fatalf("read the support manifest: %v", err)
	}
	var m struct {
		Floor string `yaml:"floor"`
	}
	if err := yaml.Unmarshal(data, &m); err != nil || !liveFloorTagRE.MatchString(m.Floor) {
		h.fail.fatalf("the support manifest %s names no usable floor tag (%q): %v", liveFloorManifest, m.Floor, err)
	}
	f.src, f.tag = src, m.Floor
}

// build builds, in parallel, the floor steward and launcher into the install
// bundle (liveBuildFloor, the driver's publisher key baked in), the current
// steward (version-stamped, the same key baked in) under the bundle, where it
// outlives the uninstall cleanup that runs it, and the v1.5.0 launcher.
func (f *liveFloorRollout) build(t *testing.T) {
	t.Helper()
	key, exe := f.driver.PublisherPublicKeyBase64(), liveExeSuffix()
	currentDir := filepath.Join(f.h.bundle, "current")
	if err := os.MkdirAll(currentDir, 0o700); err != nil {
		f.fatalf(t, "create %s: %v", currentDir, err)
	}

	var floorOut string
	var floorErr error
	var floorWG sync.WaitGroup
	floorWG.Add(1)
	go func() {
		defer floorWG.Done()
		floorOut, floorErr = liveBuildFloor(f.src, f.tag, f.h.bundle, key, f.h.env)
	}()
	// A failed go build below ends the test while the floor build may still
	// run; the bundle it writes to is removed only after it ended.
	t.Cleanup(floorWG.Wait)

	stamp := func(v string) string { return "-X github.com/cfgis/cfgms/pkg/version.Version=" + v }
	specs := []liveBuild{
		{out: filepath.Join(currentDir, "cfgms-steward"+exe), pkg: liveStewardPkg, ldflags: "-s -w " + stamp(liveStewardVersion) +
			" -X github.com/cfgis/cfgms/pkg/modules/trust.cfgmsPublisherPublicKey=" + key},
		{out: filepath.Join(t.TempDir(), "launcher-1.5.0"+exe), pkg: liveLauncherPkg, ldflags: stamp(strings.TrimPrefix(liveRolledOutLauncher, "v"))},
	}
	buildLive(t, f.fail, specs)
	floorWG.Wait()
	if floorErr != nil {
		t.Log(floorOut)
		f.fatalf(t, "build the floor %s from %s (bound %s): %v\n%s", f.tag, f.src, liveBuildTimeout, floorErr, liveTail(floorOut))
	}

	f.h.stewardExe = specs[0].out
	f.current = f.read(specs[0].out)
	f.floorLauncher = f.read(filepath.Join(f.h.bundle, f.h.paths.LauncherName))
	f.bins = liveBinaries{steward: specs[0].out, installed: f.floorLauncher, rolledOut: f.read(specs[1].out)}
	f.names[sha256Hex(f.floorLauncher)] = "floor launcher " + f.tag
	f.names[sha256Hex(f.bins.rolledOut)] = "launcher " + liveRolledOutLauncher
}

// liveExeSuffix is the suffix of an executable on this OS.
func liveExeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// installFloor runs the floor steward's `install` from the bundle with a
// registration token for LauncherFlowTenant, the controller URL and the
// controller CA (install-pinned). The floor takes the token on the command line
// only.
func (f *liveFloorRollout) installFloor(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tok := f.ctrl.createRegistrationToken(ctx, t, controllerapi.LauncherFlowTenant, "launcher-live-floor")
	f.secret = tok.Token
	controllerapi.CIMask(tok.Token)
	caFile := filepath.Join(t.TempDir(), "controller-ca.crt")
	require.NoError(t, os.WriteFile(caFile, f.ctrl.caPEM(t), 0o600))

	out, err := f.h.run(filepath.Join(f.h.bundle, "cfgms-steward"+liveExeSuffix()), "install", "--regtoken", tok.Token,
		"--controller-url", f.ctrl.base, "--controller-ca", caFile)
	f.installOut = out
	t.Logf("floor cfgms-steward install --controller-url %s:\n%s", f.ctrl.base, f.masked(out))
	if err != nil {
		f.fatalf(t, "floor cfgms-steward install: %v\n%s", err, f.masked(out))
	}
}

// phaseFloorInstalled: the floor steward registers and reports the floor version
// and no launcher version; the fixed path holds the floor launcher and the
// service definition the token.
func (f *liveFloorRollout) phaseFloorInstalled(t *testing.T) {
	t.Helper()
	f.waitRegistered(t)
	rep := f.waitReport(t, 2*time.Minute, "a report with steward version "+f.tag+" and no launcher version", func(rep liveReport) bool {
		return sameLiveVersion(rep.StewardVersion, f.tag) && rep.LauncherVersion == ""
	})
	f.requireFixedPath(t, f.floorLauncher, "the floor launcher "+f.tag)
	if !strings.Contains(f.definition(t), "--regtoken "+f.secret) {
		f.fatalf(t, "the floor install did not write the registration token into %s; the starting state this test changes is missing", liveFloorDefinitionName)
	}
	pid, err := liveServiceMainPID()
	if err != nil {
		f.fatalf(t, "the main process of the floor service: %v", err)
	}
	f.floorPID = pid
	t.Logf("phase floor installed: main process %d, controller view %s", pid, rep)
}

// phaseDeclarationIgnored: launcher v1.5.0 is declared for the floor steward,
// which predates launcher artifacts: it keeps reporting, with no launcher
// version, and places nothing.
func (f *liveFloorRollout) phaseDeclarationIgnored(t *testing.T) {
	t.Helper()
	declared := time.Now()
	f.publishApproveDeclare(t, liveRolledOutLauncher, f.bins.rolledOut)
	rep := f.waitReport(t, 2*liveHeartbeatEvery+time.Minute,
		fmt.Sprintf("a report one heartbeat interval after the declaration (%s)", declared.Format(time.RFC3339Nano)),
		func(rep liveReport) bool { return rep.LastHeartbeat.After(declared.Add(liveHeartbeatEvery)) })
	if rep.LauncherVersion != "" || !sameLiveVersion(rep.StewardVersion, f.tag) {
		f.fatalf(t, "after the declaration the controller holds %s; want the floor steward %s with no launcher version", rep, f.tag)
	}
	f.requireFixedPath(t, f.floorLauncher, "the floor launcher "+f.tag)
	if _, err := os.Lstat(f.h.paths.Dir()); err == nil {
		f.fatalf(t, "the floor steward wrote %s (%s); it predates launcher artifacts", f.h.paths.Dir(), liveListDir(f.h.paths.Dir()))
	}
	deliveries := f.driver.ConfigUpdateDeliveries(f.stewardID)
	if len(deliveries) == 0 {
		f.fatalf(t, "the controller recorded no config delivery of the declaration to steward %s", f.stewardID)
	}
	for _, d := range deliveries {
		t.Logf("declaration delivery %s to the floor steward: %s %s", d.ID, d.DeliveryStatus, d.DeliveryDetail)
	}
	t.Logf("phase declaration ignored: controller view %s", rep)
}

// phaseStewardUpgrade: the current steward is published, approved and
// dispatched; the floor steward takes it, its launcher runs it, and the same
// steward reports the current version.
func (f *liveFloorRollout) phaseStewardUpgrade(t *testing.T) {
	t.Helper()
	version, platform, arch := "v"+liveStewardVersion, runtime.GOOS, runtime.GOARCH
	if rec := f.driver.PublishStewardBinary(version, platform, arch, f.current); rec.Code != http.StatusOK {
		f.fatalf(t, "publish steward %s for %s/%s: HTTP %d: %s", version, platform, arch, rec.Code, rec.Body.String())
	}
	if rec := f.driver.ApproveStewardBinary(version, platform, arch, f.current); rec.Code != http.StatusOK {
		f.fatalf(t, "approve steward %s for %s/%s: HTTP %d: %s", version, platform, arch, rec.Code, rec.Body.String())
	}
	dispatched := time.Now()
	rec := f.driver.DispatchStewardUpgrade(f.stewardID, version, platform, arch)
	var accepted struct {
		Data struct {
			UpgradeID string `json:"upgrade_id"`
		} `json:"data"`
	}
	if rec.Code != http.StatusAccepted || json.Unmarshal(rec.Body.Bytes(), &accepted) != nil || accepted.Data.UpgradeID == "" {
		f.fatalf(t, "dispatch steward %s to %s: HTTP %d: %s", version, f.stewardID, rec.Code, rec.Body.String())
	}
	f.upgradeID = accepted.Data.UpgradeID
	t.Logf("steward upgrade %s dispatched: %s -> %s", f.upgradeID, f.tag, version)

	status := ""
	f.waitFor(t, liveFloorUpgradeWindow, "the upgrade record "+f.upgradeID+" to end", func() (bool, string) {
		status = f.upgradeStatus()
		return status == "committed" || status == "failed" || status == "rolled_back", "status " + status
	})
	if status != "committed" {
		f.fatalf(t, "the steward upgrade %s ended %s; want committed; record: %s",
			f.upgradeID, status, f.driver.StewardUpgradeStatus(f.upgradeID).Body.String())
	}
	f.waitFor(t, time.Minute, "the floor launcher to make "+version+" current", func() (bool, string) {
		cur := f.launcherCurrent()
		return cur == version, "state.json current " + cur
	})
	rep := f.waitReport(t, 3*time.Minute,
		fmt.Sprintf("a report after the dispatch (%s) with steward version %s", dispatched.Format(time.RFC3339Nano), version),
		func(rep liveReport) bool {
			return rep.LastHeartbeat.After(dispatched) && sameLiveVersion(rep.StewardVersion, liveStewardVersion)
		})
	if ids := f.tenantStewards(); len(ids) != 1 || ids[0] != f.stewardID {
		f.fatalf(t, "after the upgrade tenant %s holds stewards %v; want only %s (the upgrade replaces the binary, not the steward)",
			controllerapi.LauncherFlowTenant, ids, f.stewardID)
	}
	t.Logf("phase steward upgrade: record %s committed, controller view %s", f.upgradeID, rep)
}

// phaseFirstLauncher: the current steward places the declared launcher, its
// guard restarts the service and commits, and the steward reports it.
func (f *liveFloorRollout) phaseFirstLauncher(t *testing.T) {
	t.Helper()
	want := sha256Hex(f.bins.rolledOut)
	// The steward places a declared launcher only once its process has run
	// client.LauncherPlacementSettle; then it downloads and verifies it.
	placed := f.waitFixedPath(t, client.LauncherPlacementSettle+3*time.Minute, want, "the current steward to place "+liveRolledOutLauncher+" at the fixed path")
	// The new launcher commits one startup window after the guard's restart; the
	// guard gives up after its commit timeout.
	res := f.waitResult(t, liveLauncherStartupWindow+launcherupdate.DefaultCommitTimeout+time.Minute, launcherupdate.StateCommitted, liveRolledOutLauncher)
	if res.SHA256 != want {
		f.fatalf(t, "the guard committed SHA-256 %s; want the published %s (%s)", res.SHA256, want, liveRolledOutLauncher)
	}
	f.requireFixedPath(t, f.bins.rolledOut, "the committed launcher "+liveRolledOutLauncher)
	rep := f.waitReport(t, 2*liveHeartbeatEvery+time.Minute,
		fmt.Sprintf("a report after the placement (%s) with steward %s, launcher %s and change committed/%s",
			placed.Format(time.RFC3339Nano), liveStewardVersion, liveRolledOutLauncher, liveRolledOutLauncher),
		func(rep liveReport) bool {
			return rep.LastHeartbeat.After(placed) && sameLiveVersion(rep.StewardVersion, liveStewardVersion) &&
				rep.LauncherVersion == liveRolledOutLauncher &&
				rep.ChangeState == string(launcherupdate.StateCommitted) && rep.ChangeVersion == liveRolledOutLauncher
		})
	f.waitGuardSettled(t)
	if cur, version := f.launcherCurrent(), "v"+liveStewardVersion; cur != version {
		f.fatalf(t, "after the launcher change state.json current is %s; want the upgraded steward %s", cur, version)
	}
	t.Logf("phase first launcher: placed by %s, guard committed at %s, controller view %s", placed.Format(time.RFC3339Nano), res.At.Format(time.RFC3339Nano), rep)
}

// phaseTokenRemoved: the service definition holds the placeholder and not the
// token, and checkProcesses holds for the running service.
func (f *liveFloorRollout) phaseTokenRemoved(t *testing.T) {
	t.Helper()
	def := f.definition(t)
	if strings.Contains(def, f.secret) {
		f.fatalf(t, "the registration token is still in %s", liveFloorDefinitionName)
	}
	if !strings.Contains(def, "--regtoken "+liveLegacyTokenPlaceholder) {
		f.fatalf(t, "%s does not hold the placeholder %q where the token was", liveFloorDefinitionName, liveLegacyTokenPlaceholder)
	}
	f.waitFor(t, 30*time.Second, "the service's main process to be launcher "+liveRolledOutLauncher+" and its steward to have no registration token",
		func() (bool, string) { return f.checkProcesses(sha256Hex(f.bins.rolledOut)) })
	t.Logf("phase token removed: %s holds %q, not the token; the running launcher's argv is refreshed by the guard's restart: %t",
		liveFloorDefinitionName, liveLegacyTokenPlaceholder, liveRestartReloadsDefinition)
}

// checkProcesses reports whether the service's main process is not the floor
// launcher's any more and runs the bytes with SHA-256 want, with the placeholder and not the token in its argv where a
// restart reads the definition again (liveRestartReloadsDefinition), and its
// steward child has no registration token in its argv; otherwise what differs.
func (f *liveFloorRollout) checkProcesses(want string) (bool, string) {
	pid, err := liveServiceMainPID()
	if err != nil {
		return false, err.Error()
	}
	if pid == f.floorPID {
		return false, fmt.Sprintf("the main process is still %d, the floor launcher's", pid)
	}
	main, err := liveInspectProcess(pid)
	if err != nil {
		return false, err.Error()
	}
	if sum, err := launcherupdate.FileSHA256(main.image); err != nil || sum != want {
		return false, fmt.Sprintf("main process %d runs %s (%v)", pid, f.describeSHA(sum), err)
	}
	argv := strings.Join(main.args, " ")
	if !strings.Contains(argv, "--child-args") {
		return false, fmt.Sprintf("the argv of main process %d holds no --child-args: %s", pid, f.masked(argv))
	}
	if liveRestartReloadsDefinition {
		if strings.Contains(argv, f.secret) {
			return false, fmt.Sprintf("the argv of main process %d holds the registration token", pid)
		}
		if !strings.Contains(argv, liveLegacyTokenPlaceholder) {
			return false, fmt.Sprintf("the argv of main process %d does not hold %q: %s", pid, liveLegacyTokenPlaceholder, argv)
		}
	}
	child, steward, err := f.stewardChild(pid)
	if err != nil {
		return false, err.Error()
	}
	if len(steward.args) == 0 {
		return false, fmt.Sprintf("the argv of the steward %d is empty", child)
	}
	for _, a := range steward.args {
		if strings.Contains(a, f.secret) || a == "--regtoken" || strings.HasPrefix(a, "--regtoken=") {
			return false, fmt.Sprintf("the steward %d the launcher started is given a registration token", child)
		}
	}
	return true, ""
}

// liveProc is a running process: exe is the path it was started from, args its
// argv, and image a path that reads the bytes it runs (on Windows and macOS the
// file at exe, which holds those bytes unless it was replaced after the start).
type liveProc struct {
	exe, image string
	args       []string
}

// stewardChild returns the child of pid that runs a steward from the launcher
// root's versions/.
func (f *liveFloorRollout) stewardChild(pid int) (int, liveProc, error) {
	versions := filepath.Join(f.h.paths.Root, "versions") + string(filepath.Separator)
	children, err := liveChildPIDs(pid)
	if err != nil {
		return 0, liveProc{}, err
	}
	var seen []string
	for _, child := range children {
		p, err := liveInspectProcess(child)
		if err != nil {
			seen = append(seen, err.Error())
			continue
		}
		if len(p.exe) > len(versions) && strings.EqualFold(p.exe[:len(versions)], versions) {
			return child, p, nil
		}
		seen = append(seen, p.exe)
	}
	return 0, liveProc{}, fmt.Errorf("main process %d has no steward child running from %s; children: %q", pid, versions, seen)
}

// definition returns the text of the installed service definition.
func (f *liveFloorRollout) definition(t *testing.T) string {
	t.Helper()
	def, err := liveServiceDefinition()
	if err != nil {
		f.fatalf(t, "read %s: %v", liveFloorDefinitionName, err)
	}
	return def
}

// launcherCurrent is the current version the launcher state records
// (<root>/state.json), or why it cannot be read.
func (f *liveFloorRollout) launcherCurrent() string {
	b, err := os.ReadFile(filepath.Join(f.h.paths.Root, "state.json")) //nolint:gosec // test: the production launcher root
	if err != nil {
		return "(" + err.Error() + ")"
	}
	var st struct {
		Current string `json:"current"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return "(" + err.Error() + ")"
	}
	return st.Current
}

// upgradeStatus reads the steward upgrade record's status through the
// controller's route.
func (f *liveFloorRollout) upgradeStatus() string {
	rec := f.driver.StewardUpgradeStatus(f.upgradeID)
	var body struct {
		Data struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
		return fmt.Sprintf("(HTTP %d: %s)", rec.Code, rec.Body.String())
	}
	return body.Data.Status
}

// floorDiagnostics is the floor install's state: the service definition, the launcher's
// state files and versions, the upgrade record and the service's main process.
// The token is masked by the caller (liveRollout.masked).
func (f *liveFloorRollout) floorDiagnostics() [][2]string {
	var b strings.Builder
	def, err := liveServiceDefinition()
	fmt.Fprintf(&b, "%s (%v):\n%s\n", liveFloorDefinitionName, err, def)
	for _, name := range []string{"state.json", "current.txt", "previous.txt"} {
		p := filepath.Join(f.h.paths.Root, name)
		fmt.Fprintf(&b, "%s: %s\n", p, liveFileText(p))
	}
	versions := filepath.Join(f.h.paths.Root, "versions")
	fmt.Fprintf(&b, "%s: %s\n", versions, liveListDir(versions))
	if f.upgradeID != "" {
		rec := f.driver.StewardUpgradeStatus(f.upgradeID)
		fmt.Fprintf(&b, "upgrade record %s: HTTP %d %s\n", f.upgradeID, rec.Code, rec.Body.String())
	}
	if pid, err := liveServiceMainPID(); err != nil {
		fmt.Fprintf(&b, "main process: %v\n", err)
	} else {
		p, err := liveInspectProcess(pid)
		fmt.Fprintf(&b, "main process %d: exe %s argv [%s] %v\n", pid, p.exe, strings.Join(p.args, " "), err)
	}
	return [][2]string{{"floor install state", b.String()}}
}

// sameLiveVersion compares two versions with or without the leading v.
func sameLiveVersion(a, b string) bool {
	return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v")
}
