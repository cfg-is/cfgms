// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cfgis/cfgms/cmd/controller/service"
	"github.com/cfgis/cfgms/features/controller/cutover"
	"github.com/cfgis/cfgms/pkg/security"
	"github.com/spf13/cobra"
)

// upgradeRestartMgrFn creates the service.Manager used by cfg controller upgrade
// restart to stage the binary and restart the supervisor. Overridable in tests.
var upgradeRestartMgrFn = func() (service.Manager, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("restart: resolve executable path: %w", err)
	}
	return service.New(exe), nil
}

// upgradeRestartUnitPath is the installed systemd unit inspected by the
// credential preflight. Keep in sync with linuxSystemdUnit in
// cmd/controller/service/manager_linux.go. Overridable in tests.
var upgradeRestartUnitPath = "/etc/systemd/system/cfgms-controller.service"

// checkUnitCredentialsPreflight refuses the side-port candidate start when the
// installed systemd unit loads credentials (ADR-030). A candidate spawned as a
// child of cfg runs outside the unit and never receives them. A missing or
// unreadable unit file skips the check.
func checkUnitCredentialsPreflight() error {
	data, err := os.ReadFile(upgradeRestartUnitPath)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "LoadCredential=") || strings.HasPrefix(line, "LoadCredentialEncrypted=") {
			return fmt.Errorf("restart: unit %s loads systemd credentials (LoadCredential/LoadCredentialEncrypted); "+
				"the side-port candidate started by cfg runs outside the unit and cannot receive them. "+
				"Use the supported procedure instead: (1) copy the new binary to the install path, "+
				"(2) run `systemctl restart cfgms-controller`, "+
				"(3) check GET %s and restore the previous binary by hand if it is not ready",
				upgradeRestartUnitPath, "/api/v1/ready")
		}
	}
	return nil
}

// upgradeRestartSpawnFn creates the ExecProcessHandle for the candidate
// pre-restart probe subprocess. Overridable in tests.
var upgradeRestartSpawnFn = func(binaryPath, configPath string) *cutover.ExecProcessHandle {
	h := cutover.NewExecProcessHandle(binaryPath, configPath)
	h.Stdout = os.Stdout
	h.Stderr = os.Stderr
	return h
}

// Flags / shared state for the cutover subcommands.
var (
	upgradeBinaryPath        string
	upgradeStatePath         string
	upgradeConfigPath        string
	upgradeCandidateAPIAddr  string
	upgradeCandidateTransAdr string
	// upgradeCandidateMetricsAddr is the candidate's own private metrics
	// listener. It has no default: the candidate controller validates it at
	// startup; the CLI only refuses an empty value.
	upgradeCandidateMetricsAddr string
	upgradeCanonicalAPIAddr     string
	upgradeCanonicalTransAdr    string
	upgradeQuarantineWindow     time.Duration
	upgradeSmoketestTimeout     time.Duration
	upgradeStatusJSON           bool
)

// controllerUpgradeCmd is the parent for the upgrade-flow subcommands.
var controllerUpgradeCmd = &cobra.Command{
	Use:   "upgrade",
	Short: "Blue/green upgrade flow for the local cfgms-controller (Issue #1920)",
	Long: `cfg controller upgrade orchestrates a blue/green controller upgrade
via the port-ownership-swap pattern.

EXPERIMENTAL — this is not the supported production upgrade path. The
supported path is the smoketest-gated restart upgrade (cfg controller upgrade
restart, Issue #2015). This port-swap orchestrator is frozen per ADR-007
and will be removed once the restart-gated path is the documented default.

Subcommands:
  upgrade run          Stage a new binary, smoketest it, and cut over (experimental).
  upgrade status       Show which binary is canonical and which is in quarantine.
  upgrade rollback     Restore the previously-quarantined binary as canonical.

State is persisted to --state (default: /var/lib/cfgms/cutover.state.json on
Linux, %ProgramData%\cfgms\cutover.state.json on Windows). The operator
running these commands must have permission to spawn the controller binary.

Run --help on each subcommand for details.`,
}

var controllerUpgradeRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Stage a new controller binary, smoketest, and cut over (EXPERIMENTAL — not the supported path)",
	Long: `EXPERIMENTAL — this subcommand is not the supported production upgrade path.

Use cfg controller upgrade restart (Issue #2015) for the supported
smoketest-gated restart upgrade. This port-swap orchestrator is frozen per
ADR-007 (docs/architecture/decisions/007-controller-upgrade-and-state-externalization.md)
and will be removed once the restart-gated path is the documented default.
Bugs in this subcommand are not prioritised.

Runs the full port-swap cutover orchestration synchronously:

  1. Validate the new binary exists and is executable.
  2. Spawn it on the candidate listen addresses for smoketesting.
  3. Probe its /healthz endpoint until it responds (or smoketest timeout).
  4. Drain the current canonical binary, wait for canonical ports to free,
     stop the smoketest-time candidate, and spawn a fresh instance of the
     new binary on the canonical ports.
  5. Probe the new canonical's readiness.
  6. Park the previous binary as the quarantined rollback target.

The whole flow typically completes in 5-15 seconds. Stewards experience
~1-3 seconds of API unavailability during the port handoff, well under
the 10s AC bound. Configurable timeouts at every stage.

Examples:
  cfg controller upgrade run --binary /opt/cfgms/cfgms-controller-v0.5.11 \
      --config /etc/cfgms/controller.cfg \
      --candidate-metrics-addr 127.0.0.1:9101`,
	RunE: runControllerUpgrade,
}

var controllerUpgradeStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show which controller binary is canonical and which is quarantined",
	RunE:  runControllerUpgradeStatus,
}

var controllerUpgradeRollbackCmd = &cobra.Command{
	Use:   "rollback",
	Short: "Restore the previously-quarantined controller binary as canonical",
	RunE:  runControllerUpgradeRollback,
}

func init() {
	controllerUpgradeRunCmd.Flags().StringVar(&upgradeBinaryPath, "binary", "", "Path to the new cfgms-controller binary (required)")
	controllerUpgradeRunCmd.Flags().StringVar(&upgradeConfigPath, "config", "", "Path to controller.cfg (passed to spawned controllers; required)")
	controllerUpgradeRunCmd.Flags().StringVar(&upgradeStatePath, "state", defaultCutoverStatePath(), "Path to the cutover state file")
	controllerUpgradeRunCmd.Flags().StringVar(&upgradeCanonicalAPIAddr, "canonical-api-addr", ":8080", "Canonical API listen address")
	controllerUpgradeRunCmd.Flags().StringVar(&upgradeCanonicalTransAdr, "canonical-transport-addr", ":4433", "Canonical transport listen address")
	controllerUpgradeRunCmd.Flags().StringVar(&upgradeCandidateAPIAddr, "candidate-api-addr", ":8081", "Candidate API address used during smoketest")
	controllerUpgradeRunCmd.Flags().StringVar(&upgradeCandidateTransAdr, "candidate-transport-addr", ":4434", "Candidate transport address used during smoketest")
	controllerUpgradeRunCmd.Flags().StringVar(&upgradeCandidateMetricsAddr, "candidate-metrics-addr", "", "Candidate private metrics listener address (required); a loopback or private IP and port different from the running controller's metrics_listen_addr")
	controllerUpgradeRunCmd.Flags().DurationVar(&upgradeQuarantineWindow, "quarantine-window", time.Hour, "How long the previous binary stays available for rollback")
	controllerUpgradeRunCmd.Flags().DurationVar(&upgradeSmoketestTimeout, "smoketest-timeout", 30*time.Second, "Cap on the smoketest probe duration")
	_ = controllerUpgradeRunCmd.MarkFlagRequired("binary")
	_ = controllerUpgradeRunCmd.MarkFlagRequired("config")

	controllerUpgradeStatusCmd.Flags().StringVar(&upgradeStatePath, "state", defaultCutoverStatePath(), "Path to the cutover state file")
	controllerUpgradeStatusCmd.Flags().BoolVar(&upgradeStatusJSON, "json", false, "Emit JSON instead of human-readable text")

	controllerUpgradeRollbackCmd.Flags().StringVar(&upgradeStatePath, "state", defaultCutoverStatePath(), "Path to the cutover state file")
	controllerUpgradeRollbackCmd.Flags().StringVar(&upgradeConfigPath, "config", "", "Path to controller.cfg (passed to spawned controllers; required)")
	controllerUpgradeRollbackCmd.Flags().StringVar(&upgradeCanonicalAPIAddr, "canonical-api-addr", ":8080", "Canonical API listen address")
	controllerUpgradeRollbackCmd.Flags().StringVar(&upgradeCanonicalTransAdr, "canonical-transport-addr", ":4433", "Canonical transport listen address")
	controllerUpgradeRollbackCmd.Flags().StringVar(&upgradeCandidateAPIAddr, "candidate-api-addr", ":8081", "Candidate API address used during the rollback handoff")
	controllerUpgradeRollbackCmd.Flags().StringVar(&upgradeCandidateTransAdr, "candidate-transport-addr", ":4434", "Candidate transport address used during the rollback handoff")
	_ = controllerUpgradeRollbackCmd.MarkFlagRequired("config")

	controllerUpgradeCmd.AddCommand(controllerUpgradeRunCmd, controllerUpgradeStatusCmd, controllerUpgradeRollbackCmd)
	controllerCmd.AddCommand(controllerUpgradeCmd)
}

// defaultCutoverStatePath returns the OS-conventional cutover state
// path. Operators can override with --state for testing or non-standard
// installs.
func defaultCutoverStatePath() string {
	if isWindows() {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "cfgms", "cutover.state.json")
	}
	return "/var/lib/cfgms/cutover.state.json"
}

func isWindows() bool { return os.PathSeparator == '\\' }

// loadVerifiedState loads the cutover state file after verifying its owner and
// DACL (Windows only; a no-op elsewhere). A state file that does not exist is
// not an error: LoadPersistedState returns the zero state, as on a fresh install.
func loadVerifiedState(path string) (cutover.PersistedState, error) {
	if _, err := os.Lstat(path); err == nil {
		if err := security.VerifyAdminOnlyPath(path); err != nil {
			return cutover.PersistedState{}, fmt.Errorf("state file %s failed ownership/permission check: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return cutover.PersistedState{}, fmt.Errorf("state file %s not accessible: %w", path, err)
	}
	return cutover.LoadPersistedState(path)
}

// validateStateBinary checks that an executable path read from the state file
// is absolute, names an existing regular file (not a directory, symlink or
// reparse point) and, on Windows, is not writable by non-admin principals.
// The error names the state field.
func validateStateBinary(field, path string) error {
	if path == "" || !filepath.IsAbs(path) {
		return fmt.Errorf("state %s %q is not an absolute path", field, path)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("state %s %q not accessible: %w", field, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state %s %q is a symlink", field, path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("state %s %q is not a regular file", field, path)
	}
	if err := security.VerifyAdminOnlyWritablePath(path); err != nil {
		return fmt.Errorf("state %s %q failed permission check: %w", field, path, err)
	}
	return nil
}

// validateCandidateInputs checks the flags shared by `upgrade run` and
// `upgrade restart` before anything is backed up, read or started: --binary,
// --config and --candidate-metrics-addr must be set, and --binary must name a
// file. The candidate metrics address is only checked for presence; the
// candidate controller validates it as a private listener at startup. prefix
// names the command in the file errors.
func validateCandidateInputs(prefix string) error {
	if upgradeBinaryPath == "" {
		return fmt.Errorf("--binary is required")
	}
	if upgradeConfigPath == "" {
		return fmt.Errorf("--config is required")
	}
	if upgradeCandidateMetricsAddr == "" {
		return fmt.Errorf("--candidate-metrics-addr is required: the candidate needs its own private metrics address (a loopback or private IP and port, different from the running controller's metrics_listen_addr)")
	}
	info, err := os.Stat(upgradeBinaryPath)
	if err != nil {
		return fmt.Errorf("%s: --binary %s not accessible: %w", prefix, upgradeBinaryPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s: --binary %s is a directory, not an executable", prefix, upgradeBinaryPath)
	}
	return nil
}

// runControllerUpgrade is the entry point for `cfg controller upgrade run`.
func runControllerUpgrade(_ *cobra.Command, _ []string) error {
	if err := validateCandidateInputs("upgrade"); err != nil {
		return err
	}

	previous, err := loadVerifiedState(upgradeStatePath)
	if err != nil {
		return fmt.Errorf("upgrade: load state: %w", err)
	}
	canonicalBinary := previous.CanonicalBinary
	if canonicalBinary != "" {
		if err := validateStateBinary("CanonicalBinary", canonicalBinary); err != nil {
			return fmt.Errorf("upgrade: %w", err)
		}
	} else {
		// First-ever upgrade — no previous canonical recorded. Assume
		// the binary currently serving on the canonical ports is at the
		// same path as the one operators have been running by hand.
		// Use the new binary path as the fallback so the cutover can
		// still proceed; the orchestrator just won't have a meaningful
		// rollback target.
		canonicalBinary = upgradeBinaryPath
	}

	current := cutover.NewExecProcessHandle(canonicalBinary, upgradeConfigPath)
	orch, swap, err := newOrchestrator(current)
	if err != nil {
		return err
	}

	ctx, cancel := makeUpgradeContext(2 * time.Minute)
	defer cancel()
	if err := orch.Upgrade(ctx, upgradeBinaryPath); err != nil {
		return fmt.Errorf("upgrade failed: %w", err)
	}

	snap := orch.Status()
	// PortSwapTarget's LastPromoted is the freshly-spawned handle; the
	// orchestrator already promoted it via the SwapTarget contract.
	// Persist + report.
	if err := cutover.SavePersistedState(upgradeStatePath, cutover.SnapshotToPersisted(snap)); err != nil {
		return fmt.Errorf("upgrade succeeded but state persist failed: %w", err)
	}
	_ = swap // exposed for tests via newOrchestrator's return tuple
	fmt.Printf("controller upgrade complete\n")
	fmt.Printf("  canonical:   %s\n", snap.CanonicalBinary)
	fmt.Printf("  quarantined: %s (expires %s)\n", snap.QuarantinedBinary, snap.QuarantineExpiresAt.Format(time.RFC3339))
	return nil
}

// runControllerUpgradeStatus prints the current cutover state.
func runControllerUpgradeStatus(_ *cobra.Command, _ []string) error {
	ps, err := loadVerifiedState(upgradeStatePath)
	if err != nil {
		return fmt.Errorf("status: load state: %w", err)
	}
	if upgradeStatusJSON {
		raw, _ := json.MarshalIndent(ps, "", "  ")
		fmt.Println(string(raw))
		return nil
	}
	if ps.CanonicalBinary == "" {
		fmt.Println("No upgrade state recorded — fresh install or pre-cutover system.")
		return nil
	}
	fmt.Printf("State file:   %s\n", upgradeStatePath)
	fmt.Printf("Canonical:    %s\n", ps.CanonicalBinary)
	fmt.Printf("  Started at: %s\n", ps.CanonicalStartedAt.Format(time.RFC3339))
	if ps.QuarantinedBinary != "" {
		fmt.Printf("Quarantined:  %s\n", ps.QuarantinedBinary)
		fmt.Printf("  Started at: %s\n", ps.QuarantinedStartedAt.Format(time.RFC3339))
		fmt.Printf("  Expires:    %s\n", ps.QuarantineExpiresAt.Format(time.RFC3339))
	} else {
		fmt.Println("Quarantined:  (none — no rollback target available)")
	}
	return nil
}

// runControllerUpgradeRollback restores the quarantined binary as canonical.
func runControllerUpgradeRollback(_ *cobra.Command, _ []string) error {
	if upgradeConfigPath == "" {
		return fmt.Errorf("--config is required")
	}
	ps, err := loadVerifiedState(upgradeStatePath)
	if err != nil {
		return fmt.Errorf("rollback: load state: %w", err)
	}
	if ps.QuarantinedBinary == "" {
		return fmt.Errorf("rollback: no quarantined binary available — was a recent upgrade run?")
	}
	if err := validateStateBinary("QuarantinedBinary", ps.QuarantinedBinary); err != nil {
		return fmt.Errorf("rollback: %w", err)
	}
	if err := validateStateBinary("CanonicalBinary", ps.CanonicalBinary); err != nil {
		return fmt.Errorf("rollback: %w", err)
	}

	// Reconstruct an orchestrator whose canonical points at the
	// currently-serving binary (CanonicalBinary on disk) and whose
	// quarantined slot points at the rollback target.
	currentHandle := cutover.NewExecProcessHandle(ps.CanonicalBinary, upgradeConfigPath)
	orch, _, err := newOrchestrator(currentHandle)
	if err != nil {
		return err
	}
	// Seed quarantined slot via a direct Upgrade(quarantined) → no,
	// that would actually upgrade. Use SetQuarantined helper instead.
	quarantinedHandle := cutover.NewExecProcessHandle(ps.QuarantinedBinary, upgradeConfigPath)
	cutover.SetQuarantinedForRollback(orch, quarantinedHandle, ps.QuarantinedStartedAt, ps.QuarantineExpiresAt)

	ctx, cancel := makeUpgradeContext(1 * time.Minute)
	defer cancel()
	if err := orch.Rollback(ctx); err != nil {
		return fmt.Errorf("rollback failed: %w", err)
	}

	snap := orch.Status()
	if err := cutover.SavePersistedState(upgradeStatePath, cutover.SnapshotToPersisted(snap)); err != nil {
		return fmt.Errorf("rollback succeeded but state persist failed: %w", err)
	}
	fmt.Printf("controller rollback complete — canonical is now %s\n", snap.CanonicalBinary)
	return nil
}

// newOrchestrator wires the production cutover orchestrator with
// ExecProcessHandle-based spawning, PortSwapTarget swap, and
// HTTPSmoketester probing. Returns the orchestrator + the swap target
// (so callers can inspect LastPromoted if needed).
func newOrchestrator(initial *cutover.ExecProcessHandle) (*cutover.Orchestrator, *cutover.PortSwapTarget, error) {
	spawn := func(binaryPath string) cutover.ProcessHandle {
		h := cutover.NewExecProcessHandle(binaryPath, upgradeConfigPath)
		h.Stdout = os.Stdout
		h.Stderr = os.Stderr
		return h
	}
	smoketester := &cutover.HTTPSmoketester{
		ReadyTimeout:   upgradeSmoketestTimeout,
		RequestTimeout: 5 * time.Second,
		SkipTLSVerify:  true, // controller default cert is self-signed
	}
	swap := &cutover.PortSwapTarget{
		PortHandoffTimeout: 5 * time.Second,
		CandidateSpawner:   spawn,
		ReadinessProbe:     smoketester,
	}
	orch := cutover.NewOrchestrator(
		cutover.Config{
			CanonicalAPIAddr:       upgradeCanonicalAPIAddr,
			CanonicalTransportAddr: upgradeCanonicalTransAdr,
			CandidateAPIAddr:       upgradeCandidateAPIAddr,
			CandidateTransportAddr: upgradeCandidateTransAdr,
			CandidateMetricsAddr:   upgradeCandidateMetricsAddr,
			QuarantineWindow:       upgradeQuarantineWindow,
			SmoketestTimeout:       upgradeSmoketestTimeout,
		},
		initial,
		nil, // no Validator yet — bundle signature verification is Issue #1882
		smoketester,
		swap,
		spawn,
	)
	// Story #1921: structured event emission for
	// `cfg controller upgrade history`.
	orch.History = cutover.NewHistory(defaultCutoverHistoryPath())
	return orch, swap, nil
}

// controllerUpgradeRestartCmd is the supported production upgrade path (Issue
// #2015). It replaces the experimental port-swap orchestrator as the
// recommended upgrade procedure.
var controllerUpgradeRestartCmd = &cobra.Command{
	Use:   "restart",
	Short: "Smoketest-gated in-place restart upgrade for the local cfgms-controller (supported path)",
	Long: `cfg controller upgrade restart is the supported production upgrade path (Issue #2015).

Replaces the experimental port-swap orchestrator (cfg controller upgrade run)
as the recommended upgrade procedure. The port-swap orchestrator is frozen per
ADR-007 (docs/architecture/decisions/007-controller-upgrade-and-state-externalization.md)
and will be removed once this restart-gated path is the documented default.

The upgrade proceeds as follows:

  1. Stage the new binary (validate it exists and is not a directory).
  2. Start it on side ports (--candidate-api-addr / --candidate-transport-addr)
     and its own private metrics listener (--candidate-metrics-addr, required).
  3. Probe GET /api/v1/ready — the real-state readiness gate (Issue #2012).
     /api/v1/ready round-trips durable storage; a 200 proves the candidate can
     actually serve. A 503 (storage unreachable) or any non-200 is a gate
     failure; the orchestrator must not promote a binary that cannot serve.
  4. If ready: copy the new binary to the service install path, then restart
     the supervisor (e.g. systemctl restart cfgms-controller). The new binary
     reloads the same durable storage; downtime is bounded by boot + warm-load.
  5. If not ready (before or after restart): retain the previous binary at the
     install path and return an error — keep-previous-binary rollback is automatic.

A deliberately storage-broken binary is rejected at the /api/v1/ready gate and
the previous binary keeps serving.

Examples:
  cfg controller upgrade restart --binary /opt/cfgms/cfgms-controller-v0.5.12 \
      --config /etc/cfgms/controller.cfg \
      --candidate-metrics-addr 127.0.0.1:9101`,
	RunE: runControllerUpgradeRestart,
}

func init() {
	controllerUpgradeRestartCmd.Flags().StringVar(&upgradeBinaryPath, "binary", "", "Path to the new cfgms-controller binary (required)")
	controllerUpgradeRestartCmd.Flags().StringVar(&upgradeConfigPath, "config", "", "Path to controller.cfg (required)")
	controllerUpgradeRestartCmd.Flags().StringVar(&upgradeCanonicalAPIAddr, "canonical-api-addr", ":8080", "Canonical API address (probed after restart)")
	controllerUpgradeRestartCmd.Flags().StringVar(&upgradeCanonicalTransAdr, "canonical-transport-addr", ":4433", "Canonical transport address")
	controllerUpgradeRestartCmd.Flags().StringVar(&upgradeCandidateAPIAddr, "candidate-api-addr", ":8081", "Side port for pre-restart smoketest")
	controllerUpgradeRestartCmd.Flags().StringVar(&upgradeCandidateTransAdr, "candidate-transport-addr", ":4434", "Side transport port for pre-restart smoketest")
	controllerUpgradeRestartCmd.Flags().StringVar(&upgradeCandidateMetricsAddr, "candidate-metrics-addr", "", "Candidate private metrics listener address (required); a loopback or private IP and port different from the running controller's metrics_listen_addr")
	controllerUpgradeRestartCmd.Flags().DurationVar(&upgradeSmoketestTimeout, "smoketest-timeout", 30*time.Second, "Cap on the readiness probe duration")
	_ = controllerUpgradeRestartCmd.MarkFlagRequired("binary")
	_ = controllerUpgradeRestartCmd.MarkFlagRequired("config")

	controllerUpgradeCmd.AddCommand(controllerUpgradeRestartCmd)
}

// runControllerUpgradeRestart implements the supported smoketest-gated in-place
// restart upgrade. See controllerUpgradeRestartCmd.Long for the full algorithm.
func runControllerUpgradeRestart(_ *cobra.Command, _ []string) error {
	if err := validateCandidateInputs("restart"); err != nil {
		return err
	}

	if err := checkUnitCredentialsPreflight(); err != nil {
		return err
	}

	mgr, err := upgradeRestartMgrFn()
	if err != nil {
		return err
	}
	installPath := mgr.InstallPath()

	// Back up the current binary so we can restore it if the post-restart
	// readiness check fails (keep-previous-binary rollback).
	prevBinaryPath := ""
	if _, statErr := os.Stat(installPath); statErr == nil {
		prevBinaryPath = installPath + ".prev"
		if copyErr := copyBinaryForRestart(installPath, prevBinaryPath); copyErr != nil {
			return fmt.Errorf("restart: back up current binary at %s: %w", installPath, copyErr)
		}
	}

	// Stage 1: start the new binary on side ports for the pre-restart probe.
	candidate := upgradeRestartSpawnFn(upgradeBinaryPath, upgradeConfigPath)

	ctx, cancel := makeUpgradeContext(2 * time.Minute)
	defer cancel()

	if err := candidate.Start(ctx, upgradeCandidateAPIAddr, upgradeCandidateTransAdr, upgradeCandidateMetricsAddr); err != nil {
		cleanupRestartBackup(prevBinaryPath)
		return fmt.Errorf("restart: start candidate on side ports: %w", err)
	}

	// Stage 2: probe GET /api/v1/ready on the side port. A 503 (storage
	// unreachable) or any non-200 means the binary cannot serve — reject it.
	smoketester := &cutover.HTTPSmoketester{
		ReadyTimeout:   upgradeSmoketestTimeout,
		RequestTimeout: 5 * time.Second,
		SkipTLSVerify:  true,
	}
	preProbeErr := smoketester.Probe(ctx, candidate, upgradeCandidateAPIAddr, upgradeCandidateTransAdr)

	// Stop the side-port subprocess regardless of probe outcome; it has done its job.
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = candidate.Stop(stopCtx)
	stopCancel()

	if preProbeErr != nil {
		// Pre-restart readiness check failed; install path is untouched.
		cleanupRestartBackup(prevBinaryPath)
		return fmt.Errorf("restart: readiness check failed (previous binary retained at %s): %w",
			installPath, preProbeErr)
	}

	// Stage 3: readiness check passed — stage the binary and restart the service.
	if err := mgr.StageBinaryAndRestart(upgradeBinaryPath, upgradeConfigPath); err != nil {
		// Stage/restart failed; attempt to restore the previous binary.
		if prevBinaryPath != "" {
			if restoreErr := mgr.StageBinaryAndRestart(prevBinaryPath, upgradeConfigPath); restoreErr != nil {
				return fmt.Errorf("restart: stage new binary failed AND restore of previous binary failed — manual intervention required: stage=%v restore=%w", err, restoreErr)
			}
			cleanupRestartBackup(prevBinaryPath)
			return fmt.Errorf("restart: stage new binary failed (restored previous binary at %s): %w", installPath, err)
		}
		return fmt.Errorf("restart: stage new binary failed: %w", err)
	}

	// Stage 4: post-restart readiness check on the canonical port. Waits for
	// the supervisor to bring up the new binary before declaring success.
	postProbeErr := smoketester.Probe(ctx, nil, upgradeCanonicalAPIAddr, upgradeCanonicalTransAdr)
	if postProbeErr != nil {
		if prevBinaryPath != "" {
			if restoreErr := mgr.StageBinaryAndRestart(prevBinaryPath, upgradeConfigPath); restoreErr != nil {
				return fmt.Errorf("restart: post-restart readiness check failed AND restore of previous binary failed — manual intervention required: probe=%v restore=%w", postProbeErr, restoreErr)
			}
			cleanupRestartBackup(prevBinaryPath)
			return fmt.Errorf("restart: post-restart readiness check failed (restored previous binary at %s): %w", installPath, postProbeErr)
		}
		return fmt.Errorf("restart: post-restart readiness check failed: %w", postProbeErr)
	}

	cleanupRestartBackup(prevBinaryPath)
	fmt.Printf("controller restart upgrade complete\n")
	fmt.Printf("  install path: %s\n", installPath)
	fmt.Printf("  new binary:   %s\n", upgradeBinaryPath)
	return nil
}

// copyBinaryForRestart copies src to dst preserving source permissions,
// using an atomic temp-file + rename to avoid partial writes.
func copyBinaryForRestart(src, dst string) error {
	in, err := os.Open(src) //#nosec G304 -- caller validates src
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	srcInfo, err := in.Stat()
	if err != nil {
		return err
	}

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, srcInfo.Mode().Perm()) //#nosec G304 -- tmp derived from install-path backup target, not user input
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// cleanupRestartBackup removes the backup file created before staging. Errors
// are ignored — a stale .prev file is harmless; the important invariant is the
// install-path binary itself.
func cleanupRestartBackup(prevBinaryPath string) {
	if prevBinaryPath != "" {
		_ = os.Remove(prevBinaryPath)
	}
}

func makeUpgradeContext(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
