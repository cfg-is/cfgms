// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/cmd/steward/service"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/steward"
	"github.com/cfgis/cfgms/features/steward/client"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/discovery"
	"github.com/cfgis/cfgms/features/steward/dna"
	"github.com/cfgis/cfgms/features/steward/factory"
	"github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/features/steward/removaljob"
	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	"github.com/cfgis/cfgms/pkg/registration/identity"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/security"
	"github.com/cfgis/cfgms/pkg/version"

	// Import logging providers to register them
	_ "github.com/cfgis/cfgms/pkg/logging/providers/file"

	// Import secrets providers to register them
	_ "github.com/cfgis/cfgms/pkg/secrets/providers/steward"
)

// ControllerURL is the controller address baked in at build time via ldflags.
// Set during build: go build -ldflags "-X main.ControllerURL=https://ctrl.example.com"
// For deployments where the binary is not rebuilt per controller, pass
// --controller-url at install time (ADR-013 §3, Issue #1517).
var ControllerURL string

// SecurityProfile is stamped by release builds. Canonical public-beta builds
// set this to "public-beta"; direct `go build` remains an explicitly
// non-public development build.
var SecurityProfile = "development"

const (
	securityProfileDevelopment = "development"
	securityProfileTest        = "test"
	securityProfilePublicBeta  = "public-beta"
)

func publicBetaSecurityEnabled() (bool, error) {
	compiled := strings.TrimSpace(SecurityProfile)
	if compiled == "" {
		compiled = securityProfileDevelopment
	}
	envProfile := strings.TrimSpace(os.Getenv("CFGMS_SECURITY_PROFILE"))

	valid := func(profile string) bool {
		switch profile {
		case securityProfileDevelopment, securityProfileTest, securityProfilePublicBeta:
			return true
		default:
			return false
		}
	}
	if !valid(compiled) {
		return false, fmt.Errorf("invalid compiled security profile %q", compiled)
	}
	if envProfile != "" && !valid(envProfile) {
		return false, fmt.Errorf("invalid CFGMS_SECURITY_PROFILE %q", envProfile)
	}
	if compiled == securityProfilePublicBeta &&
		envProfile != "" && envProfile != securityProfilePublicBeta {
		return false, fmt.Errorf("CFGMS_SECURITY_PROFILE cannot downgrade compiled public-beta security profile to %q", envProfile)
	}
	return compiled == securityProfilePublicBeta || envProfile == securityProfilePublicBeta, nil
}

// TrustSource identifies the enrollment channel that established the trust anchor.
// Higher values denote stronger assurance. A steward never silently accepts a
// weaker source than it was built or enrolled for (ADR-013 §3, Issue #1517).
type TrustSource int

const (
	trustSourceTOFU          TrustSource = 1 // first-registration CA pin
	trustSourceInstallPinned TrustSource = 2 // --controller-ca at install time
	trustSourceCompileBaked  TrustSource = 3 // URL baked via ldflags
)

// rejectedReadmissionRetry is how long a steward whose re-admission the
// controller refused waits before asking again (Issue #4532).
var rejectedReadmissionRetry = time.Hour

// pendingReadmissionPoll is how often a steward whose re-admission is queued for
// operator approval checks for the outcome (Issue #4669). It is short and does not
// back off: the connection is not failing, so an approval should take effect
// within seconds rather than after the connect loop's exponential backoff. Each
// wait is jittered by ±20% (pendingReadmissionWait) so a fleet re-admitting at
// once — a cloned image, a mass archive — does not poll in lockstep.
var pendingReadmissionPoll = 15 * time.Second

// pendingReadmissionWait returns poll jittered uniformly across [0.8, 1.2) × poll.
func pendingReadmissionWait(poll time.Duration) time.Duration {
	return poll*4/5 + randomJitter(poll*2/5)
}

// connectFuncT is the signature of the controller connect function, injectable
// for testing so tests can simulate a controller-unreachable condition without
// touching the network. Production code always uses registerAndConnect. (Issue #2034)
type connectFuncT func(
	ctx context.Context,
	token, controllerURL string,
	trustSrc TrustSource,
	installCAPEM string,
	ks identity.KeyStore,
	publicBeta bool,
	logger logging.Logger,
) (*client.TransportClient, error)

// subsystemState tracks which named subsystems are ready. The heartbeat loop
// reads this to report "degraded" while subsystems are still pending and
// "healthy" once they all attach. Thread-safe. (Issue #2034)
type subsystemState struct {
	mu       sync.Mutex
	degraded map[string]struct{}
	// reasons mirrors degraded as machine-readable heartbeat reasons. It is
	// handed to the transport client once connected (UseHealthReasons).
	reasons *client.HealthReasonRegistry
}

// subsystemPendingReasonCode is the heartbeat reason code for a subsystem that
// has not attached yet.
const subsystemPendingReasonCode = "subsystem.pending"

func newSubsystemState() *subsystemState {
	return &subsystemState{degraded: make(map[string]struct{}), reasons: client.NewHealthReasonRegistry()}
}

func (s *subsystemState) markDegraded(subsystem string) {
	s.mu.Lock()
	s.degraded[subsystem] = struct{}{}
	s.reasons.Set(subsystem, subsystemPendingReasonCode, "subsystem not ready")
	s.mu.Unlock()
}

func (s *subsystemState) markHealthy(subsystem string) {
	s.mu.Lock()
	delete(s.degraded, subsystem)
	s.reasons.Clear(subsystem)
	s.mu.Unlock()
}

// errConnectPanicked is the fixed error a recovered connect panic becomes; the
// recovered value is never part of it.
var errConnectPanicked = errors.New("controller connect attempt panicked")

// connectGuarded runs one connect attempt under recover so a panic inside it
// ends that attempt, not the process: the panic is logged (sanitized), recorded
// as a "controller" heartbeat reason with a fixed message, and returned as an
// ordinary connect failure that the retry loop backs off on. The reason clears
// when a later attempt succeeds (markHealthy). runtime.Goexit is not intercepted.
func connectGuarded(s *subsystemState, logger logging.Logger, connect func() (*client.TransportClient, error)) (tc *client.TransportClient, err error) {
	defer func() {
		if r := recover(); r != nil {
			logger.Error("Controller connect attempt panicked; recovered",
				"operation", "connect_panic",
				"panic", logging.SanitizeLogValue(fmt.Sprint(r)))
			s.reasons.Set("controller", "panic", "controller recovered from a panic")
			tc, err = nil, errConnectPanicked
		}
	}()
	return connect()
}

// errTrustDowngrade is the trust-source downgrade rejection of checkTrustDowngrade
// and tryReconnectWithStoredIdentity.
var errTrustDowngrade = errors.New("trust downgrade rejected")

// isTrustDowngrade reports whether err is errTrustDowngrade: an integrity decision
// that must not be silently retried (Issue #2034). It compares the error value, not
// its text.
func isTrustDowngrade(err error) bool {
	return errors.Is(err, errTrustDowngrade)
}

// status returns "degraded" when any tracked subsystem is not yet ready,
// "healthy" when all subsystems have attached. Called by the heartbeat loop.
func (s *subsystemState) status() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.degraded) > 0 {
		return string(steward.StatusDegraded)
	}
	return string(steward.StatusHealthy)
}

func trustModeString(ts TrustSource) string {
	switch ts {
	case trustSourceCompileBaked:
		return "compile-baked"
	case trustSourceInstallPinned:
		return "install-pinned"
	case trustSourceTOFU:
		return "tofu"
	default:
		return "unknown"
	}
}

func trustSourceFromMode(mode string) TrustSource {
	switch mode {
	case "compile-baked":
		return trustSourceCompileBaked
	case "install-pinned":
		return trustSourceInstallPinned
	case "tofu":
		return trustSourceTOFU
	default:
		return 0
	}
}

// computeCAPEMFingerprint returns the SHA-256 hex fingerprint of the DER bytes
// of caPEM, which must hold exactly one CERTIFICATE block and no other data.
func computeCAPEMFingerprint(caPEM string) (string, error) {
	_, fp, err := service.CanonicalCAPEM(caPEM)
	return fp, err
}

// resolveTrustSource determines the effective trust level and controller URL.
//
// Rules (ADR-013 §3):
//   - compile-baked: no installURL supplied — use compiledURL
//   - install-pinned: installURL and installCA both non-empty
//   - tofu: installURL non-empty, installCA empty
func resolveTrustSource(compiledURL, installURL, installCA string) (TrustSource, string, error) {
	if installURL == "" {
		if compiledURL == "" {
			return 0, "", fmt.Errorf("controller URL not set: binary must be built with " +
				"-ldflags \"-X main.ControllerURL=https://your-controller.example.com\". " +
				"See docs/deployment/ for build instructions")
		}
		return trustSourceCompileBaked, compiledURL, nil
	}
	if installCA != "" {
		return trustSourceInstallPinned, installURL, nil
	}
	return trustSourceTOFU, installURL, nil
}

// checkTrustDowngrade rejects an enroll attempt that would weaken the trust
// anchor recorded in id. Also rejects a same-level re-enroll with a different CA.
func checkTrustDowngrade(current TrustSource, currentCAPEM string, id *StewardIdentity) error {
	stored := trustSourceFromMode(id.TrustMode)
	if stored == 0 {
		return nil
	}
	if current < stored {
		return fmt.Errorf("%w: enrolled with %s (level %d); "+
			"cannot re-enroll with %s (level %d) — wipe identity to change trust anchor",
			errTrustDowngrade, id.TrustMode, stored, trustModeString(current), current)
	}
	if current >= trustSourceInstallPinned && id.CAPinFingerprint != "" && currentCAPEM != "" {
		fp, err := computeCAPEMFingerprint(currentCAPEM)
		if err != nil {
			return fmt.Errorf("compute CA fingerprint for downgrade check: %w", err)
		}
		if fp != id.CAPinFingerprint {
			return fmt.Errorf("already enrolled; re-pin requires wipe + re-enroll")
		}
	}
	return nil
}

// verifyPersistedCA re-validates a persisted CA PEM on load: it must hold exactly
// one CERTIFICATE block and, when pin is non-empty, re-derive to the pinned
// fingerprint. It returns the canonical single-certificate PEM. A persisted CA
// that fails either check is refused, never trusted.
func verifyPersistedCA(caPEM, pin string) (string, error) {
	canonical, fp, err := service.CanonicalCAPEM(caPEM)
	if err != nil {
		return "", fmt.Errorf("persisted CA rejected: %w", err)
	}
	if pin != "" && !strings.EqualFold(fp, pin) {
		return "", fmt.Errorf("persisted CA rejected: fingerprint does not match pin; re-pin requires wipe + re-enroll")
	}
	return canonical, nil
}

// repairPersistedCA returns the canonical single-certificate PEM for raw. When
// raw holds more than the pinned certificate (old persisted state) and the pinned
// certificate is one of its blocks, only that certificate is kept; otherwise the
// persisted CA is refused.
func repairPersistedCA(raw, pin string) (string, error) {
	if canonical, err := verifyPersistedCA(raw, pin); err == nil {
		return canonical, nil
	}
	if pin == "" {
		return "", fmt.Errorf("persisted CA rejected: not a single certificate and no pin to repair against")
	}
	rest := []byte(raw)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(cert.Raw)
		if strings.EqualFold(hex.EncodeToString(sum[:]), pin) {
			return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), nil
		}
	}
	return "", fmt.Errorf("persisted CA rejected: pinned certificate not present; re-pin requires wipe + re-enroll")
}

// repairPersistedCAFile validates the CA file at path against pin and rewrites it
// in place to the canonical single certificate when it holds extra material. A
// missing file is not an error. It returns the canonical PEM.
func repairPersistedCAFile(path, pin string) (string, error) {
	// #nosec G304 -- path is the installer CA path or an administrator override.
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read persisted CA: %w", err)
	}
	canonical, err := repairPersistedCA(string(data), pin)
	if err != nil {
		return "", err
	}
	if canonical == string(data) {
		return canonical, nil
	}
	if err := service.ReplaceCACertFile(path, []byte(canonical)); err != nil {
		return "", fmt.Errorf("repair persisted CA: %w", err)
	}
	return canonical, nil
}

// checkFirstRegistrationCA enforces the baked controller root list on the CA a
// controller presents at first registration. Without a baked list it is a
// no-op (TOFU behaviour is unchanged). With one, the CA's fingerprint must be
// in the list; a malformed baked list or an absent CA fails closed.
func checkFirstRegistrationCA(caPEM string) error {
	fps, err := bakedRootFingerprints()
	if errors.Is(err, errNoBakedRoot) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("first registration refused: %w", err)
	}
	if caPEM == "" {
		return fmt.Errorf("first registration refused: controller presented no CA certificate to check against the baked root list")
	}
	fp, err := computeCAPEMFingerprint(caPEM)
	if err != nil {
		return fmt.Errorf("first registration refused: compute controller CA fingerprint: %w", err)
	}
	if !slices.Contains(fps, fp) {
		return fmt.Errorf("first registration refused: controller CA fingerprint %s is not in the baked controller root list", fp)
	}
	return nil
}

// establishControllerCATrust applies the controller-CA trust rules for an
// approved registration before its identity is persisted. An enrolled steward
// takes only its pinned root (controller_root.go). A first registration is checked
// against the baked root list (Issue #5730). Then the CA pin is recorded for the
// TOFU and install-pinned modes (recordControllerCAPin).
func establishControllerCATrust(
	reg *approvedRegistration,
	persistedID *StewardIdentity,
	certStoreDir string,
	trustSrc TrustSource,
	installCAPEM string,
	priorCAPinFingerprint string,
	logger logging.Logger,
) error {
	if err := acceptEnrolledRoot(reg, certStoreDir, trustSrc, installCAPEM); err != nil {
		return err
	}
	if reg.rootAccepted {
		persistedID.CACertPEM = reg.CACert
		return recordAcceptedRoot(reg.CACert, persistedID, trustSrc)
	}
	// A build carrying a baked root list refuses, at first registration, a
	// controller CA that is not in it (Issue #5730). Nothing is persisted.
	if priorCAPinFingerprint == "" && (trustSrc == trustSourceTOFU || trustSrc == trustSourceCompileBaked) {
		if err := checkFirstRegistrationCA(reg.CACert); err != nil {
			return err
		}
	}
	return recordControllerCAPin(reg, persistedID, trustSrc, installCAPEM, logger)
}

// recordControllerCAPin records the CA pin fingerprint for install-pinned and
// TOFU modes. On TOFU it rewrites reg.CACert and persistedID.CACertPEM to the
// verified canonical re-encoding.
func recordControllerCAPin(
	reg *approvedRegistration,
	persistedID *StewardIdentity,
	trustSrc TrustSource,
	installCAPEM string,
	logger logging.Logger,
) error {
	switch trustSrc {
	case trustSourceTOFU:
		if reg.CACert != "" {
			if err := pinTOFUCA(platformCACertPath(), reg.CACert, persistedID); err != nil {
				return fmt.Errorf("TOFU CA pin failed: %w", err)
			}
			// Persist and trust only the verified single-certificate re-encoding.
			canonicalPEM, _, cerr := service.CanonicalCAPEM(reg.CACert)
			if cerr != nil {
				return fmt.Errorf("TOFU CA pin failed: %w", cerr)
			}
			reg.CACert = canonicalPEM
			persistedID.CACertPEM = canonicalPEM
		}
	case trustSourceInstallPinned:
		if installCAPEM != "" {
			fp, fpErr := computeCAPEMFingerprint(installCAPEM)
			if fpErr == nil {
				persistedID.CAPinFingerprint = fp
			} else {
				logger.Warn("Failed to compute install CA fingerprint; CAPinFingerprint not recorded", "error", fpErr)
			}
		}
	}
	return nil
}

// pinTOFUCA pins the controller CA on first TOFU enrollment. On first call it
// records the fingerprint in id and writes the CA to caPath at 0444 (public,
// immutable). On subsequent calls it verifies the CA matches the pinned value.
func pinTOFUCA(caPath, caPEM string, id *StewardIdentity) error {
	canonicalPEM, fp, err := service.CanonicalCAPEM(caPEM)
	if err != nil {
		return fmt.Errorf("compute TOFU CA fingerprint: %w", err)
	}
	if id.CAPinFingerprint != "" {
		if fp != id.CAPinFingerprint {
			return fmt.Errorf("already enrolled; re-pin requires wipe + re-enroll")
		}
		return repairPinnedCA(caPath, id)
	}
	id.CAPinFingerprint = fp
	if caPath != "" {
		// #nosec G301 -- the steward service must traverse this directory to
		// read the public TOFU-pinned CA certificate; it contains no private key.
		if err := os.MkdirAll(filepath.Dir(caPath), 0755); err != nil {
			return fmt.Errorf("create TOFU CA cert directory: %w", err)
		}
		if err := service.ReplaceCACertFile(caPath, []byte(canonicalPEM)); err != nil {
			return fmt.Errorf("write TOFU CA cert: %w", err)
		}
	}
	return nil
}

// repairPinnedCA brings older persisted state of a pinned identity (a CA file or an
// identity holding more than the pinned certificate) back to the canonical single
// certificate, or refuses it.
func repairPinnedCA(caPath string, id *StewardIdentity) error {
	if caPath != "" {
		if _, err := repairPersistedCAFile(caPath, id.CAPinFingerprint); err != nil {
			return err
		}
	}
	if id.CACertPEM == "" {
		return nil
	}
	repaired, err := repairPersistedCA(id.CACertPEM, id.CAPinFingerprint)
	if err != nil {
		return err
	}
	id.CACertPEM = repaired
	return nil
}

func main() {
	// Read the launcher's child-only marker before anything can start a
	// process that would inherit it (legacy_regtoken.go).
	launcherChild = consumeLauncherChildMarker()

	// On Windows: detect if launched by the Service Control Manager and run as
	// a Windows service. This must happen before any cobra / flag parsing.
	if checkAndRunAsWindowsService() {
		return
	}

	rootCmd := buildRootCommand()
	if err := rootCmd.Execute(); err != nil {
		os.Exit(commandExitStatus(err))
	}
}

// buildRootCommand constructs the cobra command tree for cfgms-steward.
func buildRootCommand() *cobra.Command {
	var (
		configPath    string
		regTokenFile  string
		controllerURL string
	)

	root := &cobra.Command{
		Use:     "cfgms-steward",
		Version: version.Short(),
		Short:   "CFGMS Steward — endpoint configuration management agent",
		Long: fmt.Sprintf(`CFGMS Steward %s

Manages the local endpoint configuration on behalf of a CFGMS controller.

Entry paths:
  cfgms-steward --regtoken-file PATH Run in foreground, token read from a root-only file
  cfgms-steward --config path.cfg    Run in standalone mode
  cfgms-steward install --regtoken-file PATH  Install as OS service
  cfgms-steward                      Interactive mode (prompts for token)`, version.Short()),
		// SilenceUsage prevents cobra printing usage on every error.
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRootCommand(cmd, regTokenFile, controllerURL, configPath)
		},
	}

	// Flags used by the root command (foreground run mode).
	root.Flags().StringVar(&configPath, "config", "", "Path to configuration file (enables standalone mode)")
	root.Flags().StringVar(&regTokenFile, "regtoken-file", "", "Path to a root-only file holding the registration token")
	root.Flags().StringVar(&controllerURL, "controller-url", "", "Controller URL (overrides compile-time URL; set at install time via service definition)")

	// A token on the command line is visible in the process list. The root
	// command accepts --regtoken only from a floor-installed service definition
	// and ignores its value (legacy_regtoken.go); subcommands do not define it,
	// and the error for it points at the file form. Child commands inherit this
	// handler.
	addLegacyTokenFlag(root)
	root.SetFlagErrorFunc(regtokenFlagError)

	// Subcommands.
	root.AddCommand(
		buildInstallCommand(),
		buildUninstallCommand(),
		buildStatusCommand(),
		buildPrepareImageCommand(),
		buildDexSpikeCommand(),
		buildLauncherGuardCommand(),
		buildAgentRemovalCommand(),
	)

	return root
}

// rootRunInteractive is the interactive mode the root command enters; tests
// substitute it so they never prompt.
var rootRunInteractive = runInteractive

// runRootCommand implements the default (foreground) run behaviour.
// When no meaningful flags are provided it enters interactive mode, unless a
// current launcher started this process as its steward child (launcherChild):
// a floor-installed service definition may leave it no flags once the launcher
// drops the legacy --regtoken pair, and it then runs as a service steward from
// its stored identity. version.EnvStewardLauncherManaged alone is not enough:
// scripts and installers the steward runs inherit it.
func runRootCommand(cmd *cobra.Command, regTokenFile, controllerURL, configPath string) error {
	legacyToken, err := checkLegacyTokenFlag(cmd, regTokenFile, logging.NewLogger(logLevelFromEnv()))
	if err != nil {
		return err
	}
	// Interactive mode: no flags set and no subcommand selected.
	noFlags := regTokenFile == "" && configPath == "" && !legacyToken
	if noFlags && !launcherChild {
		return rootRunInteractive()
	}

	// The token is read into memory only; it is never placed in process arguments.
	// A refused token file does not stop the steward: with no stored identity it
	// waits for a usable token (waitForEnrollment).
	regToken := startupTokenFromFile(regTokenFile)

	ctx, cancel := context.WithCancel(withRegTokenFile(context.Background(), regTokenFile))
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		cancel()
	}()

	return rootRunSteward(ctx, regToken, controllerURL, configPath)
}

// rootRunSteward is the steward entry the root command calls; tests substitute
// it to observe the resolved token without connecting to a controller.
var rootRunSteward = runSteward

// runSteward starts the steward with the given configuration and blocks until
// ctx is cancelled. It is called from both the root cobra command and the
// Windows service handler.
func runSteward(ctx context.Context, regToken, controllerURL, configPath string) error {
	// A launcher change that is still pending needs its guard. Starting it does
	// not depend on the controller or the data directory. It runs beside the
	// start, never before it: EnsureGuard may wait for a guard that is still
	// running (up to runningGuardWait), and the steward must not wait to reach
	// the controller.
	go ensureLauncherGuardAtStart(ctx, logging.NewLogger(logLevelFromEnv()))
	return runStewardInternal(ctx, regToken, controllerURL, configPath, nil)
}

// stewardLogDir returns the file-logging directory from CFGMS_LOG_DIR, falling
// back to /tmp/cfgms with a warning on the early stderr logger.
func stewardLogDir(earlyLog *log.Logger) string {
	logDir := os.Getenv("CFGMS_LOG_DIR")
	if logDir == "" {
		logDir = "/tmp/cfgms"
		earlyLog.Printf("WARNING: CFGMS_LOG_DIR not set; using /tmp/cfgms — set for production deployments")
	}
	return logDir
}

// newStartupSubsystemState builds the subsystem tracker the steward starts
// with: controller and DNA degraded until they first succeed, plus a degraded
// run_account reason naming the account and the rights it lacks when the
// steward runs under a non-default account (the default account sets none).
func newStartupSubsystemState(logger logging.Logger) *subsystemState {
	subsysState := newSubsystemState()
	subsysState.markDegraded("controller") // degraded until first connect succeeds
	subsysState.markDegraded("dna")        // degraded until initial DNA collection succeeds
	reportRunAccount(subsysState.reasons, probeRunAccount(runAccountProbeDirs()), logger)
	return subsysState
}

// ensureLauncherGuardAtStart starts the guard of a pending launcher change
// whose guard is gone (for example after a reboot); the guard exits on its own
// when another guard holds its lock (ADR-013 Amendment 1, point 6). It does
// nothing for a steward no launcher supervises. A failure is logged, never fatal.
func ensureLauncherGuardAtStart(ctx context.Context, logger logging.Logger) {
	if err := client.EnsureLauncherGuard(ctx); err != nil {
		logger.Warn("Could not start the guard for a pending launcher change",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// runStewardInternal is the testable core of runSteward. cf is the connect
// function; when nil, registerAndConnect is used. Tests inject a failing stub
// to simulate controller-unreachable conditions without network I/O. (Issue #2034)
func runStewardInternal(ctx context.Context, regToken, controllerURL, configPath string, cf connectFuncT) error {
	if cf == nil {
		cf = registerAndConnect
	}

	// ── Early stderr logger ───────────────────────────────────────────────────
	// Active BEFORE the file logging provider is initialised so that boot-time
	// failures are never silent (no more 0-byte log files on fast-exit). (Issue #2034)
	earlyLog := log.New(os.Stderr, "[cfgms-steward] ", log.Ltime|log.Lmsgprefix)
	earlyLog.Printf("starting (pid %d)", os.Getpid())

	// ── Data directory lockdown ───────────────────────────────────────────────
	// Windows only: restrict %ProgramData%\cfgms to SYSTEM and Administrators
	// before anything is written to it (CFGMS_LOG_DIR may sit below it) and
	// before the pinned CA, cert store or device key are read from it. Uses a
	// console logger so its diagnostics never land in the tree being locked.
	// A refusal does not end the process: it raises the tamper latch, and the
	// steward reports it on a report-only link (tamper_alarm.go) without reading
	// config, module cache or token from the directory.
	// Once the check has completed, a registered, launcher-managed steward
	// starts replacing the registration token a floor-installed service
	// definition still holds (lockDownDataDirAtStart).
	consoleLogger := logging.NewLogger(logLevelFromEnv())
	latch, regToken := lockDownDataDirAtStart(regToken, consoleLogger)

	// ── File logging provider ─────────────────────────────────────────────────
	// Best-effort: if the file provider fails, fall back to a stdout logger so
	// the process continues instead of dying with a 0-byte log file. (Issue #2034)
	// Not started while latched by a data directory refusal: the log directory
	// may sit inside the refused tree.
	logger := consoleLogger
	closeLogging := func() {}
	loggingStarted := false
	defer func() { closeLogging() }()

	alarm := newTamperAlarm(latch, consoleLogger, controllerURL)

	for {
		if latch.isLatched() {
			released, err := alarm.run(ctx)
			if err != nil {
				return err
			}
			if !released {
				return nil
			}
			regToken = ""
			continue
		}
		if !loggingStarted {
			loggingStarted = true
			logger, closeLogging = startFileLogging(earlyLog)
			alarm.logger = logger
		}

		// ── gRPC transport registration flow ─────────────────────────────────
		// A stored identity is enough to start: with an empty token the steward
		// connects on the identity. This runs after the data directory check
		// above, so the identity is only read from a checked data directory.
		// With no usable identity, token or config, resolveStartupIdentity keeps
		// the steward running until a token appears or an identity is stored.
		var storedID *StewardIdentity
		var waitErr error
		regToken, storedID, waitErr = resolveStartupIdentity(ctx, regToken, configPath, logger)
		if regToken == "" && storedID == nil {
			return runStandaloneOrStop(ctx, configPath, waitErr, logger)
		}
		facts, fault, scanErr := scanStartupTamper(storedID, controllerURL, logger)
		if scanErr != nil {
			return scanErr
		}
		if fault != nil {
			latch.raise(fault.code)
			regToken = ""
			continue
		}
		relatch, rekey, err := runControllerConnected(ctx, regToken, facts, cf, latch, logger)
		var again bool
		if again, regToken = afterConnected(relatch, rekey, latch.isLatched(), err, regToken); !again {
			return err
		}
	}
}

// lockDownDataDirAtStart runs the data directory check and opens the tamper
// latch. A refused directory raises the latch, and the token is returned empty:
// it is never used from a tampered directory. Otherwise regToken is returned
// as it is, and, when the latch is clear, the removal of the registration
// token from a floor-installed service definition starts in the background
// (startLegacyTokenRemoval). The removal reads the stored identity, so it
// starts only after the check has completed and never from a refused or
// latched directory; it runs beside the start, never before it.
func lockDownDataDirAtStart(regToken string, logger logging.Logger) (*tamperLatch, string) {
	dirErr := dataDirCheck(logger)
	latch := openTamperLatch(certStoreDirResolver(), logger)
	if dirErr != nil {
		latch.raise(cpTypes.ReasonCodeTamperDataDir)
		return latch, ""
	}
	if !latch.isLatched() {
		startLegacyTokenRemoval(logger)
	}
	return latch, regToken
}

// startFileLogging initialises the file logging provider and returns the logger
// and the function that flushes and closes it.
func startFileLogging(earlyLog *log.Logger) (logging.Logger, func()) {
	logDir := stewardLogDir(earlyLog)
	loggingConfig := &logging.LoggingConfig{
		Provider:          "file",
		Level:             logLevelFromEnv(),
		ServiceName:       "steward",
		Component:         "main",
		TenantIsolation:   true,
		EnableCorrelation: true,
		EnableTracing:     true,
		AsyncWrites:       true,
		BatchSize:         100,
		FlushInterval:     5 * time.Second,
		RetentionDays:     30,
		Config: map[string]interface{}{
			"directory": logDir,
		},
	}

	if err := logging.InitializeGlobalLogging(loggingConfig); err != nil {
		// File provider unavailable (e.g. /tmp not writable at early boot).
		// Log to stderr and continue with a stdout fallback — process liveness
		// must not depend on the log subsystem being ready. (Issue #2034)
		earlyLog.Printf("WARNING: file logging unavailable (%v); using stdout fallback", err)
		return logging.NewLogger(logLevelFromEnv()), func() {}
	}
	(&logging.TelemetryBridge{}).Initialize()
	logging.InitializeGlobalLoggerFactory("steward", "main")
	// Flush and close the logger when runStewardInternal returns so that
	// buffered entries (AsyncWrites=true) reach disk before os.Exit fires.
	return logging.ForComponent("steward"), func() {
		if mgr := logging.GetGlobalLoggingManager(); mgr != nil {
			_ = mgr.Close()
		}
	}
}

// runControllerConnected connects to the controller and runs until ctx ends. It
// returns relatch=true when the steward must start over from the latch: the
// controller locked it or lifted the refusal of a pull, or a connect attempt hit a
// trust downgrade. The tamper alarm runs next when the latch holds, else a new
// connect. It returns
// rekey=true when the device key became unusable and the broken-trust fallback
// began: the caller connects again with the same token.
func runControllerConnected(ctx context.Context, regToken string, facts startupFacts, cf connectFuncT, latch *tamperLatch, logger logging.Logger) (relatch, rekey bool, err error) {
	publicBeta, installCAPEM, trustSrc, resolvedURL := facts.publicBeta, facts.installCAPEM, facts.trustSrc, facts.resolvedURL
	if regToken != "" {
		logger.Info("Using registration token for auto-registration (gRPC transport mode)",
			"operation", "registration_init",
			"token_prefix", logging.RedactedID(regToken))
	}

	// Derive a cancellable context so a pushed binary upgrade can request a
	// graceful self-exit (the launcher then re-execs the staged binary).
	// Cancelling runCtx flows into <-runCtx.Done() below, driving the clean
	// Disconnect+return path — no hard os.Exit. The parent ctx (signal/SCM
	// stop) still cancels runCtx too. (Issue #2001)
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	// ── Subsystem state tracker ───────────────────────────────────────────
	// Tracks which subsystems are ready so the heartbeat can report the real
	// health state instead of a hardcoded "healthy". (Issue #2034)
	subsysState := newStartupSubsystemState(logger)

	// Initialise device identity key store before registration so the refresh
	// handshake path (Issue #2094) has a stable key available. Failure here is
	// non-fatal: initial registration still works; only the refresh path is disabled.
	ks, ksErr := openDeviceKeyStore(runCtx, certStoreDirResolver(), logger)
	if ksErr != nil {
		logger.Warn("Failed to open device identity key store; registration-refresh disabled", "error", logging.SanitizeLogValue(ksErr.Error()))
		ks = nil
	}

	logStoredIdentityStart(logger)

	// ── Non-fatal controller connect with exponential backoff ─────────────
	// A connect failure at boot (network not up, controller not reachable) is
	// a not-ready condition. The steward marks itself degraded and retries in
	// the background instead of exiting. Process liveness is never gated on
	// controller availability. (Issue #2034)
	connectedCh := make(chan *client.TransportClient, 1)
	tamperCh := make(chan *tamperFault, 1)
	// Shared with the identity lifecycle runner: a connect attempt and a
	// certificate renewal never run at the same time.
	var connectMu sync.Mutex
	// Read once, before the goroutine starts: the loop below can outlive
	// runStewardInternal's caller, so it must not re-read the package var.
	rejectedRetry := rejectedReadmissionRetry
	pendingPoll := pendingReadmissionPoll
	go (&controllerConnectLoop{
		ctx: runCtx,
		connect: func() (*client.TransportClient, error) {
			return cf(runCtx, regToken, resolvedURL, trustSrc, installCAPEM, ks, publicBeta, logger)
		},
		subsys:        subsysState,
		mu:            &connectMu,
		rejectedRetry: rejectedRetry,
		pendingPoll:   pendingPoll,
		connectedCh:   connectedCh,
		tamperCh:      tamperCh,
		logger:        logger,
	}).run()

	// Block until connected or shutdown signal — the launcher startup window
	// (#2033) handles known-good gating; this just ensures we stay alive.
	var transportCl *client.TransportClient
	select {
	case transportCl = <-connectedCh:
	case <-runCtx.Done():
		logger.Info("Shutdown before controller connection established",
			"operation", "steward_shutdown")
		return false, false, nil
	case fault := <-tamperCh:
		// A connect attempt hit a tamper refusal: latch and go back to the alarm.
		latch.raise(fault.code)
		return true, false, nil
	}

	// Wire real health state into the periodic heartbeat so the controller
	// can distinguish "started but subsystems pending" from "fully healthy".
	// Must be called before loops start so the first periodic heartbeat uses
	// the correct status. (Issue #2034)
	transportCl.SetStatusFunc(subsysState.status)
	// Share the subsystem reasons with the client so the heartbeat carries
	// why the steward is degraded, alongside components that set their own.
	transportCl.UseHealthReasons(subsysState.reasons)

	// Wire the graceful-shutdown trigger used after a successful
	// push_steward_binary swap. Pass runCtx so the upgrade grace-delay timer
	// watches the process lifecycle (cancelled only on SCM stop / signal /
	// runCancel) for early-exit, NOT a per-command context. (Issue #2001, #2003)
	transportCl.SetShutdownFunc(runCtx, runCancel)

	// A TamperState{locked: true} latches the host: it stays report-only across
	// restarts until the controller restores it (tamper_alarm.go).
	controllerState := watchControllerLock(transportCl, latch)
	watchRepairWhileNotLocked(transportCl, latch)

	logger.Info("Steward registered and connected successfully via gRPC transport",
		"operation", "registration_complete",
		"steward_id", transportCl.GetStewardID(),
		"tenant_id", transportCl.GetTenantID())

	logger.Info("Running in gRPC controller-connected mode",
		"operation", "steward_mode",
		"mode", "grpc_transport")

	// Collect and publish DNA so the controller's steward record carries
	// `os`, `hostname`, `arch`, etc. — selectors like `os:windows` and
	// `cfg steward run-command --target …` depend on the controller
	// having received a non-empty DNA snapshot. Without this one-shot
	// publish, the controller's steward record stays at its registration-
	// time defaults (empty DNA) and every selector matches zero stewards.
	// Failures are non-fatal — the steward stays usable for config
	// convergence even if DNA publication is briefly unavailable; the
	// controller will pick up DNA on the next convergence-driven publish
	// in publishConfigStatus. On success the DNA subsystem is marked healthy
	// so the heartbeat transitions from degraded to healthy. (Issue #2034)
	// Publish the FULL composite DNA (hardware + module). Using the composite
	// collector — not a raw host-only dna.Collector — is essential: a host-only
	// publish here runs after config apply and would delta-clobber the module
	// DNA (cluster:*, vm:*) the config-apply publish just sent (#2520).
	if pubErr := transportCl.PublishCurrentDNA(runCtx); pubErr != nil {
		// DNA subsystem stays degraded; the refresh loop retries on each tick.
		logger.Warn("Initial DNA publish failed; controller selectors may match no stewards until the next convergence-driven publish",
			"error", logging.SanitizeLogValue(pubErr.Error()))
	} else {
		subsysState.markHealthy("dna")
		logger.Info("Initial DNA snapshot published")
	}
	// The snapshot above can lack the facts of the slow collection, which the
	// first collection starts in the background. Send the DNA again when it ends.
	transportCl.StartCompleteDNAPublish(runCtx)

	// Check for launcher-written upgrade flag files and emit lifecycle events.
	// Must run before the heartbeat loop so the controller learns commit/rollback
	// status on the first heartbeat after a restart. (Issue #1943)
	checkUpgradeFlagFiles(runCtx, certStoreDirResolver(), transportCl, logger)

	// Start scheduled convergence loop. The initial interval defaults to
	// 30 minutes. When the controller delivers a cfg, the loop reads
	// converge_interval from it and resets the ticker accordingly.
	// sync_config commands from the controller also trigger immediate
	// convergence as an out-of-band optimization on top of the schedule.
	transportCl.StartConvergenceLoop(runCtx)

	// Start periodic DNA refresh loop. Re-collects system attributes on
	// the configured interval and publishes delta updates so the controller
	// fleet view stays current without requiring a full reconnect. (Issue #1915)
	transportCl.StartDNARefreshLoop(runCtx)

	// Keep the client certificate current for as long as the process runs:
	// renew inside the renewal window and re-dial on this same client.
	restart := &brokenTrustRestart{dir: certStoreDirResolver(), token: regToken, trustSrc: trustSrc, ks: ks, cancel: runCancel, logger: logger}
	go newConnectedIdentityLifecycle(transportCl, ks, resolvedURL, trustSrc, installCAPEM, logger, &connectMu, rejectedRetry, pendingPoll, restart).Run(runCtx)

	// Wait for context cancellation (signal, SCM stop, or a pushed-upgrade
	// graceful self-exit request via SetShutdownFunc → runCancel).
	again := waitAndDisconnect(runCtx, controllerState, transportCl, logger)
	if restart.Requested() && ctx.Err() == nil {
		return false, true, nil
	}
	return again, false, nil
}

// newConnectedIdentityLifecycle builds the runner that keeps the client
// certificate current. A device key that becomes unusable starts the
// broken-trust fallback through restart.
func newConnectedIdentityLifecycle(
	tc *client.TransportClient,
	ks identity.KeyStore,
	controllerURL string,
	trustSrc TrustSource,
	installCAPEM string,
	logger logging.Logger,
	mu *sync.Mutex,
	rejectedRetry, pendingPoll time.Duration,
	restart *brokenTrustRestart,
) *identityLifecycle {
	return &identityLifecycle{
		tc:                  tc,
		ks:                  ks,
		certStoreDir:        certStoreDirResolver(),
		controllerURL:       controllerURL,
		trustSrc:            trustSrc,
		installCAPEM:        installCAPEM,
		logger:              logger,
		mu:                  mu,
		rejectedRetry:       rejectedRetry,
		pendingPoll:         pendingPoll,
		onDeviceKeyUnusable: restart.onDeviceKeyUnusable,
	}
}

// refusalLiftedPause is the shortest wait before a steward replaces its client
// after the controller lifted the refusal of a pull; up to as much again is added at
// random. It keeps a steward whose pulls are refused again and again from
// reconnecting in a tight loop, and the stewards that one fault of the controller
// refused from reconnecting together. A variable so tests can shorten it.
var refusalLiftedPause = 5 * time.Second

// awaitDisconnect blocks until this client has to be disconnected and returns
// whether the steward goes on after that: false when ctx ended.
func awaitDisconnect(ctx context.Context, controllerState <-chan bool, logger logging.Logger) bool {
	select {
	case <-ctx.Done():
	case locked := <-controllerState:
		if locked {
			logger.Warn("Controller locked this host; holding report-only until it is restored",
				"operation", "tamper_relatch")
			return true
		}
		wait := refusalLiftedPause + randomJitter(refusalLiftedPause)
		logger.Info("Controller refused a pull and now reports this host not locked; connecting again",
			"operation", "refusal_lifted_reconnect", "retry_in", wait)
		if sleepUnlessDone(ctx, wait) {
			return true
		}
	}
	logger.Info("Shutdown signal received, disconnecting...",
		"operation", "steward_shutdown")
	return false
}

// disconnectLimit is the time the disconnect of a client is given. The steward opens its
// next connection only after the disconnect. A variable so tests can shorten it.
var disconnectLimit = 15 * time.Second

// waitAndDisconnect blocks until ctx ends, the controller locks this host or it
// lifts the refusal of a pull (watchControllerLock), then disconnects. It returns
// whether the steward goes on: false when ctx ended.
func waitAndDisconnect(ctx context.Context, controllerState <-chan bool, transportCl *client.TransportClient, logger logging.Logger) bool {
	again := awaitDisconnect(ctx, controllerState, logger)

	disconnectCtx, disconnectCancel := context.WithTimeout(context.Background(), disconnectLimit)
	defer disconnectCancel()
	if err := transportCl.Disconnect(disconnectCtx); err != nil {
		logger.Error("Error during transport disconnect",
			"operation", "transport_disconnect",
			"error", logging.SanitizeLogValue(err.Error()))
	}

	logger.Info("Steward shutdown completed", "operation", "steward_shutdown", "status", "completed")
	return again
}

// controllerConnectLoop is the non-fatal background connect with backoff: it
// retries until it connects (sent on connectedCh), hits a trust downgrade
// (sent on tamperCh) or ctx ends.
type controllerConnectLoop struct {
	ctx           context.Context
	connect       func() (*client.TransportClient, error)
	subsys        *subsystemState
	mu            *sync.Mutex
	rejectedRetry time.Duration
	pendingPoll   time.Duration
	connectedCh   chan<- *client.TransportClient
	tamperCh      chan<- *tamperFault
	logger        logging.Logger
}

func (l *controllerConnectLoop) run() {
	backoff := 5 * time.Second
	const maxBackoff = 5 * time.Minute
	for {
		if l.ctx.Err() != nil {
			return
		}
		l.mu.Lock()
		tc, connErr := connectGuarded(l.subsys, l.logger, l.connect)
		l.mu.Unlock()
		if connErr == nil {
			l.subsys.markHealthy("controller")
			l.connectedCh <- tc
			return
		}
		if l.ctx.Err() != nil {
			return
		}
		wait, isBackoff, stop := l.retryWait(connErr, backoff)
		if stop || !sleepUnlessDone(l.ctx, wait) {
			return
		}
		if isBackoff {
			backoff = nextConnectBackoff(backoff, maxBackoff)
		}
	}
}

// retryWait classifies a connect failure. It returns how long to wait before
// the next attempt, whether that wait is the exponential backoff, and whether
// the loop must stop.
func (l *controllerConnectLoop) retryWait(connErr error, backoff time.Duration) (wait time.Duration, isBackoff bool, stop bool) {
	// Security refusals are never silently retried, but they never stop
	// the steward either (Issue #4532): it logs loudly and asks again at
	// a slow interval, so it recovers without anyone at the device once
	// the cause is resolved.
	switch {
	case errors.Is(connErr, registration.ErrRefreshRejected):
		// The controller refused re-admission (revoked, tenant policy, or an
		// operator rejected it). The refusal holds, but the steward keeps
		// asking at a slow interval so a later approval needs no one at the
		// device (Issue #4532).
		l.logger.Error("Controller refused re-admission; asking again later",
			"operation", "connect_rejected",
			"error", logging.SanitizeLogValue(connErr.Error()),
			"retry_in", l.rejectedRetry)
		return l.rejectedRetry, false, false
	case errors.Is(connErr, registration.ErrRefreshPending):
		// Re-admission is queued for operator approval: nothing is wrong
		// with the connection, so check for the outcome at a short fixed
		// interval and leave the backoff for genuine failures — an approval
		// then takes effect within seconds (Issue #4669).
		wait := pendingReadmissionWait(l.pendingPoll)
		l.logger.Info("Re-admission awaiting operator approval; checking again shortly",
			"operation", "connect_pending",
			"retry_in", wait)
		return wait, false, false
	case isTrustDowngrade(connErr):
		// The configured trust source is weaker than the one this steward
		// enrolled with — a possible man-in-the-middle signal, so it will not
		// connect with it. It raises the tamper alarm and does not retry: the
		// latch holds until the controller restores the host.
		l.logger.Error("Trust-anchor downgrade refused; not connecting with a weaker trust source",
			"operation", "connect_trust_downgrade",
			"error", logging.SanitizeLogValue(connErr.Error()))
		l.tamperCh <- &tamperFault{code: cpTypes.ReasonCodeTamperTrustDowngrade}
		return 0, false, true
	}
	l.logger.Warn("Controller connection failed; running in degraded mode, will retry",
		"operation", "connect_retry",
		"error", logging.SanitizeLogValue(connErr.Error()),
		"backoff", backoff)
	return backoff, true, false
}

// sleepUnlessDone waits for d. It returns false when ctx ended first.
func sleepUnlessDone(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// runStandaloneOrStop handles startup without a token or identity: standalone
// mode when --config was provided, otherwise the outcome of the wait for
// enrollment (enrollmentWaitResult).
func runStandaloneOrStop(ctx context.Context, configPath string, waitErr error, logger logging.Logger) error {
	if configPath != "" {
		return runStandalone(ctx, configPath, logger)
	}
	return enrollmentWaitResult(waitErr, logger)
}

// runStandalone runs the steward in standalone mode from the --config file at
// configPath until ctx is cancelled, then stops it.
func runStandalone(ctx context.Context, configPath string, logger logging.Logger) error {
	legacyLogger := logging.GetLogger()
	s, err := steward.NewStandalone(configPath, legacyLogger)
	if err != nil {
		return fmt.Errorf("failed to create standalone steward: %w", err)
	}
	logger.Info("Starting steward in standalone mode",
		"operation", "steward_start", "mode", "standalone", "config_path", configPath)

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.Start(ctx)
	}()

	<-ctx.Done()
	logger.Info("Shutdown signal received", "operation", "steward_shutdown")

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer stopCancel()
	if stopErr := s.Stop(stopCtx); stopErr != nil {
		logger.Error("Error during shutdown", "operation", "steward_shutdown", "error", stopErr.Error())
	}

	if startErr := <-errCh; startErr != nil && startErr != context.Canceled {
		logger.Error("Steward start failed", "operation", "steward_run", "error", startErr.Error())
		return fmt.Errorf("steward start failed: %w", startErr)
	}

	logger.Info("Steward shutdown completed", "operation", "steward_shutdown", "status", "completed")
	return nil
}

// buildInstallCommand builds the `cfgms-steward install` subcommand.
func buildInstallCommand() *cobra.Command {
	var regTokenFile, controllerURL, caCertPath, fingerprint string

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Copy binary to platform path and register as OS service",
		Long: `Install copies the cfgms-steward binary to the platform-standard location
and registers it as a persistent OS service that starts automatically on boot.

Platforms:
  Windows  C:\Program Files\CFGMS\cfgms-steward.exe  (Windows Service)
  Linux    /usr/local/bin/cfgms-steward               (systemd)
  macOS    /usr/local/bin/cfgms-steward               (launchd)

Requires elevated privileges (Administrator on Windows, root on Linux/macOS).
Install is idempotent: running it again updates the binary and restarts the service.
It refuses while a remote removal of the agent is running, and removes what an
earlier removal left.

--regtoken-file is required. The token file is checked (root-only on
Linux/macOS, SYSTEM and Administrators only on Windows) and its content is
copied to the service's own root-only token file.

The controller CA issues the controller's TLS certificate, and the steward verifies
that certificate before it registers. Pass the controller CA certificate with
--controller-ca, unless this host already has it in its system trust store or from
an earlier install.

Compile-baked URL (default — binary built with -ldflags; the build carries the URL,
not the controller CA certificate):

  cfgms-steward install --regtoken-file /path/to/token \
    --controller-ca /path/to/ca.crt \
    --fingerprint HEXFP

Install-pinned (controller CA supplied at install, self-hosted deployments — ADR-013 §3):

  cfgms-steward install --regtoken-file /path/to/token \
    --controller-url https://ctrl.example.com \
    --controller-ca /path/to/ca.crt \
    --fingerprint HEXFP

TOFU — trust-on-first-use (lab environments; the controller CA certificate must
already be in this host's system trust store):

  cfgms-steward install --regtoken-file /path/to/token \
    --controller-url https://ctrl.example.com`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInstall(regTokenFile, controllerURL, caCertPath, fingerprint)
		},
	}

	cmd.Flags().StringVar(&regTokenFile, "regtoken-file", "", "Path to a root-only file holding the registration token (required)")
	cmd.Flags().StringVar(&controllerURL, "controller-url", "", "Controller URL (install-pinned and TOFU modes; omit to use compile-time URL)")
	cmd.Flags().StringVar(&caCertPath, "controller-ca", "", "Path to controller CA certificate PEM file (needed unless this host already has it)")
	cmd.Flags().StringVar(&fingerprint, "fingerprint", "", "Expected SHA-256 fingerprint of the CA certificate (hex, from controller --init output)")

	return cmd
}

// buildUninstallCommand builds the `cfgms-steward uninstall` subcommand.
func buildUninstallCommand() *cobra.Command {
	var purge, all bool

	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and remove the OS service",
		Long: `Uninstall stops the running cfgms-steward service and removes the service
definition from the OS service manager. With --purge the installed binary and
the registration token file are also deleted. A plain uninstall keeps the token
file so a reinstall (for example after image preparation) can register again.

With --purge --all the agent is removed completely: program and module folders, staging and temporary files,
the certificates, device keys and secrets, the controller CA file, logs, the
service account, the event log source and the installer registration. The device
must enroll again to be managed. On a host that also runs a controller, only the
steward's own files go. What modules configured on the device stays. The cfg CLI and its files are never touched. On Windows,
run a copy of the binary from a folder outside the install folder.

Requires elevated privileges (Administrator on Windows, root on Linux/macOS).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUninstall(purge, all)
		},
	}

	cmd.Flags().BoolVar(&purge, "purge", false, "Also remove the installed binary and the registration token file")
	cmd.Flags().BoolVar(&all, "all", false, "With --purge: remove everything, including the device identity (the device must enroll again)")

	return cmd
}

// buildStatusCommand builds the `cfgms-steward status` subcommand.
func buildStatusCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show service state, install path, and controller URL",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runStatus()
		},
	}
}

// runInstall performs the install operation for the current platform.
func runInstall(regTokenFile, controllerURL, caCertPath, fingerprint string) error {
	if regTokenFile == "" {
		return fmt.Errorf("--regtoken-file is required")
	}
	// Read the token file before the elevation check so a bad file fails
	// before any privileged step.
	regToken, readErr := service.ReadTokenFile(regTokenFile)
	if readErr != nil {
		return readErr
	}
	return installWithToken(regToken, controllerURL, caCertPath, fingerprint)
}

// installWithToken installs the service with a registration token already held
// in memory (read from a token file, or typed at the interactive prompt).
func installWithToken(regToken, controllerURL, caCertPath, fingerprint string) error {

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to determine executable path: %w", err)
	}

	var caCertPEM string
	if caCertPath != "" {
		data, readErr := os.ReadFile(caCertPath) //#nosec G304 -- path from --controller-ca flag, admin-controlled
		if readErr != nil {
			return fmt.Errorf("failed to read CA cert file %s: %w", caCertPath, readErr)
		}
		caCertPEM = string(data)
	}

	mgr := newServiceManager(exe)

	if !mgr.IsElevated() {
		return fmt.Errorf("install requires elevated privileges\n" +
			"  Windows: right-click the binary and select 'Run as administrator'\n" +
			"  Linux/macOS: re-run with sudo")
	}

	// The job of an earlier removal would remove the new installation.
	if err := withdrawRemovalJob(); err != nil {
		if errors.Is(err, removaljob.ErrRemovalRunning) {
			return fmt.Errorf("%w on this device: wait until it ends, then install again", err)
		}
		return fmt.Errorf("failed to remove what an earlier removal left: %w", err)
	}

	return mgr.Install(regToken, controllerURL, caCertPEM, fingerprint)
}

// runUninstall performs the uninstall operation for the current platform.
func runUninstall(purge, all bool) error {
	if all && !purge {
		return fmt.Errorf("--all requires --purge")
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to determine executable path: %w", err)
	}

	mgr := service.New(exe)

	if !mgr.IsElevated() {
		return fmt.Errorf("uninstall requires elevated privileges\n" +
			"  Windows: right-click the binary and select 'Run as administrator'\n" +
			"  Linux/macOS: re-run with sudo")
	}

	return uninstallWith(mgr, exe, purge, all)
}

// uninstallWith is runUninstall once the caller's rights are checked.
func uninstallWith(mgr service.Manager, exe string, purge, all bool) error {
	if all {
		return runFullRemoval(exe, mgr)
	}
	return mgr.Uninstall(purge)
}

// runStatus prints the current service state. It runs without elevated privileges
// and names each value that needs them.
func runStatus() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to determine executable path: %w", err)
	}

	status, err := service.New(exe).Status()
	if err != nil {
		return fmt.Errorf("failed to query service status: %w", err)
	}
	printStatus(os.Stdout, status, platformCACertPath())
	return nil
}

// printStatus writes the status output for status and the controller CA file at
// caPath to out.
func printStatus(out io.Writer, status *service.ServiceStatus, caPath string) {
	text := fmt.Sprintf("CFGMS Steward %s\n\n", version.Short()) +
		fmt.Sprintf("  Service name:  %s\n", status.ServiceName) +
		fmt.Sprintf("  Install path:  %s\n", status.InstallPath) +
		fmt.Sprintf("  Controller:    %s\n", controllerStatusLine(status)) +
		fmt.Sprintf("  Controller CA: %s\n", controllerCAStatusLine(caPath)) +
		fmt.Sprintf("  Root CA:       %s\n", bakedRootStatusLine()) +
		fmt.Sprintf("  Status:        %s\n", serviceStateLine(status))
	if !status.Installed && status.InstalledErr == nil {
		text += "\n  To install: cfgms-steward install --regtoken-file PATH\n"
	}
	_, _ = io.WriteString(out, text)
}

// controllerStatusLine renders the controller address with its source. The address
// in the service definition wins over the built-in one, as in resolveTrustSource.
func controllerStatusLine(status *service.ServiceStatus) string {
	switch {
	case status.ControllerURLErr != nil:
		return cannotBeRead(status.ControllerURLErr)
	case status.ControllerURL != "":
		return status.ControllerURL + " (installed service)"
	case ControllerURL != "":
		return ControllerURL + " (built into the binary)"
	default:
		return "(not set: no --controller-url in an installed service, and no address built into the binary)"
	}
}

// controllerCAStatusLine renders the path and SHA-256 fingerprint of the
// controller CA certificate at path, or "none" when there is no file.
func controllerCAStatusLine(path string) string {
	data, err := os.ReadFile(path) //#nosec G304 -- the fixed controller CA path of this platform
	if errors.Is(err, os.ErrNotExist) {
		return "none"
	}
	if err != nil {
		return cannotBeRead(err)
	}
	fingerprint, err := computeCAPEMFingerprint(string(data))
	if err != nil {
		return fmt.Sprintf("%s (not a usable CA certificate file: %v)", path, err)
	}
	return fmt.Sprintf("%s (SHA-256 %s)", path, fingerprint)
}

// serviceStateLine renders whether the service is installed and runs.
func serviceStateLine(status *service.ServiceStatus) string {
	switch {
	case status.InstalledErr != nil:
		return cannotBeRead(status.InstalledErr)
	case !status.Installed:
		return "not installed"
	case status.RunningErr != nil:
		return "installed; whether it runs " + cannotBeRead(status.RunningErr)
	case status.Running:
		return "running"
	default:
		return "stopped"
	}
}

// cannotBeRead renders a value that exists or may exist but could not be read.
func cannotBeRead(err error) string {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Sprintf("cannot be read, root or Administrator is needed (%v)", err)
	}
	return fmt.Sprintf("cannot be read (%v)", err)
}

// controllerURLOrUnknown returns the compile-time controller URL or a
// human-friendly placeholder when the binary was built without one.
func controllerURLOrUnknown() string {
	if ControllerURL == "" {
		return "(not set — binary built without -ldflags \"-X main.ControllerURL=...\")"
	}
	return ControllerURL
}

// promptRegistrationToken prompts for the registration token on out and reads
// it from in. When in is a terminal the token is read without echo so it does
// not linger in scrollback or session transcripts; otherwise (piped input) it
// is read as a line from reader, which wraps in. The token is never written to
// out.
func promptRegistrationToken(in io.Reader, reader *bufio.Reader, out io.Writer) (string, error) {
	_, _ = fmt.Fprint(out, "Registration token: ")

	var raw string
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		b, err := term.ReadPassword(int(f.Fd()))
		_, _ = fmt.Fprintln(out) // the user's Enter was not echoed
		if err != nil {
			return "", fmt.Errorf("failed to read registration token: %w", err)
		}
		raw = string(b)
	} else {
		line, err := reader.ReadString('\n')
		if err != nil && (err != io.EOF || line == "") {
			return "", fmt.Errorf("failed to read registration token: %w", err)
		}
		raw = line
	}

	token := strings.TrimSpace(raw)
	if token == "" {
		return "", fmt.Errorf("registration token cannot be empty")
	}
	return token, nil
}

// runInteractive enters the interactive terminal UI shown when the binary is
// launched with no arguments (including Windows double-click).
//
// Flow:
//  1. Print header with version
//  2. Prompt for registration token
//  3. Offer: [1] Install as service  [2] Run once  [3] Exit
//  4. Execute chosen action
func runInteractive() error {
	reader := bufio.NewReader(os.Stdin)

	fmt.Printf("CFGMS Steward %s\n\n", version.Short())
	fmt.Printf("Controller: %s\n\n", controllerURLOrUnknown())

	token, err := promptRegistrationToken(os.Stdin, reader, os.Stdout)
	if err != nil {
		return err
	}

	fmt.Println()
	fmt.Println("  [1] Install as service (recommended)")
	fmt.Println("  [2] Run once (foreground)")
	fmt.Println("  [3] Exit")
	fmt.Println()
	fmt.Print("Choice: ")

	choice, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("failed to read choice: %w", err)
	}
	choice = strings.TrimSpace(choice)

	fmt.Println()

	switch choice {
	case "1":
		return installWithToken(token, "", "", "")
	case "2":
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigChan
			cancel()
		}()

		fmt.Println("Running in foreground. Press Ctrl+C to stop.")
		return runSteward(ctx, token, "", "")
	case "3", "":
		fmt.Println("Exiting.")
		return nil
	default:
		return fmt.Errorf("invalid choice %q — enter 1, 2, or 3", choice)
	}
}

// logLevelFromEnv reads CFGMS_LOG_LEVEL and returns the uppercased level string.
// Accepts debug, info, warn, error (case-insensitive). Returns "INFO" for empty
// or unrecognised values.
func logLevelFromEnv() string {
	switch strings.ToLower(os.Getenv("CFGMS_LOG_LEVEL")) {
	case "debug", "info", "warn", "error":
		return strings.ToUpper(os.Getenv("CFGMS_LOG_LEVEL"))
	default:
		return "INFO"
	}
}

// resolveControllerHTTPSBaseURL returns the controller HTTPS REST base URL used by the
// desired_version self-fetch path (Issue #2833) and the operator revocation manifest
// fetch. CFGMS_CONTROLLER_HTTPS_URL wins when set; an invalid value yields "" and never
// falls back. When unset it defaults to controllerURL if that is an https URL, and ""
// otherwise (for example a bare QUIC host:port). The base carries no trust of its own:
// the self-fetch pins its host to the transport host, and the manifest is verified
// against the controller CA roots whatever host serves it.
func resolveControllerHTTPSBaseURL(controllerURL string, logger logging.Logger) string {
	if raw := strings.TrimSpace(os.Getenv("CFGMS_CONTROLLER_HTTPS_URL")); raw != "" {
		base := httpsBaseOf(raw)
		if base == "" {
			logger.Warn("CFGMS_CONTROLLER_HTTPS_URL is set but not a valid https URL; self-fetch and revocation manifest fetch disabled",
				"value", logging.SanitizeLogValue(raw))
		}
		return base
	}
	return httpsBaseOf(strings.TrimSpace(controllerURL))
}

// httpsBaseOf normalizes raw to scheme://host[:port], or "" when it is not an https URL with a host.
func httpsBaseOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

// buildHTTPConfig constructs an HTTPConfig from environment variables and the provided arguments.
func buildHTTPConfig(controllerURL string, timeout time.Duration, logger logging.Logger) *registration.HTTPConfig {
	return buildHTTPConfigWithPlatformPath(controllerURL, timeout, platformCACertPath(), logger)
}

// buildHTTPConfigWithPlatformPath is the testable core of buildHTTPConfig.
// platformPath is injected so tests can exercise all CA-resolution cases without
// depending on whether /etc/cfgms/controller-ca.crt exists on the host (e.g. self-hosted CI runners).
func buildHTTPConfigWithPlatformPath(controllerURL string, timeout time.Duration, platformPath string, logger logging.Logger) *registration.HTTPConfig {
	return &registration.HTTPConfig{
		ControllerURL: controllerURL,
		Timeout:       timeout,
		CACertPath:    doResolveRegistrationCACertPath(logger, platformPath),
		Logger:        logger,
	}
}

// buildHTTPConfigForInstallPinned returns an HTTPConfig that pins the TLS CA
// exclusively to installCAPEM with no web-PKI fallback (ADR-013 §3, Issue #1517).
func buildHTTPConfigForInstallPinned(controllerURL string, timeout time.Duration, installCAPEM string, logger logging.Logger) *registration.HTTPConfig {
	return &registration.HTTPConfig{
		ControllerURL: controllerURL,
		Timeout:       timeout,
		CAPEM:         installCAPEM,
		Logger:        logger,
	}
}

// resolveRegistrationCACertPath returns the first CA cert path that exists on disk,
// checking in priority order: env var override, platform-standard installer path,
// then empty string (system trust store). See doResolveRegistrationCACertPath for logic.
func resolveRegistrationCACertPath(logger logging.Logger) string {
	return doResolveRegistrationCACertPath(logger, platformCACertPath())
}

// doResolveRegistrationCACertPath is the testable core of resolveRegistrationCACertPath.
// platformPath is injected so tests can exercise all priority levels without root access.
func doResolveRegistrationCACertPath(logger logging.Logger, platformPath string) string {
	// Priority 1: explicit env var override.
	if envPath := os.Getenv("CFGMS_HTTP_CA_CERT_PATH"); envPath != "" {
		// #nosec G703 -- this process-start environment value is controlled by
		// the steward administrator/service definition, not a remote request.
		if _, err := os.Stat(envPath); err == nil {
			return envPath
		}
		logger.Warn("CFGMS_HTTP_CA_CERT_PATH set but file not found, falling through", "path", envPath)
	}

	// Priority 2: platform-standard path written by the installer.
	if _, err := os.Stat(platformPath); err == nil {
		logger.Info("Using platform-standard CA cert path", "path", platformPath)
		return platformPath
	}

	// Priority 3: no cert found; caller uses system trust store.
	logger.Info("No CA cert found; using system trust store")
	return ""
}

// platformCACertPath returns the controller CA file of this host. Tests point it at a
// temporary directory.
var platformCACertPath = defaultPlatformCACertPath

// defaultPlatformCACertPath returns the OS-specific path where the installer writes
// the controller CA cert, mirroring the path convention used by the install package.
func defaultPlatformCACertPath() string {
	switch runtime.GOOS {
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return filepath.Join(programData, "cfgms", "controller-ca.crt")
	default: // linux and darwin
		return "/etc/cfgms/controller-ca.crt"
	}
}

// approvedRegistration holds the fields returned by the controller after a successful
// registration — either an immediate HTTP 200 or a manual-review poll approval.
// This allows connectWithApprovedRegistration to serve both paths without duplication.
type approvedRegistration struct {
	StewardID        string
	TenantID         string
	Group            string
	TransportAddress string
	ClientCert       string
	// ClientKey holds the steward's locally generated private key PEM (Issue
	// #3780, #3781) — never a value read off the wire. For the immediate-approval
	// and manual-review poll-approval paths it comes from RegistrationResponse's /
	// RegistrationStatusResponse's local (non-wire) ClientKeyPEM field, populated
	// by the registration client from the keypair it generated for the CSR. For
	// the registration-refresh path it comes from the fresh keypair
	// refreshAndConnect generates locally before submitting the refresh CSR.
	ClientKey   string
	CACert      string
	ServerCert  string
	SigningCert string
	// SigningCertPEMs and OverlapExpiresAt are the signing trust set of a
	// re-admission (readmittedSigningTrust). They are stored and used for this
	// process. A registration leaves them empty.
	SigningCertPEMs  []string
	OverlapExpiresAt *time.Time
	DeviceID         string // stable device identity ID (Issue #2094)
	IdentityKeyPub   string // base64 public key: raw for ed25519, PKIX DER for ecdsa-p256 (Issue #2094)
	// KeyAlgorithm and KeyProtectionLevel describe the device key (ADR-034 §7).
	KeyAlgorithm       string
	KeyProtectionLevel string
	// IssuerChain is the PEM-concatenated chain from ClientCert's direct issuer up
	// to (but not including) CACert (Issue #3778). Empty for a self-hosted,
	// root-only controller.
	IssuerChain string
	// rootAccepted is set once CACert passed the comparison with the pinned root of
	// an enrolled steward (controller_root.go).
	rootAccepted bool
}

// loadConnectedRuntimeConfig loads the local configuration of a connected
// steward. With no local file it returns the defaults an empty file gets, so
// installed modules load under the default module trust mode; the public-beta
// profile then requires signed ad-hoc commands on top. A file that is rejected
// is returned as an error, never as defaults.
func loadConnectedRuntimeConfig(publicBeta bool) (stewardconfig.StewardConfig, error) {
	cfg, err := stewardconfig.LoadConfiguration("")
	if err != nil {
		if !errors.Is(err, stewardconfig.ErrNoConfiguration) {
			// A configuration that failed to parse or validate is never used,
			// in any security profile: the decoded value may carry settings
			// (e.g. module_trust.mode: bypass) that validation rejected.
			if publicBeta {
				return stewardconfig.StewardConfig{}, fmt.Errorf("public-beta connected configuration is invalid: %w", err)
			}
			return stewardconfig.StewardConfig{}, fmt.Errorf("connected configuration is invalid: %w", err)
		}
		cfg = stewardconfig.DefaultConfiguration()
		if publicBeta {
			cfg.Steward.ScriptSigning = stewardconfig.ScriptSigningConfig{
				Policy:             stewardconfig.ScriptSigningPolicyOptional,
				RequireSignedAdhoc: true,
			}
		}
		return cfg, nil
	}
	if publicBeta && !cfg.Steward.ScriptSigning.RequireSignedAdhoc {
		return cfg, fmt.Errorf("public-beta connected configuration rejects require_signed_adhoc: false or omitted")
	}
	return cfg, nil
}

// registerAndConnect registers the steward using HTTP REST API
// and then establishes gRPC-over-QUIC connections for ongoing communication.
// Both control plane and data plane use the transport_address from the registration response.
//
// On restart with a valid stored cert and identity, HTTP registration is skipped
// and the steward reconnects directly using the persisted credentials (Issue #1719).
//
// When the steward's mTLS cert is expired but a stored identity and device identity key
// exist, registerAndConnect tries the registration-refresh handshake (Issue #2094) before
// falling through to full HTTP re-registration.
//
// When the controller uses registration.workflow: manual (Issue #1899), the steward
// persists the pending_id locally and polls GET /api/v1/registration/status/{pending_id}
// with exponential backoff (5s → 60s max) until approved, denied, or timed out.
// On restart, the persisted pending_id is resumed rather than creating a new pending record.
//
// trustSrc and installCAPEM implement the ADR-013 §3 trust anchoring model (Issue #1517).
// installCAPEM is non-empty only for install-pinned mode; TOFU and compile-baked pass "".
func registerAndConnect(ctx context.Context, token, controllerURL string, trustSrc TrustSource, installCAPEM string, ks identity.KeyStore, publicBeta bool, logger logging.Logger) (*client.TransportClient, error) {
	tc, err := connectSequence(ctx, token, controllerURL, trustSrc, installCAPEM, ks, publicBeta, logger)
	reportControllerRoot(tc, err, logger)
	return tc, err
}

// connectSequence is registerAndConnect without the report of a refused root.
func connectSequence(ctx context.Context, token, controllerURL string, trustSrc TrustSource, installCAPEM string, ks identity.KeyStore, publicBeta bool, logger logging.Logger) (*client.TransportClient, error) {
	logger.Info("Starting steward connect sequence")

	// A rejected local config never blocks connecting: the strict settings are
	// used and the rejection is reported on the client before it is returned,
	// so the first heartbeat carries it. Evaluated on every attempt.
	runtimeCfg, cfgFault := resolveConnectedRuntimeConfig(publicBeta, logger)
	pendingRuntimeConfigFault.Store(cfgFault)

	certStoreDir := certStoreDirResolver()

	// Downgrade guard: reject if stored enrollment had stronger trust assurance.
	// priorCAPinFingerprint carries the previously pinned CA (if any) into every
	// connectWithApprovedRegistration call below so a TOFU re-pin on full
	// re-registration is compared against history rather than treated as first-pin
	// (same class of gap as the registration-refresh path, Issue #4324 item 5).
	var priorCAPinFingerprint string
	cp := connectParams{certStoreDir: certStoreDir, token: token, controllerURL: controllerURL, trustSrc: trustSrc,
		installCAPEM: installCAPEM, ks: ks, runtimeCfg: runtimeCfg, publicBeta: publicBeta, logger: logger}
	storedID, idLoadErr := loadIdentity(certStoreDir)
	if idLoadErr == nil && storedID != nil {
		if dgErr := checkTrustDowngrade(trustSrc, installCAPEM, storedID); dgErr != nil {
			return nil, dgErr
		}
		priorCAPinFingerprint = storedID.CAPinFingerprint
	}
	cp.priorCAPin = priorCAPinFingerprint

	// Local state that decides the path before any reconnect: a clone marker
	// (ADR-034 §4 and the broken-trust fallback) or an unreadable identity.
	if tc, handled, err := cp.resumeFromLocalState(ctx, storedID, idLoadErr); handled {
		return tc, err
	}

	// Attempt cert-reuse reconnect (skips HTTP registration on restart).
	tc, reconnErr := tryReconnectWithStoredIdentity(ctx, certStoreDir, token, controllerURL, trustSrc, runtimeCfg, publicBeta, logger)
	if tc != nil {
		clearReadmissionState(certStoreDir)
		return tc, nil
	}

	// The persisted CA does not verify against its pin: the stored trust anchor
	// cannot be trusted. With a pin from a trusted source this is broken trust.
	if errors.Is(reconnErr, errPersistedCAUnverifiable) {
		return registerBrokenTrust(ctx, cp, causeCAUnverifiable)
	}

	// Refused as a copy (ADR-034 §4): the stored key was copied to another
	// device, so presenting it for re-admission would only re-present the copy.
	// Become a new device instead.
	if reconnErr != nil && errors.Is(reconnErr, controlplaneInterfaces.ErrIdentityInUse) {
		return registerAsClone(ctx, certStoreDir, token, controllerURL, trustSrc, installCAPEM, priorCAPinFingerprint, ks, runtimeCfg, publicBeta, logger)
	}

	if tc, handled, err := cp.readmitAfterReconnectFailure(ctx, reconnErr); handled {
		return tc, err
	}

	return registerNewDevice(ctx, certStoreDir, token, controllerURL, trustSrc, installCAPEM, priorCAPinFingerprint, ks, "", runtimeCfg, publicBeta, logger)
}

// registerAsClone turns a steward the controller refused as a copy into a new
// device (ADR-034 §4). It regenerates the device key, remembers the original
// steward ID as clone_of, discards the stored identity and refresh state that
// belong to the original, and registers with the configured token.
//
// The clone marker is written before the old identity is touched and before any
// network call, so a crash after the key is regenerated resumes registering with
// the new key (registerAndConnect) and never falls back to the copied one.
func registerAsClone(
	ctx context.Context,
	certStoreDir, token, controllerURL string,
	trustSrc TrustSource,
	installCAPEM, priorCAPinFingerprint string,
	ks identity.KeyStore,
	runtimeCfg stewardconfig.StewardConfig,
	publicBeta bool,
	logger logging.Logger,
) (*client.TransportClient, error) {
	if token == "" {
		// Checked before the identity or key is touched: re-registering needs a token.
		return nil, errNoRegistrationToken
	}
	if ks == nil {
		return nil, fmt.Errorf("refused as a copy but no device key store is available to re-key")
	}
	storedID, loadErr := loadIdentity(certStoreDir)
	if loadErr != nil || storedID == nil {
		return nil, fmt.Errorf("refused as a copy but the original steward ID is unavailable: %v", loadErr)
	}
	cloneOf := storedID.StewardID

	logger.Warn("Controller refused this identity: it is in use by another device; generating a new device key and registering as a new device",
		"clone_of", logging.SanitizeLogValue(cloneOf))

	// Marker first: it must exist before the key changes (see doc comment).
	if err := saveCloneMarker(certStoreDir, cloneOf); err != nil {
		return nil, err
	}
	if _, _, err := ks.Regenerate(ctx); err != nil {
		_ = clearCloneMarker(certStoreDir)
		return nil, fmt.Errorf("regenerate device key: %w", err)
	}
	// The identity and any re-admission or registration state belong to the
	// original device.
	if err := clearStoredIdentity(certStoreDir); err != nil {
		return nil, err
	}
	clearReadmissionState(certStoreDir)
	_ = clearPendingState(certStoreDir)

	return registerNewDevice(ctx, certStoreDir, token, controllerURL, trustSrc, installCAPEM, priorCAPinFingerprint, ks, cloneOf, runtimeCfg, publicBeta, logger)
}

// registerNewDevice registers this steward with the configured token and
// continues through the pending-approval and claim flow to a connected
// transport. cloneOf, when set, is sent as clone_of and the clone marker is
// cleared once the new identity is connected.
func registerNewDevice(
	ctx context.Context,
	certStoreDir, token, controllerURL string,
	trustSrc TrustSource,
	installCAPEM, priorCAPinFingerprint string,
	ks identity.KeyStore,
	cloneOf string,
	runtimeCfg stewardconfig.StewardConfig,
	publicBeta bool,
	logger logging.Logger,
) (*client.TransportClient, error) {
	tc, err := registerWithToken(ctx, certStoreDir, token, controllerURL, trustSrc, installCAPEM, priorCAPinFingerprint, ks, cloneOf, runtimeCfg, publicBeta, logger)
	if err == nil && cloneOf != "" && cloneReasonForMarker(certStoreDir, cloneOf) == "" && hasIdentityOf(certStoreDir, ks) {
		// The marker holds the controller root pin until an identity of this
		// device does. A broken-trust marker is kept: it records which old ID a
		// link may rebind this device to, and is cleared only when that happens.
		_ = clearCloneMarker(certStoreDir)
	}
	return tc, err
}

// loadInstallCAPEM returns the installer-written CA, repaired to its canonical
// form and checked against the stored identity's CA pin when there is one. It
// returns "" when no installer CA is present.
func loadInstallCAPEM(storedID *StewardIdentity, logger logging.Logger) (string, error) {
	installCACertPath := resolveRegistrationCACertPath(logger)
	if installCACertPath == "" {
		return "", nil
	}
	// #nosec G304 -- path is returned by resolveRegistrationCACertPath
	// from the explicit installer CA option or fixed service CA path.
	if _, err := os.Stat(installCACertPath); err != nil {
		return "", nil
	}
	var pin string
	if storedID != nil {
		pin = storedID.CAPinFingerprint
	}
	return repairPersistedCAFile(installCACertPath, pin)
}

// registrationPollTimeout is the approval poll timeout from optional local
// config (default: 24h).
func registrationPollTimeout(runtimeCfg stewardconfig.StewardConfig) time.Duration {
	if runtimeCfg.Steward.RegistrationPollTimeout > 0 {
		return runtimeCfg.Steward.RegistrationPollTimeout
	}
	return 24 * time.Hour
}

// seedRegistrationHost seeds hostname and OS so the controller is not
// identity-blind before first DNA sync (Issue #2640). Mirrors
// features/steward/dna/dna.go:227 without importing that package.
func seedRegistrationHost(regReq *registration.RegistrationRequest) {
	if hostname, err := os.Hostname(); err == nil {
		regReq.Hostname = hostname
	}
	regReq.OS = runtime.GOOS
}

// resumePendingRegistration resumes a pending registration from a previous run
// if one exists. handled is false when there is nothing to resume (or the record
// expired) and a fresh registration should be filed.
func resumePendingRegistration(
	ctx context.Context,
	httpClient *registration.HTTPClient,
	certStoreDir, token, controllerURL string,
	pollTimeout time.Duration,
	trustSrc TrustSource,
	installCAPEM, priorCAPinFingerprint string,
	ks identity.KeyStore,
	runtimeCfg stewardconfig.StewardConfig,
	publicBeta bool,
	logger logging.Logger,
) (*client.TransportClient, bool, error) {
	// Resume a pending registration from a previous run if one exists.
	// This avoids creating a duplicate pending record on every steward restart (Issue #1899).
	if pendingState, loadErr := loadPendingState(certStoreDir); loadErr != nil {
		logger.Warn("Failed to load pending registration state; re-registering", "error", loadErr)
	} else if pendingState != nil {
		switch pendingState.ClientKeyPEM {
		case "":
			// Pending-state file predates Issue #3780's follow-up (or the key field was
			// otherwise lost). There is no way to pair a later claim with a usable key
			// on this process instance, and a claimed pending record cannot be re-polled
			// (single-claim) — resuming would either hang or silently connect without
			// mTLS. Loud, and fall through to a fresh registration instead.
			logger.Warn("Persisted pending registration has no steward private key; cannot resume, re-registering",
				"pending_id", logging.SanitizeLogValue(pendingState.PendingID))
			if clearErr := clearPendingState(certStoreDir); clearErr != nil {
				logger.Warn("Failed to clear stale pending state file", "error", clearErr)
			}
		default:
			if resumeErr := httpClient.ResumePendingClientKey(pendingState.ClientKeyPEM); resumeErr != nil {
				logger.Warn("Failed to restore persisted steward private key for pending registration; re-registering",
					"pending_id", logging.SanitizeLogValue(pendingState.PendingID),
					"error", logging.SanitizeLogValue(resumeErr.Error()))
				if clearErr := clearPendingState(certStoreDir); clearErr != nil {
					logger.Warn("Failed to clear stale pending state file", "error", clearErr)
				}
				break
			}
			logger.Info("Resuming pending registration from previous run",
				"pending_id", logging.SanitizeLogValue(pendingState.PendingID))
			approved, pollErr := pollForApproval(ctx, httpClient, pendingState.PendingID, token,
				pollTimeout, 5*time.Second, 60*time.Second, logger)
			if pollErr != nil {
				// A stop mid-poll keeps the pending registration so the next start
				// resumes it instead of filing a second one.
				clearPendingUnlessStopped(ctx, certStoreDir)
				return nil, true, pollErr
			}
			if approved != nil {
				enrichApprovedWithDeviceIdentity(approved, ks)
				_ = clearPendingState(certStoreDir)
				tc, err := connectWithApprovedRegistration(ctx, *approved, certStoreDir, token, controllerURL, trustSrc, installCAPEM, priorCAPinFingerprint, runtimeCfg, publicBeta, logger)
				return tc, true, err
			}
			// approved == nil: pending record expired (HTTP 410); fall through to fresh registration.
			logger.Info("Persisted pending record expired on controller; performing fresh registration")
			if clearErr := clearPendingState(certStoreDir); clearErr != nil {
				logger.Warn("Failed to clear stale pending state file", "error", clearErr)
			}
		}
	}
	return nil, false, nil
}

// newEnrollmentClient builds the client a registration with the token uses. For an
// enrolled steward it accepts only a controller that matches the root pin.
func newEnrollmentClient(certStoreDir, controllerURL string, trustSrc TrustSource, installCAPEM string, logger logging.Logger) (*registration.HTTPClient, error) {
	root, err := loadControllerRoot(certStoreDir, trustSrc, installCAPEM)
	if err != nil {
		return nil, err
	}
	httpCfg := registrationHTTPConfig(controllerURL, trustSrc, installCAPEM, logger)
	if root != nil {
		httpCfg.CheckRoot = root.acceptRegistration
	}
	// Enrollment into a controller cluster is the one event allowed to clear the
	// persisted Raft-term fence ratchet, so a rebuilt cluster (terms restart at 1)
	// does not permanently lock this steward out (Issue #3437). The registration
	// client clears it only after the enrollment response's certificate set verifies.
	// The refresh path (refreshAndConnect) deliberately leaves CertStoreDir unset:
	// re-issuing a certificate for the same cluster is not a cluster rebuild.
	httpCfg.CertStoreDir = certStoreDir
	httpClient, err := registration.NewHTTPClient(httpCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP registration client: %w", err)
	}
	return httpClient, nil
}

func registerWithToken(
	ctx context.Context,
	certStoreDir, token, controllerURL string,
	trustSrc TrustSource,
	installCAPEM, priorCAPinFingerprint string,
	ks identity.KeyStore,
	cloneOf string,
	runtimeCfg stewardconfig.StewardConfig,
	publicBeta bool,
	logger logging.Logger,
) (*client.TransportClient, error) {
	if token == "" {
		return nil, errNoRegistrationToken
	}
	logger.Info("Registering steward via HTTP API")

	httpClient, err := newEnrollmentClient(certStoreDir, controllerURL, trustSrc, installCAPEM, logger)
	if err != nil {
		return nil, err
	}

	pollTimeout := registrationPollTimeout(runtimeCfg)

	if tc, handled, err := resumePendingRegistration(ctx, httpClient, certStoreDir, token, controllerURL, pollTimeout, trustSrc, installCAPEM, priorCAPinFingerprint, ks, runtimeCfg, publicBeta, logger); handled {
		return tc, err
	}

	regCtx, regCancel := context.WithTimeout(ctx, 30*time.Second)
	defer regCancel()

	regReq := buildRegistrationRequest(token, cloneOf, cloneReasonForMarker(certStoreDir, cloneOf), ks)
	seedRegistrationHost(&regReq)

	regResp, pendingResp, err := httpClient.Register(regCtx, regReq)
	if errors.Is(err, registration.ErrDeviceAlreadyRegistered) && ks != nil && ks.DeviceID() != "" {
		// The controller already holds a record for this device — typically the
		// stored identity record was lost. Re-admit with the device key against that
		// record instead of being refused forever (Issue #4532). The identity is
		// rebuilt from the response; the pinned root still comes from certStoreDir.
		logger.Warn("Controller already has a record for this device; requesting re-admission with the device key")
		return readmitWithDeviceKey(ctx, nil, ks, certStoreDir, token, controllerURL, trustSrc, installCAPEM, runtimeCfg, publicBeta, logger)
	}
	if err != nil {
		return nil, fmt.Errorf("HTTP registration failed: %w", err)
	}

	if pendingResp != nil {
		return connectParams{certStoreDir: certStoreDir, token: token, controllerURL: controllerURL, trustSrc: trustSrc,
			installCAPEM: installCAPEM, priorCAPin: priorCAPinFingerprint, ks: ks, runtimeCfg: runtimeCfg,
			publicBeta: publicBeta, logger: logger}.awaitPendingApproval(ctx, httpClient, pendingResp, pollTimeout)
	}

	// Immediate approval (HTTP 200): proceed directly to transport setup.
	logger.Info("Registration successful via HTTP",
		"steward_id", logging.SanitizeLogValue(regResp.StewardID),
		"tenant_id", logging.SanitizeLogValue(regResp.TenantID),
		"group", logging.SanitizeLogValue(regResp.Group),
		"transport_address", logging.SanitizeLogValue(regResp.TransportAddress))

	bundle := approvedRegistration{
		StewardID:        regResp.StewardID,
		TenantID:         regResp.TenantID,
		Group:            regResp.Group,
		TransportAddress: regResp.TransportAddress,
		ClientCert:       regResp.ClientCert,
		ClientKey:        regResp.ClientKeyPEM,
		CACert:           regResp.CACert,
		ServerCert:       regResp.ServerCert,
		SigningCert:      regResp.SigningCert,
		IssuerChain:      regResp.IssuerChain,
	}
	enrichApprovedWithDeviceIdentity(&bundle, ks)
	return connectWithApprovedRegistration(ctx, bundle, certStoreDir, token, controllerURL, trustSrc, installCAPEM, priorCAPinFingerprint, runtimeCfg, publicBeta, logger)
}

// pollForApproval polls GET /api/v1/registration/status/{pendingID} with exponential
// backoff until the controller approves, denies, or the timeout is reached.
//
// Intervals grow from initialInterval up to maxInterval. Pass initialInterval=0 to
// skip all sleeps (useful in tests via the PollStatus(0,0) pass-through).
//
// Returns:
//   - (*approvedRegistration, nil) when approved (status "claimed" with cert fields)
//   - (nil, nil) when the pending record expired (HTTP 410) — caller should re-register
//   - (nil, error) on denial, timeout, or context cancellation
func pollForApproval(
	ctx context.Context,
	httpClient *registration.HTTPClient,
	pendingID, regToken string,
	pollTimeout, initialInterval, maxInterval time.Duration,
	logger logging.Logger,
) (*approvedRegistration, error) {
	pollCtx, pollCancel := context.WithTimeout(ctx, pollTimeout)
	defer pollCancel()

	const pollJitter = 2 * time.Second
	currentInterval := initialInterval

	for {
		jitter := pollJitter
		if currentInterval == 0 {
			jitter = 0
		}

		resp, err := httpClient.PollStatus(pollCtx, pendingID, regToken, currentInterval, jitter)
		if err != nil {
			if final := finalPollError(err, pollTimeout); final != nil {
				return nil, final
			}
			// Transient network error — log and retry with unchanged interval.
			logger.Warn("Transient error polling registration status; will retry", "error", logging.SanitizeLogValue(err.Error()))
			continue
		}

		switch resp.Status {
		case "claimed":
			if resp.ClientCert == "" {
				// HTTP 410: pending record expired or already claimed by another process.
				logger.Info("Pending registration record expired or already claimed; will re-register")
				return nil, nil
			}
			logger.Info("Registration approved by operator",
				"steward_id", logging.SanitizeLogValue(resp.StewardID),
				"tenant_id", logging.SanitizeLogValue(resp.TenantID))
			return &approvedRegistration{
				StewardID:        resp.StewardID,
				TenantID:         resp.TenantID,
				Group:            resp.Group,
				TransportAddress: resp.TransportAddress,
				ClientCert:       resp.ClientCert,
				ClientKey:        resp.ClientKeyPEM,
				CACert:           resp.CACert,
				ServerCert:       resp.ServerCert,
				SigningCert:      resp.SigningCert,
				IssuerChain:      resp.IssuerChain,
			}, nil

		case "denied":
			return nil, fmt.Errorf("registration denied by operator")

		default:
			// "pending" or any other status — keep polling with backoff.
			logger.Info("Registration still pending operator approval; polling",
				"pending_id", logging.SanitizeLogValue(pendingID),
				"status", logging.SanitizeLogValue(resp.Status))
			if currentInterval > 0 && maxInterval > 0 {
				currentInterval = min(currentInterval*2, maxInterval)
			}
		}
	}
}

// finalPollError returns the error that ends the approval poll, or nil when err is
// transient. A refused root is final: the controller delivers an approved
// registration once, so polling on would never return it again.
func finalPollError(err error, pollTimeout time.Duration) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return fmt.Errorf("registration approval timed out after %s; re-run with a fresh token if needed", pollTimeout)
	case errors.Is(err, registration.ErrControllerRootRefused):
		return err
	}
	return nil
}

// connectWithApprovedRegistration persists the steward identity from an approved
// registration (immediate or manual-review poll), then builds and connects the
// transport client. Shared by the immediate-approval and poll-approval paths to
// avoid duplication.
//
// trustSrc and installCAPEM implement ADR-013 §3 trust anchoring (Issue #1517).
// For TOFU mode, the CA from reg.CACert is pinned to disk before the identity
// is saved. For install-pinned, the fingerprint of installCAPEM is recorded.
//
// priorCAPinFingerprint carries the CAPinFingerprint already recorded for this
// steward, if any (from a previously stored identity). Seeding it into the
// fresh persistedID before the TOFU pin check below is what makes pinTOFUCA
// compare the new CA against the historically pinned one instead of treating
// every call as a first-time pin (Issue #4324 item 5) — without it, a fresh
// persistedID always starts with an empty CAPinFingerprint and pinTOFUCA
// silently re-pins to whatever CA the caller (e.g. a compromised controller
// on the registration-refresh path) supplies. Pass "" when there is no prior
// identity (first enrollment).
func connectWithApprovedRegistration(
	ctx context.Context,
	reg approvedRegistration,
	certStoreDir, token, controllerURL string,
	trustSrc TrustSource,
	installCAPEM string,
	priorCAPinFingerprint string,
	runtimeCfg stewardconfig.StewardConfig,
	publicBeta bool,
	logger logging.Logger,
) (*client.TransportClient, error) {
	if _, err := persistApprovedRegistration(&reg, certStoreDir, trustSrc, installCAPEM, priorCAPinFingerprint, logger); err != nil {
		return nil, err
	}
	return connectPersistedRegistration(ctx, reg, certStoreDir, token, controllerURL, runtimeCfg, publicBeta, logger)
}

// persistApprovedRegistration applies the controller-CA trust rules to reg and
// stores the identity it describes. An error means that nothing was stored. stored
// is false when only the write failed: the caller can still connect with reg.
func persistApprovedRegistration(
	reg *approvedRegistration,
	certStoreDir string,
	trustSrc TrustSource,
	installCAPEM, priorCAPinFingerprint string,
	logger logging.Logger,
) (stored bool, err error) {
	// An approved registration with no private key cannot form a usable mTLS
	// identity (Issue #3780 follow-up). This is a defense-in-depth check: the
	// normal case is caught earlier by re-registering instead of resuming a
	// pending record with no persisted key, but a caller reaching this function
	// with an empty key must fail loudly rather than fall through to connecting
	// without mTLS.
	if reg.ClientKey == "" {
		return false, fmt.Errorf("approved registration carries no usable steward private key — the key generated for its CSR did not survive to this point (e.g. a restart during the quarantine poll window); re-run registration with a fresh token")
	}

	// Persist the identity record so that a subsequent restart can reconnect
	// without HTTP re-registration (Issue #1719).
	persistedID := StewardIdentity{
		StewardID:          reg.StewardID,
		TenantID:           reg.TenantID,
		TransportAddress:   reg.TransportAddress,
		CACertPEM:          reg.CACert,
		ServerCertPEM:      reg.ServerCert,
		SigningCertPEM:     reg.SigningCert,
		SigningCertPEMs:    reg.SigningCertPEMs,
		OverlapExpiresAt:   reg.OverlapExpiresAt,
		DeviceID:           reg.DeviceID,
		IdentityKeyPub:     reg.IdentityKeyPub,
		KeyAlgorithm:       reg.KeyAlgorithm,
		KeyProtectionLevel: reg.KeyProtectionLevel,
		TrustMode:          trustModeString(trustSrc),
		CAPinFingerprint:   priorCAPinFingerprint,
	}

	if err := establishControllerCATrust(reg, &persistedID, certStoreDir, trustSrc, installCAPEM, priorCAPinFingerprint, logger); err != nil {
		return false, err
	}

	if saveErr := saveIdentity(certStoreDir, persistedID); saveErr != nil {
		logger.Warn("Failed to persist steward identity; next restart will re-register", "error", logging.SanitizeLogValue(saveErr.Error()))
		return false, nil
	}
	logger.Info("Steward identity persisted for restart reuse", "steward_id", logging.SanitizeLogValue(persistedID.StewardID))
	return true, nil
}

// connectPersistedRegistration builds and connects the transport client of reg
// after persistApprovedRegistration.
func connectPersistedRegistration(
	ctx context.Context,
	reg approvedRegistration,
	certStoreDir, token, controllerURL string,
	runtimeCfg stewardconfig.StewardConfig,
	publicBeta bool,
	logger logging.Logger,
) (*client.TransportClient, error) {
	// Optionally load the local steward config to apply custom replay window,
	// params-size limits, upgrade policy, and DNA refresh interval.
	// If no config file is found (the common case when the steward is purely
	// controller-managed), defaults apply.
	var commandReplayWindow time.Duration
	var commandMaxParamsBytes int
	var scriptSigning stewardconfig.ScriptSigningConfig
	var upgradeAllowDowngrade bool
	var dnaRefreshInterval time.Duration
	commandReplayWindow = runtimeCfg.Steward.SignedCommandReplayWindow
	commandMaxParamsBytes = runtimeCfg.Steward.SignedCommandMaxParamsBytes
	scriptSigning = runtimeCfg.Steward.ScriptSigning
	upgradeAllowDowngrade = runtimeCfg.Steward.Upgrade.AllowDowngrade
	dnaRefreshInterval = stewardconfig.GetDNARefreshInterval(runtimeCfg)
	observeSweepN := stewardconfig.GetObserveSweepN(runtimeCfg)

	// Build cert.Manager and SecretStore for on-demand TLS cert loading and
	// offline queue encryption (Issue #920).
	certMgr, secretStore := buildCertManagerAndSecretStore(certStoreDir, reg.ClientCert, reg.ClientKey, reg.IssuerChain, logger)

	// Build the composite DNA collector early so we can wire the executor into it
	// after InitializeConfigExecutor creates it (Issue #2435).
	dnaAdapter := newDNACollectorAdapter(logger, nil)

	httpsBase := resolveControllerHTTPSBaseURL(controllerURL, logger)

	transportClient, err := client.NewTransportClient(&client.TransportConfig{
		ControllerURL:                   reg.TransportAddress,
		ControllerHTTPSBaseURL:          httpsBase,
		Remover:                         newAgentRemover(httpsBase, certStoreDir, logger),
		RegistrationToken:               token,
		CACertPEM:                       reg.CACert,
		ClientCertPEM:                   reg.ClientCert,
		ServerCertPEM:                   reg.ServerCert,
		SigningCertPEMs:                 reg.SigningCertPEMs,
		CertManager:                     certMgr,
		SecretStore:                     secretStore,
		SignedCommandReplayWindow:       commandReplayWindow,
		SignedCommandMaxParamsBytes:     commandMaxParamsBytes,
		ScriptSigning:                   scriptSigning,
		ModuleTrustMode:                 runtimeCfg.Steward.ModuleTrust.Mode,
		RemoteTerminalDisabled:          !runtimeCfg.Steward.RemoteTerminal.IsEnabled(),
		ModuleTrustAdditionalPublishers: runtimeCfg.Steward.ModuleTrust.AdditionalPublishers,
		PublicBeta:                      publicBeta,
		CertStoreDir:                    certStoreDir,
		HostAttributes:                  hostAttributes,
		UpgradeAllowDowngrade:           upgradeAllowDowngrade,
		UpgradePublisherTrustStore:      buildTestPublisherTrustStore(logger),
		DNARefreshInterval:              dnaRefreshInterval,
		DNACollector:                    dnaAdapter,
		ObserveSweepN:                   observeSweepN,
		ObserveModuleLoader: newObserveModuleLoader(
			reg.StewardID,
			secretStore,
			runtimeCfg.Steward.ModuleTrust.Mode,
			runtimeCfg.Steward.ModuleTrust.AdditionalPublishers,
			logger,
		),
		Logger: logger,
		IdentityPersistFunc: func(pems []string, at *time.Time) error {
			return persistSigningTrust(certStoreDir, pems, at)
		},
		TransportAddressPersistFunc: func(addr string) error {
			return persistAdvertisedTransportAddress(certStoreDir, addr)
		},
	})
	if err != nil {
		dnaAdapter.stop()
		return nil, fmt.Errorf("failed to create transport client: %w", err)
	}

	transportClient.SetStewardID(reg.StewardID)
	transportClient.SetTenantID(reg.TenantID)

	// Connect starts the periodic heartbeat. Report the config fault and startup
	// reasons first so no heartbeat that fires before sendInitialHeartbeat is healthy.
	applyPendingRuntimeConfigFault(transportClient)

	if err := transportClient.Connect(ctx); err != nil {
		// Ends what the attempt left running, as in storedIdentityDialer.connect:
		// the next attempt builds a new client.
		_ = transportClient.Disconnect(context.Background())
		dnaAdapter.stop()
		return nil, fmt.Errorf("failed to connect to controller: %w", err)
	}
	// This connection's slow DNA collection ends when the connection does.
	transportClient.SetOnDisconnect(dnaAdapter.stop)

	logger.Info("Connected to controller via gRPC transport",
		"transport_address", logging.SanitizeLogValue(reg.TransportAddress))

	sendInitialHeartbeat(ctx, transportClient, "Failed to send initial heartbeat", logger)

	if err := startConfigExecutor(transportClient, reg.TenantID); err != nil {
		return nil, err
	}

	logger.Info("Configuration executor initialized", "tenant_id", reg.TenantID)

	// Wire the CLIENT (not the executor instance) as the module DNA source. The
	// client delegates to its CURRENT c.configExecutor, so module DNA keeps flowing
	// even though InitializeConfigExecutor replaces the executor on each
	// connect/reconnect — a captured *Executor reference would go stale (#2520/#2435).
	dnaAdapter.setModuleDNASource(transportClient)

	return transportClient, nil
}

// initializeConfigExecutor is a variable so a test can make it fail.
var initializeConfigExecutor = (*client.TransportClient).InitializeConfigExecutor

// startConfigExecutor initializes the config executor of a connected client. On
// failure it disconnects the client, because the caller returns none; the disconnect
// hook stops the DNA collector as well.
func startConfigExecutor(tc *client.TransportClient, tenantID string) error {
	if err := initializeConfigExecutor(tc, tenantID); err != nil {
		_ = tc.Disconnect(context.Background())
		return fmt.Errorf("failed to initialize config executor: %w", err)
	}
	return nil
}

// storedIdentityAdmissionWindow is how long the stored-identity reconnect waits,
// once its control stream opens, for the controller to refuse the identity
// (Issue #4532). The controller sends nothing on admission and refuses within a
// round trip of its approval check, so silence for this long counts as admitted.
//
// A refusal (interfaces.ErrIdentityRejected: unknown, deregistered or revoked
// steward) sends the steward straight to re-admission with its device key; see
// registerAndConnect and docs/architecture/steward-operating-model.md.
var storedIdentityAdmissionWindow = 10 * time.Second

// storedIdentityConnectBudget bounds how long one stored-identity reconnect keeps
// dialing an unreachable controller before the steward requests re-admission
// with its device key (Issue #4532). Each later cycle tries the stored identity
// again first, so a controller that comes back is used as soon as it answers.
var storedIdentityConnectBudget = 5 * time.Minute

// unreachableReadmission paces re-admission whose cause is an unreachable control
// plane (Issue #4532): the first attempt waits a random delay of up to
// unreachableReadmitJitter, and later ones unreachableReadmitInterval plus jitter,
// so a fleet that loses its controller's control plane does not re-admit — and,
// under auto_accept, get certificates signed — in lockstep.
var unreachableReadmission = &readmissionPacer{}

var (
	unreachableReadmitInterval = time.Hour
	unreachableReadmitJitter   = 30 * time.Minute
)

type readmissionPacer struct {
	mu sync.Mutex
}

// readmitPaceFileName persists when the next unreachable-cause re-admission may
// run, so a restarting or flapping steward keeps its pace instead of drawing a
// fresh short delay each start.
const readmitPaceFileName = "steward-readmit-pace.json"

// due reports whether an unreachable-cause re-admission may run now, scheduling
// (and persisting under dir) the next one when it may.
func (p *readmissionPacer) due(dir string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	next, ok := loadReadmitPace(dir)
	// The file is unauthenticated local state: a value further out than one
	// interval plus jitter cannot have been written by this pacer, and honouring
	// it would stall re-admission indefinitely. Treat it as absent.
	if ok && next.After(now.Add(unreachableReadmitInterval+unreachableReadmitJitter)) {
		ok = false
	}
	if !ok {
		next = now.Add(randomJitter(unreachableReadmitJitter))
		saveReadmitPace(dir, next)
	}
	if now.Before(next) {
		return false
	}
	saveReadmitPace(dir, now.Add(unreachableReadmitInterval+randomJitter(unreachableReadmitJitter)))
	return true
}

func loadReadmitPace(dir string) (time.Time, bool) {
	// #nosec G304 -- fixed file name under the steward's private identity directory.
	data, err := os.ReadFile(filepath.Join(dir, readmitPaceFileName))
	if err != nil {
		return time.Time{}, false
	}
	var state struct {
		Next time.Time `json:"next"`
	}
	if json.Unmarshal(data, &state) != nil || state.Next.IsZero() {
		return time.Time{}, false
	}
	return state.Next, true
}

// saveReadmitPace is best-effort: a failed write only means the next start
// draws a fresh delay. The write is atomic (temp file, then rename).
func saveReadmitPace(dir string, next time.Time) {
	data, err := json.Marshal(struct {
		Next time.Time `json:"next"`
	}{Next: next})
	if err != nil {
		return
	}
	_ = os.MkdirAll(dir, 0700)
	path := filepath.Join(dir, readmitPaceFileName)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, data, 0600) != nil {
		return
	}
	if os.Rename(tmp, path) != nil {
		_ = os.Remove(tmp)
	}
}

// clearReadmitPace removes the pacing state once the steward is connected, so a
// stale schedule never carries over to a later outage.
func clearReadmitPace(dir string) {
	_ = os.Remove(filepath.Join(dir, readmitPaceFileName))
}

// clearReadmissionState drops all re-admission state once the steward is
// connected: the pacing schedule, and any filed request. Approving a request
// re-registers the steward record, so the stored identity often reconnects
// before the request is collected; the request is then moot (Issue #4532).
func clearReadmissionState(dir string) {
	clearReadmitPace(dir)
	_ = clearRefreshPendingState(dir)
}

// randomJitter returns a uniformly random duration in [0, max).
func randomJitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return max / 2
	}
	return time.Duration(n.Int64())
}

// errStoredIdentityUnreachable marks a stored-identity reconnect that failed
// without the controller rejecting the identity — unreachable for the whole
// connect budget, a TLS handshake failure, or cancelled (Issue #4532).
// registerAndConnect then requests re-admission, and retries the stored identity
// if the re-admission endpoint does not answer either.
// errPersistedCAUnverifiable marks a stored identity whose CA does not verify
// against its pin; it is a broken-trust trigger (broken_trust.go).
var errPersistedCAUnverifiable = errors.New("persisted CA does not verify against its pin")

var errStoredIdentityUnreachable = errors.New("controller not reachable with the stored identity")

// errReadmittedIdentityNotStored marks a re-admission whose new identity was not
// stored. The identity stored before is unchanged.
var errReadmittedIdentityNotStored = errors.New("re-admission approved but its identity was not stored")

// checkStoredIdentityUsable validates a loaded identity before it is used to
// reconnect. It rewrites id.CACertPEM to its canonical single-certificate form.
func checkStoredIdentityUsable(id *StewardIdentity, trustSrc TrustSource) error {
	// Trust downgrade guard: reject reconnect if the current trust source would
	// weaken the assurance level of the stored enrollment (ADR-013 §3, Issue #1517).
	if id.TrustMode != "" {
		stored := trustSourceFromMode(id.TrustMode)
		if stored > 0 && trustSrc > 0 && trustSrc < stored {
			return fmt.Errorf("%w: enrolled with %s (level %d); "+
				"current source is %s (level %d) — wipe identity to change trust anchor",
				errTrustDowngrade, id.TrustMode, stored, trustModeString(trustSrc), trustSrc)
		}
	}

	// The reconnect path must be able to verify signed sync_config commands.
	// Without a controller server/signing cert the steward would reconnect but
	// silently reject every signed command, so treat an identity record that
	// lacks both as unusable and fall back to HTTP re-registration.
	if id.ServerCertPEM == "" && id.SigningCertPEM == "" && len(id.SigningCertPEMs) == 0 {
		return fmt.Errorf("stored identity missing controller server/signing certificate; cannot verify signed commands")
	}

	// Re-validate the persisted CA on load: exactly one certificate, matching the
	// pin recorded at enrollment. A mismatch is refused, never trusted.
	if id.CACertPEM != "" {
		canonical, caErr := verifyPersistedCA(id.CACertPEM, id.CAPinFingerprint)
		if caErr != nil {
			return fmt.Errorf("%w: %v", errPersistedCAUnverifiable, caErr)
		}
		id.CACertPEM = canonical
	}
	return nil
}

// tryReconnectWithStoredIdentity attempts to reconnect using the steward's
// persisted identity record and the client cert already in the cert store,
// skipping HTTP re-registration entirely.
//
// Returns (nil, nil) when no stored identity exists — caller falls through to
// HTTP registration (first run or manually cleared identity).
// Returns (nil, err) when a stored identity exists but reconnect fails: wrapping
// errStoredIdentityUnreachable when the controller could not be reached (retry
// the stored identity), otherwise for a rejected or locally unusable identity
// (fall back to refresh or registration).
func tryReconnectWithStoredIdentity(ctx context.Context, certStoreDir, token, controllerURL string, trustSrc TrustSource, runtimeCfg stewardconfig.StewardConfig, publicBeta bool, logger logging.Logger) (*client.TransportClient, error) {
	id, err := loadIdentity(certStoreDir)
	if err != nil {
		// corrupt/unreadable identity: log and treat as absent so the caller falls through
		logger.Warn("Could not load stored identity; falling back to HTTP registration", "error", logging.SanitizeLogValue(err.Error()))
		return nil, nil
	}
	if id == nil {
		return nil, nil // first run; no stored identity
	}

	if err := checkStoredIdentityUsable(id, trustSrc); err != nil {
		return nil, err
	}

	certMgr, err := loadStoredCertManager(certStoreDir)
	if err != nil {
		return nil, err
	}

	logger.Info("Stored identity and cert found; reconnecting without HTTP registration",
		"steward_id", logging.SanitizeLogValue(id.StewardID),
		"tenant_id", logging.SanitizeLogValue(id.TenantID),
		"transport_address", logging.SanitizeLogValue(id.TransportAddress))

	// Best-effort secret store for offline queue encryption.
	var secretStore secretsif.SecretStore
	if sp, spErr := secretsif.GetSecretProvider("steward"); spErr == nil {
		if store, storeErr := sp.CreateSecretStore(map[string]interface{}{}); storeErr == nil {
			secretStore = store
		}
	}

	// Build the composite DNA collector early so we can wire the executor into it
	// after InitializeConfigExecutor creates it (Issue #2435).
	dnaAdapterReconnect := newDNACollectorAdapter(logger, nil)

	dials := storedIdentityDialer{
		token:         token,
		controllerURL: controllerURL,
		publicBeta:    publicBeta,
		certStoreDir:  certStoreDir,
		certMgr:       certMgr,
		secretStore:   secretStore,
		runtimeCfg:    runtimeCfg,
		dnaAdapter:    dnaAdapterReconnect,
		logger:        logger,
	}
	transportClient, err := connectStoredIdentityWithFallback(id, func(addr string) (*client.TransportClient, error) {
		return dials.connect(ctx, id, addr)
	}, logger)
	if err != nil {
		dnaAdapterReconnect.stop()
		return nil, err
	}
	// Set here, not in the dialer: the dialer shares this adapter across the
	// stored and the previous address and disconnects the client of a failed
	// dial, which must not stop the collector the next dial uses.
	transportClient.SetOnDisconnect(dnaAdapterReconnect.stop)

	logger.Info("Reconnected to controller via stored identity",
		"steward_id", logging.SanitizeLogValue(id.StewardID),
		"transport_address", logging.SanitizeLogValue(id.TransportAddress))

	// Populate currentDNAHash from a fresh collect so the first heartbeat after
	// reconnect is never empty. The collector is available now; the module DNA
	// source is wired in later (after InitializeConfigExecutor), but partial
	// hardware-fact DNA is still a truthful, non-empty hash. (Issue #2521)
	if err := transportClient.RefreshCurrentDNA(ctx); err != nil {
		logger.Warn("Initial DNA refresh failed; first heartbeat DNA hash will be empty", "error", logging.SanitizeLogValue(err.Error()))
	}

	sendInitialHeartbeat(ctx, transportClient, "Failed to send initial heartbeat after reconnect", logger)

	if err := startConfigExecutor(transportClient, id.TenantID); err != nil {
		return nil, err
	}

	logger.Info("Configuration executor initialized after reconnect", "tenant_id", logging.SanitizeLogValue(id.TenantID))

	// Wire the CLIENT (not the executor instance) as the module DNA source — see the
	// registration-path rationale above: InitializeConfigExecutor swaps the executor,
	// so the adapter must delegate through the stable client (#2520/#2435).
	dnaAdapterReconnect.setModuleDNASource(transportClient)

	return transportClient, nil
}

// storedIdentityDialer carries the process-level dependencies a stored-identity
// reconnect needs to build a transport client for any controller address.
type storedIdentityDialer struct {
	token         string
	controllerURL string
	publicBeta    bool
	certStoreDir  string
	certMgr       *cert.Manager
	secretStore   secretsif.SecretStore
	runtimeCfg    stewardconfig.StewardConfig
	dnaAdapter    *dnaCollectorAdapter
	logger        logging.Logger
}

// connect builds a transport client for addr with the stored identity and
// connects it. A connect failure other than a rejected identity wraps
// errStoredIdentityUnreachable.
func (d storedIdentityDialer) connect(ctx context.Context, id *StewardIdentity, addr string) (*client.TransportClient, error) {
	cfg := d.baseConfig(id, addr)
	d.applyRuntimeConfig(cfg, id)
	transportClient, err := client.NewTransportClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create transport client: %w", err)
	}

	transportClient.SetStewardID(id.StewardID)
	transportClient.SetTenantID(id.TenantID)

	// Connect starts the periodic heartbeat, and the DNA refresh that follows can
	// outlast its first tick. Report the config fault and startup reasons first.
	applyPendingRuntimeConfigFault(transportClient)

	if err := transportClient.Connect(ctx); err != nil {
		// Stop the control plane so a provider left reconnecting in the background
		// (a refusal on the first receive starts its reconnect loop) does not keep
		// dialing with an identity this attempt is abandoning.
		_ = transportClient.Disconnect(context.Background())
		if errors.Is(err, controlplaneInterfaces.ErrIdentityRejected) {
			return nil, fmt.Errorf("failed to connect to controller with stored identity: %w", err)
		}
		return nil, fmt.Errorf("%w: %v", errStoredIdentityUnreachable, err)
	}

	return transportClient, nil
}

// baseConfig returns the transport config for addr built from the stored identity
// and the process-level dependencies.
func (d storedIdentityDialer) baseConfig(id *StewardIdentity, addr string) *client.TransportConfig {
	httpsBase := resolveControllerHTTPSBaseURL(d.controllerURL, d.logger)
	return &client.TransportConfig{
		ControllerURL:          addr,
		ControllerHTTPSBaseURL: httpsBase,
		Remover:                newAgentRemover(httpsBase, d.certStoreDir, d.logger),
		RegistrationToken:      d.token,
		CACertPEM:              id.CACertPEM,
		ServerCertPEM:          id.ServerCertPEM,
		SigningCertPEM:         id.SigningCertPEM,  // backward compat seed; seeded into SigningCertPEMs in NewTransportClient when SigningCertPEMs is empty
		SigningCertPEMs:        id.SigningCertPEMs, // Issue #1816: mutable rotation set
		CertManager:            d.certMgr,
		SecretStore:            d.secretStore,
		PublicBeta:             d.publicBeta,
		CertStoreDir:           d.certStoreDir,
		HostAttributes:         hostAttributes,
		AdmissionWindow:        storedIdentityAdmissionWindow,
		InitialConnectTimeout:  storedIdentityConnectBudget,
		DNACollector:           d.dnaAdapter,
		Logger:                 d.logger,
		IdentityPersistFunc: func(pems []string, at *time.Time) error {
			return persistSigningTrust(d.certStoreDir, pems, at)
		},
		TransportAddressPersistFunc: func(addr string) error {
			return persistAdvertisedTransportAddress(d.certStoreDir, addr)
		},
	}
}

// applyRuntimeConfig sets the fields that come from the runtime steward config.
func (d storedIdentityDialer) applyRuntimeConfig(cfg *client.TransportConfig, id *StewardIdentity) {
	st := d.runtimeCfg.Steward
	cfg.SignedCommandReplayWindow = st.SignedCommandReplayWindow
	cfg.SignedCommandMaxParamsBytes = st.SignedCommandMaxParamsBytes
	cfg.ScriptSigning = st.ScriptSigning
	cfg.ModuleTrustMode = st.ModuleTrust.Mode
	cfg.RemoteTerminalDisabled = !st.RemoteTerminal.IsEnabled()
	cfg.ModuleTrustAdditionalPublishers = st.ModuleTrust.AdditionalPublishers
	cfg.UpgradeAllowDowngrade = st.Upgrade.AllowDowngrade
	cfg.UpgradePublisherTrustStore = buildTestPublisherTrustStore(d.logger)
	cfg.DNARefreshInterval = stewardconfig.GetDNARefreshInterval(d.runtimeCfg)
	cfg.ObserveSweepN = stewardconfig.GetObserveSweepN(d.runtimeCfg)
	cfg.ObserveModuleLoader = newObserveModuleLoader(id.StewardID, d.secretStore, st.ModuleTrust.Mode, st.ModuleTrust.AdditionalPublishers, d.logger)
}

// connectStoredIdentityWithFallback connects to the stored transport address. When
// that attempt fails as unreachable and the identity keeps a different previous
// address, it tries the previous one once (same budget) before returning, so an
// advertised address that is wrong never strands the steward (Issue #6255). When
// both fail the original unreachable error is returned and the caller proceeds to
// re-admission. On a fallback success id.TransportAddress names the address in use.
func connectStoredIdentityWithFallback(id *StewardIdentity, connect func(addr string) (*client.TransportClient, error), logger logging.Logger) (*client.TransportClient, error) {
	transportClient, err := connect(id.TransportAddress)
	if !errors.Is(err, errStoredIdentityUnreachable) || id.PreviousTransportAddress == "" || id.PreviousTransportAddress == id.TransportAddress {
		return transportClient, err
	}
	logger.Warn("Stored transport address unreachable; trying the previous address",
		"transport_address", logging.SanitizeLogValue(id.TransportAddress),
		"previous_transport_address", logging.SanitizeLogValue(id.PreviousTransportAddress))
	prevClient, prevErr := connect(id.PreviousTransportAddress)
	if prevErr != nil {
		logger.Warn("Previous transport address unreachable too",
			"previous_transport_address", logging.SanitizeLogValue(id.PreviousTransportAddress),
			"error", logging.SanitizeLogValue(prevErr.Error()))
		return nil, err
	}
	id.TransportAddress = id.PreviousTransportAddress
	return prevClient, nil
}

// buildTestPublisherTrustStore reads CFGMS_TEST_STEWARD_PUBLISHER_KEY from the
// environment. When set, it returns a trust.TrustStore seeded with the
// base64-encoded Ed25519 public key so E2E upgrade tests can sign binaries with
// the corresponding known private key. Returns nil when the env var is absent or
// the key is malformed — the caller falls back to CFGMSPublisherIdentity().
// This path is never reachable in production because CFGMS_TEST_STEWARD_PUBLISHER_KEY
// is only set in ephemeral test environments.
func buildTestPublisherTrustStore(logger logging.Logger) trust.TrustStore {
	pubKeyBase64 := os.Getenv("CFGMS_TEST_STEWARD_PUBLISHER_KEY")
	if pubKeyBase64 == "" {
		return nil
	}
	pubKeyBytes, err := base64.StdEncoding.DecodeString(pubKeyBase64)
	if err != nil || len(pubKeyBytes) != ed25519.PublicKeySize {
		if logger != nil {
			logger.Warn("CFGMS_TEST_STEWARD_PUBLISHER_KEY is set but malformed; ignoring")
		}
		return nil
	}
	ts := trust.NewInMemoryTrustStore()
	_ = ts.AddPublisher(trust.PublisherIdentity{
		Name:      "cfgms",
		PublicKey: pubKeyBytes,
		Algorithm: "ed25519",
	})
	if logger != nil {
		logger.Info("Test mode: overriding steward binary publisher trust store (Issue #1948)")
	}
	return ts
}

// newObserveModuleLoader builds the module loader used by the Tier-2 whole-domain
// observe sweep (Issue #3104, ADR-024 Amendment 1 §3).
//
// It returns a factory.ModuleFactory — the same trust-verified, on-demand module
// load path the convergence executor uses — with an empty discovery registry, so
// a module resolved by the controller is pulled on first use and then served from
// the factory's instance cache on every later sweep. The observe sweep only calls
// Get, so the factory's error policy is the executor's default (a load failure is
// logged and skipped rather than aborting the sweep).
//
// The secret store is injected so observe modules implementing SecretStoreInjectable
// are usable without a separate wiring path.
func newObserveModuleLoader(
	stewardID string,
	secretStore secretsif.SecretStore,
	moduleTrustMode stewardconfig.ModuleTrustMode,
	moduleTrustAdditionalPublishers []string,
	logger logging.Logger,
) *factory.ModuleFactory {
	errCfg := stewardconfig.ErrorHandlingConfig{
		ModuleLoadFailure:  stewardconfig.ActionContinue,
		ResourceFailure:    stewardconfig.ActionWarn,
		ConfigurationError: stewardconfig.ActionFail,
	}
	f := factory.NewWithStewardID(discovery.ModuleRegistry{}, errCfg, stewardID, logger)
	if secretStore != nil {
		f.SetSecretStore(secretStore)
	}
	// Wires installed bundle module loading (Issue #4410) into the Tier-2
	// observe sweep's own factory. mode/additional_publishers are forwarded
	// exactly as configured, never hardcoded, so strict-mode verification
	// (Issue #4426) is honoured here too, not just on the convergence path.
	f.SetModuleRuntime(factory.NewDefaultModuleRuntime(), moduleTrustMode, moduleTrustAdditionalPublishers)
	return f
}

// hasValidClientCert reports whether certs contains at least one non-expired client certificate.
func hasValidClientCert(certs []*cert.CertificateInfo) bool {
	for _, c := range certs {
		if c.Type == cert.CertificateTypeClient && c.IsValid {
			return true
		}
	}
	return false
}

// hasExpiredClientCert reports true only when certs contains at least one client certificate
// AND every client certificate in the list is expired (IsValid == false).
// Returns false when certs contains no client certificates at all.
func hasExpiredClientCert(certs []*cert.CertificateInfo) bool {
	found := false
	for _, c := range certs {
		if c.Type == cert.CertificateTypeClient {
			found = true
			if c.IsValid {
				return false
			}
		}
	}
	return found
}

// enrichApprovedWithDeviceIdentity sets DeviceID and IdentityKeyPub on reg from ks when available,
// so the identity file persists the device identity across restarts (Issue #2094).
func enrichApprovedWithDeviceIdentity(reg *approvedRegistration, ks identity.KeyStore) {
	if ks == nil || ks.DeviceID() == "" {
		return
	}
	reg.DeviceID = ks.DeviceID()
	if pub, err := identity.EncodePublicKey(ks.Algorithm(), ks.PublicKey()); err == nil {
		reg.IdentityKeyPub = pub
	}
	reg.KeyAlgorithm = string(ks.Algorithm())
	reg.KeyProtectionLevel = string(ks.ProtectionLevel())
}

// buildRegistrationRequest builds the base registration request, carrying the
// device identity, key algorithm and key protection level when ks is loaded.
func buildRegistrationRequest(token, cloneOf, cloneReason string, ks identity.KeyStore) registration.RegistrationRequest {
	req := registration.RegistrationRequest{Token: token, CloneOf: cloneOf, CloneReason: cloneReason}
	if ks != nil && ks.DeviceID() != "" {
		req.DeviceID = ks.DeviceID()
		if pub, err := identity.EncodePublicKey(ks.Algorithm(), ks.PublicKey()); err == nil {
			req.IdentityKeyPub = pub
		}
		req.KeyAlgorithm = string(ks.Algorithm())
		req.KeyProtectionLevel = string(ks.ProtectionLevel())
	}
	return req
}

// openDeviceKeyStore opens the device key store. A steward whose stored identity
// records a hardware-backed key that cannot be loaded retries with backoff and
// never falls back to a file key, which would mint a new DeviceID (ADR-011
// Amendment 3). Any other failure is returned for the caller to degrade on.
func openDeviceKeyStore(ctx context.Context, dir string, logger logging.Logger) (identity.KeyStore, error) {
	backoff := 5 * time.Second
	for {
		ks, err := identity.Open(ctx, dir, logger)
		if err == nil || !errors.Is(err, identity.ErrHardwareKeyUnavailable) {
			return ks, err
		}
		logger.Warn("Hardware-backed device key unavailable; retrying",
			"error", logging.SanitizeLogValue(err.Error()), "retry_in", backoff.String())
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(backoff):
		}
		if backoff < 5*time.Minute {
			backoff *= 2
		}
	}
}

// hostAttributes collects the host provenance attributes the controller compares
// against the approved record (ADR-034 §2). The device identity file lives in the
// default cert store, which is where its install date is read from.
func hostAttributes() map[string]string {
	return identity.CollectHostAttributes(defaultCertStoreDir())
}

// completeRefreshWithFreshKeypair performs the credential half of a registration
// refresh (Issue #3781): it generates a fresh keypair for the renewed credential,
// submits only its public half as a CSR to /refresh/complete, and returns the
// controller's response paired with the PEM encoding of the private key it just
// generated.
//
// The private key never crosses the wire and is never read off the response —
// RefreshCompleteResponse carries no key field. The controller signs the CSR's
// public key into resp.ClientCert, so the returned keyPEM is the only value that
// completes the renewed mTLS identity: the caller must store that pair together.
//
// Errors from RefreshComplete (ErrRefreshPending on HTTP 202, ErrRefreshRejected
// on HTTP 403) are returned unwrapped so callers can match them with errors.Is;
// keyPEM is returned alongside them so a queued request's key can be kept.
func completeRefreshWithFreshKeypair(
	ctx context.Context,
	httpClient *registration.HTTPClient,
	deviceID, tenantID, nonce string,
	serverTS int64,
	pop []byte,
	provenance map[string]string,
) (*registration.RefreshCompleteResponse, string, error) {
	renewedKey, err := registration.GenerateStewardKeypair()
	if err != nil {
		return nil, "", fmt.Errorf("generate renewed steward keypair: %w", err)
	}
	csrPEM, err := registration.BuildRegistrationCSR(renewedKey, deviceID)
	if err != nil {
		return nil, "", fmt.Errorf("build refresh certificate signing request: %w", err)
	}

	renewedKeyPEM, err := registration.EncodeECDSAPrivateKeyPEM(renewedKey)
	if err != nil {
		return nil, "", fmt.Errorf("encode renewed steward private key: %w", err)
	}

	completeResp, err := httpClient.RefreshComplete(ctx, deviceID, tenantID, nonce, serverTS, pop, csrPEM, provenance)
	if err != nil {
		// A queued request (ErrRefreshPending) still returns the key: the eventual
		// approval signs this CSR, so the caller must keep the key to pair with it
		// (Issue #4532).
		return nil, renewedKeyPEM, err
	}
	return completeResp, renewedKeyPEM, nil
}

// readmitWithDeviceKey re-admits this device through the registration-refresh
// handshake (ADR-011), proving its identity with the device key (Issue #2094,
// #4532). It runs whenever the stored identity cannot reconnect — not only when
// the client certificate has expired — and after a 409 from registration, when
// the controller already holds this device's record (id is then nil and the
// identity is rebuilt from the response). Either way the response is accepted only
// when it matches the controller root pin (controller_root.go).
//
// A request the controller queues for approval is persisted with the private key
// of its CSR; later calls collect the outcome through the claim endpoint instead
// of filing a new request, so an approval is actually delivered.
//
// Returns *registration.RefreshPendingError (ErrRefreshPending) while queued,
// ErrRefreshRejected when refused, ErrRefreshUnknownDevice when the controller has
// no record of the device, and ErrControllerRootRefused when the response names
// another controller root. On success it reconnects.
func readmitWithDeviceKey(
	ctx context.Context,
	id *StewardIdentity,
	ks identity.KeyStore,
	certStoreDir, token, controllerURL string,
	trustSrc TrustSource,
	installCAPEM string,
	runtimeCfg stewardconfig.StewardConfig,
	publicBeta bool,
	logger logging.Logger,
) (*client.TransportClient, error) {
	cred, err := requestRefreshedCredential(ctx, id, ks, certStoreDir, controllerURL, trustSrc, installCAPEM, logger)
	if err != nil {
		return nil, err
	}
	adopted, err := adoptLinkedStewardID(certStoreDir, id, cred, logger)
	if err != nil {
		return nil, err
	}
	readmittedSigningTrust(cred, id, logger)
	stored, err := persistApprovedRegistration(&cred.bundle, certStoreDir, cred.trustSrc, cred.pinCAPEM, cred.priorCAPin, logger)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errReadmittedIdentityNotStored, err)
	}
	tc, err := connectPersistedRegistration(ctx, cred.bundle, certStoreDir, token, controllerURL, runtimeCfg, publicBeta, logger)
	if adopted {
		// The identity is rewritten under the old steward ID before connecting,
		// so the link is complete: this device now runs as the old steward.
		finishLink(certStoreDir, tc)
	}
	if err != nil && !stored {
		return nil, fmt.Errorf("%w: connect failed: %v", errReadmittedIdentityNotStored, err)
	}
	if err != nil {
		// The new identity is persisted, so the caller retries it as a stored
		// identity rather than registering — which would 409 and re-admit again.
		return nil, fmt.Errorf("%w: re-admitted identity stored but connect failed: %v", errStoredIdentityUnreachable, err)
	}
	return tc, nil
}

// refreshedCredential is what a successful registration-refresh exchange yields:
// the credential bundle plus the trust settings its persistence must use.
type refreshedCredential struct {
	// responseStewardID is the steward ID the controller's response carried;
	// bundle.StewardID is the stored one unless a link was adopted.
	responseStewardID string
	bundle            approvedRegistration
	trustSrc          TrustSource
	pinCAPEM          string
	priorCAPin        string
	// signingBundle is the signing certificate the response itself carried,
	// followed by the issuer chain; empty when the response carried none.
	signingBundle string
}

// nextConnectBackoff doubles the connect-retry backoff, capped at maxBackoff.
func nextConnectBackoff(backoff, maxBackoff time.Duration) time.Duration {
	if backoff >= maxBackoff {
		return maxBackoff
	}
	backoff *= 2
	if backoff > maxBackoff {
		return maxBackoff
	}
	return backoff
}

// requestRefreshedCredential runs the device-key proof-of-possession exchange
// shared by boot re-admission and in-process renewal: challenge, proof, a fresh
// mTLS keypair carried in a CSR, and the controller's signed certificate. It
// persists nothing but the pending-request state and creates no client.
//
// The identity key (ks) only signs the proof; the mTLS key is generated here for
// every exchange and never leaves the device.
func requestRefreshedCredential(
	ctx context.Context,
	id *StewardIdentity,
	ks identity.KeyStore,
	certStoreDir, controllerURL string,
	trustSrc TrustSource,
	installCAPEM string,
	logger logging.Logger,
) (*refreshedCredential, error) {
	if controllerURL == "" {
		return nil, fmt.Errorf("controller URL not set; cannot request re-admission")
	}

	// The same trust configuration registration uses: an install-pinned steward
	// reaches its controller through the pinned CA.
	httpClient, err := registration.NewHTTPClient(registrationHTTPConfig(controllerURL, trustSrc, installCAPEM, logger))
	if err != nil {
		return nil, fmt.Errorf("create HTTP client for re-admission: %w", err)
	}

	stewardID, tenantID := "", ""
	if id != nil {
		stewardID, tenantID = id.StewardID, id.TenantID
	}
	logger.Info("Requesting re-admission with the device key",
		"device_id", logging.SanitizeLogValue(ks.DeviceID()),
		"steward_id", logging.SanitizeLogValue(stewardID))

	nonce, serverTS, pop, err := signRefreshChallenge(ctx, httpClient, ks)
	if err != nil {
		return nil, err
	}
	proof := refreshProof{nonce: nonce, serverTS: serverTS, pop: pop}

	completeResp, renewedKeyPEM, err := exchangeRefresh(ctx, httpClient, ks, certStoreDir, tenantID, proof, logger)
	if err != nil {
		return nil, err
	}

	keptCA, accepted, err := readmittedCA(certStoreDir, id, trustSrc, installCAPEM, completeResp, renewedKeyPEM)
	if err != nil {
		return nil, err
	}
	logger.Info("Re-admission approved; storing new certificate",
		"steward_id", logging.SanitizeLogValue(stewardID))

	refreshTrustSrc, priorCAPin := resolveRefreshTrust(trustSrc, id)

	bundle := refreshedBundle(completeResp, renewedKeyPEM, id)
	bundle.CACert, bundle.rootAccepted = keptCA, accepted
	if bundle.StewardID == "" || bundle.TransportAddress == "" {
		return nil, fmt.Errorf("re-admission response lacks the steward identity or transport address needed without a stored identity")
	}
	enrichApprovedWithDeviceIdentity(&bundle, ks)
	pinCAPEM := ""
	if refreshTrustSrc == trustSourceInstallPinned {
		pinCAPEM = installCAPEM
	}
	return &refreshedCredential{responseStewardID: completeResp.StewardID, bundle: bundle, trustSrc: refreshTrustSrc, pinCAPEM: pinCAPEM, priorCAPin: priorCAPin, signingBundle: responseSigningBundle(completeResp)}, nil
}

// refreshProof is the signed answer to one refresh challenge.
type refreshProof struct {
	nonce    string
	serverTS int64
	pop      []byte
}

// exchangeRefresh collects a previously filed re-admission request when one is
// pending, and otherwise files a new one with a freshly generated mTLS keypair.
// On success the pending state is cleared and the signed response is returned
// with the private key that matches its certificate.
func exchangeRefresh(
	ctx context.Context,
	httpClient *registration.HTTPClient,
	ks identity.KeyStore,
	certStoreDir, tenantID string,
	proof refreshProof,
	logger logging.Logger,
) (*registration.RefreshCompleteResponse, string, error) {
	exchangeCtx, exchangeCancel := context.WithTimeout(ctx, 30*time.Second)
	defer exchangeCancel()

	pending, pendingErr := loadRefreshPendingState(certStoreDir)
	if pendingErr != nil {
		logger.Warn("Discarding unreadable pending re-admission state", "error", logging.SanitizeLogValue(pendingErr.Error()))
		_ = clearRefreshPendingState(certStoreDir)
	}
	var completeResp *registration.RefreshCompleteResponse
	var renewedKeyPEM string
	var err error
	if pending != nil {
		completeResp, renewedKeyPEM, err = collectPendingRefresh(exchangeCtx, httpClient, ks, certStoreDir, pending, proof, logger)
	} else {
		completeResp, renewedKeyPEM, err = fileFreshRefresh(exchangeCtx, httpClient, ks, certStoreDir, tenantID, proof, logger)
	}
	if err != nil {
		return nil, "", err
	}
	_ = clearRefreshPendingState(certStoreDir)
	return completeResp, renewedKeyPEM, nil
}

// collectPendingRefresh claims a re-admission request filed by an earlier cycle.
func collectPendingRefresh(
	ctx context.Context,
	httpClient *registration.HTTPClient,
	ks identity.KeyStore,
	certStoreDir string,
	pending *PendingState,
	proof refreshProof,
	logger logging.Logger,
) (*registration.RefreshCompleteResponse, string, error) {
	completeResp, err := httpClient.RefreshClaim(ctx, ks.DeviceID(), pending.PendingID, proof.nonce, proof.serverTS, proof.pop, hostAttributes())
	switch {
	case err == nil:
		return completeResp, pending.ClientKeyPEM, nil
	case errors.Is(err, registration.ErrRefreshPending):
		logger.Info("Re-admission is pending operator approval",
			"pending_id", logging.SanitizeLogValue(pending.PendingID))
		return nil, "", err
	case errors.Is(err, registration.ErrRefreshRejected), errors.Is(err, registration.ErrRefreshNotAvailable):
		// Rejected, expired or already collected: the next cycle files a new
		// request, so a later policy change or approval can still admit it.
		_ = clearRefreshPendingState(certStoreDir)
		return nil, "", err
	default:
		return nil, "", fmt.Errorf("collect pending re-admission: %w", err)
	}
}

// fileFreshRefresh files a new re-admission request carrying a CSR for a freshly
// generated mTLS keypair. A request queued for operator approval is persisted so
// the next cycle collects it with the same key.
func fileFreshRefresh(
	ctx context.Context,
	httpClient *registration.HTTPClient,
	ks identity.KeyStore,
	certStoreDir, tenantID string,
	proof refreshProof,
	logger logging.Logger,
) (*registration.RefreshCompleteResponse, string, error) {
	completeResp, renewedKeyPEM, err := completeRefreshWithFreshKeypair(
		ctx, httpClient, ks.DeviceID(), tenantID, proof.nonce, proof.serverTS, proof.pop, hostAttributes())
	if err == nil {
		return completeResp, renewedKeyPEM, nil
	}
	var queued *registration.RefreshPendingError
	if errors.As(err, &queued) && queued.PendingID != "" && renewedKeyPEM != "" {
		if saveErr := saveRefreshPendingState(certStoreDir, PendingState{PendingID: queued.PendingID, ClientKeyPEM: renewedKeyPEM}); saveErr != nil {
			logger.Warn("Failed to persist pending re-admission; the next cycle files a new request",
				"error", logging.SanitizeLogValue(saveErr.Error()))
		}
		logger.Info("Re-admission queued for operator approval",
			"pending_id", logging.SanitizeLogValue(queued.PendingID))
	}
	return nil, "", err
}

// resolveRefreshTrust preserves the stored trust mode — the trust anchor is
// already established, matching registerAndConnect's reconnect semantics. With
// no stored identity the configured trust source applies.
func resolveRefreshTrust(trustSrc TrustSource, id *StewardIdentity) (TrustSource, string) {
	refreshTrustSrc := trustSrc
	priorCAPin := ""
	if id != nil {
		if stored := trustSourceFromMode(id.TrustMode); stored != 0 {
			refreshTrustSrc = stored
		}
		priorCAPin = id.CAPinFingerprint
	}
	if refreshTrustSrc == 0 {
		refreshTrustSrc = trustSourceCompileBaked
	}
	return refreshTrustSrc, priorCAPin
}

// refreshedBundle builds the credential bundle from a refresh response. The
// stored identity stays authoritative for anything the response omits (older
// controllers send no identity fields or transport address). The caller sets the CA
// (readmittedCA).
func refreshedBundle(resp *registration.RefreshCompleteResponse, clientKeyPEM string, id *StewardIdentity) approvedRegistration {
	bundle := approvedRegistration{
		StewardID:        resp.StewardID,
		TenantID:         resp.TenantID,
		TransportAddress: resp.TransportAddress,
		ClientCert:       resp.ClientCert,
		ClientKey:        clientKeyPEM,
		ServerCert:       resp.ServerCert,
		IssuerChain:      resp.IssuerChain,
	}
	if id == nil {
		return bundle
	}
	bundle.StewardID, bundle.TenantID = id.StewardID, id.TenantID
	bundle.TransportAddress = firstNonEmpty(bundle.TransportAddress, id.TransportAddress)
	bundle.ServerCert = firstNonEmpty(bundle.ServerCert, id.ServerCertPEM)
	return bundle
}

// readmittedSigningTrust sets the signing certificates of a steward re-admitted at
// process start. The one the approved response carried becomes the only one when
// it passes the check a running steward applies: usable for code signing and
// chained to the pinned controller CA. A response without one, or with one that
// fails, leaves every stored signing certificate as it is, the pushed ones too.
// With nothing stored a refused one leaves the steward connected without a
// verifier: it refuses commands until the re-admission is repeated.
func readmittedSigningTrust(cred *refreshedCredential, id *StewardIdentity, logger logging.Logger) {
	bundle := &cred.bundle
	if id == nil {
		id = &StewardIdentity{}
	}
	bundle.SigningCert, bundle.SigningCertPEMs, bundle.OverlapExpiresAt = id.SigningCertPEM, id.SigningCertPEMs, id.OverlapExpiresAt
	if cred.signingBundle == "" {
		return
	}
	caPEM := firstNonEmpty(id.CACertPEM, firstNonEmpty(cred.pinCAPEM, bundle.CACert))
	leafPEM, err := client.CheckedSigningCertificate(cred.signingBundle, caPEM)
	if err != nil {
		logger.Error("Signing certificate of the re-admission response refused and not stored",
			"operation", "readmit_signing_certs",
			"error", logging.SanitizeLogValue(err.Error()))
		// The controller sends the same certificate as its server certificate,
		// which verifies commands when there is no signing certificate.
		bundle.ServerCert = id.ServerCertPEM
		return
	}
	bundle.SigningCert, bundle.SigningCertPEMs, bundle.OverlapExpiresAt = leafPEM, []string{leafPEM}, nil
}

// responseSigningBundle returns the signing certificate of resp followed by
// candidate intermediates, or "" when resp carries no signing certificate. The
// controller sends the certificate with its own issuer chain; an older one sends
// the leaf alone, which the chain of the client certificate verifies while the
// same intermediate CA issued both.
func responseSigningBundle(resp *registration.RefreshCompleteResponse) string {
	if resp.SigningCert == "" {
		return ""
	}
	return resp.SigningCert + "\n" + resp.IssuerChain
}

// firstNonEmpty returns v when set, and fallback otherwise.
func firstNonEmpty(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

// renewedCredential is what renewIntoCertStore reports about a stored renewal.
type renewedCredential struct {
	serial string // serial of the new client certificate
	// signingBundle is refreshedCredential.signingBundle. An approved
	// re-admission replaces the signing certificates with it; the scheduled
	// renewal ignores it.
	signingBundle string
}

// renewIntoCertStore renews the client certificate of a steward that is already
// running: it performs the refresh exchange and imports the new certificate and
// its freshly generated key into certMgr, so the next TLS handshake presents
// them. It creates no client and leaves the stored identity untouched — CA,
// server certificate, signing certificates and transport address all stay as
// pinned — and it never persists material the controller did not sign for this
// device. The signing certificate of the response is returned, not stored.
func renewIntoCertStore(
	ctx context.Context,
	id *StewardIdentity,
	ks identity.KeyStore,
	certMgr *cert.Manager,
	certStoreDir, controllerURL string,
	trustSrc TrustSource,
	installCAPEM string,
	logger logging.Logger,
) (renewedCredential, error) {
	if id == nil {
		return renewedCredential{}, fmt.Errorf("no stored identity to renew")
	}
	if certMgr == nil {
		return renewedCredential{}, fmt.Errorf("no certificate manager to store the renewed certificate in")
	}
	cred, err := requestRefreshedCredential(ctx, id, ks, certStoreDir, controllerURL, trustSrc, installCAPEM, logger)
	if err != nil {
		return renewedCredential{}, err
	}
	if cred.bundle.ClientCert == "" || cred.bundle.ClientKey == "" {
		return renewedCredential{}, fmt.Errorf("renewal response carries no usable client certificate")
	}
	fullChain := cred.bundle.ClientCert + cred.bundle.IssuerChain
	imported, err := certMgr.ImportCertificate([]byte(fullChain), []byte(cred.bundle.ClientKey), cert.CertificateTypeClient)
	if err != nil {
		return renewedCredential{}, fmt.Errorf("store renewed client certificate: %w", err)
	}
	return renewedCredential{serial: imported.SerialNumber, signingBundle: cred.signingBundle}, nil
}

// hasOpenReadmission reports whether a re-admission request is already filed and
// awaiting collection.
func hasOpenReadmission(certStoreDir string) bool {
	pending, err := loadRefreshPendingState(certStoreDir)
	return err == nil && pending != nil
}

// signRefreshChallenge obtains a challenge nonce and signs the proof-of-possession
// digest sha256(nonce_bytes || device_id_utf8 || server_ts_big_endian_uint64)
// with the device key (ADR-011 §4); the formula must match the controller's.
func signRefreshChallenge(ctx context.Context, httpClient *registration.HTTPClient, ks identity.KeyStore) (string, int64, []byte, error) {
	challengeCtx, challengeCancel := context.WithTimeout(ctx, 30*time.Second)
	defer challengeCancel()

	challenge, err := httpClient.RefreshChallenge(challengeCtx, ks.DeviceID())
	if err != nil {
		if errors.Is(err, registration.ErrRefreshRejected) || errors.Is(err, registration.ErrRefreshUnknownDevice) {
			return "", 0, nil, err
		}
		return "", 0, nil, fmt.Errorf("refresh challenge: %w", err)
	}

	nonceBytes, err := base64.RawURLEncoding.DecodeString(challenge.Nonce)
	if err != nil {
		return "", 0, nil, fmt.Errorf("decode refresh nonce: %w", err)
	}
	if challenge.ServerTS > math.MaxInt64 {
		return "", 0, nil, fmt.Errorf("refresh challenge server timestamp exceeds int64 range")
	}

	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], challenge.ServerTS)
	digestInput := make([]byte, 0, len(nonceBytes)+len(ks.DeviceID())+8)
	digestInput = append(digestInput, nonceBytes...)
	digestInput = append(digestInput, []byte(ks.DeviceID())...)
	digestInput = append(digestInput, tsBuf[:]...)
	digest := sha256.Sum256(digestInput)

	pop, err := ks.Sign(digest[:])
	if err != nil {
		return "", 0, nil, fmt.Errorf("sign refresh digest: %w: %v", errDeviceKeyUnusable, err)
	}
	// #nosec G115 -- the controller-provided uint64 timestamp is explicitly
	// rejected above unless it fits the signed protocol field.
	return challenge.Nonce, int64(challenge.ServerTS), pop, nil
}

// registrationHTTPConfig returns the HTTP client configuration registration and
// re-admission share: the pinned CA for an install-pinned steward, the default
// trust otherwise.
func registrationHTTPConfig(controllerURL string, trustSrc TrustSource, installCAPEM string, logger logging.Logger) *registration.HTTPConfig {
	if trustSrc == trustSourceInstallPinned {
		return buildHTTPConfigForInstallPinned(controllerURL, 30*time.Second, installCAPEM, logger)
	}
	return buildHTTPConfig(controllerURL, 30*time.Second, logger)
}

// buildCertManagerAndSecretStore initialises a cert.Manager (holding the
// steward's client certificate for on-demand TLS loading) and a SecretStore
// (for offline queue encryption key persistence). Both are best-effort — a nil
// return from either does not prevent the steward from connecting, it just
// disables the respective feature.
//
// issuerChainPEM is the PEM-concatenated chain from the client certificate's
// direct issuer up to (but not including) the CA certificate (Issue #3778).
// When non-empty it is appended after the leaf before import, so the stored
// certificate presents the full chain during the ongoing gRPC-over-QUIC
// transport's TLS handshake — tls.X509KeyPair (used by cert.Manager's
// GetClientCertificate) builds Certificate.Certificate from every DER block in
// the PEM, not just the first.
//
// certStoreDir is the caller's certificate store directory — the same value
// connectWithApprovedRegistration already uses for saveIdentity/loadIdentity.
// Every production caller passes defaultCertStoreDir() here (Issue #4233), so
// this is not a behavior change on a real steward; it exists so tests can
// route the on-demand cert.Manager through a t.TempDir() instead of it
// silently falling back to a real, OS-global path outside the test's sandbox.
func buildCertManagerAndSecretStore(certStoreDir, clientCertPEM, clientKeyPEM, issuerChainPEM string, logger logging.Logger) (*cert.Manager, secretsif.SecretStore) {
	// ── SecretStore ──────────────────────────────────────────────────────────
	var secretStore secretsif.SecretStore
	secretsProvider, err := secretsif.GetSecretProvider("steward")
	if err == nil {
		if store, storeErr := secretsProvider.CreateSecretStore(map[string]interface{}{}); storeErr == nil {
			secretStore = store
		} else {
			logger.Warn("Failed to create steward secret store; offline-queue key will not persist", "error", storeErr)
		}
	} else {
		logger.Warn("Steward secrets provider unavailable; offline-queue key will not persist", "error", err)
	}

	// ── cert.Manager ─────────────────────────────────────────────────────────
	if clientCertPEM == "" || clientKeyPEM == "" {
		return nil, secretStore
	}

	certMgr := buildClientCertManagerAtPath(certStoreDir, clientCertPEM, clientKeyPEM, issuerChainPEM, logger)
	return certMgr, secretStore
}

// buildClientCertManagerAtPath initialises (or loads) a cert.Manager rooted at
// certStorePath and imports the steward's client certificate into it, returning
// nil on any failure (best-effort — see buildCertManagerAndSecretStore). Split
// out from buildCertManagerAndSecretStore so certStorePath can be a test-owned
// t.TempDir() rather than the hardcoded, platform-stable defaultCertStoreDir().
//
// issuerChainPEM is the PEM-concatenated chain from the client certificate's
// direct issuer up to (but not including) the CA certificate (Issue #3778).
// When non-empty it is appended after the leaf before import, so the stored
// certificate presents the full chain during the ongoing gRPC-over-QUIC
// transport's TLS handshake — tls.X509KeyPair (used by cert.Manager's
// GetClientCertificate) builds Certificate.Certificate from every DER block in
// the PEM, not just the first.
func buildClientCertManagerAtPath(certStorePath, clientCertPEM, clientKeyPEM, issuerChainPEM string, logger logging.Logger) *cert.Manager {
	// Try to load an existing local CA (created on a previous run).
	certMgr, mgrErr := cert.NewManager(&cert.ManagerConfig{
		StoragePath:    certStorePath,
		LoadExistingCA: true,
	})
	if mgrErr != nil {
		// First run — create a local CA used only as a cert store.
		certMgr, mgrErr = cert.NewManager(&cert.ManagerConfig{
			StoragePath:    certStorePath,
			LoadExistingCA: false,
			CAConfig: &cert.CAConfig{
				Organization: "CFGMS Steward",
				Country:      "US",
				ValidityDays: 3650,
			},
		})
		if mgrErr != nil {
			logger.Warn("Failed to create cert.Manager; on-demand TLS cert loading disabled", "error", mgrErr)
			return nil
		}
	}

	// Import the client cert+key from the registration response. The issuer
	// chain, when present, is concatenated after the leaf so the stored
	// certificate carries the full chain (Issue #3778/#3780).
	fullChainPEM := clientCertPEM
	if issuerChainPEM != "" {
		fullChainPEM = clientCertPEM + issuerChainPEM
	}
	if _, impErr := certMgr.ImportCertificate(
		[]byte(fullChainPEM), []byte(clientKeyPEM), cert.CertificateTypeClient,
	); impErr != nil {
		logger.Warn("Failed to import client certificate into cert.Manager", "error", impErr)
		return nil
	}

	return certMgr
}

// certStoreDirResolver returns the cert/identity directory registerAndConnect
// uses. Tests point it at a temporary directory; production uses
// defaultCertStoreDir.
var certStoreDirResolver = defaultCertStoreDir

// stewardDataDirResolver returns the Windows steward data directory
// (%ProgramData%\cfgms). Tests replace it with a t.TempDir()-based path so they
// never depend on the real machine directory.
var stewardDataDirResolver = func() string {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, "cfgms")
}

// runAccountProbeDirs lists the directories the run account must be able to
// write: the cert store and, on Windows, the steward data directory.
func runAccountProbeDirs() []string {
	dirs := []string{certStoreDirResolver()}
	if runtime.GOOS == "windows" {
		dirs = append(dirs, stewardDataDirResolver())
	}
	return dirs
}

// dataDirCheck is the data-directory check runStewardInternal runs before it
// reads any identity; tests substitute it to observe the order.
var dataDirCheck = checkStartDirs

// checkStartDirs runs secureStewardDataDir and, when the data directory is
// accepted, prepares the user script staging base (prepareUserScriptStaging).
func checkStartDirs(logger logging.Logger) error {
	if err := secureStewardDataDir(logger); err != nil {
		return err
	}
	prepareUserScriptStaging(logger)
	return nil
}

// secureStewardDataDir restricts the Windows steward data directory
// (%ProgramData%\cfgms) to SYSTEM and Administrators, except the user script
// staging subtree, which security.AdoptStewardDataDir judges by the
// user-readable rule. Entries owned by a member of Administrators (for example
// files an administrator or an older installer wrote) are taken over and each
// takeover is logged. If any entry is owned by
// another principal the reason is logged and an error is returned so no trust
// or identity material is loaded from it. No-op on other platforms.
func secureStewardDataDir(logger logging.Logger) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	dir := stewardDataDirResolver()
	// A data directory owned by the steward's own non-default account is the
	// legitimate case: it cannot adopt entries it did not create, and the
	// run-account health reason reports the reduced rights. A tree that grants
	// write access to anyone else is refused as tampered.
	handled, ownErr := secureOwnAccountDataDir(dir)
	if ownErr != nil {
		logger.Error("Refusing to load trust and identity material from steward data directory",
			"path", logging.SanitizeLogValue(dir),
			"error", logging.SanitizeLogValue(ownErr.Error()))
		return fmt.Errorf("steward data directory %s is not secure: %w", dir, ownErr)
	}
	if handled {
		logger.Warn("Steward data directory is owned by the run account; leaving ownership unchanged",
			"path", logging.SanitizeLogValue(dir))
		return nil
	}
	adopted, err := security.AdoptStewardDataDir(dir)
	for _, p := range adopted {
		logger.Info("Took over steward data entry owned by a member of Administrators",
			"path", logging.SanitizeLogValue(p))
	}
	if len(adopted) > 0 {
		logger.Info("Assigned steward data entries to BUILTIN\\Administrators",
			"count", len(adopted),
			"path", logging.SanitizeLogValue(dir))
	}
	if err != nil {
		logger.Error("Refusing to load trust and identity material from steward data directory",
			"path", logging.SanitizeLogValue(dir),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("steward data directory %s is not secure: %w", dir, err)
	}
	return nil
}

// prepareUserScriptStaging creates and checks the Windows user script staging
// base (%ProgramData%\cfgms\script-user-staging) at start and starts removing
// the staging subdirectories of processes that no longer run. A failure is
// logged; every logged_in_user run tries again and fails closed. No-op
// elsewhere.
func prepareUserScriptStaging(logger logging.Logger) {
	if err := script.PrepareUserStagingBase(); err != nil {
		logger.Warn("Could not prepare the user script staging base; logged_in_user scripts retry it before each run",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// defaultCertStoreDir returns the platform-specific stable directory for the
// steward's on-demand client certificate store. Uses the same path convention
// as the StewardProvider's defaultSecretsDir so operators find both under the
// same platform root (e.g. /var/lib/cfgms/ on Linux).
func defaultCertStoreDir() string {
	switch runtime.GOOS {
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return filepath.Join(programData, "cfgms", "steward", "certs")
	case "darwin":
		home, _ := os.UserHomeDir()
		if home == "" {
			home = "/tmp"
		}
		return filepath.Join(home, "Library", "Application Support", "cfgms", "steward", "certs")
	default:
		return "/var/lib/cfgms/steward/certs"
	}
}

// upgradeEventPublisher is the minimal interface required by checkUpgradeFlagFiles
// to emit upgrade lifecycle events. Satisfied by *client.TransportClient.
type upgradeEventPublisher interface {
	GetStewardID() string
	GetTenantID() string
}

// checkUpgradeFlagFiles reads launcher-written flag files in certStoreDir and
// emits the corresponding upgrade lifecycle events, then deletes each file.
//
// Flag files written by the launcher after a supervised restart:
//   - certStoreDir/upgrade-committed: new version passed its startup window.
//   - certStoreDir/upgrade-rolled-back: launcher auto-rolled-back to previous version.
//
// Each file's content is the version string (e.g. "v1.2.3\n") so the event
// carries the version. Missing or unreadable files are silently ignored.
// (Issue #1943)
func checkUpgradeFlagFiles(ctx context.Context, certStoreDir string, tc upgradeEventPublisher, logger logging.Logger) {
	files := []struct {
		name      string
		eventType string
	}{
		{"upgrade-committed", string(cpTypes.EventStewardUpgradeCommitted)},
		{"upgrade-rolled-back", string(cpTypes.EventStewardUpgradeRolledBack)},
	}

	for _, f := range files {
		flagPath := filepath.Join(certStoreDir, f.name)
		raw, err := os.ReadFile(flagPath) //#nosec G304 -- certStoreDir is from defaultCertStoreDir()
		if err != nil {
			if !os.IsNotExist(err) {
				logger.Warn("Could not read upgrade flag file",
					"path", flagPath, "error", err.Error())
			}
			continue
		}
		version := strings.TrimSpace(string(raw))
		logger.Info("Upgrade flag file detected",
			"flag", f.name, "version", version)

		// Emit the event before deleting the flag so a crash between the two
		// results in re-emitting on the next start (idempotent from the
		// controller's perspective) rather than silently losing the event.
		if pubErr := publishUpgradeLifecycleEvent(ctx, tc, f.eventType, version, logger); pubErr != nil {
			logger.Warn("Failed to publish upgrade lifecycle event",
				"event_type", f.eventType, "error", pubErr.Error())
		}

		if delErr := os.Remove(flagPath); delErr != nil && !os.IsNotExist(delErr) {
			logger.Warn("Failed to delete upgrade flag file",
				"path", flagPath, "error", delErr.Error())
		}
	}
}

// publishUpgradeLifecycleEvent emits a single upgrade lifecycle event via the
// transport client's control plane. Returns an error if the publish fails.
func publishUpgradeLifecycleEvent(ctx context.Context, tc upgradeEventPublisher, eventType, version string, logger logging.Logger) error {
	// TransportClient embeds publishEventWithQueue but that method is unexported.
	// Cast to the concrete type — main.go is in the same binary and this cast
	// is safe because main always creates a *client.TransportClient.
	type eventPublisher interface {
		upgradeEventPublisher
		PublishUpgradeLifecycleEvent(ctx context.Context, eventType, version string) error
	}
	if ep, ok := tc.(eventPublisher); ok {
		return ep.PublishUpgradeLifecycleEvent(ctx, eventType, version)
	}
	// Fallback: log the event locally when the interface is not satisfied.
	logger.Info("Upgrade lifecycle event (no control plane publish)",
		"event_type", eventType, "version", version)
	return nil
}

// moduleDNASource is the narrow surface the composite DNA collector needs to
// fold monitored-module state into the DNA attribute set (#2423) and to emit
// ADR-017 fragments for cluster:* resources (#2908). Satisfied by
// (*steward.Steward); nil when the running mode has no monitor-running steward
// engine (see newDNACollectorAdapter call sites).
type moduleDNASource interface {
	CollectModuleDNAAttributes(ctx context.Context) map[string]string
	CollectModuleFragments(ctx context.Context) []*commonpb.Fragment
}

// dnaCollectorAdapter adapts dna.Collector to the client.DNACollector interface
// by extracting the Attributes map from the proto DNA result (Issue #1915),
// merged with a flattened, namespaced snapshot of monitored module resource
// state when a moduleDNASource is wired (#2423 / #2435). Both attribute sets
// ride the same PublishDNAUpdate delta-compression path — a change in only a
// module attribute still triggers a publish.
type dnaCollectorAdapter struct {
	collector *dna.Collector
	logger    logging.Logger
	mu        sync.RWMutex
	modules   moduleDNASource
}

// newDNACollectorAdapter builds the composite DNA collector. modules may be nil;
// call setModuleDNASource after InitializeConfigExecutor to wire the real producer
// (Issue #2435).
func newDNACollectorAdapter(logger logging.Logger, modules moduleDNASource) *dnaCollectorAdapter {
	return &dnaCollectorAdapter{collector: newHostDNACollector(logger), logger: logger, modules: modules}
}

// newHostDNACollector builds the host-fact collector behind every
// dnaCollectorAdapter: the platform collectors in production. Tests replace it
// to hold a slow collection open on a gate.
var newHostDNACollector = func(logger logging.Logger) *dna.Collector {
	return dna.NewCollector(logger)
}

// stop ends the adapter's slow host-fact collection (dna.Collector.Stop). A
// full connect gets its own adapter and calls stop when its client is
// disconnected, or when the connect fails after the adapter was built.
func (a *dnaCollectorAdapter) stop() {
	a.collector.Stop()
}

// WaitForBackground waits for the collector's first slow collection, until ctx is
// done. It reports whether that run's facts were kept.
func (a *dnaCollectorAdapter) WaitForBackground(ctx context.Context) bool {
	a.collector.WaitForBackground(ctx)
	return !a.collector.SlowCollectedAt().IsZero()
}

// setModuleDNASource wires the module DNA producer after construction. Thread-safe:
// the DNA refresh loop may be reading modules concurrently. Called once, right after
// InitializeConfigExecutor succeeds, at both registration and reconnect call sites
// (Issue #2435).
func (a *dnaCollectorAdapter) setModuleDNASource(src moduleDNASource) {
	a.mu.Lock()
	a.modules = src
	a.mu.Unlock()
}

// HostFactsOnly returns a collector over the same host-fact gatherer with no
// module DNA source: the form a report-only link may publish. It satisfies the
// client package's host-facts-only narrowing hook.
func (a *dnaCollectorAdapter) HostFactsOnly() client.DNACollector {
	return &dnaCollectorAdapter{collector: a.collector, logger: a.logger}
}

// CollectAttributes returns the merged DNA attribute map — host-fact attributes
// from the Collector's internal raw map (not from the legacy flat attributes
// proto field, which Collect() no longer writes after Issue #3332) plus any
// module-owned attributes (cluster:*, vm:*, etc.) from the wired module DNA
// source. Returns host-only attributes when no module source is wired.
func (a *dnaCollectorAdapter) CollectAttributes(ctx context.Context) (map[string]string, error) {
	// Host-fact attributes from the Collector's internal flat map, not the DNA
	// result's now-unused legacy field.
	hostAttrs := a.collector.RawAttributes(ctx)

	a.mu.RLock()
	moduleSrc := a.modules
	a.mu.RUnlock()
	if moduleSrc == nil {
		return hostAttrs, nil
	}

	moduleAttrs := moduleSrc.CollectModuleDNAAttributes(ctx)
	if len(moduleAttrs) == 0 {
		return hostAttrs, nil
	}

	merged := make(map[string]string, len(hostAttrs)+len(moduleAttrs))
	for k, v := range hostAttrs {
		merged[k] = v
	}
	for k, v := range moduleAttrs {
		merged[k] = v
	}
	return merged, nil
}

// CollectFragments returns the union of ADR-017 host:* fragments (from the
// dna.Collector) and cluster:* fragments (from the wired module DNA source).
// Returns host:* fragments alone when moduleSrc is nil (hardware-facts-only mode).
func (a *dnaCollectorAdapter) CollectFragments(ctx context.Context) []*commonpb.Fragment {
	result, err := a.collector.Collect(ctx)
	if err != nil {
		a.logger.Warn("host-fact collection failed; host:* fragments omitted from this sync cycle",
			"error", logging.SanitizeLogValue(err.Error()))
	}

	a.mu.RLock()
	moduleSrc := a.modules
	a.mu.RUnlock()

	var frags []*commonpb.Fragment
	if result != nil {
		frags = append(frags, result.Fragments...)
	}
	if moduleSrc != nil {
		frags = append(frags, moduleSrc.CollectModuleFragments(ctx)...)
	}
	return frags
}

// CollectFragmentsTracked satisfies client.FragmentCollector so the transport
// client can update currentDNAFragments and currentDNAAggregateRoot for the
// ADR-017 §7 partial-sync protocol (Issue #3332). It is a thin wrapper that
// delegates to CollectFragments and always returns nil error.
func (a *dnaCollectorAdapter) CollectFragmentsTracked(ctx context.Context) ([]*commonpb.Fragment, error) {
	return a.CollectFragments(ctx), nil
}
