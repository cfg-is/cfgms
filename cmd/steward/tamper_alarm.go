// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	"github.com/cfgis/cfgms/pkg/atomicfile"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/logging/subscribers/systemlog"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Tamper alarm.
//
// Four refusals mean the steward must not enforce anything from the material it
// found: an insecure data directory, a trust-source downgrade, a pinned CA that
// is unreadable or does not match its pin, and a bad or downgrading security
// profile. None of them ends the process or retries silently. The steward opens
// the report-only link on its stored identity and reports the tamper code on
// every heartbeat.
//
// The alarm latches. Once any tamper code is raised the steward stays
// report-only until BOTH the local fault has cleared (re-checked at the slow
// interval) AND the controller has sent TamperState{locked: false} (an operator
// restore). The latch is persisted so a restart does not drop it. A latch file
// that is present but unreadable, corrupt or of an unknown version counts as
// latched; a missing one is recovered when the controller sends
// TamperState{locked: true} on connect.
//
// A restore only counts once the controller has acknowledged the lock with
// TamperState{locked: true} for this latch. A controller that sends its current
// state on connect would otherwise release a host it has not yet been told is
// tampered. Until that acknowledgement the heartbeat keeps carrying the fault
// code, also when the fault has already cleared: tamper.locked raises no alarm on
// the controller, so reporting it earlier would leave the host latched and shown
// active, with nothing an operator could restore.
//
// tamper.trust_downgrade can also be raised by a connect attempt, whose reason a
// re-check cannot see. A latch holding it counts as cleared only in a process that
// did not raise it, and only with proof of the trust source (trustSourceProven).

const (
	// tamperReasonComponent is the heartbeat reason component of the alarm.
	tamperReasonComponent = "tamper"

	tamperLatchFileName = "tamper_latch.json"
	tamperLatchVersion  = 1

	// moduleStagePrefix starts the name of every transient directory the module
	// installer leaves under the bundle root (install.stagePrefix).
	moduleStagePrefix = ".cfgms-bundle-"
)

// tamperRecheckInterval is how often the local fault is re-checked while
// latched; tamperConnectRetry is how often a failed alarm link is retried.
var (
	tamperRecheckInterval = time.Hour
	tamperConnectRetry    = 30 * time.Second
)

// errTamperBrokenTrust means the alarm could not be sent: the stored identity's
// CA does not verify against its anchor and no pin-verified CA can be rebuilt
// from the install source. The identity cannot be used even for the alarm, so
// the caller falls to the broken-trust fallback (S20) and the reason is kept
// locally only.
var errTamperBrokenTrust = errors.New("tamper alarm: stored identity cannot be verified")

// tamperMessages are fixed so a reason never carries a path or file content.
var tamperMessages = map[string]string{
	cpTypes.ReasonCodeTamperDataDir:         "the steward data directory is not secure; nothing is enforced",
	cpTypes.ReasonCodeTamperTrustDowngrade:  "the configured trust source is weaker than the one this steward enrolled with; nothing is enforced",
	cpTypes.ReasonCodeTamperCAMismatch:      "the pinned controller CA is unreadable or does not match its pin; nothing is enforced",
	cpTypes.ReasonCodeTamperSecurityProfile: "the security profile is invalid or downgrades the compiled profile; nothing is enforced",
	client.ReasonTamperLocked:               "the controller reports this host locked; nothing is enforced",
}

const (
	// tamperClearedMessage accompanies tamper.locked once the local fault has
	// cleared and the latch only waits for an operator restore.
	tamperClearedMessage = "the local fault has cleared; awaiting operator restore"
	// tamperUnacknowledgedMessage accompanies the fault code once the local fault
	// has cleared but the controller has not acknowledged the lock.
	tamperUnacknowledgedMessage = "the local fault has cleared; waiting for the controller to record the lock"
	// tamperReleaseFailedMessage accompanies tamper.locked once the controller has
	// restored the host but the latch file cannot be removed, so the operator is not
	// told to restore again. The removal is retried at every re-check.
	tamperReleaseFailedMessage = "the controller restored this host, but its tamper latch could not be removed; nothing is enforced"
)

// tamperFault is one tamper condition found by a scan.
type tamperFault struct {
	code string
}

// tamperLatchFile is the persisted latch.
type tamperLatchFile struct {
	Version          int      `json:"version"`
	Codes            []string `json:"codes"`
	ControllerLocked bool     `json:"controller_locked"`
}

// tamperLatch holds the latch in memory and on disk.
type tamperLatch struct {
	mu               sync.Mutex
	path             string
	logger           logging.Logger
	latched          bool
	codes            []string
	controllerLocked bool
	restore          bool
	// removeFailed is set when the last release could not remove the latch file. A
	// code raised since, the controller's lock too, clears it.
	removeFailed bool
	// downgradeRaised is set once this process has raised tamper.trust_downgrade. It
	// is never persisted and never reset: only a new start may clear that code.
	downgradeRaised bool
	// wake is signalled when the controller's TamperState changes the latch.
	wake chan struct{}
}

// openTamperLatch loads the latch from dir. It fails closed: a file that is
// present but cannot be read or understood is a latch, never a release.
func openTamperLatch(dir string, logger logging.Logger) *tamperLatch {
	l := &tamperLatch{path: filepath.Join(dir, tamperLatchFileName), logger: logger, wake: make(chan struct{}, 1)}
	info, err := os.Lstat(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return l
	}
	l.latched = true
	// Anything but a regular file is never opened: reading a pipe planted in
	// the cert store would hang startup before the alarm is sent.
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	var raw []byte
	if err == nil {
		// #nosec G304 -- path is the latch file inside the steward cert store.
		raw, err = atomicfile.ReadFile(l.path)
	}
	if err != nil {
		l.codes = []string{cpTypes.ReasonCodeTamperDataDir}
		logger.Error("Tamper latch file is unreadable; staying latched", "operation", "tamper_latch")
		return l
	}
	var f tamperLatchFile
	if jsonErr := json.Unmarshal(raw, &f); jsonErr != nil || f.Version != tamperLatchVersion || !validLatchCodes(f.Codes) {
		l.codes = []string{cpTypes.ReasonCodeTamperDataDir}
		logger.Error("Tamper latch file is corrupt or of an unknown version; staying latched", "operation", "tamper_latch")
		return l
	}
	l.codes = f.Codes
	l.controllerLocked = f.ControllerLocked
	return l
}

func validLatchCodes(codes []string) bool {
	if len(codes) == 0 {
		return false
	}
	for _, c := range codes {
		if !cpTypes.IsTamperCode(c) && c != client.ReasonTamperLocked {
			return false
		}
	}
	return true
}

// downgradeUnproven reports whether the latch holds tamper.trust_downgrade and the
// code must stay on the heartbeat: this process raised it, or sourceProven is false.
func (l *tamperLatch) downgradeUnproven(sourceProven bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.latched && containsCode(l.codes, cpTypes.ReasonCodeTamperTrustDowngrade) &&
		(l.downgradeRaised || !sourceProven)
}

// lockAcknowledged reports whether the controller has acknowledged the lock with
// TamperState{locked: true} for this latch.
func (l *tamperLatch) lockAcknowledged() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.controllerLocked
}

// restoredButHeld reports whether the controller has restored the latch and the
// latch file could not be removed.
func (l *tamperLatch) restoredButHeld() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.restore && l.removeFailed
}

func containsCode(codes []string, code string) bool {
	for _, c := range codes {
		if c == code {
			return true
		}
	}
	return false
}

// onlyCode reports whether code is the one and only reason the latch holds.
func (l *tamperLatch) onlyCode(code string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.latched && !l.controllerLocked && len(l.codes) == 1 && l.codes[0] == code
}

func (l *tamperLatch) isLatched() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.latched
}

// codesSnapshot returns the codes the latch holds.
func (l *tamperLatch) codesSnapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.codes...)
}

// primaryCode is the first local fault raised, or tamper.locked when the latch
// only records a controller lock. A fault found after the controller locked the
// host is reported too: hidden behind the lock, it would let an operator restore
// a host that then stays latched while the controller shows it active.
func (l *tamperLatch) primaryCode() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.codes {
		if c != client.ReasonTamperLocked {
			return c
		}
	}
	return client.ReasonTamperLocked
}

// restoreReady reports whether the controller has restored a latch it had locked.
func (l *tamperLatch) restoreReady() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.latched && l.restore
}

// raise latches code.
func (l *tamperLatch) raise(code string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.raiseLocked(code)
}

func (l *tamperLatch) raiseLocked(code string) {
	known := false
	for _, c := range l.codes {
		known = known || c == code
	}
	if !known {
		l.codes = append(l.codes, code)
	}
	l.latched, l.removeFailed = true, false
	l.downgradeRaised = l.downgradeRaised || code == cpTypes.ReasonCodeTamperTrustDowngrade
	l.persistLocked()
}

// onController applies a TamperState from the controller.
func (l *tamperLatch) onController(locked bool) {
	l.mu.Lock()
	if locked {
		l.restore = false
		l.controllerLocked = true
		l.raiseLocked(client.ReasonTamperLocked)
	} else if l.latched && l.controllerLocked {
		l.restore = true
	}
	l.mu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

func (l *tamperLatch) persistLocked() {
	data, err := json.Marshal(tamperLatchFile{Version: tamperLatchVersion, Codes: l.codes, ControllerLocked: l.controllerLocked})
	if err == nil {
		err = writeFileAtomic(l.path, data)
	}
	if err != nil {
		// The in-memory latch still holds; the controller re-latches a restart.
		l.logger.Error("Tamper latch could not be saved", "operation", "tamper_latch",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// release drops the latch. If the file cannot be removed the latch stays.
func (l *tamperLatch) release() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	err := os.Remove(l.path)
	l.removeFailed = err != nil && !errors.Is(err, os.ErrNotExist)
	if l.removeFailed {
		return fmt.Errorf("remove tamper latch: %w", err)
	}
	l.latched, l.codes, l.controllerLocked, l.restore = false, nil, false, false
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tamper-latch-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return atomicfile.AtomicReplace(tmp.Name(), path)
}

// startupFacts are the values the connected path needs, found by scanning.
type startupFacts struct {
	publicBeta   bool
	installCAPEM string
	trustSrc     TrustSource
	resolvedURL  string
}

// scanStartupTamper checks the security profile, the pinned CA and the trust
// source. The profile is checked first and, when it is bad, the facts carry
// public-beta (the strictest) for the alarm path. A non-tamper error (no
// controller URL) is returned as err.
func scanStartupTamper(storedID *StewardIdentity, controllerURL string, logger logging.Logger) (startupFacts, *tamperFault, error) {
	var facts startupFacts
	publicBeta, profileErr := publicBetaSecurityEnabled()
	if profileErr != nil {
		facts.publicBeta = true
		logger.Error("Security profile refused", "operation", "tamper_security_profile",
			"error", logging.SanitizeLogValue(profileErr.Error()))
		return facts, &tamperFault{code: cpTypes.ReasonCodeTamperSecurityProfile}, nil
	}
	facts.publicBeta = publicBeta

	installCAPEM, caErr := loadInstallCAPEM(storedID, logger)
	if caErr != nil {
		logger.Error("Pinned CA refused", "operation", "tamper_ca_mismatch",
			"error", logging.SanitizeLogValue(caErr.Error()))
		return facts, &tamperFault{code: cpTypes.ReasonCodeTamperCAMismatch}, nil
	}
	facts.installCAPEM = installCAPEM
	if storedID != nil && storedID.CACertPEM != "" {
		if _, err := verifyPersistedCA(storedID.CACertPEM, storedID.CAPinFingerprint); err != nil {
			logger.Error("Stored identity CA refused", "operation", "tamper_ca_mismatch",
				"error", logging.SanitizeLogValue(err.Error()))
			return facts, &tamperFault{code: cpTypes.ReasonCodeTamperCAMismatch}, nil
		}
	}

	trustSrc, resolvedURL, trustErr := resolveTrustSourceForStart(ControllerURL, controllerURL, installCAPEM, storedID)
	if trustErr != nil {
		return facts, nil, trustErr
	}
	facts.trustSrc, facts.resolvedURL = trustSrc, resolvedURL
	if storedID != nil {
		if dgErr := checkTrustDowngrade(trustSrc, installCAPEM, storedID); dgErr != nil {
			logger.Error("Trust-anchor downgrade refused", "operation", "tamper_trust_downgrade",
				"error", logging.SanitizeLogValue(dgErr.Error()))
			if isTrustDowngrade(dgErr) {
				return facts, &tamperFault{code: cpTypes.ReasonCodeTamperTrustDowngrade}, nil
			}
			return facts, &tamperFault{code: cpTypes.ReasonCodeTamperCAMismatch}, nil
		}
	}
	return facts, nil, nil
}

// trustSourceProven reports whether the current trust source is proven to be at least
// as strict as the one id enrolled with. facts must come from a scan of the same id
// that found no fault and no error, so a weaker source and an installed CA that does
// not match a recorded pin are already refused. Three things a clean scan accepts are
// not proof:
//   - an identity whose recorded mode is missing, unknown or tofu: no source is weaker
//     than tofu, so such a record does not explain a downgrade;
//   - no compiled or installed controller URL: the scan then takes the source from the
//     identity itself, and a record compared with itself proves nothing;
//   - an install-pinned source for an install-pinned identity with no recorded pin.
func trustSourceProven(id *StewardIdentity, compiledURL, installURL string, facts startupFacts) bool {
	if id == nil || (compiledURL == "" && installURL == "") {
		return false
	}
	switch trustSourceFromMode(id.TrustMode) {
	case trustSourceCompileBaked:
		return true
	case trustSourceInstallPinned:
		return facts.trustSrc > trustSourceInstallPinned || id.CAPinFingerprint != ""
	default:
		return false
	}
}

// reconstructPinnedCA returns a CA that verifies against the identity's pin,
// rebuilt from the install source (the installer CA file) when the CA the link
// would normally use does not verify. It returns "" when there is none. An
// identity without a pin has nothing to verify against.
func reconstructPinnedCA(id *StewardIdentity, logger logging.Logger) string {
	return reconstructPinnedCAFrom(id, func() string { return resolveRegistrationCACertPath(logger) })
}

// reconstructPinnedCAFrom is reconstructPinnedCA with the installer CA file that
// installerCA names.
func reconstructPinnedCAFrom(id *StewardIdentity, installerCA func() string) string {
	if id.CAPinFingerprint == "" {
		return ""
	}
	path := installerCA()
	if path == "" {
		return ""
	}
	// #nosec G304 -- the installer CA option or the fixed service CA path, as
	// resolveRegistrationCACertPath gives it.
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	// repairPersistedCA is pure: it never rewrites the installer file.
	canonical, err := repairPersistedCA(string(raw), id.CAPinFingerprint)
	if err != nil {
		return ""
	}
	return canonical
}

// tamperAlarm runs the report-only link while the latch holds.
type tamperAlarm struct {
	// controllerURL is the install controller URL; empty means the compiled one.
	controllerURL string
	latch         *tamperLatch
	// rescan re-runs the local checks and returns the fault still present, or nil. It
	// also sets sourceProven.
	rescan func() *tamperFault
	// sourceProven is set when the last rescan proved the trust source
	// (trustSourceProven), from the same identity and scan as its result. An alarm
	// whose rescan never sets it is not proven. It is read and written on the run
	// goroutine only.
	sourceProven bool
	// resetDerived rebuilds derived local state on release.
	resetDerived func()
	// brokenTrust, when set, runs when the stored identity cannot carry the alarm
	// because its CA does not verify. It returns true when it began the
	// broken-trust fallback: the device re-keyed and the old identity is gone.
	brokenTrust func(ctx context.Context) bool
	// recovered is set once brokenTrust began the fallback; run then releases
	// the latch so the steward connects and registers as a new device.
	recovered bool
	// repair performs a signed RepairRequest while the latch holds.
	repair *repairer
	// faultCleared is set when the last re-check found no local fault and the
	// latch holds no trust downgrade that is still unproven. Once the controller has also
	// acknowledged the lock, the heartbeat reports tamper.locked instead of the
	// fault code, so the controller accepts a restore. It is read and written on
	// the run goroutine only.
	faultCleared bool
	// published is the code and message last sent on publishedOn, and publishedOn
	// the link that carried it. A reason is recorded only once a link is open, so
	// a change made while the link is down is still sent when it opens. Both are
	// read and written on the run goroutine only.
	published   reasonKey
	publishedOn *client.TransportClient
	// reporter sends the on-change heartbeats. It is shared with repair, so every
	// reason the alarm loop changes is reported the same way. run finishes its
	// sends before it returns, so none outlives run and reads alarm state the
	// caller then rewrites.
	reporter *reasonReporter
	sink     systemLogWriter
	// sinkFn opens the local system log the first time it is needed.
	sinkFn func() systemLogWriter
	logger logging.Logger
}

// run holds the steward report-only until the latch is released. It returns
// true when released and false when ctx ended first.
func (a *tamperAlarm) run(ctx context.Context) (bool, error) {
	var tc *client.TransportClient
	// The reason belongs to this alarm only; it never outlives it in the
	// process-wide startup reasons.
	defer startupReasons.Clear(tamperReasonComponent)
	defer func() { closeTamperLink(tc) }()

	// On-change heartbeats use the link, so they are cancelled and finished
	// before it closes and before run returns.
	defer a.ensureReporter().close()

	recheck := time.NewTicker(tamperRecheckInterval)
	defer recheck.Stop()
	// retry is armed by connectLink when a dial fails.
	retry := time.NewTimer(tamperConnectRetry)
	retry.Stop()
	defer retry.Stop()

	defer a.repair.clearAll()
	tc = a.repair.start(ctx, tc)
	// Checked after a resumed repair, whose own check can raise a fault: the reason is
	// first published below.
	a.recheckFault()

	for {
		// Repair reasons are on the link before the heartbeat publishReason sends.
		a.repair.republish(tc)
		a.publishReason(tc)
		if tc == nil {
			tc = a.connectLink(ctx, retry)
			if ctx.Err() != nil {
				return false, nil
			}
			a.reportQuarantined(tc)
			a.repair.republish(tc)
			// The reason is sent on the link that has just opened, not on the next
			// wake: with the periodic re-check an hour apart, that wake can be a
			// long way off, and a reason that changed while the link was down would
			// wait for it.
			a.publishReason(tc)
			a.repair.confirmOutcome(tc)
		}

		if a.tryRelease(tc) {
			return true, nil
		}
		// The attempt may have found a fault the last re-check did not see, or
		// failed to remove the latch. The controller already shows a restored host
		// active, so that is sent now and not at the next wake.
		a.publishReason(tc)

		select {
		case <-ctx.Done():
			return false, nil
		case <-a.repair.wakeChan():
			tc = a.repair.service(ctx, tc)
			// A repair can clear the fault; a stale fault code beside its outcome
			// would keep the controller from trusting the host again.
			a.recheckFault()
		case <-a.latch.wake:
		case <-recheck.C:
			a.recheckFault()
			a.repair.refresh(tc)
		case <-retry.C:
			// A link announces the reason as it opens. A fault fixed while the
			// controller could not be reached must not be announced: the host may
			// have been restored meanwhile, and its fault code would undo that.
			a.recheckFault()
		}
	}
}

// ensureReporter returns the alarm's reporter, creating it when the alarm was
// built without one.
func (a *tamperAlarm) ensureReporter() *reasonReporter {
	if a.reporter == nil {
		a.reporter = newReasonReporter(a.logger)
	}
	return a.reporter
}

// reportQuarantined sends the planted links the last rights reset removed to the
// controller, once, over the link opened on the new credential.
func (a *tamperAlarm) reportQuarantined(tc *client.TransportClient) {
	links := quarantinedLinks.Swap(nil)
	if tc == nil || links == nil {
		return
	}
	for _, link := range *links {
		tc.EnqueueLog(&transportpb.LogEntry{
			Level:     transportpb.Severity_SEVERITY_WARNING,
			Message:   "repair removed a planted link; its target was not touched",
			Timestamp: timestamppb.Now(),
			Fields:    map[string]string{"source": "repair", "path": logging.SanitizeLogValue(link)},
		})
	}
}

// closeTamperLink disconnects the alarm's report-only link, if one is open.
func closeTamperLink(tc *client.TransportClient) {
	if tc == nil {
		return
	}
	dctx, cancel := context.WithTimeout(context.Background(), disconnectLimit)
	defer cancel()
	_ = tc.Disconnect(dctx)
}

// connectLink opens the report-only link. It returns nil when the link could
// not be opened, and then arms retry for the next attempt.
func (a *tamperAlarm) connectLink(ctx context.Context, retry *time.Timer) *client.TransportClient {
	link, err := a.openLink(ctx)
	switch {
	case err == nil:
		return link
	case errors.Is(err, errTamperBrokenTrust), errors.Is(err, errReportOnlyNoIdentity), errors.Is(err, errReportOnlyNoClientCert):
		// The identity cannot carry the alarm. The reason is kept locally. With
		// a registration token and a trusted anchor, an unverifiable CA is the
		// broken-trust fallback's case (broken_trust.go); otherwise this stays
		// the no-token loop.
		a.recordLocalOnly(err)
		if errors.Is(err, errTamperBrokenTrust) && a.brokenTrust != nil && a.brokenTrust(ctx) {
			a.recovered = true
		}
	case errors.Is(err, errRepairHoldsDials):
		// A repair is completing: no dial may present the credential it retires.
	default:
		a.logger.Warn("Tamper alarm link failed; retrying", "operation", "tamper_alarm_connect",
			"error", logging.SanitizeLogValue(err.Error()))
	}
	retry.Reset(tamperConnectRetry)
	return nil
}

// releaseAfterRecovery drops the latch after the broken-trust fallback removed
// the identity whose CA did not verify.
func (a *tamperAlarm) releaseAfterRecovery() bool {
	if err := a.latch.release(); err != nil {
		a.logger.Error("Tamper latch could not be released", "operation", "tamper_release",
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	a.recovered = false
	startupReasons.Clear(tamperReasonComponent)
	if a.resetDerived != nil {
		a.resetDerived()
	}
	return true
}

// tryRelease releases the latch when the controller has restored this host and
// the local fault is cleared. It returns true when the latch was released.
func (a *tamperAlarm) tryRelease(tc *client.TransportClient) bool {
	if a.recovered {
		// The broken-trust fallback removed the identity the fault was about.
		return a.releaseAfterRecovery()
	}
	if !a.latch.restoreReady() || !a.localFaultCleared() {
		return false
	}
	if err := a.latch.release(); err != nil {
		a.logger.Error("Tamper latch could not be released", "operation", "tamper_release",
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	a.logger.Info("Tamper latch released: the local fault is cleared and the controller restored this host",
		"operation", "tamper_release")
	startupReasons.Clear(tamperReasonComponent)
	if tc != nil {
		tc.ClearHealthReason(tamperReasonComponent)
	}
	if a.repair != nil {
		a.repair.clearAll()
		if tc != nil {
			for _, c := range []string{cpTypes.HealthComponentRepair, cpTypes.ReasonCodeRepairLossLocalLogs, cpTypes.ReasonCodeRepairLossActionHistory} {
				tc.ClearHealthReason(c)
			}
		}
	}
	if a.resetDerived != nil {
		a.resetDerived()
	}
	return true
}

// localFaultCleared re-checks the local fault. A fault still present is
// latched again under its own code.
func (a *tamperAlarm) localFaultCleared() bool {
	return a.recheckFault()
}

// recheckFault re-runs the local checks and updates faultCleared. It returns
// true when no fault is present. A fault still present is latched again under
// its own code. A latch holding tamper.trust_downgrade is marked cleared only when
// it was loaded from disk with that code, this process has not raised it, and the
// rescan proved the trust source.
func (a *tamperAlarm) recheckFault() bool {
	f := a.rescan()
	if f != nil {
		a.latch.raise(f.code)
		a.faultCleared = false
		return false
	}
	a.faultCleared = !a.latch.downgradeUnproven(a.sourceProven)
	return true
}

// reasonReporter reports a changed health reason on the open link at once, then
// again a bounded number of times a few seconds apart. A link announces itself
// with one heartbeat that nothing acknowledges, and its next heartbeat is 20 to
// 30 s later, so one send that fails, that the controller does not take or that a
// reconnect swallows would leave the change unreported for that long. The
// controller reads the same reasons each time, so a repeat is harmless. The
// repeat is scheduled by every report and does not depend on the link telling us
// it reconnected.
//
// The status is the caller's: the heartbeat itself carries every reason set on
// the client. close cancels the sends in flight and waits for them.
type reasonReporter struct {
	logger logging.Logger

	// mu guards ctx and the send count against close, which holds it while it
	// waits. A send never takes mu, so close cannot deadlock on one.
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	sends  sync.WaitGroup
}

func newReasonReporter(logger logging.Logger) *reasonReporter {
	r := &reasonReporter{logger: logger}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	return r
}

// report sends a heartbeat with status on tc now and repeats it. It returns at
// once. With no reporter or no link there is nothing to report on.
func (r *reasonReporter) report(tc *client.TransportClient, status cpTypes.HeartbeatStatus) {
	if r == nil || tc == nil {
		return
	}
	// Read on the caller's goroutine: the repeat outlives the call.
	resends, interval := repairOutcomeResends, repairOutcomeResendInterval
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx := r.ctx
	r.sends.Add(1)
	go func() {
		defer r.sends.Done()
		r.send(ctx, tc, status)
		for i := 0; i < resends; i++ {
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}
			// A link that was closed on purpose has nothing to repeat to.
			if tc.IsConnected() {
				r.send(ctx, tc, status)
			}
		}
	}()
}

func (r *reasonReporter) send(ctx context.Context, tc *client.TransportClient, status cpTypes.HeartbeatStatus) {
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// sctx bounds the wait for the stream behind another send, but not a send already
	// in progress: one that hangs holds this goroutine until the link closes.
	if err := tc.SendHeartbeat(sctx, string(status), nil); err != nil && ctx.Err() == nil {
		r.logger.Warn("Reason heartbeat failed; a repeat or the periodic heartbeat will carry it",
			"operation", "reason_heartbeat", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// close cancels the sends in flight and waits for them. The reporter can be used
// again afterwards.
func (r *reasonReporter) close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cancel()
	r.sends.Wait()
	r.ctx, r.cancel = context.WithCancel(context.Background())
}

// reasonKey identifies the reason the alarm reports.
type reasonKey struct{ code, msg string }

// currentReason returns the reason the heartbeat carries. It is the latched fault
// code until the local fault has cleared and the controller has acknowledged the
// lock; then it is tamper.locked with the cleared message, or with the failed
// removal once the host is restored but its latch file cannot be removed, so the
// heartbeat no longer carries a tamper code. A latch that only records a controller
// lock keeps that lock's own message.
func (a *tamperAlarm) currentReason() reasonKey {
	code := a.latch.primaryCode()
	switch {
	case !a.faultCleared || code == client.ReasonTamperLocked:
		return reasonKey{code: code, msg: tamperMessages[code]}
	case !a.latch.lockAcknowledged():
		return reasonKey{code: code, msg: tamperUnacknowledgedMessage}
	case a.latch.restoredButHeld():
		return reasonKey{code: client.ReasonTamperLocked, msg: tamperReleaseFailedMessage}
	default:
		return reasonKey{code: client.ReasonTamperLocked, msg: tamperClearedMessage}
	}
}

// publishReason sets the reason the heartbeat carries. A reason that changed, or
// any reason on a link that has not carried it yet, is sent at once: a restore
// waits on the controller seeing tamper.locked, and a fault that returns must not
// stay unreported until the next periodic heartbeat (20 s plus up to 10 s of
// jitter, and none at all if that one fails to send). While the link is down
// nothing is recorded as published, so the change is sent as soon as a link opens.
func (a *tamperAlarm) publishReason(tc *client.TransportClient) {
	key := a.currentReason()
	startupReasons.Set(tamperReasonComponent, key.code, key.msg)
	if tc == nil {
		return
	}
	changed := key != a.published || tc != a.publishedOn
	a.published, a.publishedOn = key, tc
	tc.SetHealthReason(tamperReasonComponent, key.code, key.msg)
	if changed {
		// A report-only link never reports healthy.
		a.reporter.report(tc, cpTypes.StatusError)
	}
}

// recordLocalOnly writes the reason where the platform keeps local records.
func (a *tamperAlarm) recordLocalOnly(cause error) {
	code := a.latch.primaryCode()
	a.logger.Error("Tamper alarm cannot reach the controller; reason kept locally",
		"operation", "tamper_local_only",
		"code", code,
		"error", logging.SanitizeLogValue(cause.Error()))
	if a.sink == nil && a.sinkFn != nil {
		a.sink = a.sinkFn()
		a.sinkFn = nil
	}
	if a.sink != nil {
		if err := a.sink.WriteOnce(systemlog.LevelWarning, code, tamperMessages[code]); err != nil {
			a.logger.Warn("system log write failed", "operation", "tamper_local_only",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
}

// openLink opens the report-only link on the stored identity. A CA that does
// not verify against its anchor is rebuilt from the install source when that
// verifies against the pin; otherwise errTamperBrokenTrust is returned and
// nothing is dialed.
func (a *tamperAlarm) openLink(ctx context.Context) (*client.TransportClient, error) {
	if a.repair != nil && a.repair.dialsHeld.Load() {
		return nil, errRepairHoldsDials
	}
	dir := certStoreDirResolver()
	id, _ := loadIdentity(dir)
	var src TrustSource
	if id != nil {
		src = trustSourceFromMode(id.TrustMode)
	}
	opts := reportOnlyLinkOptions{prepare: a.watchController, controllerURL: a.linkControllerURL()}
	tc, err := connectReportOnlyLink(ctx, dir, src, opts, a.logger)
	if err == nil || !errors.Is(err, errReportOnlyAnchor) || id == nil {
		return tc, err
	}
	// An install-pinned steward takes its CA from the install source only; the
	// identity file may not stand in for it.
	opts.anchorPEM = reconstructPinnedCA(id, a.logger)
	if opts.anchorPEM == "" {
		return nil, fmt.Errorf("%w: %w", errTamperBrokenTrust, err)
	}
	return connectReportOnlyLink(ctx, dir, src, opts, a.logger)
}

// linkControllerURL is the controller URL the steward registers with: the
// install URL when there is one, else the compiled one (as resolveTrustSource).
func (a *tamperAlarm) linkControllerURL() string {
	if a.controllerURL != "" {
		return a.controllerURL
	}
	return ControllerURL
}

// watchController feeds the controller's TamperState into the latch. It is
// installed before the client connects so the state sent on connect is seen.
func (a *tamperAlarm) watchController(tc *client.TransportClient) {
	tc.SetTamperStateHandler(a.latch.onController)
	if a.repair != nil {
		tc.SetRepairHandler(a.repair.onRequest)
	}
}

// watchControllerLock latches when the controller locks a normally connected
// steward. The client has already entered report-only itself; the latch makes
// that survive a restart and holds the steward report-only until restored.
//
// A steward that is report-only only because the controller refused a pull has no
// latch. When the controller then says that the host is not locked, nothing holds
// it, and it needs a new client to work again.
//
// The returned channel gets one value: true on the first lock, false when such a
// refusal was lifted first.
func watchControllerLock(tc *client.TransportClient, latch *tamperLatch) <-chan bool {
	changed := make(chan bool, 1)
	signal := func(locked bool) {
		select {
		case changed <- locked:
		default:
		}
	}
	signalLifted := func() {
		if tc.RefusalLifted() && !latch.isLatched() {
			signal(false)
		}
	}
	tc.SetTamperStateHandler(func(isLocked bool) {
		if isLocked {
			latch.onController(true)
			signal(true)
			return
		}
		signalLifted()
	})
	// The lock can have arrived before the handler was installed.
	if tc.ControllerLocked() {
		latch.onController(true)
		signal(true)
	}
	signalLifted()
	return changed
}

// watchRepairWhileNotLocked answers a RepairRequest that reaches a steward that
// is not latched: it reports repair.not_locked and changes nothing. A latched
// steward's request is the alarm's (repair.go).
func watchRepairWhileNotLocked(tc *client.TransportClient, latch *tamperLatch) {
	// Each report is bounded and ends with the link, so this reporter is never closed.
	reporter := newReasonReporter(logging.NewLogger(logLevelFromEnv()))
	tc.SetRepairHandler(func(req cpTypes.RepairRequest) {
		if validRepairID(req.RepairID) && !latch.isLatched() {
			tc.SetHealthReason(cpTypes.HealthComponentRepair, cpTypes.ReasonCodeRepairNotLocked, req.RepairID)
			// Report it now rather than at the next periodic heartbeat.
			reporter.report(tc, cpTypes.StatusDegraded)
		}
	})
}

// resetDerivedState is called on release. Config is pulled from the controller
// on every connect and kept in memory, so the connect that follows a release
// refetches it. Installed module bundles are verified against their publisher
// signatures when they load, and the baseline modules ship in the installer
// payload, so only the transient staging directories are cleared here.
func resetDerivedState(logger logging.Logger) {
	root := install.DefaultRoot()
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), moduleStagePrefix) {
			if rmErr := os.RemoveAll(filepath.Join(root, e.Name())); rmErr != nil {
				logger.Warn("Module staging directory could not be cleared", "operation", "tamper_release",
					"error", logging.SanitizeLogValue(rmErr.Error()))
			}
		}
	}
}

// newTamperAlarm builds the alarm runStewardInternal holds while the latch is
// set. A CA that cannot be verified hands off to the broken-trust fallback when
// a registration token and a trusted anchor exist (broken_trust.go).
func newTamperAlarm(latch *tamperLatch, logger logging.Logger, controllerURL string) *tamperAlarm {
	alarm := &tamperAlarm{
		latch:         latch,
		controllerURL: controllerURL,
		sinkFn:        newSystemLogSink,
		logger:        logger,
	}
	alarm.rescan = func() *tamperFault {
		alarm.sourceProven = false
		if err := dataDirCheck(logger); err != nil {
			return &tamperFault{code: cpTypes.ReasonCodeTamperDataDir}
		}
		storedID, _ := loadIdentity(certStoreDirResolver())
		facts, fault, scanErr := scanStartupTamper(storedID, controllerURL, logger)
		alarm.sourceProven = fault == nil && scanErr == nil &&
			trustSourceProven(storedID, ControllerURL, controllerURL, facts)
		return fault
	}
	alarm.reporter = newReasonReporter(logger)
	alarm.repair = newRepairer(latch, alarm.rescan, controllerURL, logger)
	alarm.repair.reporter = alarm.reporter
	alarm.resetDerived = func() { resetDerivedState(logger) }
	alarm.brokenTrust = func(ctx context.Context) bool {
		return rekeyFromAlarm(ctx, latch, controllerURL, alarm.logger)
	}
	return alarm
}
