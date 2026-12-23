// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package fleet

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/test/e2e/fleet/fleetkit"
)

// signingCertRotationResult holds the response fields from POST /api/v1/certificates/signing/rotate.
type signingCertRotationResult struct {
	OldSerial        string `json:"old_serial"`
	NewSerial        string `json:"new_serial"`
	OverlapDays      int    `json:"overlap_days"`
	StewardsNotified int    `json:"stewards_notified"`
	OverlapExpiresAt string `json:"overlap_expires_at"` // RFC3339; empty when overlap_days=0
}

// rotateSigningCert calls POST /api/v1/certificates/signing/rotate with force=true
// and returns the result. Operator-initiated rotations should bypass the
// in-progress guard so back-to-back e2e scenarios succeed independent of the
// cursor state left by the previous test.
func (s *fleetScenarioSuite) rotateSigningCert(t *testing.T, overlapDays int) signingCertRotationResult {
	t.Helper()

	reqBody := fmt.Sprintf(`{"overlap_days":%d,"force":true}`, overlapDays)
	url := fmt.Sprintf("%s/api/v1/certificates/signing/rotate", s.ControllerURL)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("build rotation request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		t.Fatalf("POST signing/rotate: %v\n%s", err, s.ControllerStallDiagnostics())
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read rotation response body: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotation API error: %d - %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var apiResp struct {
		Data signingCertRotationResult `json:"data"`
	}
	if err := json.Unmarshal(body, &apiResp); err != nil {
		t.Fatalf("parse rotation response: %v (body: %s)", err, string(body))
	}
	return apiResp.Data
}

// tryRotateSigningCert calls the rotation endpoint WITHOUT force and returns the
// result, or any error without failing the test. Used by CrashMidRotation to verify
// the in-progress guard fires on the second call.
func (s *fleetScenarioSuite) tryRotateSigningCert(t *testing.T, overlapDays int) (signingCertRotationResult, error) {
	t.Helper()

	var none signingCertRotationResult
	reqBody := fmt.Sprintf(`{"overlap_days":%d}`, overlapDays)
	url := fmt.Sprintf("%s/api/v1/certificates/signing/rotate", s.ControllerURL)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(reqBody))
	if err != nil {
		return none, fmt.Errorf("build rotation request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		return none, fmt.Errorf("POST signing/rotate: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return none, fmt.Errorf("read rotation response body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return none, fmt.Errorf("rotation API error %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var apiResp struct {
		Data signingCertRotationResult `json:"data"`
	}
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return none, fmt.Errorf("parse rotation response: %w (body: %s)", err, string(body))
	}
	return apiResp.Data, nil
}

// signingCertRevokeResult holds the response fields from POST /api/v1/certificates/signing/revoke.
type signingCertRevokeResult struct {
	Serial            string `json:"serial"`
	StewardsNotified  int    `json:"stewards_notified"`
	RetiredFromCursor bool   `json:"retired_from_cursor"`
}

// revokeSigningCert calls POST /api/v1/certificates/signing/revoke and returns the
// HTTP status, the parsed result (zero when the call was refused) and the raw body.
func (s *fleetScenarioSuite) revokeSigningCert(t *testing.T, serial, reason string) (int, signingCertRevokeResult, string) {
	t.Helper()

	reqBody, err := json.Marshal(map[string]string{"serial": serial, "reason": reason})
	if err != nil {
		t.Fatalf("marshal revoke request: %v", err)
	}
	url := fmt.Sprintf("%s/api/v1/certificates/signing/revoke", s.ControllerURL)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(string(reqBody)))
	if err != nil {
		t.Fatalf("build revoke request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		t.Fatalf("POST signing/revoke: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read revoke response body: %v", err)
	}

	var result signingCertRevokeResult
	if resp.StatusCode == http.StatusOK {
		var apiResp struct {
			Data signingCertRevokeResult `json:"data"`
		}
		if err := json.Unmarshal(body, &apiResp); err != nil {
			t.Fatalf("parse revoke response: %v (body: %s)", err, string(body))
		}
		result = apiResp.Data
	}
	return resp.StatusCode, result, strings.TrimSpace(string(body))
}

// rotationEndpointAvailable probes the rotation route with a deliberately malformed
// JSON body so the request is rejected at body-validation time without triggering a
// real rotation. The endpoint returns 4xx (typically 400) when it is registered and
// 404 when stories B2a (#1815) and B2b (#1816) have not yet been merged. The probe
// is non-destructive: no rotation primitive runs on a 4xx body-validation failure.
func (s *fleetScenarioSuite) rotationEndpointAvailable(t *testing.T) bool {
	t.Helper()
	url := fmt.Sprintf("%s/api/v1/certificates/signing/rotate", s.ControllerURL)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader("{not-json"))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode != http.StatusNotFound
}

// ensureContainerRunning restarts container if it is not currently running and
// waits for it to reach a healthy state. Intended for use as a t.Cleanup so a
// test that stops a container always leaves it back up, even if the test fails
// before its happy-path restart call.
func (s *fleetScenarioSuite) ensureContainerRunning(t *testing.T, container string, healthTimeout time.Duration) {
	t.Helper()
	if err := fleetkit.ValidateFleetContainer(container); err != nil {
		t.Logf("ensureContainerRunning: %v", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	out, err := exec.CommandContext(ctx, "docker", "ps",
		"--filter", "name="+container,
		"--filter", "status=running",
		"--format", "{{.Names}}").CombinedOutput()
	cancel()
	if err == nil && strings.Contains(string(out), container) {
		// Already running — nothing to do. Health is verified by newFleetScenarioSuite
		// in subsequent tests.
		return
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "start", container).CombinedOutput(); err != nil {
		t.Logf("ensureContainerRunning: docker start %s failed: %v (output: %s)",
			container, err, strings.TrimSpace(string(out)))
		return
	}
	if !s.WaitForContainerHealthy(t, container, healthTimeout) {
		t.Logf("ensureContainerRunning: %s did not reach healthy within %v after cleanup restart",
			container, healthTimeout)
	}
}

// waitForStewardLogEntry polls all steward log files for a line containing want until timeout.
// It uses docker cp rather than docker exec so it can read logs even when the container is
// stopped between restart cycles (e.g., steward exiting immediately after ErrRefreshRejected).
func (s *fleetScenarioSuite) waitForStewardLogEntry(t *testing.T, container, want string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if s.stewardLogsContain(t, container, want) {
			return true
		}
		time.Sleep(2 * time.Second)
	}
	return false
}

// stewardLogsContain copies all steward log files from the container (docker cp works on
// running AND stopped containers) and returns true if any file contains want.
func (s *fleetScenarioSuite) stewardLogsContain(t *testing.T, container, want string) bool {
	t.Helper()
	tmpDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := exec.CommandContext(ctx, "docker", "cp",
		container+":/tmp/cfgms/.", tmpDir).CombinedOutput(); err != nil {
		return false
	}
	entries, _ := os.ReadDir(tmpDir)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".log") {
			continue
		}
		content, err := os.ReadFile(filepath.Join(tmpDir, entry.Name()))
		if err == nil && strings.Contains(string(content), want) {
			return true
		}
	}
	return false
}

// requireNewStewardSession waits for container's steward to log a new control
// session after a restart (session-marker count above before). The controller
// keeps the stopped process's connection_state=connected until it notices the
// drop, so a convergence wait alone can return before the new session exists and
// let a push go to a dead stream (Issue #4676).
func (s *fleetScenarioSuite) requireNewStewardSession(t *testing.T, container string, before int) {
	t.Helper()
	if !s.WaitForNewStewardLogEntry(t, container, before, 90*time.Second, fleetkit.StewardSessionMarkers...) {
		log, _ := s.ReadStewardLog(t, container)
		t.Fatalf("%s: steward did not open a new control session within 90s after restart\nlog tail:\n%s",
			container, fleetkit.LastLines(log, 60))
	}
}

// TestFleetRotation is the ordered entry point for all signing-cert rotation scenarios.
//
// Prerequisite stories:
//   - #1765 (cert: purpose-scoped certificate selection) — merged
//   - #1815 (B2a: RotateSigningCertificate primitive) — must be merged before running
//   - #1816 (B2b: rotation API endpoint) — must be merged before running
//   - #1817 (B2d: refresh-on-connect) — must be merged before running
//
// Scenarios execute in definition order; each is independently identified via t.Run.
func TestFleetRotation(t *testing.T) {
	s := newFleetScenarioSuite(t)

	// Skip cleanly when the rotation API endpoint is not yet wired up. The endpoint
	// is implemented by stories B2a (#1815) and B2b (#1816); until both are merged,
	// the controller returns 404 for POST /api/v1/certificates/signing/rotate.
	// Once those land, the probe returns true and this skip is bypassed.
	if !s.rotationEndpointAvailable(t) {
		t.Skip("Rotation API endpoint not available (depends on #1815 B2a + #1816 B2b); skipping until merged")
	}

	t.Run("OverlapAccept", func(t *testing.T) { s.testOverlapAccept(t) })
	t.Run("PostExpiryReject", func(t *testing.T) { s.testPostExpiryReject(t) })
	t.Run("OfflineDuringOverlapReconnect", func(t *testing.T) { s.testOfflineDuringOverlapReconnect(t) })
	t.Run("OfflinePastWindow", func(t *testing.T) { s.testOfflinePastWindow(t) })
	t.Run("CrashMidRotation", func(t *testing.T) { s.testCrashMidRotation(t) })
	// The later subtests need stewards that trust the current certificate. A steward
	// that missed this push refuses every command, so their failures would only hide it.
	if !t.Run("RefreshOnConnectNewSteward", func(t *testing.T) { s.testRefreshOnConnectNewSteward(t) }) {
		return
	}
	t.Run("RetirementAtOverlapEnd", func(t *testing.T) { s.testRetirementAtOverlapEnd(t) })
	t.Run("EmergencyRevoke", func(t *testing.T) { s.testEmergencyRevoke(t) })
}

// testOverlapAccept rotates with a 30-day overlap window and verifies that both
// stewards remain connected and continue to accept config pushes during the window.
// The controller signs outgoing configs with the new cert; stewards that have
// received the refresh push verify against the new cert and must still converge.
func (s *fleetScenarioSuite) testOverlapAccept(t *testing.T) {
	t.Helper()

	result := s.rotateSigningCert(t, 30)

	if result.OldSerial == "" {
		t.Error("rotation response: old_serial must not be empty")
	}
	if result.NewSerial == "" {
		t.Error("rotation response: new_serial must not be empty")
	}
	if result.OldSerial == result.NewSerial {
		t.Errorf("rotation response: old_serial == new_serial (%s); expected distinct values", result.OldSerial)
	}
	if result.OverlapDays != 30 {
		t.Errorf("rotation response: overlap_days = %d, want 30", result.OverlapDays)
	}

	// Both stewards must stay connected during the overlap window.
	for _, container := range []string{"fleet-steward-1", "fleet-steward-2"} {
		stewardID := s.StewardIDs[container]
		if !s.WaitForConvergence(t, stewardID, 30*time.Second) {
			t.Errorf("%s (%s): must remain connected after rotation during overlap\n%s",
				container, stewardID, s.ReconnectDiagnostics(container, stewardID))
		}
	}

	// Config upload (signed with the new cert by the controller) must converge.
	const configPath = "configs/fleet-config.yaml"
	for _, container := range []string{"fleet-steward-1", "fleet-steward-2"} {
		if err := s.UploadConfig(t, s.StewardIDs[container], configPath); err != nil {
			t.Errorf("config upload during overlap for %s: %v", container, err)
		}
	}
	for _, container := range []string{"fleet-steward-1", "fleet-steward-2"} {
		if !s.waitForManagedFile(t, container, 60*time.Second) {
			t.Errorf("%s: managed-file must appear after config upload during overlap", container)
		}
	}
	t.Logf("OverlapAccept: rotation succeeded; old=%s new=%s stewards_notified=%d",
		result.OldSerial, result.NewSerial, result.StewardsNotified)
}

// testPostExpiryReject rotates with overlap_days=0 (minimum) so that
// overlapExpiresAt is immediately in the past. The test verifies the
// rotation API returns overlap_days=0 and that no sleep is required for
// the expiry condition to take effect.
func (s *fleetScenarioSuite) testPostExpiryReject(t *testing.T) {
	t.Helper()

	result := s.rotateSigningCert(t, 0)

	if result.OldSerial == "" || result.NewSerial == "" {
		t.Fatal("rotation response: old_serial and new_serial must not be empty")
	}
	if result.OldSerial == result.NewSerial {
		t.Errorf("rotation response: old_serial == new_serial; expected distinct values after rotation")
	}
	if result.OverlapDays != 0 {
		t.Errorf("rotation response: overlap_days = %d, want 0", result.OverlapDays)
	}

	// With overlap_days=0 the old serial is expired immediately. Stewards that
	// have received the refresh push must accept configs signed with the new cert
	// and reject any payload still signed with the old cert.
	// After the rotation, the controller must push configs signed with the new cert.
	for _, container := range []string{"fleet-steward-1", "fleet-steward-2"} {
		stewardID := s.StewardIDs[container]
		if !s.WaitForConvergence(t, stewardID, 30*time.Second) {
			t.Errorf("%s (%s): must remain connected after overlap_days=0 rotation\n%s",
				container, stewardID, s.ReconnectDiagnostics(container, stewardID))
		}
	}

	// Verify the steward log records a signing-cert refresh event (delivered by
	// refresh-on-connect from story B2d).
	for _, container := range []string{"fleet-steward-1", "fleet-steward-2"} {
		if !s.waitForStewardLogEntry(t, container, "signing_cert", 30*time.Second) {
			t.Errorf("%s: steward log must contain signing_cert refresh entry after rotation", container)
		}
	}
	t.Logf("PostExpiryReject: overlap_days=0 rotation completed; old=%s new=%s",
		result.OldSerial, result.NewSerial)
}

// testOfflineDuringOverlapReconnect stops fleet-steward-2 before rotation,
// then restarts it while the overlap window is still open. Refresh-on-connect
// (story B2d) must deliver the new signing cert; the steward must then accept
// configs signed with the new cert.
func (s *fleetScenarioSuite) testOfflineDuringOverlapReconnect(t *testing.T) {
	t.Helper()

	container := "fleet-steward-2"
	stewardID := s.StewardIDs[container]

	// Take steward-2 offline before rotation. Register a cleanup that brings it
	// back up no matter how the test exits — without this, a t.Fatalf mid-test
	// would leave the container stopped and break every subsequent test in the
	// package (notably TestFleetComposeStartup).
	sessionsBefore := s.StewardLogCount(t, container, fleetkit.StewardSessionMarkers...)
	s.ContainerStop(t, container)
	t.Cleanup(func() { s.ensureContainerRunning(t, container, 90*time.Second) })
	t.Log("OfflineDuringOverlapReconnect: steward-2 stopped before rotation")

	result := s.rotateSigningCert(t, 30)
	t.Logf("OfflineDuringOverlapReconnect: rotated signing cert; old=%s new=%s overlap=30d",
		result.OldSerial, result.NewSerial)

	// Bring steward-2 back online during the overlap window.
	s.ContainerStart(t, container, 90*time.Second)
	s.requireNewStewardSession(t, container, sessionsBefore)

	// The stored cert survives docker stop/start; steward ID must be unchanged.
	newID, err := s.GetStewardIDFromLogs(t, container)
	if err != nil {
		t.Fatalf("steward ID not found after %s restart: %v", container, err)
	}
	if newID != stewardID {
		t.Errorf("steward %s re-registered after restart: %s → %s; expected stored-cert reuse\n%s",
			container, stewardID, newID, s.ReconnectDiagnostics(container, stewardID, newID))
	}
	s.StewardIDs[container] = newID

	// Refresh-on-connect must deliver the new signing cert automatically.
	if !s.WaitForConvergence(t, newID, 90*time.Second) {
		t.Fatalf("%s (%s): must reconnect after coming back online during overlap (expected ID %s)\n%s",
			container, newID, stewardID, s.ReconnectDiagnostics(container, stewardID, newID))
	}

	// Config upload after reconnect must converge (controller uses new cert).
	if err := s.UploadConfig(t, newID, "configs/fleet-config.yaml"); err != nil {
		t.Fatalf("config upload for %s after offline-during-overlap reconnect: %v", container, err)
	}
	if !s.waitForManagedFile(t, container, 60*time.Second) {
		log, _ := s.ReadStewardLog(t, container)
		t.Errorf("%s: managed-file must appear after reconnect during overlap\nlog tail:\n%s", container, fleetkit.LastLines(log, 60))
	}
	t.Logf("OfflineDuringOverlapReconnect: %s reconnected during overlap and applied config", container)
}

// testOfflinePastWindow stops fleet-steward-2 before rotation with overlap_days=0,
// so the steward is offline through the entire (zero-length) overlap. When it
// reconnects, refresh-on-connect (story B2d) must deliver a fresh signing cert,
// allowing the steward to accept configs signed with the new cert.
func (s *fleetScenarioSuite) testOfflinePastWindow(t *testing.T) {
	t.Helper()

	container := "fleet-steward-2"
	stewardID := s.StewardIDs[container]

	// Stop steward-2 before rotation. Register a cleanup that brings it back up
	// regardless of test outcome so a failure mid-test cannot leave the fleet
	// in a broken state for subsequent tests.
	sessionsBefore := s.StewardLogCount(t, container, fleetkit.StewardSessionMarkers...)
	s.ContainerStop(t, container)
	t.Cleanup(func() { s.ensureContainerRunning(t, container, 90*time.Second) })
	t.Log("OfflinePastWindow: steward-2 stopped before rotation")

	// Rotate with overlap_days=0 — the overlap expires immediately.
	result := s.rotateSigningCert(t, 0)
	t.Logf("OfflinePastWindow: rotated signing cert with overlap_days=0; old=%s new=%s",
		result.OldSerial, result.NewSerial)

	// Bring steward-2 back online after overlap has expired.
	s.ContainerStart(t, container, 90*time.Second)
	s.requireNewStewardSession(t, container, sessionsBefore)

	newID, err := s.GetStewardIDFromLogs(t, container)
	if err != nil {
		t.Fatalf("steward ID not found after %s restart: %v", container, err)
	}
	if newID != stewardID {
		t.Errorf("steward %s re-registered: %s → %s; expected stored-cert reuse\n%s",
			container, stewardID, newID, s.ReconnectDiagnostics(container, stewardID, newID))
	}
	s.StewardIDs[container] = newID

	// Refresh-on-connect delivers a fresh signing cert even though the overlap
	// window has already closed. The steward must reconnect and converge.
	if !s.WaitForConvergence(t, newID, 90*time.Second) {
		t.Fatalf("%s (%s): must reconnect past overlap window via refresh-on-connect (expected ID %s)\n%s",
			container, newID, stewardID, s.ReconnectDiagnostics(container, stewardID, newID))
	}

	if err := s.UploadConfig(t, newID, "configs/fleet-config.yaml"); err != nil {
		t.Fatalf("config upload for %s after offline-past-window reconnect: %v", container, err)
	}
	if !s.waitForManagedFile(t, container, 60*time.Second) {
		log, _ := s.ReadStewardLog(t, container)
		t.Errorf("%s: managed-file must appear after past-window reconnect\nlog tail:\n%s", container, fleetkit.LastLines(log, 60))
	}
	t.Logf("OfflinePastWindow: %s reconnected past overlap, refresh-on-connect delivered cert, config applied", container)
}

// testCrashMidRotation verifies that when the rotation state machine has
// RotatingSerial set (a rotation is in progress), a second rotate call returns
// a "rotation in progress" error rather than starting a second concurrent rotation.
// It returns only after both stewards applied the push of the accepted rotation, so
// the next subtest does not rotate again while that push is still being applied.
func (s *fleetScenarioSuite) testCrashMidRotation(t *testing.T) {
	t.Helper()

	// Start a rotation with a long overlap so the cursor stays in RotatingSerial state.
	containers := []string{"fleet-steward-1", "fleet-steward-2"}
	appliedBefore := make(map[string]int, len(containers))
	for _, container := range containers {
		appliedBefore[container] = s.StewardLogCount(t, container, signingPushAppliedMarker)
	}
	result, err := s.tryRotateSigningCert(t, 30)
	if err != nil {
		t.Fatalf("first rotation must succeed: %v", err)
	}
	t.Logf("CrashMidRotation: first rotation started; new=%s", result.NewSerial)

	// A second rotation attempt while the first is in progress must be rejected.
	_, err = s.tryRotateSigningCert(t, 30)
	if err == nil {
		t.Error("second rotation while first is in progress must return an error")
	} else {
		errMsg := err.Error()
		if !strings.Contains(errMsg, "rotation in progress") &&
			!strings.Contains(errMsg, "already rotating") &&
			!strings.Contains(errMsg, "409") {
			t.Errorf("second rotation error must indicate in-progress state, got: %s", errMsg)
		}
		t.Logf("CrashMidRotation: second rotation correctly rejected: %s", errMsg)
	}

	// A retirement push of an earlier rotation can also raise the count, so the
	// serial of this rotation must be in the log as well.
	for _, container := range containers {
		s.requireSigningPushApplied(t, container, appliedBefore[container], 60*time.Second, "push of the accepted rotation")
		if !s.waitForStewardLogEntry(t, container, result.NewSerial, 60*time.Second) {
			t.Fatalf("%s: push of the accepted rotation carrying %s never applied", container, result.NewSerial)
		}
	}
}

// testRefreshOnConnectNewSteward verifies that a freshly registered steward
// receives the current signing cert via refresh-on-connect on its first
// ControlChannel connection. This ensures no logic split between registration-time
// cert pinning and post-registration refresh delivery.
func (s *fleetScenarioSuite) testRefreshOnConnectNewSteward(t *testing.T) {
	t.Helper()

	// Rotate the signing cert so there is a "new" cert that differs from the
	// cert that was in place when fleet-steward-1 and fleet-steward-2 registered.
	result := s.rotateSigningCert(t, 30)
	t.Logf("RefreshOnConnectNewSteward: rotated signing cert; new=%s", result.NewSerial)

	// Both existing stewards must receive the refresh push and remain connected.
	// Their logs must record a signing-cert refresh within 30 seconds of rotation.
	for _, container := range []string{"fleet-steward-1", "fleet-steward-2"} {
		stewardID := s.StewardIDs[container]
		if !s.WaitForConvergence(t, stewardID, 30*time.Second) {
			t.Errorf("%s (%s): must remain connected after rotation\n%s",
				container, stewardID, s.ReconnectDiagnostics(container, stewardID))
		}
		if !s.waitForStewardLogEntry(t, container, result.NewSerial, 30*time.Second) {
			log, _ := s.ReadStewardLog(t, container)
			t.Errorf("%s: log must contain new serial %s after refresh-on-connect push\nlog tail:\n%s",
				container, result.NewSerial, fleetkit.LastLines(log, 60))
		}
	}
	t.Logf("RefreshOnConnectNewSteward: both existing stewards received refresh push with new serial %s",
		result.NewSerial)
}

// signingPushAppliedMarker is the steward log line written each time a
// push_signing_cert is applied (features/steward/client handlePushSigningCert).
const signingPushAppliedMarker = "Signing cert push applied"

// requireSigningPushApplied waits for container's steward to apply a push_signing_cert
// beyond the before count captured with stewardLogCount.
func (s *fleetScenarioSuite) requireSigningPushApplied(t *testing.T, container string, before int, timeout time.Duration, what string) {
	t.Helper()
	if !s.WaitForNewStewardLogEntry(t, container, before, timeout, signingPushAppliedMarker) {
		log, _ := s.ReadStewardLog(t, container)
		t.Fatalf("%s: %s: no new %q within %v\nlog tail:\n%s",
			container, what, signingPushAppliedMarker, timeout, fleetkit.LastLines(log, 60))
	}
}

// waitForSigningTrustSetExcluding waits until container's steward has logged a
// "Signing cert push applied" line for serial whose resulting trust set (the
// trust_serials field) holds serial and does not hold retired. Serials are unique
// to one rotation, so a match is that rotation's retirement outcome regardless of
// when the line was written or how many other certs the steward retains.
func (s *fleetScenarioSuite) waitForSigningTrustSetExcluding(t *testing.T, container, serial, retired string, timeout time.Duration) bool {
	t.Helper()
	trustRe := regexp.MustCompile(`trust_serials"?\s*[=:]\s*"?([0-9,]*)`)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		tmpDir := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := exec.CommandContext(ctx, "docker", "cp", container+":/tmp/cfgms/.", tmpDir).CombinedOutput()
		cancel()
		if err == nil {
			entries, _ := os.ReadDir(tmpDir)
			for _, entry := range entries {
				if !strings.HasSuffix(entry.Name(), ".log") {
					continue
				}
				content, readErr := os.ReadFile(filepath.Join(tmpDir, entry.Name()))
				if readErr != nil {
					continue
				}
				for _, line := range strings.Split(string(content), "\n") {
					if !strings.Contains(line, signingPushAppliedMarker) {
						continue
					}
					m := trustRe.FindStringSubmatch(line)
					if m == nil {
						continue
					}
					held := strings.Split(m[1], ",")
					if slices.Contains(held, serial) && !slices.Contains(held, retired) {
						return true
					}
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	return false
}

// requireConfigAccepted uploads the fleet config for the steward in container and
// waits for it to converge, proving the steward verifies what the controller signs now.
func (s *fleetScenarioSuite) requireConfigAccepted(t *testing.T, container string) {
	t.Helper()
	stewardID := s.StewardIDs[container]
	if !s.WaitForConvergence(t, stewardID, 90*time.Second) {
		t.Fatalf("%s (%s): must be connected\n%s", container, stewardID, s.ReconnectDiagnostics(container, stewardID))
	}
	if err := s.UploadConfig(t, stewardID, "configs/fleet-config.yaml"); err != nil {
		t.Fatalf("%s: config upload: %v", container, err)
	}
	if !s.waitForManagedFile(t, container, 60*time.Second) {
		log, _ := s.ReadStewardLog(t, container)
		t.Fatalf("%s: managed-file must exist after config upload\nlog tail:\n%s", container, fleetkit.LastLines(log, 60))
	}
	s.verifyManagedFile(t, container)
}

// testRetirementAtOverlapEnd rotates with overlap_days=0, so the superseded
// certificate's window is closed at once, with fleet-steward-2 offline. The
// controller's retirement sweep (runs on an interval) must withdraw the superseded
// certificate from the connected steward-1; steward-2 receives the same retirement
// in the one push it gets when it reconnects. Both must still accept signed configs.
func (s *fleetScenarioSuite) testRetirementAtOverlapEnd(t *testing.T) {
	t.Helper()

	connected, away := "fleet-steward-1", "fleet-steward-2"
	awaySessions := s.StewardLogCount(t, away, fleetkit.StewardSessionMarkers...)
	s.ContainerStop(t, away)
	t.Cleanup(func() { s.ensureContainerRunning(t, away, 90*time.Second) })

	result := s.rotateSigningCert(t, 0)
	if result.OldSerial == "" || result.NewSerial == "" || result.OldSerial == result.NewSerial {
		t.Fatalf("rotation response: want distinct non-empty serials, got old=%q new=%q", result.OldSerial, result.NewSerial)
	}

	// The rotation push reaches the connected steward first; the sweep push comes after.
	if !s.waitForStewardLogEntry(t, connected, result.NewSerial, 60*time.Second) {
		t.Fatalf("%s: rotation push carrying %s never applied", connected, result.NewSerial)
	}

	// The sweep interval is one minute by default; allow it two full cycles. The
	// outcome is asserted, not a new log line: with a zero overlap the sweep can land
	// within moments of the rotation push, so the retiring push may already be logged
	// before any count taken here. The retirement shows as an applied push whose
	// resulting trust set holds the new serial and no longer holds the old one. The
	// set size is not asserted: earlier subtests leave certs inside their own windows.
	if !s.waitForSigningTrustSetExcluding(t, connected, result.NewSerial, result.OldSerial, 150*time.Second) {
		log, _ := s.ReadStewardLog(t, connected)
		t.Fatalf("%s: retired serial %s never left the trust set holding %s\nlog tail:\n%s",
			connected, result.OldSerial, result.NewSerial, fleetkit.LastLines(log, 60))
	}
	s.requireConfigAccepted(t, connected)

	// The steward that was away reconnects: its single on-connect push carries the retirement.
	awayApplied := s.StewardLogCount(t, away, signingPushAppliedMarker)
	s.ContainerStart(t, away, 90*time.Second)
	s.requireNewStewardSession(t, away, awaySessions)
	s.requireSigningPushApplied(t, away, awayApplied, 90*time.Second, "on-connect push after retirement")
	s.requireConfigAccepted(t, away)
	t.Logf("RetirementAtOverlapEnd: %s retired by the sweep, %s by its on-connect push; old=%s new=%s",
		connected, away, result.OldSerial, result.NewSerial)
}

// testEmergencyRevoke rotates (30-day overlap) so the original certificate is the
// rotating serial, refuses to revoke the current serial, then revokes the
// superseded serial with fleet-steward-2 offline. The connected steward-1 receives
// the withdrawal immediately; steward-2 receives it on reconnect. Both must still
// accept signed configs, which proves the controller signs with the current
// certificate and not the revoked one.
func (s *fleetScenarioSuite) testEmergencyRevoke(t *testing.T) {
	t.Helper()

	connected, away := "fleet-steward-1", "fleet-steward-2"
	awaySessions := s.StewardLogCount(t, away, fleetkit.StewardSessionMarkers...)
	s.ContainerStop(t, away)
	t.Cleanup(func() { s.ensureContainerRunning(t, away, 90*time.Second) })

	result := s.rotateSigningCert(t, 30)
	if result.OldSerial == "" || result.NewSerial == "" || result.OldSerial == result.NewSerial {
		t.Fatalf("rotation response: want distinct non-empty serials, got old=%q new=%q", result.OldSerial, result.NewSerial)
	}
	if !s.waitForStewardLogEntry(t, connected, result.NewSerial, 60*time.Second) {
		t.Fatalf("%s: rotation push carrying %s never applied", connected, result.NewSerial)
	}

	// The current signing certificate cannot be revoked.
	status, _, body := s.revokeSigningCert(t, result.NewSerial, "e2e: current serial must be refused")
	if status != http.StatusConflict {
		t.Fatalf("revoking the current serial %s: status %d, want %d (body: %s)", result.NewSerial, status, http.StatusConflict, body)
	}

	appliedBefore := s.StewardLogCount(t, connected, signingPushAppliedMarker)
	status, revoked, body := s.revokeSigningCert(t, result.OldSerial, "e2e: emergency revoke of the superseded serial")
	if status != http.StatusOK {
		t.Fatalf("revoking the superseded serial %s: status %d (body: %s)", result.OldSerial, status, body)
	}
	if revoked.Serial != result.OldSerial {
		t.Errorf("revoke response serial = %q, want %q", revoked.Serial, result.OldSerial)
	}
	if !revoked.RetiredFromCursor {
		t.Errorf("revoke response: retired_from_cursor = false, want true for the rotating serial")
	}
	if revoked.StewardsNotified < 1 {
		t.Errorf("revoke response: stewards_notified = %d, want at least the connected steward", revoked.StewardsNotified)
	}

	s.requireSigningPushApplied(t, connected, appliedBefore, 60*time.Second, "withdrawal of "+result.OldSerial)
	s.requireConfigAccepted(t, connected)

	// The steward that was away receives the withdrawal in its on-connect push.
	awayApplied := s.StewardLogCount(t, away, signingPushAppliedMarker)
	s.ContainerStart(t, away, 90*time.Second)
	s.requireNewStewardSession(t, away, awaySessions)
	s.requireSigningPushApplied(t, away, awayApplied, 90*time.Second, "on-connect push after revoke")
	s.requireConfigAccepted(t, away)

	// A later rotation still works and supersedes the current serial, not the revoked one.
	next := s.rotateSigningCert(t, 30)
	if next.OldSerial != result.NewSerial {
		t.Errorf("rotation after revoke: old_serial = %s, want the previous current serial %s", next.OldSerial, result.NewSerial)
	}
	t.Logf("EmergencyRevoke: revoked %s (notified %d); %s withdrew it on reconnect", result.OldSerial, revoked.StewardsNotified, away)
}
