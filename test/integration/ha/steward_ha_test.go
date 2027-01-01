// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package ha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/controller/push"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// StewardStatus represents the status of a steward instance
type StewardStatus struct {
	StewardID         string
	ConnectedTo       string // Current controller connection
	ConnectionState   string // connected, disconnected
	ConfigurationHash string // Hash of current configuration
	ActiveSessions    int    // Number of active gRPC streams
	ReadErrors        error  // Controller reads that failed while this status was built
}

// TestStewardControllerHA tests steward High Availability with real controller cluster
func TestStewardControllerHA(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	helper := NewDockerComposeHelper()

	t.Log("Starting full HA cluster with stewards...")
	require.NoError(t, helper.StartCluster(ctx))
	defer func() {
		if err := helper.StopCluster(context.Background()); err != nil {
			t.Logf("Warning: Failed to stop cluster: %v", err)
		}
	}()

	// Wait for all services including stewards
	allServices := []string{
		"controller-east", "controller-central", "controller-west",
		"steward-east", "steward-central", "steward-west",
		"git-server-ha",
	}
	require.NoError(t, helper.WaitForServices(ctx, 5*time.Minute, allServices...))

	controllers := []string{
		controllerEastURL,
		controllerCentralURL,
		controllerWestURL,
	}

	stewards := []string{
		"steward-east",
		"steward-central",
		"steward-west",
	}

	// Wait for initial cluster formation
	t.Log("Waiting for controller cluster formation...")
	require.Eventually(t, func() bool {
		seen := observeCluster(ctx, t, 10*time.Second, controllers)
		return seen.Healthy == 3 && len(seen.Leaders) == 1
	}, 3*time.Minute, 5*time.Second, "Controller cluster formation failed")

	// Wait for steward connections
	t.Log("Waiting for steward connections...")
	// Record the last observation per steward, so that a failure tells a steward
	// that never started from an unknown ID and from a refused read.
	lastObservation := make(map[string]string, len(stewards))
	require.Eventually(t, func() bool {
		connectedStewards := 0

		for _, stewardName := range stewards {
			status, err := getStewardStatus(ctx, helper, stewardName, controllers)
			if err != nil {
				lastObservation[stewardName] = fmt.Sprintf("error: %v", err)
				continue
			}
			lastObservation[stewardName] = fmt.Sprintf("id=%s connection_state=%q connected_to=%q",
				status.StewardID, status.ConnectionState, status.ConnectedTo)
			if status.ConnectionState == "connected" {
				connectedStewards++
			}
		}

		if connectedStewards != 3 {
			for _, stewardName := range stewards {
				pollLogf(t, "  %s: %s", stewardName, lastObservation[stewardName])
			}
		}

		return connectedStewards == 3
	}, 2*time.Minute, 5*time.Second, "Stewards failed to connect to controllers")

	t.Log("✓ Full HA cluster with stewards operational")

	// Test steward failover scenarios
	t.Run("StewardControllerFailover", func(t *testing.T) {
		testStewardControllerFailover(t, ctx, helper, controllers, stewards)
	})

	t.Run("ConfigurationContinuity", func(t *testing.T) {
		testConfigurationContinuity(t, ctx, helper, controllers, stewards)
	})

	t.Run("SessionPersistence", func(t *testing.T) {
		testSessionPersistence(t, ctx, helper, controllers, stewards)
	})

	t.Run("AuthenticationPersistence", func(t *testing.T) {
		testAuthenticationPersistence(t, ctx, helper, controllers, stewards)
	})
}

// testStewardControllerFailover tests steward behavior when controller fails
func testStewardControllerFailover(t *testing.T, ctx context.Context, helper *DockerComposeHelper, controllers []string, stewards []string) {
	t.Log("Testing steward failover when controller fails...")

	// Get current steward connection states
	initialConnections := make(map[string]string)
	for _, stewardName := range stewards {
		status, err := getStewardStatus(ctx, helper, stewardName, controllers)
		require.NoError(t, err, "Failed to get status for %s", stewardName)
		initialConnections[stewardName] = status.ConnectedTo
		t.Logf("Steward %s initially connected to %s", stewardName, status.ConnectedTo)
	}

	// Find current leader
	leaderService := requireLeader(t, controllers).Name

	// Record stewards connected to the leader that will fail
	stewardsAffectedByFailover := make([]string, 0)
	for stewardName, connectedTo := range initialConnections {
		if strings.Contains(connectedTo, leaderService) {
			stewardsAffectedByFailover = append(stewardsAffectedByFailover, stewardName)
		}
	}

	t.Logf("Stopping leader controller: %s (affects %d stewards)", leaderService, len(stewardsAffectedByFailover))

	// Stop the leader controller
	failoverStart := time.Now()
	require.NoError(t, helper.RestartService(ctx, leaderService))

	// Monitor steward reconnection
	t.Log("Monitoring steward reconnection...")

	// Wait for the affected stewards to re-establish their control plane.
	//
	// They reconnect to the same controller, not a different one, and no
	// client-side failover to another member exists for this test to observe.
	//
	// Each steward registers against exactly one node — the STEWARD_CONTROLLER_URL
	// build arg in docker-compose.test.yml bakes that endpoint into its image. The
	// controller answers with its own transport address (Server.getTransportAddress
	// in features/controller/api/handlers_registration.go), the steward persists it
	// to its identity file, and every reconnect dials that stored address. It never
	// holds a list of controllers. The one controller-driven redirect,
	// Manager.handleBecomeLeader in pkg/ha/manager.go, sends a CommandReconnect that
	// carries no address, and sends it over the sessions the departed node held —
	// stewards that are by definition already disconnected — so it cannot migrate
	// anyone either.
	//
	// The property that does hold, and that this restart exercises, is that a
	// controller leaving and rejoining the cluster does not leave its stewards
	// permanently disconnected.
	require.Eventually(t, func() bool {
		reconnectedCount := 0

		for _, stewardName := range stewardsAffectedByFailover {
			status, ok := observeSteward(ctx, t, helper, stewardName, controllers)
			if !ok {
				continue
			}

			if status.ConnectionState == "connected" {
				reconnectedCount++
				pollLogf(t, "Steward %s reconnected to %s", stewardName, status.ConnectedTo)
			}
		}

		return reconnectedCount == len(stewardsAffectedByFailover)
	}, 90*time.Second, 2*time.Second, "Stewards failed to reconnect after controller failover")

	failoverDuration := time.Since(failoverStart)
	t.Logf("✓ Steward failover completed in %v", failoverDuration)

	// Verify steward failover timing (should be < 15 seconds in local Docker)
	assert.Less(t, failoverDuration, 15*time.Second,
		"Steward failover took %v, should be < 15s in local Docker", failoverDuration)

	// Verify all stewards are connected after failover
	connectedStewards := 0
	for _, stewardName := range stewards {
		status, err := getStewardStatus(ctx, helper, stewardName, controllers)
		assert.NoError(t, err, "Failed to get status for %s", stewardName)
		if err == nil && status.ConnectionState == "connected" {
			connectedStewards++
		}
	}
	assert.Equal(t, len(stewards), connectedStewards, "All stewards should be connected after failover")
}

// testConfigurationContinuity tests configuration push continuity during failover
func testConfigurationContinuity(t *testing.T, ctx context.Context, helper *DockerComposeHelper, controllers []string, stewards []string) {
	t.Log("Testing configuration push continuity during failover...")

	// Push a test configuration to all stewards
	testConfig := push.StewardConfiguration{
		ConfigID: "test-config-continuity",
		Version:  "1.0.0",
		TenantID: haStewardTenant,
		Policies: map[string]interface{}{
			"security": map[string]string{
				"encryption": "enabled",
				"audit":      "full",
			},
		},
		Modules: []string{"file", "directory", "script"},
	}

	// Apply configuration via current leader
	leader := requireLeader(t, controllers)

	// A steward can have a configuration before the push: its tenant inherits
	// the seeded policy of fleet-root. The hash covers the signature, which holds
	// its time, so a steward that fetches again reports another hash. A steward
	// also fetches when it connects: push only once the hashes stay the same.
	var hashBeforePush map[string]string
	require.Eventually(t, func() bool {
		hashes := make(map[string]string, len(stewards))
		for _, stewardName := range stewards {
			status, ok := observeSteward(ctx, t, helper, stewardName, controllers)
			if !ok || status.ReadErrors != nil || status.ConnectionState != "connected" {
				hashBeforePush = nil
				return false
			}
			hashes[stewardName] = status.ConfigurationHash
		}
		stable := maps.Equal(hashes, hashBeforePush)
		hashBeforePush = hashes
		return stable
	}, 30*time.Second, 2*time.Second, "Configuration hashes do not settle before the push")

	t.Log("Pushing configuration to stewards...")
	require.NoError(t, pushConfiguration(leader.URL, testConfig, configPushTimeout))

	// Wait for configuration to propagate to all stewards.
	require.Eventually(t, func() bool {
		for _, stewardName := range stewards {
			status, ok := observeSteward(ctx, t, helper, stewardName, controllers)
			if !ok {
				return false
			}
			if status.ConfigurationHash == "" || status.ConfigurationHash == hashBeforePush[stewardName] {
				pollLogf(t, "%s has no new configuration: hash %q", stewardName, status.ConfigurationHash)
				return false
			}
		}
		return true
	}, 30*time.Second, 2*time.Second, "Configuration not applied to all stewards within timeout")

	// Trigger failover during configuration update
	updatedConfig := testConfig
	updatedConfig.Version = "1.1.0"
	updatedConfig.Policies["security"].(map[string]string)["audit"] = "enhanced"

	t.Log("Starting configuration update and triggering failover...")

	// Start configuration push (this may fail mid-flight due to failover — that is expected)
	updatePushErr := make(chan error, 1)
	go func() {
		time.Sleep(2 * time.Second) // Small delay before update
		updatePushErr <- pushConfiguration(leader.URL, updatedConfig, configPushTimeout)
	}()

	// Trigger failover during configuration push
	time.Sleep(1 * time.Second)
	failOverLeader(ctx, t, helper, controllers, leader, 30*time.Second)

	// Collect push result (may have failed due to failover — that is expected)
	select {
	case err := <-updatePushErr:
		t.Logf("Update push during failover result: %v", err)
	case <-time.After(15 * time.Second):
		t.Log("Update push timed out — failover likely interrupted it")
	}

	// Wait for failover and new leader
	require.Eventually(t, func() bool {
		others := otherURLs(controllers, leader.URL) // Skip failed leader
		return len(observeCluster(ctx, t, 5*time.Second, others).Leaders) == 1
	}, 30*time.Second, 2*time.Second, "New leader not elected after failover")

	// Verify configuration consistency after failover
	t.Log("Verifying configuration consistency after failover...")
	require.Eventually(t, func() bool {
		for _, stewardName := range stewards {
			status, ok := observeSteward(ctx, t, helper, stewardName, controllers)
			if !ok || status.ConfigurationHash == "" {
				return false
			}
		}
		return true
	}, 30*time.Second, 2*time.Second, "Configuration not consistent across all stewards after failover")
	t.Log("✓ Configuration continuity maintained during failover")
}

// testSessionPersistence tests gRPC session persistence during failover
func testSessionPersistence(t *testing.T, ctx context.Context, helper *DockerComposeHelper, controllers []string, stewards []string) {
	t.Log("Testing gRPC session persistence during failover...")

	// Log initial session counts for diagnostic context.
	for _, stewardName := range stewards {
		status, err := getStewardStatus(ctx, helper, stewardName, controllers)
		require.NoError(t, err, "Failed to get status for %s", stewardName)
		t.Logf("Steward %s has %d active sessions initially", stewardName, status.ActiveSessions)
	}

	// Verify each steward has an active ControlChannel session (the persistent gRPC stream
	// that is established when a steward connects to a controller).
	t.Log("Verifying active ControlChannel sessions...")
	for _, stewardName := range stewards {
		require.NoError(t, startSessionMonitoring(ctx, helper, stewardName, controllers))
	}

	// Wait for session state to be observable on every steward.
	require.Eventually(t, func() bool {
		for _, stewardName := range stewards {
			status, ok := observeSteward(ctx, t, helper, stewardName, controllers)
			if !ok || status.ActiveSessions == 0 {
				return false
			}
		}
		return true
	}, 30*time.Second, 2*time.Second, "Not all stewards have active sessions after monitoring established")

	// Trigger controller failover.
	failOverLeader(ctx, t, helper, controllers, requireLeader(t, controllers), 45*time.Second)

	// Wait for a new leader to be elected before verifying session restoration.
	require.Eventually(t, func() bool {
		return len(observeCluster(ctx, t, 5*time.Second, controllers).Leaders) > 0
	}, 45*time.Second, 2*time.Second, "New leader not elected after failover")

	// Verify sessions are restored/maintained
	t.Log("Verifying session restoration after failover...")
	require.Eventually(t, func() bool {
		restoredSessions := 0

		for _, stewardName := range stewards {
			status, ok := observeSteward(ctx, t, helper, stewardName, controllers)
			if !ok {
				continue
			}

			// Sessions should be restored (not necessarily the same count, but > 0)
			if status.ActiveSessions > 0 && status.ConnectionState == "connected" {
				restoredSessions++
			}
		}

		return restoredSessions == len(stewards)
	}, 30*time.Second, 2*time.Second, "Sessions not restored after failover")

	t.Log("✓ gRPC session persistence verified during failover")
}

// testAuthenticationPersistence tests authentication state during failover
func testAuthenticationPersistence(t *testing.T, ctx context.Context, helper *DockerComposeHelper, controllers []string, stewards []string) {
	t.Log("Testing authentication persistence during failover...")

	// Verify all stewards are authenticated initially
	for _, stewardName := range stewards {
		status, err := getStewardStatus(ctx, helper, stewardName, controllers)
		require.NoError(t, err, "Failed to get status for %s", stewardName)

		assert.Equal(t, "connected", status.ConnectionState,
			"Steward %s should be authenticated and connected", stewardName)
	}

	// Trigger controller failover
	t.Logf("Triggering failover to test authentication persistence...")
	failOverLeader(ctx, t, helper, controllers, requireLeader(t, controllers), 45*time.Second)

	// Monitor authentication status during and after failover
	require.Eventually(t, func() bool {
		authenticatedStewards := 0

		for _, stewardName := range stewards {
			status, ok := observeSteward(ctx, t, helper, stewardName, controllers)
			if !ok {
				continue
			}

			// Steward should maintain or reestablish authentication
			if status.ConnectionState == "connected" {
				authenticatedStewards++
			}
		}

		return authenticatedStewards == len(stewards)
	}, 45*time.Second, 3*time.Second, "Authentication not maintained/restored after failover")

	t.Log("✓ Authentication persistence verified during failover")
}

// Helper functions for steward testing

// observeSteward reads a steward's status inside a polling loop and logs why it
// could not be read. It never fails the test.
func observeSteward(ctx context.Context, t *testing.T, helper *DockerComposeHelper, stewardName string, controllers []string) (*StewardStatus, bool) {
	t.Helper()
	status, err := getStewardStatus(ctx, helper, stewardName, controllers)
	if err != nil {
		pollLogf(t, "status of %s: %v", stewardName, err)
		return nil, false
	}
	if status.ReadErrors != nil {
		pollLogf(t, "status of %s is %s, but: %v", stewardName, status.ConnectionState, status.ReadErrors)
	}
	return status, true
}

// getStewardStatus gets the status of a steward via Docker logs and the controller API.
// ConnectedTo is derived from Docker logs (not available in the stewards API).
// The configuration hash is empty while no controller reports the steward as
// connected and when it cannot be read; ReadErrors then holds the reason.
func getStewardStatus(ctx context.Context, helper *DockerComposeHelper, stewardName string, controllers []string) (*StewardStatus, error) {
	_, connectedTo, err := helper.CheckStewardConnection(ctx, stewardName)
	if err != nil {
		return nil, fmt.Errorf("failed to check steward connection: %w", err)
	}

	// The controller assigns the steward ID at registration; it is not derivable
	// from the Compose service name. Ask the steward which one it was given.
	stewardID, err := helper.StewardID(ctx, stewardName)
	if err != nil {
		return nil, err
	}

	session, answered, err := getStewardSession(ctx, stewardID, controllers)
	if !answered {
		return nil, err
	}

	status := &StewardStatus{
		StewardID:       stewardID,
		ConnectedTo:     connectedTo,
		ConnectionState: "disconnected",
		ReadErrors:      err,
	}
	if session == nil {
		return status, nil
	}
	status.ConnectionState = "connected"
	status.ActiveSessions = session.ActiveSessions
	status.ConfigurationHash, status.ReadErrors = getStewardConfigHash(ctx, session.ControllerURL, stewardID)
	return status, nil
}

// stewardSession is the session of a steward and the controller that holds it.
type stewardSession struct {
	ControllerURL  string
	ActiveSessions int
}

// getStewardSession calls GET /api/v1/stewards/{id} on each controller in turn and
// returns the session of the first one that reports connection_state "connected",
// or nil when none does. answered is true when at least one controller knew the
// state. The error joins the reads that failed; it is nil when a session is found.
func getStewardSession(ctx context.Context, stewardID string, controllers []string) (session *stewardSession, answered bool, err error) {
	var errs []error
	for _, controllerURL := range controllers {
		var apiResp struct {
			Data struct {
				ActiveSessions  int    `json:"active_sessions"`
				ConnectionState string `json:"connection_state"`
			} `json:"data"`
		}
		if err := getControllerJSON(ctx, controllerURL, "/api/v1/stewards/"+stewardID, &apiResp); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", controllerURL, err))
			continue
		}
		switch apiResp.Data.ConnectionState {
		case "connected":
			return &stewardSession{ControllerURL: controllerURL, ActiveSessions: apiResp.Data.ActiveSessions}, true, nil
		case "":
			errs = append(errs, fmt.Errorf("%s: answer has no connection_state", controllerURL))
		default:
			answered = true
		}
	}
	return nil, answered, errors.Join(errs...)
}

// getStewardConfigHash returns the config_hash of GET /api/v1/stewards/{id}/dna.
// controllerURL must be the controller that holds the session of the steward:
// the others answer from what they loaded at their start, or not at all.
func getStewardConfigHash(ctx context.Context, controllerURL, stewardID string) (string, error) {
	var apiResp struct {
		Data struct {
			ConfigHash string `json:"config_hash"`
		} `json:"data"`
	}
	if err := getControllerJSON(ctx, controllerURL, "/api/v1/stewards/"+stewardID+"/dna", &apiResp); err != nil {
		return "", err
	}
	return apiResp.Data.ConfigHash, nil
}

// Client timeouts of a configuration push.
const (
	configPushTimeout      = 10 * time.Second
	largeConfigPushTimeout = 30 * time.Second
)

// pushConfiguration pushes config to all stewards of its tenant via the controller.
func pushConfiguration(controllerURL string, config push.StewardConfiguration, timeout time.Duration) error {
	client := buildTLSClient(containerNameForURL(controllerURL))
	client.Timeout = timeout

	body, err := json.Marshal(struct {
		Selector string `json:"selector"`
		push.StewardConfiguration
	}{Selector: "all", StewardConfiguration: config})
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/api/v1/config/push", controllerURL),
		bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to build push request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", getAPIKeyForURL(controllerURL))

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("configuration push API call failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("config push failed with status %d: %s", resp.StatusCode, refusalMessage(resp.Body))
	}

	return nil
}

// refusalMessage returns the message of an error answer, or the body itself.
func refusalMessage(body io.Reader) string {
	raw, err := io.ReadAll(io.LimitReader(body, 4096))
	if err != nil {
		return fmt.Sprintf("body unreadable: %v", err)
	}
	var refusal struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &refusal) == nil && refusal.Error.Message != "" {
		return refusal.Error.Message
	}
	return strings.TrimSpace(string(raw))
}

// startSessionMonitoring verifies that some controller reports stewardName as
// connected, which means it holds an active ControlChannel session.
func startSessionMonitoring(ctx context.Context, helper *DockerComposeHelper, stewardName string, controllers []string) error {
	// The controller-assigned ID, not a name derived from the Compose service.
	stewardID, err := helper.StewardID(ctx, stewardName)
	if err != nil {
		return err
	}
	session, _, err := getStewardSession(ctx, stewardID, controllers)
	if session == nil {
		return errors.Join(fmt.Errorf("no controller reports steward %s as connected", stewardName), err)
	}
	return nil
}
