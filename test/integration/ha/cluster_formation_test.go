// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	netUrl "net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ha"
)

// ControllerInstance represents a running controller instance
type ControllerInstance struct {
	Name     string
	URL      string
	NodeID   string
	IsLeader bool
	Health   string
}

// TestClusterFormation tests basic cluster formation with 3 controllers
func TestClusterFormation(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	helper := NewDockerComposeHelper()

	// Ensure clean environment by stopping any existing containers first
	t.Log("Ensuring clean test environment...")
	if err := helper.StopCluster(context.Background()); err != nil {
		t.Logf("Info: No existing cluster to stop (this is normal): %v", err)
	}

	// Start the HA cluster
	t.Log("Starting HA cluster...")
	require.NoError(t, helper.StartCluster(ctx))
	defer func() {
		if err := helper.StopCluster(context.Background()); err != nil {
			t.Logf("Warning: Failed to stop cluster: %v", err)
		}
	}()

	// Wait for services to be running
	services := []string{"controller-east", "controller-central", "controller-west"}
	require.NoError(t, helper.WaitForServices(ctx, 3*time.Minute, services...))

	controllers := []string{
		controllerEastURL,
		controllerCentralURL,
		controllerWestURL,
	}

	// Wait for all controllers to be healthy
	t.Log("Waiting for all controllers to be healthy...")
	for _, url := range controllers {
		require.NoError(t, waitForHealthy(ctx, url, 90*time.Second),
			"Controller %s failed to become healthy", containerNameForURL(url))
		t.Logf("✓ Controller %s is healthy", containerNameForURL(url))
	}

	// Give time for cluster formation (reduced due to aggressive timing)
	t.Log("Waiting for cluster formation...")
	time.Sleep(15 * time.Second)

	// Collect cluster state from all controllers
	var instances []ControllerInstance
	for _, url := range controllers {
		instance, err := getControllerState(url)
		require.NoError(t, err, "Failed to get state from %s", containerNameForURL(url))
		instances = append(instances, instance)
		t.Logf("Controller %s: Leader=%v, NodeID=%s", instance.Name, instance.IsLeader, instance.NodeID)
	}

	// Verify cluster formation requirements
	t.Run("ExactlyOneLeader", func(t *testing.T) {
		leaderCount := 0
		var leaderName string
		for _, instance := range instances {
			if instance.IsLeader {
				leaderCount++
				leaderName = instance.Name
			}
		}
		assert.Equal(t, 1, leaderCount, "Expected exactly 1 leader, found %d", leaderCount)
		if leaderCount == 1 {
			t.Logf("✓ Leader elected: %s", leaderName)
		}
	})

	t.Run("AllNodesHealthy", func(t *testing.T) {
		for _, instance := range instances {
			assert.Equal(t, "healthy", instance.Health,
				"Controller %s is not healthy: %s", instance.Name, instance.Health)
		}
		t.Log("✓ All controllers are healthy")
	})

	t.Run("UniqueNodeIDs", func(t *testing.T) {
		nodeIDs := make(map[string]string)
		for _, instance := range instances {
			if existing, exists := nodeIDs[instance.NodeID]; exists {
				t.Errorf("Duplicate node ID %s found on %s and %s",
					instance.NodeID, instance.Name, existing)
			}
			nodeIDs[instance.NodeID] = instance.Name
		}
		assert.Len(t, nodeIDs, len(instances), "Expected unique node IDs for all controllers")
		t.Log("✓ All node IDs are unique")
	})
}

// TestClusterConsistency tests that all controllers report consistent cluster state
func TestClusterConsistency(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	helper := NewDockerComposeHelper()

	// Ensure clean environment by stopping any existing containers first
	t.Log("Ensuring clean test environment...")
	if err := helper.StopCluster(context.Background()); err != nil {
		t.Logf("Info: No existing cluster to stop (this is normal): %v", err)
	}

	// Start the HA cluster
	t.Log("Starting HA cluster...")
	require.NoError(t, helper.StartCluster(ctx))
	defer func() {
		if err := helper.StopCluster(context.Background()); err != nil {
			t.Logf("Warning: Failed to stop cluster: %v", err)
		}
	}()

	// Wait for services to be running
	services := []string{"controller-east", "controller-central", "controller-west"}
	require.NoError(t, helper.WaitForServices(ctx, 2*time.Minute, services...))

	controllers := []string{
		controllerEastURL,
		controllerCentralURL,
		controllerWestURL,
	}

	// Wait for all controllers and get their cluster views
	var clusterViews []ClusterView
	for i, url := range controllers {
		require.NoError(t, waitForHealthy(ctx, url, 30*time.Second))

		view, err := getClusterView(url)
		require.NoError(t, err, "Failed to get cluster view from controller %d", i)
		clusterViews = append(clusterViews, view)
	}

	// All controllers should see the same cluster size
	expectedSize := len(controllers)
	for i, view := range clusterViews {
		assert.Equal(t, expectedSize, len(view.Nodes),
			"Controller %d sees %d nodes, expected %d", i, len(view.Nodes), expectedSize)
	}

	// All controllers should agree on who the leader is
	if len(clusterViews) > 0 {
		expectedLeader := clusterViews[0].Leader
		for i, view := range clusterViews {
			assert.Equal(t, expectedLeader, view.Leader,
				"Controller %d sees leader %s, expected %s", i, view.Leader, expectedLeader)
		}
		t.Logf("✓ All controllers agree on leader: %s", expectedLeader)
	}
}

// ClusterView represents the cluster state as seen by a controller
type ClusterView struct {
	Leader string        `json:"leader"`
	Nodes  []ha.NodeInfo `json:"nodes"`
	Health string        `json:"health"`
}

// waitForHealthy waits for a controller to respond to health checks
func waitForHealthy(ctx context.Context, url string, timeout time.Duration) error {
	// Extract host and port from URL
	u, err := netUrl.Parse(url)
	if err != nil {
		return fmt.Errorf("invalid URL %s: %w", url, err)
	}

	var dialErr error
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// Try to connect to the gRPC port to verify server is running
		var conn net.Conn
		conn, dialErr = net.DialTimeout("tcp", u.Host, 2*time.Second)
		if dialErr == nil {
			_ = conn.Close()
			return nil
		}

		time.Sleep(2 * time.Second)
	}

	return fmt.Errorf("controller at %s did not become healthy within %v: %w", url, timeout, dialErr)
}

// getAPIKeyForURL returns the appropriate API key based on the controller URL
func getAPIKeyForURL(url string) string {
	if strings.Contains(url, "9080") {
		return "test-api-key-east"
	} else if strings.Contains(url, "9081") {
		return "test-api-key-central"
	} else if strings.Contains(url, "9082") {
		return "test-api-key-west"
	}
	return "test-api-key-east" // default
}

// containerNameForURL maps a controller URL to its Docker container name.
func containerNameForURL(url string) string {
	switch {
	case strings.Contains(url, "9080"):
		return "controller-east"
	case strings.Contains(url, "9081"):
		return "controller-central"
	case strings.Contains(url, "9082"):
		return "controller-west"
	default:
		return "controller-east"
	}
}

// getControllerJSON reads path from the controller at url with its API key and
// decodes a 200 answer into out. Any other status is an error.
func getControllerJSON(ctx context.Context, url, path string, out any) error {
	client := buildTLSClient(containerNameForURL(url))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+path, nil)
	if err != nil {
		return fmt.Errorf("build %s request: %w", path, err)
	}
	req.Header.Set("X-API-Key", getAPIKeyForURL(url))

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned status %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// getControllerState gets the basic state of a controller. A request that is
// refused or fails is an error, never a node without leadership.
func getControllerState(url string) (ControllerInstance, error) {
	// TCP health check, independent of the HTTP answer below.
	health := "unhealthy"
	u, err := netUrl.Parse(url)
	if err == nil {
		if conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second); err == nil {
			_ = conn.Close()
			health = "healthy"
		}
	}

	var status struct {
		NodeID   string `json:"node_id"`
		IsLeader bool   `json:"is_leader"`
	}
	const path = "/api/v1/ha/status"
	if err := getControllerJSON(context.Background(), url, path, &status); err != nil {
		return ControllerInstance{}, err
	}
	if status.NodeID == "" {
		return ControllerInstance{}, fmt.Errorf("GET %s answered with an empty node_id", path)
	}

	return ControllerInstance{
		Name:     containerNameForURL(url),
		URL:      url,
		NodeID:   status.NodeID,
		IsLeader: status.IsLeader,
		Health:   health,
	}, nil
}

// clusterObservation is what one sweep over controllers saw.
type clusterObservation struct {
	Healthy  int
	Leaders  []ControllerInstance
	Problems []error // why a controller was not reached or gave no state
}

// pollLogf is t.Logf for an Eventually condition. A condition that is still
// running when Eventually gives up can end after the test, and t.Logf then
// panics and ends the whole run.
func pollLogf(t *testing.T, format string, args ...any) {
	t.Helper()
	if t.Context().Err() == nil {
		t.Logf(format, args...)
	}
}

// observeCluster asks every healthy controller of urls for its state. It never
// fails the test, so it may run inside an Eventually condition.
func observeCluster(ctx context.Context, t *testing.T, healthTimeout time.Duration, urls []string) clusterObservation {
	t.Helper()
	var seen clusterObservation
	for _, url := range urls {
		if err := waitForHealthy(ctx, url, healthTimeout); err != nil {
			seen.Problems = append(seen.Problems, err)
			continue
		}
		seen.Healthy++

		instance, err := getControllerState(url)
		if err != nil {
			pollLogf(t, "state of %s: %v", url, err)
			seen.Problems = append(seen.Problems, fmt.Errorf("%s: %w", url, err))
			continue
		}
		if instance.IsLeader {
			seen.Leaders = append(seen.Leaders, instance)
		}
	}
	return seen
}

// requireLeader returns a controller of urls that answers is_leader.
func requireLeader(t *testing.T, urls []string) ControllerInstance {
	t.Helper()
	var errs []error
	for _, url := range urls {
		instance, err := getControllerState(url)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", url, err))
			continue
		}
		if instance.IsLeader {
			return instance
		}
	}
	require.FailNow(t, "no controller answers is_leader", "errors: %v", errors.Join(errs...))
	return ControllerInstance{}
}

// otherURLs returns urls without excluded.
func otherURLs(urls []string, excluded string) []string {
	others := make([]string, 0, len(urls))
	for _, url := range urls {
		if url != excluded {
			others = append(others, url)
		}
	}
	return others
}

// failOverLeader stops the leader, waits until all other controllers are
// healthy and exactly one of them leads, then starts the old leader again and
// returns the new one. A restart is not enough for this: it can finish before
// the leadership lease expires, and the same node then keeps the lease.
//
// The calling test ends only when the old leader answers again, also when it
// failed, so that the next subtest finds three controllers.
func failOverLeader(ctx context.Context, t *testing.T, helper *DockerComposeHelper, urls []string, leader ControllerInstance, within time.Duration) ControllerInstance {
	t.Helper()
	t.Logf("Failing over from leader %s", leader.Name)
	t.Cleanup(func() {
		if err := helper.StartService(context.Background(), leader.Name); err != nil {
			t.Errorf("start %s after the failover: %v", leader.Name, err)
			return
		}
		waitForController(t, leader.URL)
	})
	require.NoError(t, helper.StopService(ctx, leader.Name))

	others := otherURLs(urls, leader.URL)
	var seen clusterObservation
	for deadline := time.Now().Add(within); ; time.Sleep(time.Second) {
		seen = observeCluster(ctx, t, 5*time.Second, others)
		if time.Now().After(deadline) {
			require.FailNow(t, "no other controller took over from "+leader.Name,
				"within %v; last look: %d of %d healthy, %d leaders, problems: %v",
				within, seen.Healthy, len(others), len(seen.Leaders), errors.Join(seen.Problems...))
		}
		if seen.Healthy == len(others) && len(seen.Leaders) == 1 {
			break
		}
	}
	newLeader := seen.Leaders[0]

	require.NoError(t, helper.StartService(ctx, leader.Name))
	t.Logf("New leader: %s", newLeader.Name)
	return newLeader
}

// waitForController waits until the controller at url answers its HA status. It
// polls in the calling goroutine, because it also runs in a test cleanup.
func waitForController(t *testing.T, url string) {
	t.Helper()
	var err error
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		if _, err = getControllerState(url); err == nil {
			return
		}
	}
	require.FailNow(t, "controller does not answer", "%s: %v", url, err)
}

// getClusterView gets the cluster view from a controller
func getClusterView(url string) (ClusterView, error) {
	var view ClusterView
	if err := getControllerJSON(context.Background(), url, "/api/v1/ha/cluster", &view); err != nil {
		return ClusterView{}, fmt.Errorf("cluster view: %w", err)
	}
	return view, nil
}
