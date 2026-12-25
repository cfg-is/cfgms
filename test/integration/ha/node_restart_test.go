// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package ha

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ha"
)

// TestNodeRestart_RebuildsMembershipAndLeader checks that a controller which
// restarts into a healthy cluster reports all members and the current leader.
// It reads members from the shared node registry and the leader from the
// leadership lease (pkg/ha). The recovery bound after container start is
// 2 minutes (docs/architecture/controller-operating-model.md).
func TestNodeRestart_RebuildsMembershipAndLeader(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	helper := NewDockerComposeHelper()

	t.Log("Starting HA cluster for node-restart test...")
	require.NoError(t, helper.StartCluster(ctx))
	defer func() {
		if err := helper.StopCluster(context.Background()); err != nil {
			t.Logf("Warning: Failed to stop cluster: %v", err)
		}
	}()

	services := []string{"controller-east", "controller-central", "controller-west"}
	require.NoError(t, helper.WaitForServices(ctx, 3*time.Minute, services...))

	// Wait for all nodes to be reachable and report a full 3-node view.
	t.Log("Waiting for full cluster formation (3-node membership on all nodes)...")
	require.Eventually(t, func() bool {
		for _, url := range []string{controllerEastURL, controllerCentralURL, controllerWestURL} {
			nodes, err := getHANodes(url)
			if err != nil || len(nodes) != 3 {
				pollLogf(t, "%s: %d members, error: %v", url, len(nodes), err)
				return false
			}
		}
		return true
	}, 3*time.Minute, 5*time.Second, "all nodes must report 3-node membership before restart")

	// Capture the leader that the survivors agree on (any node is fine as reference).
	leaderID, err := getHALeaderID(controllerCentralURL)
	require.NoError(t, err, "must be able to read leader from controller-central before restart")
	require.NotEmpty(t, leaderID, "a leader must be elected before restarting controller-east")
	t.Logf("Leader before restart: %s", leaderID)

	// Restart controller-east using the established integration-test helper.
	t.Log("Restarting controller-east...")
	require.NoError(t, helper.RestartService(ctx, "controller-east"))

	// After restart, controller-east must rebuild its own membership view from the
	// shared node registry and report count=3, not count=1.
	t.Log("Waiting for controller-east to rebuild membership after restart...")
	require.Eventually(t, func() bool {
		nodes, err := getHANodes(controllerEastURL)
		if err != nil {
			pollLogf(t, "members of controller-east: %v", err)
		}
		return err == nil && len(nodes) == 3
	}, 2*time.Minute, 5*time.Second,
		"restarted controller-east must report count=3 within the bounded 2-minute interval")

	// The restarted node must also learn the current leader — not report no_leader.
	t.Log("Verifying controller-east reports the current leader...")
	require.Eventually(t, func() bool {
		id, err := getHALeaderID(controllerEastURL)
		if err != nil {
			pollLogf(t, "leader of controller-east: %v", err)
		}
		return err == nil && id != ""
	}, 2*time.Minute, 5*time.Second,
		"restarted controller-east must report a leader within the bounded 2-minute interval")

	// Snapshot the post-restart state for the detailed assertions below.
	nodes, err := getHANodes(controllerEastURL)
	require.NoError(t, err, "GET /api/v1/ha/nodes on restarted controller-east must succeed")

	restartedLeaderID, err := getHALeaderID(controllerEastURL)
	require.NoError(t, err, "GET /api/v1/ha/leader on restarted controller-east must succeed")

	t.Run("MembershipCount", func(t *testing.T) {
		assert.Len(t, nodes, 3,
			"restarted controller-east must report all 3 cluster members, not just itself")
	})

	t.Run("LeaderKnown", func(t *testing.T) {
		assert.NotEmpty(t, restartedLeaderID,
			"restarted controller-east must know the current leader")
	})

	t.Run("LeaderConsistency", func(t *testing.T) {
		// If the leader did not change during the restart (common case), the
		// restarted node must agree with the surviving nodes on who it is.
		// A failover during restart is valid; in that case the surviving nodes
		// will have elected a new leader and the restarted node must reflect it.
		survivorLeaderID, err := getHALeaderID(controllerCentralURL)
		require.NoError(t, err)
		assert.Equal(t, survivorLeaderID, restartedLeaderID,
			"restarted controller-east and survivor controller-central must agree on the leader")
	})

	t.Run("SurvivorsUnaffected", func(t *testing.T) {
		// The surviving nodes must still report the correct 3-node view throughout.
		for _, url := range []string{controllerCentralURL, controllerWestURL} {
			nodes, err := getHANodes(url)
			assert.NoError(t, err)
			assert.Len(t, nodes, 3, "surviving node %s must still report 3-node membership", url)
		}
	})
}

// getHANodes returns the nodes that GET /api/v1/ha/nodes of a controller lists.
func getHANodes(baseURL string) ([]ha.NodeInfo, error) {
	var body struct {
		Nodes []ha.NodeInfo `json:"nodes"`
	}
	if err := getControllerJSON(context.Background(), baseURL, "/api/v1/ha/nodes", &body); err != nil {
		return nil, err
	}
	return body.Nodes, nil
}

// getHALeaderID queries GET /api/v1/ha/leader and returns the leader's node ID.
// Returns ("", nil) when the endpoint is reachable but reports no_leader.
func getHALeaderID(baseURL string) (string, error) {
	var body struct {
		NodeID string `json:"node_id"`
		Health string `json:"health"`
	}
	if err := getControllerJSON(context.Background(), baseURL, "/api/v1/ha/leader", &body); err != nil {
		return "", err
	}
	if body.Health == "no_leader" {
		return "", nil
	}
	return body.NodeID, nil
}
