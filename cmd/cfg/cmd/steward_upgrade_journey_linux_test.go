// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package cmd

// TestStewardUpgradeJourney_Rollback drives cfg's own upgrade and rollback commands against
// a real running controller (the controller of the approved-key journey). The publisher key
// comes from the controller's test-mode seed, which also approves every published binary
// (see TestLauncherJourney_PublishApproveRolloutRollbackHalt).
//
// The steward is a registry entry with a heartbeat that reports its version, so the test
// covers what cfg sends, what the controller stores and what cfg prints. No steward installs
// anything here.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/modules/trust"
)

// printedUpgradeID matches the line cfg prints for the upgrade record it created.
var printedUpgradeID = regexp.MustCompile(`(?m)^Upgrade id: (\S+)$`)

func TestStewardUpgradeJourney_Rollback(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	t.Setenv("CFGMS_SEED_TEST_API_KEYS", "1")
	t.Setenv("CFGMS_TEST_STEWARD_PUBLISHER_KEY", base64.StdEncoding.EncodeToString(pub))

	c := startJourneyController(t)
	c.setupJourney(t)
	resetCobraFlags(installerCmd, stewardUpgradeCmd)
	t.Cleanup(func() { resetCobraFlags(installerCmd, stewardUpgradeCmd) })
	run := func(args ...string) (string, string, error) {
		resetCobraFlags(installerCmd, stewardUpgradeCmd)
		return c.runAdmin(t, args...)
	}
	// newRecord runs a cfg command that must create an upgrade record, and returns the ID
	// cfg printed with the record the controller stored under it.
	newRecord := func(args ...string) (string, upgradeStored) {
		stdout, stderr, err := run(args...)
		require.NoError(t, err, "cfg %v: %s", args, stderr)
		m := printedUpgradeID.FindStringSubmatch(stdout)
		require.NotNil(t, m, "cfg %v prints the new upgrade ID: %s", args, stdout)
		return m[1], c.storedUpgrade(m[1])
	}

	for _, version := range []string{"v1.0.0", "v1.0.5", "v1.1.0"} {
		art, sig := signedLauncher(t, priv, version, "steward "+version+" bytes", trust.StewardBinaryMessage)
		_, stderr, err := run("installer", "publish", "--kind", "steward", "--version", version, "--platform", "linux",
			"--arch", "amd64", "--binary", art.binary, "--signature", sig)
		require.NoError(t, err, "publish steward %s: %s", version, stderr)
	}

	const device, silent = "steward-upgrade-1", "steward-upgrade-2"
	svc := c.ctrl.GetControllerService()
	for _, id := range []string{device, silent} {
		require.NoError(t, svc.RegisterSteward(id, journeyTenant, "127.0.0.1:1", "online"))
	}
	require.True(t, svc.RecordHeartbeat(device, "v1.0.0", time.Now()))
	upgrade := func(id string) (string, upgradeStored) {
		return newRecord("steward", "upgrade", "id:"+id, "--version", "v1.1.0", "--platform", "linux", "--arch", "amd64")
	}

	upgradeID, stored := upgrade(device)
	require.Equal(t, upgradeStored{ID: upgradeID, StewardID: device, Version: "v1.1.0"}, stored)
	require.True(t, svc.RecordHeartbeat(device, "v1.1.0", time.Now()), "the steward now runs the new version")

	tapsBefore := len(c.tapped())
	namedID, stored := newRecord("steward", "upgrade", "rollback", "--upgrade-id", upgradeID, "--to-version", "v1.0.5")
	assert.NotEqual(t, upgradeID, namedID)
	assert.Equal(t, upgradeStored{ID: namedID, StewardID: device, Version: "v1.0.5"}, stored, "the version --to-version names")

	derivedID, stored := newRecord("steward", "upgrade", "rollback", "--upgrade-id", upgradeID)
	assert.NotContains(t, []string{upgradeID, namedID}, derivedID)
	assert.Equal(t, upgradeStored{ID: derivedID, StewardID: device, Version: "v1.0.0"}, stored,
		"the version the steward ran before the upgrade")
	assert.Len(t, c.tapped(), tapsBefore, "rollback is exempt from the presence tap")

	// A steward that reported no version: the controller's refusal, which names the flag, reaches the operator.
	silentID, _ := upgrade(silent)
	stdout, _, err := run("steward", "upgrade", "rollback", "--upgrade-id", silentID)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "MISSING_VERSION")
	assert.Contains(t, err.Error(), "--to-version")
	assert.NotContains(t, stdout, "Upgrade id:")
}

// upgradeStored is the part of a stored upgrade record the journey checks.
type upgradeStored struct {
	ID, StewardID, Version string
}

// storedUpgrade reads an upgrade record straight from the API.
func (c *journeyController) storedUpgrade(id string) upgradeStored {
	c.t.Helper()
	raw := c.adminCall(http.MethodGet, "/api/v1/stewards/upgrade/"+id, nil, http.StatusOK)
	var env struct {
		Data upgradeStored `json:"data"`
	}
	require.NoError(c.t, json.Unmarshal(raw, &env))
	return env.Data
}
