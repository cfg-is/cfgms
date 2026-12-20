// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package cmd

// TestLauncherJourney_PublishApproveRolloutRollbackHalt drives the steward launcher
// lifecycle through cfg's own command code against a real running controller (the
// controller start, presence relay browser and admin bundle of the approved-key journey):
// publish and approve two launcher versions, declare the newer on a tenant, roll back to
// the older, see a rollback that is not older refused, and halt.
//
// Trusted publisher: a real controller learns the publisher key it verifies binary
// signatures against from the key baked into the build, which a test binary cannot
// change. The only way to supply one to a controller started by initialization.Run and
// server.New is its test-mode seed (CFGMS_SEED_TEST_API_KEYS=1 with
// CFGMS_TEST_STEWARD_PUBLISHER_KEY, features/controller/api seedTestStewardPublisher),
// which also records an approval of every binary published. The approve step is therefore
// sent for real but finds the approval the publish recorded (created=false); what it
// proves is that cfg's approve command and the controller's hash check accept the bytes.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/modules/trust"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// resetCobraFlags returns every flag of the commands to its default and clears Changed,
// so one cfg run's flags (and the mutually-exclusive group state) never carry into the
// next. The installer and steward launcher flag variables are bound to these flags.
func resetCobraFlags(cmds ...*cobra.Command) {
	for _, c := range cmds {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
		resetCobraFlags(c.Commands()...)
	}
}

// launcherArtifact is one launcher "binary" and the files cfg publishes it from.
type launcherArtifact struct {
	version string
	binary  string // path of the file
	sha256  string
}

// signedLauncher writes content to a file and returns it with the signature file of the
// message built by messageFn, signed by priv.
func signedLauncher(t *testing.T, priv ed25519.PrivateKey, version, content string,
	messageFn func(contentHash, version, platform, arch string) (string, error)) (launcherArtifact, string) {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, "cfgms-steward-launcher")
	require.NoError(t, os.WriteFile(binary, []byte(content), 0o600))
	sum := sha256.Sum256([]byte(content))
	hash := hex.EncodeToString(sum[:])
	msg, err := messageFn(hash, version, "linux", "amd64")
	require.NoError(t, err)
	sigFile := filepath.Join(dir, "signature")
	require.NoError(t, os.WriteFile(sigFile, ed25519.Sign(priv, []byte(msg)), 0o600))
	return launcherArtifact{version: version, binary: binary, sha256: hash}, sigFile
}

func TestLauncherJourney_PublishApproveRolloutRollbackHalt(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	t.Setenv("CFGMS_SEED_TEST_API_KEYS", "1")
	t.Setenv("CFGMS_TEST_STEWARD_PUBLISHER_KEY", base64.StdEncoding.EncodeToString(pub))

	c := startJourneyController(t)
	c.setupJourney(t)
	resetCobraFlags(installerCmd, stewardLauncherCmd)
	t.Cleanup(func() { resetCobraFlags(installerCmd, stewardLauncherCmd) })

	run := func(args ...string) (string, string, error) {
		resetCobraFlags(installerCmd, stewardLauncherCmd)
		return c.runAdmin(t, args...)
	}
	publish := func(a launcherArtifact, sigFile, kind string) (string, string, error) {
		return run("installer", "publish", "--kind", kind, "--version", a.version, "--platform", "linux",
			"--arch", "amd64", "--binary", a.binary, "--signature", sigFile)
	}

	v11, v11Sig := signedLauncher(t, priv, "v1.1.0", "launcher v1.1.0 bytes", trust.LauncherMessage)
	v10, v10Sig := signedLauncher(t, priv, "v1.0.0", "launcher v1.0.0 bytes", trust.LauncherMessage)

	t.Run("a steward binary signature is not accepted as a launcher", func(t *testing.T) {
		wrong, wrongSig := signedLauncher(t, priv, "v1.1.0", "launcher v1.1.0 bytes", trust.StewardBinaryMessage)
		require.Equal(t, v11.sha256, wrong.sha256, "the same bytes")
		tapsBefore := len(c.tapped())
		_, _, err := publish(wrong, wrongSig, "launcher")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "SIGNATURE_VERIFICATION_FAILED")
		assert.Len(t, c.tapped(), tapsBefore+1, "the publish asked for a tap; the controller refused after it")
		c.adminCall(http.MethodGet, "/api/v1/installer/launchers/v1.1.0/linux/amd64", nil, http.StatusNotFound)
	})

	// 1-2. Publish and approve both launcher versions.
	for _, a := range []struct {
		art  launcherArtifact
		sig  string
		want string
	}{{v11, v11Sig, "v1.1.0"}, {v10, v10Sig, "v1.0.0"}} {
		stdout, stderr, err := publish(a.art, a.sig, "launcher")
		require.NoError(t, err, "publish launcher %s: %s", a.want, stderr)
		assert.Contains(t, stdout, "Published launcher "+a.want+" linux/amd64")
		assert.Contains(t, stdout, "sha256: "+a.art.sha256)

		stdout, stderr, err = run("installer", "approve", "--kind", "launcher", "--version", a.want,
			"--platform", "linux", "--arch", "amd64", "--binary", a.art.binary)
		require.NoError(t, err, "approve launcher %s: %s", a.want, stderr)
		assert.Contains(t, stdout, a.want)
		assert.Contains(t, stdout, a.art.sha256)
	}
	// An approval is bound to the bytes: a hash that is not the stored binary's is refused.
	_, _, err = run("installer", "approve", "--kind", "launcher", "--version", "v1.1.0", "--platform", "linux",
		"--arch", "amd64", "--sha256", v10.sha256)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HASH_MISMATCH")

	// 3. Rollout of v1.1.0 on the tenant takes a presence tap.
	tapsBefore := len(c.tapped())
	stdout, stderr, err := run("steward", "launcher", "rollout", "v1.1.0", "--tenant", journeyTenant)
	require.NoError(t, err, "rollout: %s", stderr)
	assert.Contains(t, stdout, "Launcher rollout declared")
	taps := c.tapped()
	require.Len(t, taps, tapsBefore+1, "the rollout was approved with a tap")
	assert.Equal(t, journeyTap{Permission: "installer:dispatch:steward", Method: http.MethodPost,
		Path: "/api/v1/launcher-rollout"}, taps[len(taps)-1])

	stdout, stderr, err = run("steward", "launcher", "show", "--tenant", journeyTenant)
	require.NoError(t, err, stderr)
	assert.Contains(t, stdout, "Tenant:           "+journeyTenant)
	assert.Contains(t, stdout, "Launcher:         v1.1.0")
	assert.Contains(t, stdout, "Allow downgrade:  false")
	assert.Equal(t, launcherStored{Version: "v1.1.0", AllowDowngrade: false, Declared: true}, c.storedLauncher(t))

	// 4. Rollback to v1.0.0: declared with the downgrade authorized, no new tap.
	tapsBefore = len(c.tapped())
	stdout, stderr, err = run("steward", "launcher", "rollback", "v1.0.0", "--tenant", journeyTenant)
	require.NoError(t, err, "rollback: %s", stderr)
	assert.Contains(t, stdout, "Launcher rollback declared")
	assert.Len(t, c.tapped(), tapsBefore, "rollback is exempt from the presence tap")
	stdout, stderr, err = run("steward", "launcher", "show", "--tenant", journeyTenant)
	require.NoError(t, err, stderr)
	assert.Contains(t, stdout, "Launcher:         v1.0.0")
	assert.Contains(t, stdout, "Allow downgrade:  true")
	assert.Equal(t, launcherStored{Version: "v1.0.0", AllowDowngrade: true, Declared: true}, c.storedLauncher(t))

	// 5. A rollback to a version that is not older than the declared one is refused.
	_, _, err = run("steward", "launcher", "rollback", "v1.1.0", "--tenant", journeyTenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ROLLBACK_NOT_OLDER")
	assert.Contains(t, err.Error(), "older than the declared launcher v1.0.0")
	assert.Equal(t, launcherStored{Version: "v1.0.0", AllowDowngrade: true, Declared: true}, c.storedLauncher(t),
		"the refusal changed nothing")

	// 6. Halt removes the declaration, with no tap.
	tapsBefore = len(c.tapped())
	stdout, stderr, err = run("steward", "launcher", "halt", "--tenant", journeyTenant)
	require.NoError(t, err, "halt: %s", stderr)
	assert.Contains(t, stdout, "Launcher rollout halted")
	assert.Len(t, c.tapped(), tapsBefore, "halt is exempt from the presence tap")
	stdout, stderr, err = run("steward", "launcher", "show", "--tenant", journeyTenant)
	require.NoError(t, err, stderr)
	assert.Contains(t, stdout, "(no declaration at this level)")
	assert.Equal(t, launcherStored{}, c.storedLauncher(t))

	// 7. The audit trail holds one row for each write that changed something.
	for _, want := range []struct {
		action string
		detail string
		value  any
	}{
		{"launcher_rollout_started", "version", "v1.1.0"},
		{"launcher_rolled_back", "version", "v1.0.0"},
		{"launcher_rollout_halted", "removed_version", "v1.0.0"},
	} {
		rows := c.auditEntries(t, want.action, func(en *business.AuditEntry) bool { return true })
		require.Len(t, rows, 1, "one %s row", want.action)
		assert.Equal(t, "tenant/"+journeyTenant, rows[0].ResourceID)
		assert.Equal(t, want.value, rows[0].Details[want.detail])
	}
	rolledBack := c.auditEntries(t, "launcher_rolled_back", func(*business.AuditEntry) bool { return true })
	assert.Equal(t, "v1.1.0", rolledBack[0].Details["previous_version"])
	assert.Equal(t, true, rolledBack[0].Details["allow_launcher_downgrade"])
	assert.NotEmpty(t, rolledBack[0].UserID, "the rollback is attributed to the acting account")
}

// launcherStored is the declaration GET /api/v1/launcher-rollout returns.
type launcherStored struct {
	Version        string `json:"version"`
	AllowDowngrade bool   `json:"allow_downgrade"`
	Declared       bool   `json:"declared"`
}

// storedLauncher reads the declaration stored on the journey tenant straight from the API.
func (c *journeyController) storedLauncher(t *testing.T) launcherStored {
	t.Helper()
	raw := c.adminCall(http.MethodGet, "/api/v1/launcher-rollout?tenant_id="+journeyTenant, nil, http.StatusOK)
	var env struct {
		Data launcherStored `json:"data"`
	}
	require.NoError(t, json.Unmarshal(raw, &env))
	return env.Data
}
