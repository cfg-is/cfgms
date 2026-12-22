// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const launcherTestToken = "launcher-presence-token"

// saveStewardLauncherGlobals restores the launcher command globals after the test and
// wires the admin bundle the steward commands authenticate with.
func saveStewardLauncherGlobals(t *testing.T) {
	t.Helper()
	saveStewardUpgradeGlobals(t)
	origSteward, origTenant, origJSON, origOutput := stewardLauncherSteward, stewardLauncherTenant, stewardLauncherJSONOutput, output
	t.Cleanup(func() {
		stewardLauncherSteward, stewardLauncherTenant, stewardLauncherJSONOutput, output = origSteward, origTenant, origJSON, origOutput
	})
	stewardLauncherSteward, stewardLauncherTenant, stewardLauncherJSONOutput = "", "", false
}

// launcherController is a controller stand-in for the launcher rollout routes. Like
// the real controller it challenges the start for a passkey tap unless the request
// carries a presence token, and accepts halt and rollback without one. It records the
// last body and the number of POSTs.
type launcherController struct {
	srv      *httptest.Server
	lastPath string
	lastBody map[string]any
	posts    int32
}

func newLauncherController(t *testing.T) *launcherController {
	t.Helper()
	lc := &launcherController{}
	lc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lc.lastPath = r.URL.Path
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/launcher-rollout":
			lc.lastBody = map[string]any{"steward_id": r.URL.Query().Get("steward_id"), "tenant_id": r.URL.Query().Get("tenant_id")}
			writeEnvelopedResponse(w, http.StatusOK, APILauncherRollout{StewardID: r.URL.Query().Get("steward_id"),
				TenantID: r.URL.Query().Get("tenant_id")})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/launcher-rollout":
			atomic.AddInt32(&lc.posts, 1)
			if r.Header.Get("X-Presence-Token") != launcherTestToken {
				challengePresence(w, "installer:dispatch:steward")
				return
			}
			lc.lastBody = readJSONBody(t, r)
			writeEnvelopedResponse(w, http.StatusOK, launcherDeclaration(lc.lastBody, false))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/launcher-rollout/rollback":
			atomic.AddInt32(&lc.posts, 1)
			lc.lastBody = readJSONBody(t, r)
			writeEnvelopedResponse(w, http.StatusOK, launcherDeclaration(lc.lastBody, true))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/launcher-rollout/halt":
			atomic.AddInt32(&lc.posts, 1)
			lc.lastBody = readJSONBody(t, r)
			writeEnvelopedResponse(w, http.StatusOK, launcherDeclaration(lc.lastBody, false))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(lc.srv.Close)
	stewardURL = lc.srv.URL
	stewardTLSInsecure = true
	return lc
}

// launcherDeclaration answers a write with the declaration the controller would store.
func launcherDeclaration(body map[string]any, downgrade bool) APILauncherRollout {
	d := APILauncherRollout{}
	d.StewardID, _ = body["steward_id"].(string)
	d.TenantID, _ = body["tenant_id"].(string)
	d.Version, _ = body["version"].(string)
	d.Declared = d.Version != ""
	d.AllowDowngrade = downgrade && d.Declared
	return d
}

func TestStewardLauncherRollout_GoesThroughStepUp(t *testing.T) {
	saveStewardLauncherGlobals(t)
	lc := newLauncherController(t)
	permission := answerPresenceWith(t, launcherTestToken)
	stewardLauncherSteward = "steward-abc"

	out := captureStdout(t, func() {
		require.NoError(t, runStewardLauncherRollout(stewardLauncherRolloutCmd, []string{"v1.5.0"}))
	})

	assert.Equal(t, "installer:dispatch:steward", *permission, "the tap is asked for the dispatch permission")
	assert.Equal(t, int32(2), atomic.LoadInt32(&lc.posts), "challenged once, then retried with the presence token")
	assert.Equal(t, map[string]any{"steward_id": "steward-abc", "version": "v1.5.0"}, lc.lastBody)
	assert.Contains(t, out, "Launcher rollout declared")
	assert.Contains(t, out, "Steward:          steward-abc")
	assert.Contains(t, out, "Launcher:         v1.5.0")
	assert.Contains(t, out, "Allow downgrade:  false")
}

func TestStewardLauncherHaltAndRollback_NeedNoTap(t *testing.T) {
	saveStewardLauncherGlobals(t)
	lc := newLauncherController(t)
	permission := answerPresenceWith(t, launcherTestToken)
	stewardLauncherTenant = "acme-corp"

	out := captureStdout(t, func() {
		require.NoError(t, runStewardLauncherRollback(stewardLauncherRollbackCmd, []string{"v1.4.0"}))
	})
	assert.Equal(t, "/api/v1/launcher-rollout/rollback", lc.lastPath)
	assert.Equal(t, map[string]any{"tenant_id": "acme-corp", "version": "v1.4.0"}, lc.lastBody)
	assert.Contains(t, out, "launcher downgrade authorized")
	assert.Contains(t, out, "Allow downgrade:  true")

	out = captureStdout(t, func() {
		require.NoError(t, runStewardLauncherHalt(stewardLauncherHaltCmd, nil))
	})
	assert.Equal(t, "/api/v1/launcher-rollout/halt", lc.lastPath)
	assert.Equal(t, map[string]any{"tenant_id": "acme-corp"}, lc.lastBody)
	assert.Contains(t, out, "Stewards under this level no longer place the removed version, now or when they reconnect.")
	assert.Contains(t, out, "A change a steward already placed finishes or rolls back as usual, and stewards keep the launcher they run")
	assert.Contains(t, out, "a declaration at another level (a parent tenant or the steward's own) still applies.")
	assert.Contains(t, out, "(no declaration at this level)")

	assert.Empty(t, *permission, "neither halt nor rollback ran the presence relay")
	assert.Equal(t, int32(2), atomic.LoadInt32(&lc.posts), "one request each, no retry")
}

func TestStewardLauncherShow_ReadsOneLevel(t *testing.T) {
	saveStewardLauncherGlobals(t)
	lc := newLauncherController(t)
	stewardLauncherTenant = "acme-corp/site-1"

	out := captureStdout(t, func() {
		require.NoError(t, runStewardLauncherShow(stewardLauncherShowCmd, nil))
	})
	assert.Equal(t, map[string]any{"steward_id": "", "tenant_id": "acme-corp/site-1"}, lc.lastBody)
	assert.Contains(t, out, "Tenant:           acme-corp/site-1")
	assert.Contains(t, out, "(no declaration at this level)")

	stewardLauncherJSONOutput = true
	out = captureStdout(t, func() {
		require.NoError(t, runStewardLauncherShow(stewardLauncherShowCmd, nil))
	})
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)
	assert.Equal(t, map[string]any{"tenant_id": "acme-corp/site-1", "version": "", "allow_downgrade": false, "declared": false}, got)
}

func TestStewardLauncher_RequiresExactlyOneTarget(t *testing.T) {
	saveStewardLauncherGlobals(t)
	lc := newLauncherController(t)

	for _, set := range []func(){
		func() { stewardLauncherSteward, stewardLauncherTenant = "", "" },
		func() { stewardLauncherSteward, stewardLauncherTenant = "s1", "t1" },
	} {
		set()
		require.Error(t, runStewardLauncherRollout(stewardLauncherRolloutCmd, []string{"v1.5.0"}))
		require.Error(t, runStewardLauncherRollback(stewardLauncherRollbackCmd, []string{"v1.4.0"}))
		require.Error(t, runStewardLauncherHalt(stewardLauncherHaltCmd, nil))
		err := runStewardLauncherShow(stewardLauncherShowCmd, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exactly one of --steward or --tenant")
	}
	assert.Empty(t, lc.lastPath, "no request is sent without exactly one target")
}

func TestStewardLauncher_ServerRefusalIsReturned(t *testing.T) {
	saveStewardLauncherGlobals(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"NOT_APPROVED","message":"No approved launcher for v9.9.9"}}`))
	}))
	t.Cleanup(srv.Close)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	stewardLauncherSteward = "steward-abc"

	err := runStewardLauncherRollback(stewardLauncherRollbackCmd, []string{"v9.9.9"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "No approved launcher")
}

func TestStewardLauncherCommandsRegistered(t *testing.T) {
	launcher, _, err := stewardCmd.Find([]string{"launcher"})
	require.NoError(t, err)
	require.Equal(t, "launcher", launcher.Name())
	for _, name := range []string{"show", "rollout", "halt", "rollback"} {
		sub, _, err := launcher.Find([]string{name})
		require.NoError(t, err, name)
		require.Equal(t, name, sub.Name())
		for _, flag := range []string{"steward", "tenant", "json", "url", "tls-insecure", "server-name"} {
			assert.NotNil(t, sub.Flags().Lookup(flag), "%s --%s", name, flag)
		}
	}
}
