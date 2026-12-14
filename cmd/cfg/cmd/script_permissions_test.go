// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const permsTestPath = "/api/v1/scripts/backup-all/versions/1.2.0/permissions"

// permsServer answers the permission list routes: GET with current, PUT with the
// list it was sent (or with putStatus and putBody when set). It records each request.
type permsServer struct {
	mu        sync.Mutex
	current   scriptVersionPermissions
	putStatus int
	putBody   string
	requests  []string
	sent      map[string]any
}

func (p *permsServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.requests = append(p.requests, r.Method+" "+r.URL.EscapedPath())
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": p.current})
		case http.MethodPut:
			raw, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &p.sent))
			if p.putStatus != 0 {
				w.WriteHeader(p.putStatus)
				_, _ = w.Write([]byte(p.putBody))
				return
			}
			out := p.current
			out.State, out.Revision, out.SetBy, out.SetAt = "edited", p.current.Revision+1, "admin-1", "2026-12-14T10:00:00Z"
			out.Items = []string{}
			for _, it := range p.sent["items"].([]any) {
				out.Items = append(out.Items, it.(string))
			}
			out.Effective = out.Items
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": out})
		}
	}
}

func usePermsServer(t *testing.T, p *permsServer) {
	t.Helper()
	server := httptest.NewServer(p.handler(t))
	t.Cleanup(server.Close)
	origURL, origInsecure := scriptLibURL, scriptLibTLSInsecure
	origVersion, origItems, origNone := scriptPermsVersion, scriptPermsItems, scriptPermsNone
	t.Cleanup(func() {
		scriptLibURL, scriptLibTLSInsecure = origURL, origInsecure
		scriptPermsVersion, scriptPermsItems, scriptPermsNone = origVersion, origItems, origNone
	})
	scriptLibURL, scriptLibTLSInsecure = server.URL, true
	scriptPermsVersion, scriptPermsItems, scriptPermsNone = "1.2.0", nil, false
}

func receivedPerms() scriptVersionPermissions {
	return scriptVersionPermissions{ScriptID: "backup-all", versionPermissions: versionPermissions{Version: "1.2.0", State: "received",
		Items: []string{}, BasicSet: []string{}, Effective: []string{}, Revision: 4, ApprovalHash: "hash-1"}}
}

func runPermsCmd(t *testing.T, cmd *cobra.Command, run func() error) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	t.Cleanup(func() { cmd.SetOut(nil) })
	err := run()
	return out.String(), err
}

func TestScriptPermissionsShow_PrintsTheList(t *testing.T) {
	p := &permsServer{current: scriptVersionPermissions{ScriptID: "backup-all", versionPermissions: versionPermissions{Version: "1.2.0", State: "edited",
		Items: []string{"steward:read-scripts"}, BasicSet: []string{}, Effective: []string{"steward:read-scripts"},
		SetBy: "admin-1", SetAt: "2026-12-14T10:00:00Z", Revision: 2, ApprovalHash: "hash-1"}}}
	usePermsServer(t, p)

	out, err := runPermsCmd(t, scriptPermissionsShowCmd, func() error {
		return runScriptPermissionsShow(scriptPermissionsShowCmd, []string{"backup-all"})
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"GET " + permsTestPath}, p.requests)
	for _, want := range []string{"State:         edited", "Items:         steward:read-scripts",
		"Basic set:     (none)", "Set by:        admin-1 at 2026-12-14T10:00:00Z", "Revision:      2", "Approval hash: hash-1"} {
		assert.Contains(t, out, want)
	}
}

func TestScriptPermissionsShow_ReceivedHasNoSetBy(t *testing.T) {
	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	out, err := runPermsCmd(t, scriptPermissionsShowCmd, func() error {
		return runScriptPermissionsShow(scriptPermissionsShowCmd, []string{"backup-all"})
	})
	require.NoError(t, err)
	assert.Contains(t, out, "State:         received")
	assert.Contains(t, out, "Items:         (none)")
	assert.NotContains(t, out, "Set by")
}

// set reads the version first and sends its approval hash and revision with the items.
func TestScriptPermissionsSet_SendsHashAndRevisionFromTheRead(t *testing.T) {
	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	scriptPermsItems = []string{"steward:read-scripts", "steward:read-dna"}

	out, err := runPermsCmd(t, scriptPermissionsSetCmd, func() error {
		return runScriptPermissionsSet(scriptPermissionsSetCmd, []string{"backup-all"})
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"GET " + permsTestPath, "PUT " + permsTestPath}, p.requests)
	assert.Equal(t, map[string]any{"items": []any{"steward:read-scripts", "steward:read-dna"},
		"approval_hash": "hash-1", "revision": float64(4)}, p.sent)
	assert.Contains(t, out, "State:         edited")
	assert.Contains(t, out, "Revision:      5")
}

func TestScriptPermissionsSet_NoneSendsAnEmptyList(t *testing.T) {
	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	scriptPermsNone = true

	_, err := runPermsCmd(t, scriptPermissionsSetCmd, func() error {
		return runScriptPermissionsSet(scriptPermissionsSetCmd, []string{"backup-all"})
	})
	require.NoError(t, err)
	assert.Equal(t, []any{}, p.sent["items"])
}

func TestScriptPermissionsSet_ItemsXorNone(t *testing.T) {
	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	for name, set := range map[string]func(){
		"neither": func() {},
		"both":    func() { scriptPermsItems, scriptPermsNone = []string{"steward:read-scripts"}, true },
	} {
		scriptPermsItems, scriptPermsNone = nil, false
		set()
		err := runScriptPermissionsSet(scriptPermissionsSetCmd, []string{"backup-all"})
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "--item")
	}
	assert.Empty(t, p.requests, "nothing is sent")
}

func TestScriptPermissions_VersionRequired(t *testing.T) {
	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	scriptPermsVersion = ""
	scriptPermsNone = true
	for _, run := range []func() error{
		func() error { return runScriptPermissionsShow(scriptPermissionsShowCmd, []string{"backup-all"}) },
		func() error { return runScriptPermissionsSet(scriptPermissionsSetCmd, []string{"backup-all"}) },
	} {
		err := run()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--version")
	}
	assert.Empty(t, p.requests)
	for _, c := range []*struct{ name string }{{"show"}, {"set"}} {
		cmd, _, err := scriptPermissionsCmd.Find([]string{c.name})
		require.NoError(t, err)
		assert.NotNil(t, cmd.Flags().Lookup("version"))
		assert.NotNil(t, cmd.Flags().Lookup("server-name"))
	}
}

// A refusal from the controller (an item the caller does not hold) is the error.
func TestScriptPermissionsSet_RefusalIsReturned(t *testing.T) {
	p := &permsServer{current: receivedPerms(), putStatus: http.StatusForbidden,
		putBody: `{"success":false,"error":{"code":"INSUFFICIENT_PERMISSIONS","message":"cannot add permission \"steward:read-dna\": caller does not hold it"}}`}
	usePermsServer(t, p)
	scriptPermsItems = []string{"steward:read-dna"}

	err := runScriptPermissionsSet(scriptPermissionsSetCmd, []string{"backup-all"})
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "INSUFFICIENT_PERMISSIONS") && strings.Contains(err.Error(), "steward:read-dna"), err.Error())
}
