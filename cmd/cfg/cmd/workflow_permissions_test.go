// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wfPermsTestPath = "/api/v1/workflows/promote-hv-role/versions/1.0.0/permissions"

// wfPermsServer answers the workflow permission list routes: GET with current, PUT
// with the list it was sent (or with putStatus and putBody when set).
type wfPermsServer struct {
	mu        sync.Mutex
	current   workflowVersionPermissions
	putStatus int
	putBody   string
	requests  []string
	sent      map[string]any
}

func (p *wfPermsServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.requests = append(p.requests, r.Method+" "+r.URL.EscapedPath())
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": p.current})
			return
		}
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

func useWFPermsServer(t *testing.T, p *wfPermsServer) {
	t.Helper()
	server := httptest.NewServer(p.handler(t))
	t.Cleanup(server.Close)
	origURL, origInsecure := workflowURL, workflowTLSInsecure
	origVersion, origItems, origHash := workflowPermsVersion, workflowPermsItems, workflowPermsContentHash
	t.Cleanup(func() {
		workflowURL, workflowTLSInsecure = origURL, origInsecure
		workflowPermsVersion, workflowPermsItems, workflowPermsContentHash = origVersion, origItems, origHash
	})
	workflowURL, workflowTLSInsecure = server.URL, true
	workflowPermsVersion, workflowPermsItems, workflowPermsContentHash = "1.0.0", nil, ""
}

func receivedWFPerms() workflowVersionPermissions {
	return workflowVersionPermissions{WorkflowID: "promote-hv-role", ContentHash: "content-1",
		versionPermissions: versionPermissions{Version: "1.0.0", State: "received",
			Items: []string{}, BasicSet: []string{}, Effective: []string{}, Revision: 2, ApprovalHash: "hash-1"}}
}

func TestWorkflowPermissionsShow_PrintsTheList(t *testing.T) {
	cur := receivedWFPerms()
	cur.State, cur.Items, cur.SetBy, cur.SetAt = "edited", []string{"steward:write-config"}, "admin-1", "2026-12-14T10:00:00Z"
	p := &wfPermsServer{current: cur}
	useWFPermsServer(t, p)

	out, err := runPermsCmd(t, workflowPermissionsShowCmd, func() error {
		return runWorkflowPermissionsShow(workflowPermissionsShowCmd, []string{"promote-hv-role"})
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"GET " + wfPermsTestPath}, p.requests)
	for _, want := range []string{"Workflow:      promote-hv-role", "State:         edited", "Items:         steward:write-config",
		"Set by:        admin-1 at 2026-12-14T10:00:00Z", "Revision:      2", "Approval hash: hash-1", "Content hash:  content-1"} {
		assert.Contains(t, out, want)
	}
}

// set reads the version first and sends its approval hash and revision with the items.
func TestWorkflowPermissionsSet_SendsHashAndRevisionFromTheRead(t *testing.T) {
	p := &wfPermsServer{current: receivedWFPerms()}
	useWFPermsServer(t, p)
	workflowPermsItems = []string{"steward:write-config", "workflow:execute"}

	out, err := runPermsCmd(t, workflowPermissionsSetCmd, func() error {
		return runWorkflowPermissionsSet(workflowPermissionsSetCmd, []string{"promote-hv-role"})
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"GET " + wfPermsTestPath, "PUT " + wfPermsTestPath}, p.requests)
	assert.Equal(t, map[string]any{"items": []any{"steward:write-config", "workflow:execute"},
		"approval_hash": "hash-1", "revision": float64(2)}, p.sent)
	assert.Contains(t, out, "State:         edited")
	assert.Contains(t, out, "Revision:      3")
}

// Without --permission the list is set empty: the version is then edited.
func TestWorkflowPermissionsSet_NoPermissionSetsAnEmptyList(t *testing.T) {
	p := &wfPermsServer{current: receivedWFPerms()}
	useWFPermsServer(t, p)
	_, err := runPermsCmd(t, workflowPermissionsSetCmd, func() error {
		return runWorkflowPermissionsSet(workflowPermissionsSetCmd, []string{"promote-hv-role"})
	})
	require.NoError(t, err)
	assert.Equal(t, []any{}, p.sent["items"])
}

// --content-hash binds the edit to the content the person reviewed: another content
// sends nothing.
func TestWorkflowPermissionsSet_ContentHashMustMatch(t *testing.T) {
	p := &wfPermsServer{current: receivedWFPerms()}
	useWFPermsServer(t, p)
	workflowPermsItems, workflowPermsContentHash = []string{"steward:write-config"}, "content-reviewed"

	err := runWorkflowPermissionsSet(workflowPermissionsSetCmd, []string{"promote-hv-role"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "content-1")
	assert.Equal(t, []string{"GET " + wfPermsTestPath}, p.requests, "nothing is sent")

	workflowPermsContentHash = "content-1"
	require.NoError(t, runWorkflowPermissionsSet(workflowPermissionsSetCmd, []string{"promote-hv-role"}))
	assert.Equal(t, "PUT "+wfPermsTestPath, p.requests[len(p.requests)-1])
}

func TestWorkflowPermissions_VersionRequired(t *testing.T) {
	p := &wfPermsServer{current: receivedWFPerms()}
	useWFPermsServer(t, p)
	workflowPermsVersion = ""
	for _, run := range []func() error{
		func() error {
			return runWorkflowPermissionsShow(workflowPermissionsShowCmd, []string{"promote-hv-role"})
		},
		func() error { return runWorkflowPermissionsSet(workflowPermissionsSetCmd, []string{"promote-hv-role"}) },
	} {
		err := run()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--version")
	}
	assert.Empty(t, p.requests)
	for _, name := range []string{"show", "set"} {
		cmd, _, err := workflowPermissionsCmd.Find([]string{name})
		require.NoError(t, err)
		assert.NotNil(t, cmd.Flags().Lookup("version"))
		assert.NotNil(t, cmd.Flags().Lookup("url"))
	}
	set, _, err := workflowPermissionsCmd.Find([]string{"set"})
	require.NoError(t, err)
	assert.NotNil(t, set.Flags().Lookup("permission"))
	assert.NotNil(t, set.Flags().Lookup("content-hash"))
}

// A refusal from the controller (a permission the caller does not hold) is the error.
func TestWorkflowPermissionsSet_RefusalIsReturned(t *testing.T) {
	p := &wfPermsServer{current: receivedWFPerms(), putStatus: http.StatusForbidden,
		putBody: `{"success":false,"error":{"code":"INSUFFICIENT_PERMISSIONS","message":"cannot add permission \"steward:write-config\": caller does not hold it"}}`}
	useWFPermsServer(t, p)
	workflowPermsItems = []string{"steward:write-config"}

	err := runWorkflowPermissionsSet(workflowPermissionsSetCmd, []string{"promote-hv-role"})
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "INSUFFICIENT_PERMISSIONS") && strings.Contains(err.Error(), "steward:write-config"), err.Error())
}
