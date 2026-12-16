// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	wfpkg "github.com/cfgis/cfgms/features/workflow"
)

const (
	rwpScript  = "probe"
	rwpVersion = "1.0.0"
)

// rwPublishServer is the publish-ceremony test controller (publishServer: real
// go-webauthn verification over the real publication envelope, a real script library)
// with the presence ceremony (presenceController) and the routes `cfg script
// run-workflow publish` uses: the run-workflow state and save, built with the real
// workflow.BuildScriptRunWorkflow and decided as the controller decides it, and the
// script and workflow version permission lists. The save and the list set are
// presence-gated (workflow:write); every tap is bound to its exact request.
type rwPublishServer struct {
	*publishServer
	pc *presenceController
	tt *testing.T
	// pubFrom is the first publication of the version stored now (guarded by ps.mu).
	pubFrom int

	mu          sync.Mutex
	foreign     bool
	mayPublish  bool
	stateHash   string // when set, the state answers this content hash
	scriptItems []string
	basicSet    []string
	wfState     string
	wfItems     []string
	wfRevision  int64
	saves       int
	listPuts    []map[string]any
	requests    []string
}

func newRWPublishServer(t *testing.T) *rwPublishServer {
	t.Helper()
	ps := newPublishServer(t)
	ps.putLibraryScript(t, rwpScript, "echo probe\n")
	s := &rwPublishServer{publishServer: ps, tt: t, mayPublish: true, wfState: "received", basicSet: []string{}}
	s.pc = newPresenceControllerOn(ps.webLoginFixture)
	inner := ps.srv.Config.Handler
	ps.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.serve(w, r) {
			inner.ServeHTTP(w, r)
		}
	})
	return s
}

func (s *rwPublishServer) wfName() string { return wfpkg.ScriptRunWorkflowName(rwpScript) }

// built is the one-step workflow of the library script version now, and its hash.
func (s *rwPublishServer) built() (*wfpkg.VersionedWorkflow, *script.VersionedScript, string) {
	vs, err := s.library.GetForTenant(publishTestTenant, rwpScript, rwpVersion)
	require.NoError(s.tt, err)
	vw, err := wfpkg.BuildScriptRunWorkflow(vs)
	require.NoError(s.tt, err)
	h, err := wfpkg.CanonicalWorkflowHash(vw)
	require.NoError(s.tt, err)
	return vw, vs, h
}

// state decides the run-workflow state as the controller does (runWorkflowState).
// Caller holds ps.mu.
func (s *rwPublishServer) state() (string, string) {
	_, vs, hash := s.built()
	stored := s.stored(s.wfName(), rwpVersion)
	switch {
	case stored == nil && s.foreign:
		return "foreign", hash
	case stored == nil:
		return "missing", hash
	}
	if h, err := wfpkg.CanonicalWorkflowHash(stored); err != nil || h != hash {
		return "stale", hash
	}
	// A save replaces the stored version, so only publications after it count.
	for i := len(s.published) - 1; i >= s.pubFrom; i-- {
		p := s.published[i]
		if p.ContentHash != hash {
			continue
		}
		b, ok := wfpkg.FindScriptBinding(p.ScriptBindings, rwpScript, rwpVersion)
		if ok && b.ApprovalHash == script.ScriptApprovalHash(publishTestTenant, vs) {
			return "published", hash
		}
		return "stale", hash
	}
	return "saved", hash
}

// sessionOnly authenticates a read as the logged-in web session.
func (s *rwPublishServer) sessionOnly(w http.ResponseWriter, r *http.Request) bool {
	s.webLoginFixture.mu.Lock()
	defer s.webLoginFixture.mu.Unlock()
	if _, ok := s.session(r); !ok {
		s.sessionUnauthorized(w, r)
		return false
	}
	return true
}

// tapped admits an unsafe request only with a presence token bound to its exact
// method, path, body and permission; otherwise it answers the presence challenge.
func (s *rwPublishServer) tapped(w http.ResponseWriter, r *http.Request, permission string) ([]byte, bool) {
	session, ok := s.pc.session(w, r)
	if !ok {
		return nil, false
	}
	body, _ := io.ReadAll(r.Body)
	token := r.Header.Get("X-Presence-Token")
	s.pc.mu.Lock()
	rec, live := s.pc.tokens[token]
	delete(s.pc.tokens, token)
	s.pc.mu.Unlock()
	want := PresenceActionBinding{Method: r.Method, Path: r.URL.EscapedPath(), BodyHash: sha256Hex(body), PermissionID: permission}
	if token == "" || !live || rec.principal != session || rec.action != want {
		w.Header().Set("WWW-Authenticate", `CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="`+permission+`"`)
		s.pc.f.fail(w, http.StatusUnauthorized, "step_up_required")
		return nil, false
	}
	return body, true
}

func (s *rwPublishServer) serve(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.EscapedPath()
	runWorkflowPath := "/api/v1/scripts/" + rwpScript + "/versions/" + rwpVersion + "/run-workflow"
	scriptPermsPath := "/api/v1/scripts/" + rwpScript + "/versions/" + rwpVersion + "/permissions"
	wfPermsPath := "/api/v1/workflows/" + s.wfName() + "/versions/" + rwpVersion + "/permissions"
	switch path {
	case runWorkflowPath, scriptPermsPath, wfPermsPath:
	default:
		return false
	}
	s.mu.Lock()
	s.requests = append(s.requests, r.Method+" "+path)
	s.mu.Unlock()
	switch {
	case path == runWorkflowPath && r.Method == http.MethodGet:
		if s.sessionOnly(w, r) {
			s.replyState(w)
		}
	case path == runWorkflowPath && r.Method == http.MethodPost:
		if _, ok := s.tapped(w, r, "workflow:write"); ok {
			s.save(w)
		}
	case path == scriptPermsPath && r.Method == http.MethodGet:
		if s.sessionOnly(w, r) {
			s.mu.Lock()
			s.reply(w, http.StatusOK, map[string]any{"data": map[string]any{
				"script_id": rwpScript, "version": rwpVersion, "state": "edited", "items": s.scriptItems,
				"basic_set": s.basicSet, "effective": s.scriptItems, "revision": 3, "approval_hash": "script-approval"}})
			s.mu.Unlock()
		}
	case path == wfPermsPath && r.Method == http.MethodGet:
		if s.sessionOnly(w, r) {
			s.replyWFPerms(w)
		}
	case path == wfPermsPath && r.Method == http.MethodPut:
		if body, ok := s.tapped(w, r, "workflow:write"); ok {
			s.putWFPerms(w, body)
		}
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
	return true
}

func (s *rwPublishServer) replyState(w http.ResponseWriter) {
	s.publishServer.mu.Lock()
	state, hash := s.state()
	s.publishServer.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stateHash != "" {
		hash = s.stateHash
	}
	s.reply(w, http.StatusOK, map[string]any{"data": map[string]any{
		"state": state, "workflow_id": s.wfName(), "workflow_version": rwpVersion,
		"content_hash": hash, "may_publish": s.mayPublish}})
}

func (s *rwPublishServer) save(w http.ResponseWriter) {
	s.publishServer.mu.Lock()
	state, _ := s.state()
	switch state {
	case "foreign":
		s.publishServer.mu.Unlock()
		s.apiError(w, http.StatusConflict, "RUN_WORKFLOW_FOREIGN", "an ancestor tenant holds this workflow name")
		return
	case "missing", "stale":
		vw, _, _ := s.built()
		s.versions[s.wfName()+"@"+rwpVersion] = vw
		s.pubFrom = len(s.published)
		s.mu.Lock()
		s.saves++
		s.mu.Unlock()
	}
	s.publishServer.mu.Unlock()
	s.replyState(w)
}

func (s *rwPublishServer) storedWFHash() string {
	s.publishServer.mu.Lock()
	defer s.publishServer.mu.Unlock()
	stored := s.stored(s.wfName(), rwpVersion)
	if stored == nil {
		return ""
	}
	h, _ := wfpkg.CanonicalWorkflowHash(stored)
	return h
}

func (s *rwPublishServer) replyWFPerms(w http.ResponseWriter) {
	hash := s.storedWFHash()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reply(w, http.StatusOK, map[string]any{"data": map[string]any{
		"workflow_id": s.wfName(), "version": rwpVersion, "state": s.wfState, "items": s.wfItems,
		"basic_set": []string{}, "effective": s.wfItems, "revision": s.wfRevision,
		"approval_hash": "wf-approval", "content_hash": hash}})
}

func (s *rwPublishServer) putWFPerms(w http.ResponseWriter, body []byte) {
	var in struct {
		Items        []string `json:"items"`
		ApprovalHash string   `json:"approval_hash"`
		Revision     int64    `json:"revision"`
	}
	_ = json.Unmarshal(body, &in)
	s.mu.Lock()
	var got map[string]any
	_ = json.Unmarshal(body, &got)
	s.listPuts = append(s.listPuts, got)
	if in.ApprovalHash != "wf-approval" || in.Revision != s.wfRevision {
		s.mu.Unlock()
		s.apiError(w, http.StatusConflict, "PERMISSIONS_CHANGED", "the list changed")
		return
	}
	s.wfState, s.wfItems = "edited", in.Items
	s.wfRevision++
	s.mu.Unlock()
	s.replyWFPerms(w)
}

func (s *rwPublishServer) snapshot() (saves int, puts []map[string]any, requests []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saves, append([]map[string]any(nil), s.listPuts...), append([]string(nil), s.requests...)
}

// runRWPublish runs `cfg script run-workflow publish ...` through the root command.
func runRWPublish(t *testing.T, args ...string) (string, error) {
	t.Helper()
	reset := func() {
		scriptLibURL, scriptLibServerName, scriptRunWorkflowVersion = "", "", ""
		scriptRunWorkflowPublishCmd.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
		for _, c := range []*cobra.Command{scriptRunWorkflowPublishCmd, scriptRunWorkflowCmd, scriptCmd, rootCmd} {
			if f := c.Flags().Lookup("help"); f != nil {
				_ = f.Value.Set("false")
				f.Changed = false
			}
		}
	}
	reset()
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(append([]string{"script", "run-workflow", "publish"}, args...))
	t.Cleanup(func() {
		reset()
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	err := rootCmd.Execute()
	return out.String(), err
}

func TestScriptRunWorkflowPublishCmd_Registered(t *testing.T) {
	ciReportOnFailure(t)
	sub, _, err := scriptCmd.Find([]string{"run-workflow", "publish"})
	require.NoError(t, err)
	assert.Same(t, scriptRunWorkflowPublishCmd, sub)
	for _, flag := range []string{"version", "url", "server-name"} {
		assert.NotNil(t, sub.Flags().Lookup(flag), "--%s", flag)
	}
}

// Required: a missing run workflow is saved (one tap), published through the real
// ceremony with the script version bound (one passkey assertion), and its list set
// to the script version's items (one tap); each tap is bound to its own request.
func TestScriptRunWorkflowPublish_SavesPublishesAndSetsTheList(t *testing.T) {
	ciReportOnFailure(t)
	s := newRWPublishServer(t)
	s.scriptItems = []string{"steward:read-dna"}

	out, err := runRWPublish(t, rwpScript, "--version", rwpVersion, "--authenticator", s.name)
	require.NoError(t, err, out)

	assert.Contains(t, out, "Saved script-run."+rwpScript+" "+rwpVersion)
	assert.Contains(t, out, "Workflow published")
	assert.Contains(t, out, "Permission list set: steward:read-dna")

	saves, puts, _ := s.snapshot()
	assert.Equal(t, 1, saves)
	require.Len(t, puts, 1)
	assert.Equal(t, []any{"steward:read-dna"}, puts[0]["items"])

	begins, finishes, published := s.counts()
	assert.Equal(t, 1, begins)
	assert.Equal(t, 1, finishes)
	require.Len(t, published, 1)
	_, _, hash := s.built()
	assert.Equal(t, hash, published[0].ContentHash, "the published content is the one-step workflow the script version builds")
	b, ok := wfpkg.FindScriptBinding(published[0].ScriptBindings, rwpScript, rwpVersion)
	require.True(t, ok, "the publication binds the script version")
	assert.NotEmpty(t, b.ApprovalHash)

	presence, presenceFinishes, _, _, _ := s.pc.snapshot()
	require.Len(t, presence, 2, "the save and the list set each take their own tap")
	assert.Equal(t, 2, presenceFinishes)
	assert.Equal(t, "/api/v1/scripts/"+rwpScript+"/versions/"+rwpVersion+"/run-workflow", presence[0].action.Path)
	assert.Equal(t, "workflow:write", presence[0].action.PermissionID)
	assert.Equal(t, "/api/v1/workflows/script-run."+rwpScript+"/versions/"+rwpVersion+"/permissions", presence[1].action.Path)
	assert.Equal(t, http.MethodPut, presence[1].action.Method)
}

func TestScriptRunWorkflowPublish_AlreadyPublishedDoesNothingAgain(t *testing.T) {
	ciReportOnFailure(t)
	s := newRWPublishServer(t)
	s.scriptItems = []string{"steward:read-dna"}
	out, err := runRWPublish(t, rwpScript, "--version", rwpVersion, "--authenticator", s.name)
	require.NoError(t, err, out)

	out, err = runRWPublish(t, rwpScript, "--version", rwpVersion, "--authenticator", s.name)
	require.NoError(t, err, out)
	assert.Contains(t, out, "is already published")
	assert.Contains(t, out, "Permission list: already steward:read-dna")

	saves, puts, _ := s.snapshot()
	assert.Equal(t, 1, saves)
	assert.Len(t, puts, 1)
	begins, _, published := s.counts()
	assert.Equal(t, 1, begins)
	assert.Len(t, published, 1)
}

func TestScriptRunWorkflowPublish_BasicSetOnlySetsNoList(t *testing.T) {
	ciReportOnFailure(t)
	s := newRWPublishServer(t)
	s.scriptItems = []string{"steward:report"}
	s.basicSet = []string{"steward:report"}

	out, err := runRWPublish(t, rwpScript, "--version", rwpVersion, "--authenticator", s.name)
	require.NoError(t, err, out)
	assert.Contains(t, out, "needs nothing beyond the script basic set")

	_, puts, reqs := s.snapshot()
	assert.Empty(t, puts)
	assert.NotContains(t, strings.Join(reqs, "\n"), "/workflows/", "the workflow list is not read or set")
	presence, _, _, _, _ := s.pc.snapshot()
	assert.Len(t, presence, 1, "only the save takes a tap")
}

// After the script version changes, its workflow is stale: it is saved and published again.
func TestScriptRunWorkflowPublish_StaleIsSavedAndPublishedAgain(t *testing.T) {
	ciReportOnFailure(t)
	s := newRWPublishServer(t)
	out, err := runRWPublish(t, rwpScript, "--version", rwpVersion, "--authenticator", s.name)
	require.NoError(t, err, out)

	require.NoError(t, s.replaceLibraryScript(rwpScript, "echo changed\n"))
	s.publishServer.mu.Lock()
	state, _ := s.state()
	s.publishServer.mu.Unlock()
	require.Equal(t, "stale", state)

	out, err = runRWPublish(t, rwpScript, "--version", rwpVersion, "--authenticator", s.name)
	require.NoError(t, err, out)
	assert.Contains(t, out, "Workflow published")
	_, _, published := s.counts()
	assert.Len(t, published, 2)
	s.publishServer.mu.Lock()
	state, _ = s.state()
	s.publishServer.mu.Unlock()
	assert.Equal(t, "published", state)
}

func TestScriptRunWorkflowPublish_Refusals(t *testing.T) {
	ciReportOnFailure(t)
	t.Run("foreign", func(t *testing.T) {
		ciReportOnFailure(t)
		s := newRWPublishServer(t)
		s.foreign = true
		out, err := runRWPublish(t, rwpScript, "--version", rwpVersion, "--authenticator", s.name)
		require.Error(t, err, out)
		assert.Contains(t, err.Error(), "an ancestor tenant holds the workflow name")
		saves, _, _ := s.snapshot()
		assert.Zero(t, saves)
	})
	t.Run("may not publish", func(t *testing.T) {
		ciReportOnFailure(t)
		s := newRWPublishServer(t)
		s.mayPublish = false
		out, err := runRWPublish(t, rwpScript, "--version", rwpVersion, "--authenticator", s.name)
		require.Error(t, err, out)
		assert.Contains(t, err.Error(), "may not publish")
		begins, _, _ := s.counts()
		assert.Zero(t, begins, "no ceremony is begun")
	})
	t.Run("begin names other content", func(t *testing.T) {
		ciReportOnFailure(t)
		s := newRWPublishServer(t)
		s.stateHash = "not-the-built-hash"
		out, err := runRWPublish(t, rwpScript, "--version", rwpVersion, "--authenticator", s.name)
		require.Error(t, err, out)
		assert.Contains(t, err.Error(), "nothing was signed")
		_, finishes, published := s.counts()
		assert.Zero(t, finishes)
		assert.Empty(t, published)
	})
}

// Required: without --authenticator the command fails before any network call.
func TestScriptRunWorkflowPublish_RequiresAuthenticatorBeforeAnyNetworkCall(t *testing.T) {
	ciReportOnFailure(t)
	s := newRWPublishServer(t)
	authenticatorSelection = ""
	t.Setenv(authenticatorEnvVar, "")
	before, _, _ := s.stats()

	out, err := runRWPublish(t, rwpScript, "--version", rwpVersion, "--url", s.url)
	require.Error(t, err, out)
	assert.ErrorIs(t, err, errRunWorkflowPublishNeedsAuthenticator)
	after, _, _ := s.stats()
	assert.Equal(t, before, after, "no request reached the controller")
}
