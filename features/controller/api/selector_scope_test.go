// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The fixture's stewards. Its tenants are root > {msp-a > {client-1 > site-1,
// client-2}, msp-b}. web-01 exists in client-1, site-1 and client-2.
const (
	selRoot  = "root core-01"
	selMSP   = "msp-a gw-01"
	selC1Web = "client-1 web-01"
	selC1DB  = "client-1 db-01"
	selS1Web = "site-1 web-01"
	selS1App = "site-1 app-01"
	selC2Web = "client-2 web-01"
	selC2Lab = "client-2 lab-01"
	selMSPB  = "msp-b edge-01"
)

var (
	selClient1Subtree = []string{selC1Web, selC1DB, selS1Web, selS1App}
	selMSPSubtree     = []string{selMSP, selC1Web, selC1DB, selS1Web, selS1App, selC2Web, selC2Lab}
	selAllRoutes      = []string{"list", "resolve", "sign", "jobs", "osquery", "push", "upgrade", "run"}
	selActionRoutes   = []string{"sign", "jobs", "osquery", "push", "upgrade", "run"}
)

// selFixture is one server over a real tenant hierarchy, with registered stewards and
// everything the eight selector routes need to act.
type selFixture struct {
	server    *Server
	ids       map[string]string // fixture steward name -> registered ID
	accountID string
}

func newSelFixture(t *testing.T) *selFixture {
	t.Helper()
	server, username := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	wireCrossingStore(t, server)
	ctx := context.Background()
	require.NoError(t, ensureTestRootTenant(ctx, server.tenantManager))
	for _, req := range []*tenant.TenantRequest{
		{ID: "msp-a", ParentID: testRootTenantID},
		{ID: "client-1", ParentID: "msp-a"},
		{ID: "site-1", ParentID: "client-1"},
		{ID: "client-2", ParentID: "msp-a"},
		{ID: "msp-b", ParentID: testRootTenantID},
	} {
		_, err := server.tenantManager.CreateTenant(ctx, req)
		require.NoError(t, err)
	}

	f := &selFixture{server: server, ids: map[string]string{}}
	windows := []string{selC1DB, selS1App, selC2Lab}
	var data []fleet.StewardData
	for _, name := range append([]string{selRoot, selMSPB}, selMSPSubtree...) {
		tenantID, hostname, _ := strings.Cut(name, " ")
		f.ids[name] = registerActiveSteward(t, server.controllerService, "dna-"+tenantID+"-"+hostname, tenantID)
		osName := "linux"
		if slices.Contains(windows, name) {
			osName = "windows"
		}
		data = append(data, fleet.StewardData{
			ID: f.ids[name], TenantID: tenantID, Status: "online",
			DNAAttributes: map[string]string{"hostname": hostname, "os": osName, "arch": "amd64"},
		})
	}
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: data})

	_, pubKey := generateSyntheticCredential(t)
	injectSignCredential(t, server, username, []byte("selector-credential"), pubKey, 0)
	acct, err := server.getAccount(ctx, username)
	require.NoError(t, err)
	acct.Permissions = append(acct.Permissions, OperatorPayloadSignGrant)
	require.NoError(t, server.persistAccount(ctx, acct, "test"))
	server.cacheAccount(acct)
	f.accountID = acct.ID
	// The account may ask a live fact kind, more often than any test here asks.
	askingKinds(t, server, acct.TenantID, "sel-ask", 6000, "uptime")
	rec := assignVia(t, server, asRootCaller(), acct.ID, "sel-ask")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	server.certManager = newTLSTestCertManager(t)
	server.blobStore = newFSBlobStore(t)
	server.stewardBinaryTrustStore = installerTestTrustStore(t)
	wireTestStewardBinaryApprovalStore(t, server)
	for _, blobTenant := range []string{"msp-a", "client-1", installerBlobTenant("")} {
		publishApprovedBinary(t, server, blobTenant, "v0.5.12", "linux", "amd64")
	}
	return f
}

// idsOf maps fixture names to the registered steward IDs.
func (f *selFixture) idsOf(names ...string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, f.ids[n])
	}
	return out
}

// selCall is one request: the caller's tenant ("" is a root caller subject to the
// ADR-025 boundary), the selector, the pushed config's tenant and a context change.
type selCall struct {
	tenant    string
	selector  string
	cfgTenant string
	ctx       func(context.Context) context.Context
}

// selOutcome is the response of a route and the stewards it really acted on.
type selOutcome struct {
	status  int
	body    map[string]any
	targets []string
	run     *controllerrun.RunRecord // the stored record of an accepted run command
}

// code is the error code of the response, or the challenge name; config push sends none.
func (o selOutcome) code() string {
	switch e := o.body["error"].(type) {
	case string:
		return e
	case map[string]any:
		code, _ := e["code"].(string)
		return code
	}
	code, _ := o.body["code"].(string)
	return code
}

// selJobStore is the real batch job store, noting which jobs were created in it.
type selJobStore struct {
	business.BatchJobStore
	created []string
}

func (s *selJobStore) CreateBatchJob(ctx context.Context, job *business.BatchJob) error {
	s.created = append(s.created, job.ID)
	return s.BatchJobStore.CreateBatchJob(ctx, job)
}

func (f *selFixture) principal(tenantID string) *Principal {
	p := &Principal{
		ID: f.accountID, Assurance: session.AssuranceStrong, CertSerial: "selector-test",
		AccountBound: true, TenantID: tenantID, ImplicitAdmin: true, Channel: AuthChannelWebCookie,
	}
	if tenantID == "" {
		p.GlobalScope, p.RootScoped = true, true
	}
	return p
}

func (f *selFixture) serve(t *testing.T, c selCall, method, target string, body any, handler http.HandlerFunc) selOutcome {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		require.NoError(t, err)
	}
	req := httptest.NewRequest(method, target, bytes.NewReader(payload))
	req = withPrincipal(req, f.principal(c.tenant))
	ctx := context.WithValue(req.Context(), webSessionIDContextKey, uuid.NewString())
	if c.ctx != nil {
		ctx = c.ctx(ctx)
	}
	rec := httptest.NewRecorder()
	handler(rec, req.WithContext(ctx))
	out := selOutcome{status: rec.Code, targets: []string{}}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out.body), "body: %s", rec.Body.String())
	delete(out.body, "timestamp")
	delete(out.body, "request_id")
	return out
}

// call sends c through one route and reads what the route acted on.
func (f *selFixture) call(t *testing.T, route string, c selCall) selOutcome {
	t.Helper()
	s := f.server
	switch route {
	case "list", "resolve":
		var out selOutcome
		if route == "list" {
			out = f.serve(t, c, http.MethodGet, "/api/v1/stewards?q="+url.QueryEscape(c.selector), nil, s.handleListStewards)
		} else {
			out = f.serve(t, c, http.MethodPost, "/api/v1/fleet/resolve",
				SelectorResolveRequest{Selector: c.selector}, s.handleResolveSelector)
		}
		items, _ := out.body["data"].([]any)
		for _, item := range items {
			m, ok := item.(map[string]any)
			require.True(t, ok)
			id, ok := m["id"].(string)
			require.True(t, ok, "steward entry without id: %v", m)
			out.targets = append(out.targets, id)
		}
		return out
	case "sign":
		out := f.serve(t, c, http.MethodPost, "/api/v1/operator-payload/sign/begin",
			OperatorPayloadSignBeginRequest{Selector: c.selector, Content: []byte("hostname"), Shell: "bash"},
			s.handleOperatorPayloadSignBegin)
		data, _ := out.body["data"].(map[string]any)
		if envelope, ok := data["envelope"].(map[string]any); ok {
			targets, _ := envelope["targets"].([]any)
			for _, id := range targets {
				out.targets = append(out.targets, id.(string))
			}
		}
		return out
	case "jobs":
		store := &selJobStore{BatchJobStore: newTestBatchJobStoreForAPI()}
		s.batchJobStore = store
		setRealJobExecutor(s, store)
		out := f.serve(t, c, http.MethodPost, "/api/v1/jobs",
			createJobRequest{Selector: c.selector, BatchSize: 100}, s.handleCreateJob)
		for _, id := range store.created {
			job, err := store.GetBatchJob(context.Background(), id)
			require.NoError(t, err)
			out.targets = append(out.targets, job.Targets...)
		}
		return out
	case "osquery":
		dispatcher := &stubOsqueryDispatcher{}
		s.SetOsqueryDispatcher(dispatcher)
		out := f.serve(t, c, http.MethodPost, "/api/v1/query",
			fleetQueryRequest{Kind: "uptime", Selector: c.selector}, s.handleFleetQuery)
		dispatcher.mu.Lock()
		defer dispatcher.mu.Unlock()
		for _, d := range dispatcher.calls {
			out.targets = append(out.targets, d.stewardID)
		}
		return out
	case "push":
		cp := &syncedControlPlane{}
		cp.wg.Add(len(f.ids))
		s.commandPublisher = makeSyncedPublisher(t, cp)
		defer func() { s.commandPublisher = nil }()
		body := validPushPayload()
		body.TenantID = c.cfgTenant
		if body.TenantID == "" {
			body.TenantID = fixtureCallerTenant(c.tenant)
		}
		body.Selector = c.selector
		out := f.serve(t, c, http.MethodPost, "/api/v1/config/push", body, s.handleConfigPush)
		out.targets = append(out.targets, cp.ReceivedIDs()...)
		return out
	case "upgrade":
		store := newTestUpgradeStore()
		s.upgradeStore = store
		out := f.serve(t, c, http.MethodPost, "/api/v1/stewards/upgrade",
			dispatchUpgradeRequest{Selector: c.selector, Version: "v0.5.12", Platform: "linux", Arch: "amd64"},
			s.handleDispatchUpgrade)
		store.mu.RLock()
		defer store.mu.RUnlock()
		for _, record := range store.records {
			out.targets = append(out.targets, record.StewardID)
		}
		return out
	case "run":
		queue := newTestRunQueue(t)
		manager := newTestRunManager(t)
		s.SetRunManager(manager, queue)
		all := make([]string, 0, len(f.ids))
		for _, id := range f.ids {
			all = append(all, id)
		}
		body := withEnvelopeFields(map[string]interface{}{
			"target":  c.selector,
			"content": base64.StdEncoding.EncodeToString([]byte("hostname")),
			"shell":   "pwsh",
		}, signedOperatorEnvelopeFields(t, s, f.accountID, []byte("hostname"), "pwsh", all))
		out := f.serve(t, c, http.MethodPost, "/api/v1/runs/command", body, s.handlePostRunCommand)
		for _, id := range all {
			for range queue.PeekForDevice(id) {
				out.targets = append(out.targets, id)
			}
		}
		data, _ := out.body["data"].(map[string]any)
		if runID, ok := data["run_id"].(string); ok {
			record, err := manager.GetRun(context.Background(), runID)
			require.NoError(t, err)
			out.run = record
		}
		return out
	}
	t.Fatalf("unknown route %q", route)
	return selOutcome{}
}

// requireMatched asserts that route accepted c and acted on exactly the named stewards.
func (f *selFixture) requireMatched(t *testing.T, route string, c selCall, names ...string) {
	t.Helper()
	out := f.call(t, route, c)
	require.Contains(t, []int{http.StatusOK, http.StatusAccepted}, out.status, "%s %q: %v", route, c.selector, out.body)
	assert.ElementsMatch(t, f.idsOf(names...), out.targets, "%s %q", route, c.selector)
}

// requireRefused asserts the one tenant path refusal and that nothing was acted on.
func (f *selFixture) requireRefused(t *testing.T, route string, c selCall) selOutcome {
	t.Helper()
	out := f.call(t, route, c)
	require.Equal(t, http.StatusForbidden, out.status, "%s %q: %v", route, c.selector, out.body)
	if route != "push" {
		assert.Equal(t, "CROSS_TENANT", out.code(), "%s %q: %v", route, c.selector, out.body)
	}
	assert.Empty(t, out.targets, "%s %q", route, c.selector)
	return out
}

// TestSelectorScope_ParentAdminPathReachesNamedSubtree proves that every accepted path
// form reaches the named tenant and all tenants below it, narrowed by the selector.
func TestSelectorScope_ParentAdminPathReachesNamedSubtree(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	cases := map[string][]string{
		"web-01":                                    {selC1Web, selS1Web, selC2Web},
		"msp-a/web-01":                              {selC1Web, selS1Web, selC2Web},
		"msp-a/gw-01":                               {selMSP},
		"msp-a/all":                                 selMSPSubtree,
		"root/msp-a/all":                            selMSPSubtree,
		"msp-a/client-1/web-01":                     {selC1Web, selS1Web},
		"msp-a/client-1/db-01":                      {selC1DB},
		"client-1/all":                              selClient1Subtree,
		"msp-a/client-1/all":                        selClient1Subtree,
		"root/msp-a/client-1/all":                   selClient1Subtree,
		`msp-a\client-1\all`:                        selClient1Subtree,
		`root\msp-a/client-1\web-01`:                {selC1Web, selS1Web},
		"msp-a/client-1/id:" + f.ids[selS1App]:      {selS1App},
		"msp-a/client-1/id:" + f.ids[selC2Web]:      {},
		"msp-a/client-1/os:windows":                 {selC1DB, selS1App},
		"client-1/site-1/all":                       {selS1Web, selS1App},
		"msp-a/client-1/site-1/name:web-01":         {selS1Web},
		"root/msp-a/client-1/site-1/os:windows":     {selS1App},
		"root/msp-a/client-2/id:" + f.ids[selC2Lab]: {selC2Lab},
	}
	for selector, want := range cases {
		t.Run(selector, func(t *testing.T) {
			for _, route := range []string{"list", "resolve"} {
				f.requireMatched(t, route, selCall{tenant: "msp-a", selector: selector}, want...)
			}
		})
	}
}

// TestSelectorScope_EveryRouteReachesTheSameStewards proves that one tenant path selector
// acts on one steward set through all eight routes, read from each route's effect.
func TestSelectorScope_EveryRouteReachesTheSameStewards(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	cases := []struct {
		selector string
		want     []string
	}{
		{"msp-a/client-1/all", selClient1Subtree},
		{"client-1/web-01", []string{selC1Web, selS1Web}},
		{`root\msp-a\client-1\all`, selClient1Subtree},
		{"msp-a/all", selMSPSubtree},
	}
	for _, tc := range cases {
		for _, route := range selAllRoutes {
			t.Run(route+" "+tc.selector, func(t *testing.T) {
				f.requireMatched(t, route, selCall{tenant: "msp-a", selector: tc.selector}, tc.want...)
			})
		}
	}
}

// TestSelectorScope_ChildAdminRefusalsAreIndistinguishable proves that on every route an
// ancestor, a sibling, an unrelated tenant and a missing tenant give one response.
func TestSelectorScope_ChildAdminRefusalsAreIndistinguishable(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	for _, route := range selAllRoutes {
		t.Run(route, func(t *testing.T) {
			missing := f.requireRefused(t, route, selCall{tenant: "client-1", selector: "nope/all"})
			for _, selector := range []string{
				"msp-a/all", "root/msp-a/all", "client-2/all", "msp-a/client-2/all",
				"msp-b/all", "msp-a/nope/all", "nope/client-1/all", "root/all",
			} {
				out := f.requireRefused(t, route, selCall{tenant: "client-1", selector: selector})
				assert.Equal(t, missing.status, out.status, selector)
				assert.Equal(t, missing.body, out.body, selector)
			}
			// The caller's own subtree stays reachable through a path naming its parent.
			f.requireMatched(t, route, selCall{tenant: "client-1", selector: "msp-a/client-1/all"}, selClient1Subtree...)
		})
	}
}

// TestSelectorScope_BrokenChainAndEmptySegmentRefused proves that segments which are not
// parent and child, and empty segments, are refused on every route.
func TestSelectorScope_BrokenChainAndEmptySegmentRefused(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	for _, route := range selAllRoutes {
		for _, selector := range []string{
			"msp-a/site-1/all", "client-2/site-1/all", "msp-a//all", "/msp-a/client-1/all",
		} {
			t.Run(route+" "+selector, func(t *testing.T) {
				f.requireRefused(t, route, selCall{tenant: "msp-a", selector: selector})
			})
		}
	}
}

// TestSelectorScope_RunCommandHonoursTenantPath proves that a run creates jobs only in the
// named subtree, matches nothing outside it by ID and refuses a foreign tenant.
func TestSelectorScope_RunCommandHonoursTenantPath(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	f.requireMatched(t, "run", selCall{tenant: "msp-a", selector: "msp-a/client-1/all"}, selClient1Subtree...)

	none := f.call(t, "run", selCall{tenant: "msp-a", selector: "client-2/id:" + f.ids[selC1Web]})
	require.Equal(t, http.StatusBadRequest, none.status, "%v", none.body)
	assert.Equal(t, "NO_TARGETS_MATCHED", none.code())
	assert.NotContains(t, none.body, "data", "no run id may be returned")
	assert.Empty(t, none.targets)

	f.requireRefused(t, "run", selCall{tenant: "msp-a", selector: "msp-b/id:" + f.ids[selMSPB]})
}

// TestSelectorScope_RootWithoutCrossingLearnsNothing proves that a boundary-subject root
// caller gets the MSP's challenge, or an empty read, whether or not the tenant exists.
func TestSelectorScope_RootWithoutCrossingLearnsNothing(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	const existing, missing = "msp-a/client-1/all", "msp-a/nope/all"
	for _, route := range []string{"list", "resolve"} {
		t.Run(route, func(t *testing.T) {
			a := f.call(t, route, selCall{selector: existing})
			b := f.call(t, route, selCall{selector: missing})
			require.Equal(t, http.StatusOK, a.status, "%v", a.body)
			require.Equal(t, http.StatusOK, b.status, "%v", b.body)
			assert.Empty(t, a.targets)
			assert.Empty(t, b.targets)
		})
	}
	calls := map[string]selCall{}
	for _, route := range selActionRoutes {
		calls[route] = selCall{}
	}
	calls["push labelled msp-a"] = selCall{cfgTenant: "msp-a"}
	for name, c := range calls {
		t.Run(name, func(t *testing.T) {
			route, _, _ := strings.Cut(name, " ")
			var got []selOutcome
			for _, selector := range []string{existing, missing, "root/msp-a/client-1/all", "root/msp-a/nope/all"} {
				c.selector = selector
				out := f.call(t, route, c)
				require.Equal(t, http.StatusUnauthorized, out.status, "%q: %v", selector, out.body)
				assert.Equal(t, "tenant_crossing_required", out.code(), selector)
				assert.Equal(t, "/api/v1/tenants/msp-a/break-glass", out.body["break_glass_endpoint"], selector)
				assert.Empty(t, out.targets, selector)
				got = append(got, out)
			}
			for _, out := range got[1:] {
				assert.Equal(t, got[0].status, out.status)
				assert.Equal(t, got[0].body, out.body)
			}
		})
	}
}

// TestSelectorScope_RootWithCrossingOnMSP proves that a crossing on the MSP lets a root
// caller reach exactly the named subtree on every route.
func TestSelectorScope_RootWithCrossingOnMSP(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	seedCrossing(t, f.server, "grant-msp", "msp-a", f.accountID, "msp-a-admin", business.TenantCrossingKindGrant)
	const selector = "msp-a/client-1/all"
	for _, route := range selAllRoutes {
		t.Run(route, func(t *testing.T) {
			f.requireMatched(t, route, selCall{selector: selector}, selClient1Subtree...)
		})
	}
	t.Run("push labelled msp-a", func(t *testing.T) {
		f.requireMatched(t, "push", selCall{selector: selector, cfgTenant: "msp-a"}, selClient1Subtree...)
	})
}

// TestSelectorScope_RootWithCrossingOnClientOnly proves that a crossing below the MSP
// admits the path to that tenant and nothing beside it.
func TestSelectorScope_RootWithCrossingOnClientOnly(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	seedCrossing(t, f.server, "grant-client", "client-1", f.accountID, "client-1-admin", business.TenantCrossingKindGrant)
	for _, route := range selActionRoutes {
		t.Run(route, func(t *testing.T) {
			f.requireMatched(t, route, selCall{selector: "msp-a/client-1/all"}, selClient1Subtree...)
			out := f.call(t, route, selCall{selector: "msp-a/client-2/all"})
			require.Equal(t, http.StatusUnauthorized, out.status, "%v", out.body)
			assert.Equal(t, "tenant_crossing_required", out.code())
			assert.Equal(t, "/api/v1/tenants/msp-a/break-glass", out.body["break_glass_endpoint"])
			assert.Empty(t, out.targets)
		})
	}
	// A config labelled msp-a is itself outside the crossing.
	out := f.call(t, "push", selCall{selector: "msp-a/client-1/all", cfgTenant: "msp-a"})
	require.Equal(t, http.StatusUnauthorized, out.status, "%v", out.body)
	assert.Empty(t, out.targets)
}

// TestSelectorScope_RootPathBelowMSPIsDecidedOnTheNamedTenant proves that a path that
// starts below the MSP is decided, for a root caller with no crossing, on the tenant it
// names (its last segment): the MSP's challenge when that tenant exists, a refusal when it
// does not. A chain that is not parent and child gets the challenge too, so the answer
// does not tell which tenant is whose parent.
func TestSelectorScope_RootPathBelowMSPIsDecidedOnTheNamedTenant(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	for _, route := range selActionRoutes {
		for _, selector := range []string{
			"client-1/all", "client-1/site-1/all", "root/client-1/site-1/all", "client-1/client-2/all",
		} {
			t.Run(route+" "+selector, func(t *testing.T) {
				out := f.call(t, route, selCall{selector: selector})
				require.Equal(t, http.StatusUnauthorized, out.status, "%v", out.body)
				assert.Equal(t, "tenant_crossing_required", out.code())
				assert.Equal(t, "/api/v1/tenants/msp-a/break-glass", out.body["break_glass_endpoint"])
				assert.Empty(t, out.targets)
			})
		}
		// A first tenant that does not exist makes the path one that names no tenant.
		for _, selector := range []string{
			"nope/all", "client-1/nope/all", "root/client-1/nope/all", "client-1/site-1/nope/all", "nope/client-1/all",
		} {
			t.Run(route+" "+selector, func(t *testing.T) {
				f.requireRefused(t, route, selCall{selector: selector})
			})
		}
	}
}

// TestSelectorScope_RootPathBelowMSPWithCrossing proves that a crossing that covers the
// named tenant admits a path that starts below the MSP, on every route, and that a broken
// chain is then refused.
func TestSelectorScope_RootPathBelowMSPWithCrossing(t *testing.T) {
	t.Parallel()
	for _, crossing := range []string{"msp-a", "site-1"} {
		f := newSelFixture(t)
		seedCrossing(t, f.server, "grant-"+crossing, crossing, f.accountID, crossing+"-admin", business.TenantCrossingKindGrant)
		for _, route := range selActionRoutes {
			t.Run(crossing+" "+route, func(t *testing.T) {
				f.requireMatched(t, route, selCall{selector: "client-1/site-1/all"}, selS1Web, selS1App)
				f.requireRefused(t, route, selCall{selector: "client-2/site-1/all"})
				f.requireRefused(t, route, selCall{selector: "client-1/nope/all"})
			})
		}
	}
}

// selFaultStore is the real tenant store with one hierarchy read made to fail: on every
// call, or for "ListTenants once" on the first call only.
type selFaultStore struct {
	tenant.Store
	fail string
}

var errSelFault = errors.New("tenant store unavailable")

func (s *selFaultStore) GetTenantPath(ctx context.Context, id string) ([]string, error) {
	if s.fail == "GetTenantPath" {
		return nil, errSelFault
	}
	return s.Store.GetTenantPath(ctx, id)
}

func (s *selFaultStore) IsTenantAncestor(ctx context.Context, ancestor, descendant string) (bool, error) {
	if s.fail == "IsTenantAncestor" {
		return false, errSelFault
	}
	return s.Store.IsTenantAncestor(ctx, ancestor, descendant)
}

func (s *selFaultStore) GetChildTenants(ctx context.Context, id string) ([]*business.TenantData, error) {
	if s.fail == "GetChildTenants" {
		return nil, errSelFault
	}
	return s.Store.GetChildTenants(ctx, id)
}

func (s *selFaultStore) ListTenants(ctx context.Context, filter *business.TenantFilter) ([]*business.TenantData, error) {
	switch s.fail {
	case "ListTenants once":
		s.fail = ""
		return nil, errSelFault
	case "ListTenants":
		return nil, errSelFault
	}
	return s.Store.ListTenants(ctx, filter)
}

// withFaultStore puts the fixture's tenant manager over a selFaultStore. The returned
// function makes one read fail, on a new manager so that no root lookup is cached.
func (f *selFixture) withFaultStore(t *testing.T) func(fail string) {
	t.Helper()
	stored, ok := testTenantStores.Load(f.server.tenantManager)
	require.True(t, ok)
	wrap := &selFaultStore{Store: stored.(tenant.Store)}
	return func(fail string) {
		wrap.fail = fail
		f.server.tenantManager = tenant.NewManager(wrap, nil)
	}
}

// TestSelectorScope_TenantStoreFaultIs503 proves that a failed hierarchy read is answered
// 503, not as a refusal or a narrower match, and that nothing is acted on.
func TestSelectorScope_TenantStoreFaultIs503(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	setFault := f.withFaultStore(t)

	check := func(t *testing.T, route, caller string) {
		t.Helper()
		out := f.call(t, route, selCall{tenant: caller, selector: "msp-a/client-1/all"})
		assert.Equal(t, http.StatusServiceUnavailable, out.status, "%s: %v", route, out.body)
		assert.Empty(t, out.targets, route)
	}
	for _, fault := range []string{"GetTenantPath", "IsTenantAncestor", "GetChildTenants"} {
		t.Run(fault, func(t *testing.T) {
			setFault(fault)
			for _, route := range selAllRoutes {
				check(t, route, "msp-a")
			}
		})
	}
	// A root caller's selector has no bound, so resolving it reads the path and the
	// children. With a crossing on msp-a the action routes get past the ADR-025
	// decision; that decision's own reads are faulted in the next test.
	seedCrossing(t, f.server, "grant-msp", "msp-a", f.accountID, "msp-a-admin", business.TenantCrossingKindGrant)
	for _, fault := range []string{"GetTenantPath", "GetChildTenants"} {
		t.Run("root "+fault, func(t *testing.T) {
			setFault(fault)
			for _, route := range selAllRoutes {
				check(t, route, "")
			}
		})
	}
}

// TestSelectorScope_RootDecisionReadFaultIs503 proves that when the ADR-025 decision for a
// root caller cannot read the ancestry or the root, the answer is 503 and nothing is acted
// on, not a refusal of the tenant.
func TestSelectorScope_RootDecisionReadFaultIs503(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	setFault := f.withFaultStore(t)
	seedCrossing(t, f.server, "grant-msp", "msp-a", f.accountID, "msp-a-admin", business.TenantCrossingKindGrant)
	for _, fault := range []string{"GetTenantPath", "IsTenantAncestor", "ListTenants"} {
		for _, route := range selActionRoutes {
			t.Run(fault+" "+route, func(t *testing.T) {
				setFault(fault)
				out := f.call(t, route, selCall{selector: "msp-a/client-1/all"})
				assert.Empty(t, out.targets)
				// Config push authorizes the config's tenant first, which refuses a root
				// it cannot read; only the absence of a push is asserted there.
				if fault == "ListTenants" && route == "push" {
					return
				}
				assert.Equal(t, http.StatusServiceUnavailable, out.status, "%v", out.body)
			})
		}
	}
}

// TestSelectorScope_RootLookupFaultLearnsNothing proves that one failed lookup of the root
// tenant, with the store working again right after it, does not make the answer to a root
// caller with no crossing depend on what exists below the MSP the path names.
func TestSelectorScope_RootLookupFaultLearnsNothing(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	setFault := f.withFaultStore(t)
	for _, route := range selActionRoutes {
		t.Run(route, func(t *testing.T) {
			var first selOutcome
			for i, selector := range []string{"root/msp-a/client-1/all", "root/msp-a/nope/all", "root/msp-a/site-1/all"} {
				setFault("ListTenants once")
				out := f.call(t, route, selCall{selector: selector})
				assert.Empty(t, out.targets, selector)
				if i == 0 {
					first = out
				}
				assert.Equal(t, first.status, out.status, selector)
				assert.Equal(t, first.body, out.body, selector)
				// Config push authorizes the config's tenant first and refuses a root it
				// cannot read.
				if route != "push" {
					assert.Equal(t, http.StatusServiceUnavailable, out.status, "%s: %v", selector, out.body)
				}
			}
		})
	}
}

// TestSelectorScope_PushOutsideRootBoundConfigTenantIsOneRefusal proves that a root caller
// pushing a config of one MSP gets one refusal for a tenant of another MSP, whether or not
// it exists.
func TestSelectorScope_PushOutsideRootBoundConfigTenantIsOneRefusal(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	seedCrossing(t, f.server, "grant-msp-b", "msp-b", f.accountID, "msp-b-admin", business.TenantCrossingKindGrant)
	f.requireMatched(t, "push", selCall{selector: "msp-b/all", cfgTenant: "msp-b"}, selMSPB)

	missing := f.requireRefused(t, "push", selCall{selector: "nope/all", cfgTenant: "msp-b"})
	for _, selector := range []string{"client-1/all", "msp-a/all", "msp-a/client-1/all"} {
		out := f.requireRefused(t, "push", selCall{selector: selector, cfgTenant: "msp-b"})
		assert.Equal(t, missing.body, out.body, selector)
	}
}

// TestSelectorScope_UnstorableSegmentIsRefusedAsMissing proves that a segment holding a NUL
// byte or invalid UTF-8 is answered like a tenant that does not exist, without asking the
// tenant store, which could only answer it with an error.
func TestSelectorScope_UnstorableSegmentIsRefusedAsMissing(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	setFault := f.withFaultStore(t)
	nul := []string{"nope\x00/all", "msp-a/client\x00-1/all", "msp-a/\x00/all", "\x00/client-1/all"}
	// A JSON body cannot carry invalid UTF-8, so only the list query can send it.
	invalid := []string{"nope\xff/all", "msp-a/\xff\xfe/all", "\xc3/client-1/all"}
	for _, route := range selAllRoutes {
		selectors := nul
		if route == "list" {
			selectors = slices.Concat(nul, invalid)
		}
		t.Run(route, func(t *testing.T) {
			setFault("")
			missing := f.requireRefused(t, route, selCall{tenant: "msp-a", selector: "nope/all"})
			for _, fault := range []string{"", "GetTenantPath"} {
				setFault(fault)
				for _, selector := range selectors {
					out := f.requireRefused(t, route, selCall{tenant: "msp-a", selector: selector})
					assert.Equal(t, missing.body, out.body, "%q with fault %q", selector, fault)
				}
			}
		})
	}
	for _, route := range []string{"list", "resolve"} {
		t.Run("root "+route, func(t *testing.T) {
			setFault("GetTenantPath")
			selectors := nul
			if route == "list" {
				selectors = slices.Concat(nul, invalid)
			}
			for _, selector := range selectors {
				out := f.call(t, route, selCall{selector: selector})
				assert.Equal(t, http.StatusOK, out.status, "%q: %v", selector, out.body)
				assert.Empty(t, out.targets, "%q", selector)
			}
		})
	}
}

// TestSelectorScope_RunRecordKeepsTheNamedTenant proves that the stored run records the
// tenant the selector named beside the run's own tenant, and no subtree for "all".
func TestSelectorScope_RunRecordKeepsTheNamedTenant(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	for selector, subtree := range map[string]string{"msp-a/client-1/all": "client-1", "all": ""} {
		t.Run(selector, func(t *testing.T) {
			out := f.call(t, "run", selCall{tenant: "msp-a", selector: selector})
			require.Equal(t, http.StatusOK, out.status, "%v", out.body)
			require.NotNil(t, out.run)
			assert.Equal(t, subtree, out.run.Filter.TenantSubtree)
			assert.Equal(t, "msp-a", out.run.Filter.TenantID)
		})
	}
}

// TestSelectorScope_NoTenantManagerAcceptsOwnTenantOnly proves that with no hierarchy
// only a single segment naming the caller's own tenant is accepted.
func TestSelectorScope_NoTenantManagerAcceptsOwnTenantOnly(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	// Without a tenant manager a role of the root tenant cannot be shown to reach msp-a,
	// so the question is asked by an account of msp-a.
	askingKinds(t, f.server, "msp-a", "sel-ask-msp", 6000, "uptime")
	mspAsker := askingAccount(t, f.server, "sel-asker-msp", "msp-a", "sel-ask-msp")
	f.server.tenantManager = nil
	fixtureAccount := f.accountID
	for _, route := range selAllRoutes {
		t.Run(route, func(t *testing.T) {
			f.accountID = fixtureAccount
			if route == "osquery" {
				f.accountID = mspAsker.ID
			}
			f.requireMatched(t, route, selCall{tenant: "msp-a", selector: "msp-a/all"}, selMSP)
			for _, selector := range []string{
				"client-1/all", "msp-a/client-1/all", "root/msp-a/all", "msp-b/all", "msp-a//all",
			} {
				f.requireRefused(t, route, selCall{tenant: "msp-a", selector: selector})
			}
		})
	}
}

// TestSelectorScope_ExactTenantLockRefusesDescendant proves that a request locked to one
// tenant cannot name a tenant below it.
func TestSelectorScope_ExactTenantLockRefusesDescendant(t *testing.T) {
	t.Parallel()
	f := newSelFixture(t)
	locked := func(ctx context.Context) context.Context { return ctxkeys.WithExactTenantLock(ctx, "msp-a") }
	for _, route := range selAllRoutes {
		t.Run(route, func(t *testing.T) {
			for _, selector := range []string{"client-1/all", "msp-a/client-1/all"} {
				c := selCall{tenant: "msp-a", selector: selector, ctx: locked}
				if route == "osquery" {
					// The lock marks a script, which cannot ask about the fleet at all.
					out := f.call(t, route, c)
					require.Equal(t, http.StatusForbidden, out.status, "%v", out.body)
					assert.Equal(t, "SCRIPT_CANNOT_ASK", out.code())
					assert.Empty(t, out.targets)
					continue
				}
				f.requireRefused(t, route, c)
			}
		})
	}
}

// TestSelectorScope_NoHandlerAssignsAParsedTenantPath proves from the package source that
// the string comparison is gone and no parsed tenant path becomes a TenantSubtree.
func TestSelectorScope_NoHandlerAssignsAParsedTenantPath(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	fset := token.NewFileSet()
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		assert.NotContains(t, string(src), "selectorPathWithinCaller", name)
		file, err := parser.ParseFile(fset, name, src, 0)
		require.NoError(t, err)
		checked++
		for _, decl := range file.Decls {
			for _, pos := range parsedPathAssignments(decl) {
				t.Errorf("%s assigns a parsed tenant path to TenantSubtree", fset.Position(pos))
			}
		}
	}
	require.NotZero(t, checked)
}

// parsedPathAssignments returns where decl puts into TenantSubtree a name that holds the
// tenant path of selector.Parse or parseRunTarget.
func parsedPathAssignments(decl ast.Decl) []token.Pos {
	paths := map[string]bool{"tenantPath": true, "parsedTenantPath": true}
	ast.Inspect(decl, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) < 2 || len(assign.Rhs) != 1 {
			return true
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		var callee string
		switch fun := call.Fun.(type) {
		case *ast.SelectorExpr:
			callee = fun.Sel.Name
		case *ast.Ident:
			callee = fun.Name
		}
		parses := callee == "parseRunTarget" || callee == "parseRunTargetAndRequireFleet" || callee == "Parse"
		if ident, ok := assign.Lhs[1].(*ast.Ident); ok && parses && ident.Name != "_" {
			paths[ident.Name] = true
		}
		return true
	})
	isPath := func(e ast.Expr) bool {
		ident, ok := e.(*ast.Ident)
		return ok && paths[ident.Name]
	}
	var found []token.Pos
	ast.Inspect(decl, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if ok && sel.Sel.Name == "TenantSubtree" && i < len(node.Rhs) && isPath(node.Rhs[i]) {
					found = append(found, node.Pos())
				}
			}
		case *ast.KeyValueExpr:
			if key, ok := node.Key.(*ast.Ident); ok && key.Name == "TenantSubtree" && isPath(node.Value) {
				found = append(found, node.Pos())
			}
		}
		return true
	})
	return found
}
