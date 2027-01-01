// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// webLauncherContractFile is the launcher API contract the web app's launcher hook
// tests also read (web/src/installer/launcherApiContract.json). This test reads a
// web file on purpose: replaying the web's own requests against the controller's
// routes, handlers and stores is what keeps the web launcher screens and the
// controller from drifting apart silently.
var webLauncherContractFile = filepath.Join("..", "..", "..", "web", "src", "installer", "launcherApiContract.json")

type webContractEntry struct {
	Name               string          `json:"name"`
	Method             string          `json:"method"`
	Path               string          `json:"path"`
	Body               json.RawMessage `json:"body"`
	File               string          `json:"file"`
	ContentType        string          `json:"content_type"`
	PresencePermission string          `json:"presence_permission"`
	Status             int             `json:"status"`
	Response           json.RawMessage `json:"response"`
	Exact              []string        `json:"exact"`
}

type webContract struct {
	Entries []webContractEntry `json:"entries"`
}

var contractPlaceholder = regexp.MustCompile(`\{[a-z0-9_]+\}`)

// contractMiddleware is one middleware of the chain the contract router applies,
// named as server.go's setupRouter names it.
type contractMiddleware struct {
	name string
	fn   mux.MiddlewareFunc
}

// injectedPrincipal stands in for authenticationMiddleware: the test puts the signed-in
// person on the request context (withPrincipal) instead of a session cookie.
const injectedPrincipal = "authenticationMiddleware"

// contractBaseMiddleware and contractAPIMiddleware are the server's own middleware, in
// the order setupRouter applies them to the base router and to the /api/v1 subrouter.
// TestWebLauncherContract_MiddlewareMatchesSetupRouter keeps the two lists equal to
// setupRouter's; authenticationMiddleware is the one entry replaced (passthrough).
func contractBaseMiddleware(s *Server) []contractMiddleware {
	return []contractMiddleware{
		{"securityHeadersMiddleware", s.securityHeadersMiddleware},
		{"authDefense.Middleware", s.authDefense.Middleware},
		{"requestBodyLimitMiddleware", s.requestBodyLimitMiddleware},
		{"loggingMiddleware", s.loggingMiddleware},
		{"signalsMiddleware", s.signalsMiddleware},
		{"corsMiddleware", s.corsMiddleware},
		{"contentTypeMiddleware", s.contentTypeMiddleware},
		{"relayRouteGuard", s.relayRouteGuard},
		{"changeGateMiddleware", s.changeGateMiddleware},
	}
}

func contractAPIMiddleware(s *Server) []contractMiddleware {
	return []contractMiddleware{
		{injectedPrincipal, func(next http.Handler) http.Handler { return next }},
		{"automationRouteGuard", s.automationRouteGuard},
		{"validationMiddleware", s.validationMiddleware},
		{"csrfMiddleware", s.csrfMiddleware},
		{"enrollmentConfinementMiddleware", s.enrollmentConfinementMiddleware},
	}
}

// newContractRouter registers the routes the web launcher surface calls, with their
// real requirePermission wrappers, behind the server's middleware chain.
func newContractRouter(s *Server) *mux.Router {
	r := mux.NewRouter()
	for _, m := range contractBaseMiddleware(s) {
		r.Use(m.fn)
	}
	r.NotFoundHandler = s.notFoundHandler()
	r.MethodNotAllowedHandler = s.methodNotAllowedHandler()
	api := r.PathPrefix("/api/v1").Subrouter()
	for _, m := range contractAPIMiddleware(s) {
		api.Use(m.fn)
	}
	registerStewardBinaryRoutes(s, api)
	registerLauncherRoutes(s, api)
	registerLauncherRolloutRoutes(s, api)
	registerStewardRoutes(s, api)
	return r
}

// TestWebLauncherContract_MiddlewareMatchesSetupRouter reads setupRouter's Use calls
// from server.go so the contract router cannot silently fall behind the production
// chain: a middleware added, removed or reordered there fails here.
func TestWebLauncherContract_MiddlewareMatchesSetupRouter(t *testing.T) {
	src, err := os.ReadFile("server.go")
	require.NoError(t, err)
	uses := func(recv string) []string {
		re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(recv) + `\.Use\(s\.([A-Za-z.]+)\)`)
		var names []string
		for _, m := range re.FindAllSubmatch(src, -1) {
			names = append(names, string(m[1]))
		}
		return names
	}
	names := func(ms []contractMiddleware) []string {
		out := make([]string, 0, len(ms))
		for _, m := range ms {
			out = append(out, m.name)
		}
		return out
	}
	s := &Server{}
	require.Equal(t, uses("s.router"), names(contractBaseMiddleware(s)), "base router chain differs from setupRouter")
	require.Equal(t, uses("api"), names(contractAPIMiddleware(s)), "/api/v1 chain differs from setupRouter")
}

func loadWebLauncherContract(t *testing.T) webContract {
	t.Helper()
	raw, err := os.ReadFile(webLauncherContractFile)
	require.NoError(t, err)
	var c webContract
	require.NoError(t, json.Unmarshal(raw, &c))
	require.NotEmpty(t, c.Entries)
	return c
}

// fillContract replaces every {name} in s with enc(vars[name]); unknown placeholders stay.
func fillContract(s string, vars map[string]string, enc func(string) string) string {
	return contractPlaceholder.ReplaceAllStringFunc(s, func(m string) string {
		if v, ok := vars[m[1:len(m)-1]]; ok {
			return enc(v)
		}
		return m
	})
}

// contractJSONString escapes v for use inside a JSON string literal.
func contractJSONString(v string) string {
	b, _ := json.Marshal(v)
	return string(b[1 : len(b)-1])
}

func contractJSONKind(v interface{}) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []interface{}:
		return "array"
	case map[string]interface{}:
		return "object"
	}
	return fmt.Sprintf("%T", v)
}

// contractShapeDiff reports every key of want missing from got or carrying another
// JSON type, recursing into objects and into the first element of arrays.
func contractShapeDiff(path string, want, got interface{}) []string {
	if contractJSONKind(want) != contractJSONKind(got) {
		return []string{fmt.Sprintf("key %q: want JSON %s, controller sent %s", path, contractJSONKind(want), contractJSONKind(got))}
	}
	var diffs []string
	switch w := want.(type) {
	case map[string]interface{}:
		g := got.(map[string]interface{})
		for k, wv := range w {
			p := strings.TrimPrefix(path+"."+k, ".")
			gv, ok := g[k]
			if !ok {
				diffs = append(diffs, fmt.Sprintf("key %q: missing from the controller response", p))
				continue
			}
			diffs = append(diffs, contractShapeDiff(p, wv, gv)...)
		}
	case []interface{}:
		g := got.([]interface{})
		if len(w) > 0 {
			if len(g) == 0 {
				return []string{fmt.Sprintf("key %q: controller sent an empty array", path)}
			}
			diffs = append(diffs, contractShapeDiff(path+".0", w[0], g[0])...)
		}
	}
	return diffs
}

// contractLookup follows a dotted path (numeric segments index arrays).
func contractLookup(v interface{}, path string) (interface{}, bool) {
	for _, seg := range strings.Split(path, ".") {
		switch c := v.(type) {
		case map[string]interface{}:
			next, ok := c[seg]
			if !ok {
				return nil, false
			}
			v = next
		case []interface{}:
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(c) {
				return nil, false
			}
			v = c[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// contractPrincipal is a person in the test tenant holding every permission the web
// launcher surface calls on.
func contractPrincipal() *Principal {
	return &Principal{
		ID: "contract-admin", Assurance: session.AssuranceStrong, TenantID: approveTestTenant,
		Permissions: []string{
			"installer:publish:steward", "installer:approve:steward",
			"installer:dispatch:steward", "installer:read", "steward:list",
		},
	}
}

// TestWebLauncherContract replays every request of the web launcher contract, in
// order, and checks the status and the response shape the web parses. What is real:
// the route registrations, their requirePermission wrappers (permission, assurance,
// passkey presence and tenant checks), the handlers, the stores and the middleware
// chain setupRouter applies. What is not: the signed-in person is injected on the
// request context in place of authenticationMiddleware (no session cookie, so no CSRF
// check), and the passkey presence token is minted by mintPresenceTokenFor in place of
// a WebAuthn ceremony.
func TestWebLauncherContract(t *testing.T) {
	t.Parallel()
	contract := loadWebLauncherContract(t)

	f := newLauncherRolloutFixture(t)
	router := newContractRouter(f.srv)
	// The rollback entry needs an older approved launcher than the one the
	// contract publishes.
	f.approveLauncherVersion(lrOlderVersion)

	// The tenant entries target a child tenant of the caller's tenant, created in the
	// real tenant store. Tenant IDs are single segments (the tenant manager refuses a
	// slash, and a tenant_id path such as root/tenant-a/<child> answers 404
	// TENANT_NOT_FOUND), so the child's ID carries none. The contract version is approved in the
	// child's own namespace, as a subtree rollout requires.
	ctx := context.Background()
	if _, err := f.srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: approveTestTenant, ParentID: testRootTenantID}); err != nil {
		require.ErrorIs(t, err, tenant.ErrTenantExists)
	}
	const childTenant = approveTestTenant + "-client-1"
	_, err := f.srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: childTenant, ParentID: approveTestTenant})
	require.NoError(t, err)
	path, err := f.srv.tenantManager.GetTenantPath(ctx, childTenant)
	require.NoError(t, err)
	require.Equal(t, []string{testRootTenantID, approveTestTenant, childTenant}, path, "the child tenant is nested under the caller's tenant")
	f.approveLauncherIn(childTenant, lrVersion)

	const (
		platform      = "linux"
		arch          = "amd64"
		changeVersion = "v1.6.0"
	)
	launcherSHA := strings.Repeat("ab", 32)
	// The steward reports its launcher in its heartbeat, as the heartbeat bridge applies it.
	require.True(t, f.srv.controllerService.RecordHeartbeat(lrSteward, "v2.0.1", time.Now()))
	f.srv.controllerService.RecordLauncherIdentity(lrSteward, business.LauncherReport{LauncherVersion: lrOlderVersion, LauncherSHA256: launcherSHA, LauncherChangeState: "rolled_back", LauncherChangeVersion: changeVersion})

	p := contractPrincipal()
	vars := map[string]string{
		"steward_id":              lrSteward,
		"tenant_id":               childTenant,
		"version":                 lrVersion,
		"older_version":           lrOlderVersion,
		"unpublished_version":     "v9.9.9",
		"platform":                platform,
		"arch":                    arch,
		"other_sha256":            hexSHA256([]byte("not the published bytes")),
		"approved_by":             p.ID,
		"launcher_version":        lrOlderVersion,
		"launcher_sha256":         launcherSHA,
		"launcher_change_version": changeVersion,
	}

	seen := map[string]bool{}
	for _, e := range contract.Entries {
		require.NotEmpty(t, e.Name, "every contract entry is named")
		require.False(t, seen[e.Name], "contract entry %q is listed twice", e.Name)
		seen[e.Name] = true

		ev := make(map[string]string, len(vars)+2)
		for k, v := range vars {
			ev[k] = v
		}
		var body []byte
		if e.File != "" {
			content := []byte(e.File)
			ev["sha256"] = hexSHA256(content)
			if strings.HasPrefix(e.Path, "/api/v1/installer/launchers/") {
				ev["signature"] = f.fix.signLauncher(content, vars["version"], platform, arch)
			} else {
				ev["signature"] = f.fix.signContent(content, vars["version"], platform, arch)
			}
			body = content
		} else {
			ev["sha256"] = hexSHA256([]byte(contractFileContent(t, contract)))
		}
		if len(e.Body) > 0 {
			body = []byte(fillContract(string(e.Body), ev, contractJSONString))
		}
		target := fillContract(e.Path, ev, url.QueryEscape)
		for _, s := range []string{target, string(body)} {
			require.Empty(t, contractPlaceholder.FindAllString(s, -1),
				"contract entry %q: request has a placeholder this test does not fill", e.Name)
		}

		if len(body) > 0 {
			require.NotEmpty(t, e.ContentType, "contract entry %q: a request with a body names its content_type", e.Name)
		}
		newReq := func() *http.Request {
			req := httptest.NewRequest(e.Method, target, bytes.NewReader(body))
			if e.ContentType != "" {
				req.Header.Set("Content-Type", e.ContentType)
			}
			return withPrincipal(req, p)
		}

		if e.PresencePermission != "" {
			// The web relies on the step-up challenge naming the permission it taps for.
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, newReq())
			require.Equal(t, http.StatusUnauthorized, rec.Code,
				"contract entry %q: without a passkey tap the route must challenge: %s", e.Name, rec.Body.String())
			require.Contains(t, rec.Header().Get("WWW-Authenticate"), `permission="`+e.PresencePermission+`"`,
				"contract entry %q: step-up challenge names another permission", e.Name)
		}

		req := newReq()
		if e.PresencePermission != "" {
			req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.srv, p.ID, req, e.PresencePermission))
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, e.Status, rec.Code, "contract entry %q (%s %s): status: %s", e.Name, e.Method, target, rec.Body.String())

		if len(e.Response) == 0 {
			continue
		}
		var want, got interface{}
		require.NoError(t, json.Unmarshal([]byte(fillContract(string(e.Response), ev, contractJSONString)), &want), e.Name)
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got),
			"contract entry %q: response is not JSON: %s", e.Name, rec.Body.String())
		diffs := contractShapeDiff("", want, got)
		for _, path := range e.Exact {
			wv, ok := contractLookup(want, path)
			require.True(t, ok, "contract entry %q: exact path %q is not in the fixture response", e.Name, path)
			if s, isStr := wv.(string); isStr {
				require.Empty(t, contractPlaceholder.FindAllString(s, -1),
					"contract entry %q: exact path %q has a placeholder this test does not fill", e.Name, path)
			}
			gv, ok := contractLookup(got, path)
			if ok && !reflect.DeepEqual(wv, gv) {
				wj, _ := json.Marshal(wv)
				gj, _ := json.Marshal(gv)
				diffs = append(diffs, fmt.Sprintf("key %q: want exactly %s, controller sent %s", path, wj, gj))
			}
		}
		sort.Strings(diffs)
		require.Empty(t, diffs, "contract entry %q (%s %s) drifted from the controller response %s",
			e.Name, e.Method, target, rec.Body.String())
	}
}

// contractFileContent is the upload the contract publishes; approve entries bind to its hash.
func contractFileContent(t *testing.T, c webContract) string {
	t.Helper()
	for _, e := range c.Entries {
		if e.File != "" {
			return e.File
		}
	}
	t.Fatal("the contract publishes no file")
	return ""
}
