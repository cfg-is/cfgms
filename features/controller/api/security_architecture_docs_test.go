// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Issue #6602: the presence-gated table of the security architecture document is
// kept by hand. These tests compare its permissions, its exempt routes and its API key
// answers with permissionAssurance, and its tap routes with what the router answers, in
// both directions. The explaining words of a cell, such as the run-signature note of
// workflow:execute, are kept by hand.

const (
	securityArchitectureDoc = "../../../docs/security/architecture.md"
	presenceTableMarker     = "<!-- presence-gated-permissions-table -->"
)

var (
	presenceTablePermissionCell = regexp.MustCompile("^`([a-z0-9:-]+)`$")
	// presenceTablePathSpan matches text between two backticks that holds a slash, also prose
	// between two code spans. In a route cell each one must be a full route
	// (presenceTableRoute); the other words are prose.
	presenceTablePathSpan = regexp.MustCompile("`([^`]*/[^`]*)`")
	presenceTableRoute    = regexp.MustCompile("^(?:GET|HEAD|POST|PUT|PATCH|DELETE) /api/v1/[^ ]+$")
	// presenceChallengePermission reads the permission of a presence step-up challenge.
	presenceChallengePermission = regexp.MustCompile(`presence="required", permission="([^"]+)"`)
)

// presenceTableRow is the cells of one table row after the permission column.
type presenceTableRow struct{ tap, noTap, apiKey string }

// presenceTableRows returns the rows of the table that follows presenceTableMarker,
// keyed by the permission ID in the first column.
func presenceTableRows(t *testing.T) map[string]presenceTableRow {
	t.Helper()
	data, err := os.ReadFile(securityArchitectureDoc)
	require.NoError(t, err, "%s must exist", securityArchitectureDoc)

	_, afterMarker, found := strings.Cut(string(data), presenceTableMarker)
	require.True(t, found, "%s must contain the marker %s directly above the presence-gated table",
		securityArchitectureDoc, presenceTableMarker)

	rows := map[string]presenceTableRow{}
	for _, line := range presenceTableBody(afterMarker) {
		cells := strings.Split(line, "|")
		require.Len(t, cells, 6, "%s: a presence-gated table row must have four columns, got %q", securityArchitectureDoc, line)
		cell := strings.TrimSpace(cells[1])
		m := presenceTablePermissionCell.FindStringSubmatch(cell)
		require.NotNil(t, m, "%s: the first column of a presence-gated table row must be one permission ID in backticks, got %q",
			securityArchitectureDoc, cell)
		_, duplicate := rows[m[1]]
		require.False(t, duplicate, "%s: the presence-gated table lists %s twice", securityArchitectureDoc, m[1])
		rows[m[1]] = presenceTableRow{
			tap:    cells[2],
			noTap:  cells[3],
			apiKey: strings.TrimSpace(cells[4]),
		}
	}
	require.NotEmpty(t, rows, "%s: no table rows follow the marker %s", securityArchitectureDoc, presenceTableMarker)
	return rows
}

// presenceTableBody returns the data rows of the first Markdown table in text: the
// lines after the header and separator rows, up to the first line that is not a row.
func presenceTableBody(text string) []string {
	var table []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "|") {
			table = append(table, line)
			continue
		}
		if len(table) > 0 {
			break
		}
	}
	if len(table) < 2 {
		return nil
	}
	return table[2:]
}

func TestSecurityArchitectureDoc_PresenceTableMatchesRegistry(t *testing.T) {
	rows := presenceTableRows(t)

	var missing, extra []string
	for perm, req := range permissionAssurance {
		if _, listed := rows[perm]; req.RequireUserPresence && !listed {
			missing = append(missing, perm)
		}
	}
	for perm := range rows {
		if !permissionAssurance[perm].RequireUserPresence {
			extra = append(extra, perm)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)

	assert.Empty(t, missing,
		"%s: RequireUserPresence permissions in permissionAssurance with no row in the presence-gated table", securityArchitectureDoc)
	assert.Empty(t, extra,
		"%s: presence-gated table rows for permissions that are not RequireUserPresence in permissionAssurance", securityArchitectureDoc)
}

func TestSecurityArchitectureDoc_PresenceTableNamesExemptRoutes(t *testing.T) {
	for perm, row := range presenceTableRows(t) {
		assertPresenceRoutes(t, perm, "No tap on", row.noTap, permissionAssurance[perm].PresenceExemptRoutes)
	}
}

func TestSecurityArchitectureDoc_PresenceTableNamesTapRoutes(t *testing.T) {
	t.Parallel()
	rows := presenceTableRows(t)
	tapped := probePresenceTapRoutes(t)

	for perm, row := range rows {
		assertPresenceRoutes(t, perm, "A tap is required on", row.tap, tapped[perm])
	}
}

func TestSecurityArchitectureDoc_PresenceTableNamesAPIKeyAnswer(t *testing.T) {
	for perm, row := range presenceTableRows(t) {
		// A word after the answer explains it, so only the start of the cell is compared.
		want := "`403`"
		if permissionAssurance[perm].AllowMachine {
			want = "passes"
		}
		assert.True(t, strings.HasPrefix(row.apiKey, want), "%s: %s: the \"API key\" cell must start with %s, got %q",
			securityArchitectureDoc, perm, want, row.apiKey)
	}
}

// assertPresenceRoutes fails unless the route code spans of cell are exactly want, each
// written once.
// A variable's mux pattern ({name:pattern}) is not part of the compared route.
func assertPresenceRoutes(t *testing.T, perm, column, cell string, want []string) {
	t.Helper()
	var named []string
	for _, m := range presenceTablePathSpan.FindAllStringSubmatch(cell, -1) {
		assert.Regexp(t, presenceTableRoute, m[1], "%s: %s: column %q names a path that is not `METHOD /api/v1/...`",
			securityArchitectureDoc, perm, column)
		assert.NotContains(t, named, m[1], "%s: %s: column %q names a route twice", securityArchitectureDoc, perm, column)
		named = append(named, m[1])
	}
	want, named = withoutVarPatterns(want), withoutVarPatterns(named)
	missing, extra := routesNotIn(want, named), routesNotIn(named, want)
	assert.True(t, len(missing) == 0 && len(extra) == 0,
		"%s: %s: column %q\n  missing routes: %q\n  extra routes: %q",
		securityArchitectureDoc, perm, column, missing, extra)
}

// withoutVarPatterns returns routes with each {name:pattern} written as {name}.
func withoutVarPatterns(routes []string) []string {
	out := make([]string, len(routes))
	for i, r := range routes {
		out[i] = sweepPathVar.ReplaceAllString(r, "{$1}")
	}
	return out
}

// routesNotIn returns the entries of routes that other does not hold, sorted.
func routesNotIn(routes, other []string) []string {
	var out []string
	for _, r := range routes {
		if !slices.Contains(other, r) {
			out = append(out, r)
		}
	}
	sort.Strings(out)
	return out
}

// probePresenceTapRoutes returns, per RequireUserPresence permission, the routes that
// ask a principal holding only that permission for a presence tap. Holding one
// permission also reaches the second gate of a route that two permissions admit.
func probePresenceTapRoutes(t *testing.T) map[string][]string {
	t.Helper()
	p := newPresenceProbe(t)
	gates := p.gatePermissions(t)
	candidates := p.tapCandidates(t, gates)

	tapped := map[string][]string{}
	for _, perm := range presenceGatedPermissions() {
		p.hold(t, perm)
		for _, route := range candidates {
			answer := p.send(t, route)
			if answer.tap == perm {
				tapped[perm] = append(tapped[perm], route)
				continue
			}
			require.False(t, gates[route] == perm && !slices.Contains(permissionAssurance[perm].PresenceExemptRoutes, route),
				"%s is gated by %s and not exempt, but answered %d %s without a presence challenge",
				route, perm, answer.status, answer.code)
		}
	}
	require.NotEmpty(t, tapped, "the probe met no presence challenge")
	return tapped
}

// presenceGatedPermissions returns the RequireUserPresence keys of permissionAssurance.
func presenceGatedPermissions() []string {
	var perms []string
	for perm, requirement := range permissionAssurance {
		if requirement.RequireUserPresence {
			perms = append(perms, perm)
		}
	}
	return perms
}

// presenceProbe sends requests to the real router as an admin certificate bound to a
// tenant account, so the principal is always Strong. Each request has its own source
// address, so no per-source budget is shared between them.
type presenceProbe struct {
	srv      *Server
	cert     *x509.Certificate
	account  *account
	requests map[string]string // "METHOD template" -> path
	sent     int
}

func newPresenceProbe(t *testing.T) *presenceProbe {
	t.Helper()
	srv := setupTestServer(t)
	registerOptionalRouteSubsystems(t, srv, newTestEntityGraphProvider(t))
	adminCert := makeAdminCertWithAttrs(t, 1, "presence-probe", false)
	acct := testAdminAccount(adminCert)
	acct.RootScope, acct.TenantID = false, testRootTenantID
	return &presenceProbe{srv: srv, cert: adminCert, account: acct, requests: presenceProbeRequests(t, srv)}
}

// hold sets the permissions of the probe's account to perms.
func (p *presenceProbe) hold(t *testing.T, perms ...string) {
	t.Helper()
	p.account.Permissions = perms
	require.NoError(t, p.srv.persistAccount(context.Background(), p.account, "test"))
}

// gatePermissions returns the permission each route's gate names to a principal that
// holds none. It shows which routes must challenge in probePresenceTapRoutes. Every
// presence exemption and every route whose handler is a permission gate must be among
// them: one that is not was stopped before its gate.
func (p *presenceProbe) gatePermissions(t *testing.T) map[string]string {
	t.Helper()
	p.hold(t)
	gates := map[string]string{}
	for route := range p.requests {
		answer := p.send(t, route)
		gates[route] = answer.refused
		require.False(t, answer.refused == "" && p.gated(route),
			"%s has a permission gate, but answered %d %s before it", route, answer.status, answer.code)
	}
	for perm, requirement := range permissionAssurance {
		for _, route := range requirement.PresenceExemptRoutes {
			require.NotEmpty(t, gates[route], "exempt route %s of %s met no permission gate in the probe", route, perm)
		}
	}
	return gates
}

// gated reports whether the handler registered for route is a permission gate.
func (p *presenceProbe) gated(route string) bool {
	method, _, _ := strings.Cut(route, " ")
	var match mux.RouteMatch
	if !p.srv.router.Match(httptest.NewRequest(method, p.requests[route], nil), &match) || match.Route == nil {
		return false
	}
	_, gate := match.Route.GetHandler().(permissionGate)
	return gate
}

// tapCandidates returns the routes worth asking once per permission: those that
// challenge a principal holding every presence-gated permission, those whose gate names
// such a permission, and every exempt route, which another permission may gate too.
func (p *presenceProbe) tapCandidates(t *testing.T, gates map[string]string) []string {
	t.Helper()
	exempt := map[string]bool{}
	for _, requirement := range permissionAssurance {
		for _, route := range requirement.PresenceExemptRoutes {
			exempt[route] = true
		}
	}
	p.hold(t, presenceGatedPermissions()...)
	var candidates []string
	for route := range p.requests {
		if p.send(t, route).tap != "" || exempt[route] || permissionAssurance[gates[route]].RequireUserPresence {
			candidates = append(candidates, route)
		}
	}
	return candidates
}

// send sends one request. It fails the test when a rate limit, a request validator or a
// missing credential answers it, because that answer hides the route's gate.
func (p *presenceProbe) send(t *testing.T, route string) presenceProbeAnswer {
	t.Helper()
	path := p.requests[route]
	method, _, _ := strings.Cut(route, " ")
	req := adminCertTLSRequest(p.cert)
	req.Method, req.URL.Path, req.RequestURI = method, path, path
	p.sent++
	req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:40000", p.sent>>16&255, p.sent>>8&255, p.sent&255)
	rec := httptest.NewRecorder()
	p.srv.router.ServeHTTP(rec, req)

	answer := readPresenceProbeAnswer(rec)
	require.NotContains(t, []string{"VALIDATION_ERROR", "BODY_VALIDATION_ERROR", "AUTHENTICATION_REQUIRED", "INVALID_API_KEY", "MISSING_API_KEY"},
		answer.code, "%s: the probe was stopped before the gate (%s)", route, rec.Body.String())
	require.NotContains(t, []int{http.StatusTooManyRequests, http.StatusMethodNotAllowed},
		answer.status, "%s: the probe was stopped before the gate (%s)", route, rec.Body.String())
	return answer
}

// presenceProbeAnswer is what one request met: the status, the permission a presence
// challenge names and the permission a 403 names as missing.
type presenceProbeAnswer struct {
	status       int
	tap, refused string
	code         string
}

func readPresenceProbeAnswer(rec *httptest.ResponseRecorder) presenceProbeAnswer {
	answer := presenceProbeAnswer{status: rec.Code}
	if m := presenceChallengePermission.FindStringSubmatch(rec.Header().Get("WWW-Authenticate")); m != nil && rec.Code == http.StatusUnauthorized {
		answer.tap = m[1]
	}
	var body struct {
		Error json.RawMessage `json:"error"`
	}
	var apiError APIError
	// Other answers have no structured error; their fields stay empty.
	if json.Unmarshal(rec.Body.Bytes(), &body) != nil || json.Unmarshal(body.Error, &apiError) != nil {
		return answer
	}
	answer.code = apiError.Code
	if rec.Code == http.StatusForbidden {
		answer.refused, _ = apiError.Details["permission_id"].(string)
	}
	return answer
}

// presenceProbeRequests lists every route of the main router under /api/v1, as
// "METHOD template" -> a path the router resolves to that template.
func presenceProbeRequests(t *testing.T, srv *Server) map[string]string {
	t.Helper()
	requests := map[string]string{}
	for _, entry := range walkRoutes(t, srv.router) {
		if !strings.HasPrefix(entry.path, "/api/v1/") || entry.method == http.MethodOptions {
			continue
		}
		path := presenceProbePath(entry.path)
		if entry.method != "*" {
			require.True(t, resolvesTo(srv.router, entry.method, path, entry.path), "no request reaches %s as %s", entry, path)
			requests[entry.method+" "+entry.path] = path
			continue
		}
		// No methods: a subrouter prefix, which adds only requests of its own routes, or
		// a route open to every method.
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			if resolvesTo(srv.router, method, path, entry.path) {
				requests[method+" "+entry.path] = path
			}
		}
	}
	return requests
}

// presenceProbePath fills the variables of a path template with values the path
// validator accepts.
func presenceProbePath(tpl string) string {
	return sweepPathVar.ReplaceAllStringFunc(tpl, func(variable string) string {
		if sweepPathVar.FindStringSubmatch(variable)[1] == "cidr" {
			return "10.0.0.0/24"
		}
		return "probeid1"
	})
}

// resolvesTo reports whether the router serves method and path with the handler
// registered at template tpl.
func resolvesTo(router *mux.Router, method, path, tpl string) bool {
	var match mux.RouteMatch
	if !router.Match(httptest.NewRequest(method, path, nil), &match) || match.Route == nil || match.Route.GetHandler() == nil {
		return false
	}
	got, err := match.Route.GetPathTemplate()
	return err == nil && got == tpl
}
