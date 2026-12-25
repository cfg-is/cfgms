// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// errSelectorTenantRefused is the one refusal of a selector's tenant path: an empty
// segment, a tenant that does not exist, a chain that is not parent and child, and a
// tenant outside the bound are not told apart.
var errSelectorTenantRefused = errors.New("selector tenant path refused")

// errSelectorTenantUnconfirmed is the ADR-025 decision denying a root caller a tenant
// that exists: every tenant is below the root, so the root or the ancestry could not be
// read.
var errSelectorTenantUnconfirmed = errors.New("tenant hierarchy could not be confirmed for the root caller")

// selectorScope is how one route bounds the target selector it takes.
type selectorScope struct {
	// bound is the tenant whose subtree the selector stays in. It is empty only for a
	// root caller (callerTenantFilter).
	bound string
	// actionRoute names a route that acts on the stewards it matches. A root caller that
	// names a tenant there needs the ADR-025 decision for it, and a path that does not
	// resolve is refused. It is empty for a read, whose matches the ADR-025 read filter
	// narrows and where such a path matches no steward for a root caller.
	actionRoute string
}

// selectorResolveError is the response a refused selector produces. A handler writes it
// with writeSelectorResolveError or in its own response shape.
type selectorResolveError struct {
	status  int
	message string
	code    string
	// crossingTenant, when set, asks for the ADR-025 crossing challenge for that tenant
	// in place of the other fields.
	crossingTenant string
}

// writeSelectorResolveError writes the response of a refused selector.
func (s *Server) writeSelectorResolveError(w http.ResponseWriter, e *selectorResolveError) {
	if e.crossingTenant != "" {
		s.writeTenantCrossingChallenge(w, e.crossingTenant)
		return
	}
	s.writeErrorResponse(w, e.status, e.message, e.code)
}

// scopeSelector scopes f, parsed from a target selector, to the tenant subtree the
// selector reaches: the tenant tenantPath names (selector.Parse), or the whole of
// sc.bound when the selector names none. Every route that takes a target selector calls
// it, so one selector reaches the same stewards on each of them. f is to be searched
// only when the result is nil.
func (s *Server) scopeSelector(r *http.Request, f *fleet.Filter, tenantPath string, sc selectorScope) *selectorResolveError {
	ctx := r.Context()
	if tenantPath == "" {
		if sc.bound != "" {
			s.scopeFilterToTenantSubtree(ctx, f, sc.bound)
		}
		return nil
	}
	named, err := s.selectorTenant(r, strings.Split(tenantPath, "/"), sc)
	if err == nil {
		err = s.scopeFilterToTenantSubtreeErr(ctx, f, named)
	}
	if err == nil {
		return nil
	}
	if selectorTenantRefused(err) && sc.bound == "" && sc.actionRoute == "" {
		f.TenantSubtree, f.TenantSubtreeIDs = noTenantScope, nil
		return nil
	}
	return s.selectorTenantFailure(tenantPath, sc, err)
}

// selectorTenant returns the tenant segments name (resolveSelectorTenant). A root caller
// on an action route needs the ADR-025 decision for it: a tenantCrossingRequiredError says
// that a crossing would admit the caller.
func (s *Server) selectorTenant(r *http.Request, segments []string, sc selectorScope) (string, error) {
	if slices.ContainsFunc(segments, malformedTenantSegment) {
		return "", errSelectorTenantRefused
	}
	scope := callerTenantScope(r)
	rootAction := sc.actionRoute != "" && scope.IsRoot() //architecture:allow-root-scope -- selects the callers rootSelectorDecision judges with tenantAccessForScope
	if rootAction {
		if err := s.rootSelectorDecision(r, segments, sc); err != nil {
			return "", err
		}
	}
	named, err := s.resolveSelectorTenant(r.Context(), segments, sc.bound)
	if err != nil {
		return "", err
	}
	if rootAction {
		return named, selectorAccessError(s.tenantAccessForScope(r.Context(), scope, named, sc.actionRoute), named)
	}
	return named, nil
}

// malformedTenantSegment reports whether a path segment can name no tenant: it is empty,
// or holds bytes a tenant store cannot look up and would answer with an error.
func malformedTenantSegment(segment string) bool {
	return segment == "" || !utf8.ValidString(segment) || strings.ContainsRune(segment, 0)
}

// rootSelectorDecision applies the ADR-025 decision to a root caller that names a tenant
// on an action route, before the path is resolved. For a path that starts at an MSP tenant
// it judges that MSP and reads no tenant below it, so the answer to a caller with no
// crossing is the same whether or not the rest of the path exists. A caller that holds a
// crossing into a tenant further down that path already knows the tenant: it goes on, and
// the named tenant is judged once the path has resolved. A path that starts below the MSP
// is judged on the tenant it names. A bound below the root is a tenant the route has judged
// the caller for: nothing is judged here, and a path outside it is refused as for any caller.
func (s *Server) rootSelectorDecision(r *http.Request, segments []string, sc selectorScope) error {
	ctx := r.Context()
	root := s.rootTenantID(ctx)
	if principal, _ := ctx.Value(principalContextKey).(*Principal); root == "" && s.tenantManager != nil && subjectToTenantCrossingBoundary(principal) {
		// Which segment is the MSP cannot be told without the root, and "" may be one
		// failed read: the next one could admit "root" and resolve the path undecided.
		return errSelectorTenantUnconfirmed
	}
	if sc.bound != "" && sc.bound != root {
		return nil
	}
	judged, below, err := s.rootDecisionTenant(ctx, segments, root)
	if err != nil {
		return err
	}
	access := s.tenantAccessForScope(ctx, callerTenantScope(r), judged, sc.actionRoute)
	if access != tenantAuthAllowed && slices.ContainsFunc(s.tenantReadScope(r, sc.actionRoute).CrossingTenants(), func(id string) bool {
		return slices.Contains(below, id)
	}) {
		return nil
	}
	return selectorAccessError(access, judged)
}

// rootDecisionTenant returns the tenant rootSelectorDecision judges, and the segments
// below it when that is the MSP tenant the path starts at. The tenant store is asked for
// the judged tenant here because tenantAccessForScope answers a tenant that does not exist
// and a failed read alike. The other segments of a path that starts below the MSP are not
// checked against each other: that would tell a caller with no crossing which tenant is
// whose parent.
func (s *Server) rootDecisionTenant(ctx context.Context, segments []string, root string) (judged string, below []string, err error) {
	judged, below = segments[0], segments[1:]
	if len(below) > 0 && judged == root {
		judged, below = below[0], below[1:]
	}
	if s.tenantManager == nil {
		return judged, below, nil
	}
	path, err := s.tenantManager.GetTenantPath(ctx, judged)
	if err != nil || len(path) <= 2 || len(below) == 0 { // root, or a direct child of it: the MSP
		return judged, below, err
	}
	judged = below[len(below)-1]
	_, err = s.tenantManager.GetTenantPath(ctx, judged)
	return judged, nil, err
}

// resolveSelectorTenant returns the tenant a selector's path names, its last segment. The
// segments must be the end of that tenant's path from the root, each the parent of the
// next, and the tenant must be bound or below it (an empty bound admits every tenant). It
// returns errSelectorTenantRefused or business.ErrTenantDoesNotExist for a path that is
// refused, and any other error for a tenant store read that failed.
func (s *Server) resolveSelectorTenant(ctx context.Context, segments []string, bound string) (string, error) {
	named := segments[len(segments)-1]
	if s.tenantManager == nil {
		return ownSelectorTenant(ctx, segments, bound)
	}
	path, err := s.tenantManager.GetTenantPath(ctx, named)
	if err != nil {
		return "", err
	}
	if len(path) < len(segments) || !slices.Equal(path[len(path)-len(segments):], segments) {
		return "", errSelectorTenantRefused
	}
	return named, s.checkSelectorTenantBound(ctx, named, bound)
}

// checkSelectorTenantBound refuses a tenant outside bound's subtree, and one the
// request's exact-tenant lock excludes, which GetTenantPath does not honour.
func (s *Server) checkSelectorTenantBound(ctx context.Context, named, bound string) error {
	if ctxkeys.ExactTenantLockExcludes(ctx, named) {
		return errSelectorTenantRefused
	}
	if bound == "" {
		return nil
	}
	within, err := s.tenantSubtreeContainsErr(ctx, bound, named)
	if err == nil && !within {
		return errSelectorTenantRefused
	}
	return err
}

// ownSelectorTenant is resolveSelectorTenant with no tenant manager, so no hierarchy to
// resolve against: only a single segment naming the caller's own tenant is accepted.
func ownSelectorTenant(ctx context.Context, segments []string, bound string) (string, error) {
	own := bound
	if own == "" {
		own, _ = callerOwnTenant(ctx)
	}
	if len(segments) != 1 || segments[0] != own {
		return "", errSelectorTenantRefused
	}
	return own, nil
}

// selectorAccessError is the error for an ADR-025 decision on a tenant that exists, or nil
// when the decision allows it.
func selectorAccessError(access tenantAuthDecision, tenantID string) error {
	switch access {
	case tenantAuthAllowed:
		return nil
	case tenantAuthNeedsCrossing:
		return &tenantCrossingRequiredError{tenant: tenantID}
	default:
		return errSelectorTenantUnconfirmed
	}
}

// selectorTenantRefused reports whether err refuses a tenant path, as opposed to a
// crossing challenge or a tenant store read that failed.
func selectorTenantRefused(err error) bool {
	return errors.Is(err, errSelectorTenantRefused) || errors.Is(err, business.ErrTenantDoesNotExist)
}

// selectorTenantFailure logs why a selector's tenant path was not resolved and returns
// the response: the crossing challenge, a refusal, or 503 when the tenant store could not
// be read.
func (s *Server) selectorTenantFailure(tenantPath string, sc selectorScope, err error) *selectorResolveError {
	var crossing *tenantCrossingRequiredError
	if errors.As(err, &crossing) {
		return &selectorResolveError{status: http.StatusUnauthorized, crossingTenant: crossing.tenant}
	}
	if selectorTenantRefused(err) {
		s.logger.Warn("Selector tenant path refused",
			"route", logging.SanitizeLogValue(sc.actionRoute),
			"parsed_tenant", logging.SanitizeLogValue(tenantPath),
			"bound_tenant", logging.SanitizeLogValue(sc.bound))
		return &selectorResolveError{
			status: http.StatusForbidden, code: "CROSS_TENANT",
			message: "Target tenant is outside the caller's authorized subtree",
		}
	}
	s.logger.Error("Selector tenant path could not be resolved",
		"route", logging.SanitizeLogValue(sc.actionRoute),
		"parsed_tenant", logging.SanitizeLogValue(tenantPath),
		"error", logging.SanitizeLogValue(err.Error()))
	return &selectorResolveError{
		status: http.StatusServiceUnavailable, code: "SERVICE_UNAVAILABLE",
		message: "Tenant lookup not available",
	}
}
