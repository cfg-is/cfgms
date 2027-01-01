// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	pathpkg "path"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/features/config/signature"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	cpInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/signerchain"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// relayPrincipalKey is a private context key used by the relay handler to inject
// a pre-validated, scope-limited Principal, bypassing normal mTLS/API-key auth.
// It is only set by RelayHandler after grant validation — never from untrusted input.
type relayPrincipalContextKeyType struct{}

var relayPrincipalKey = relayPrincipalContextKeyType{}

// RelayHandler subscribes to EventRelayRequest events, validates the per-execution
// grant, routes the embedded HTTP request through the existing REST handler (using
// a scope-limited Principal), and sends back a CommandRelayResponse.
//
// The device identity is always taken from event.StewardID (mTLS-verified by the
// control plane transport) — never from any field in the relay message body.
type RelayHandler struct {
	controlPlane cpInterfaces.ControlPlaneProvider
	runManager   *controllerrun.Manager
	apiHandler   http.Handler
	signer       signature.Signer // optional; nil = unsigned commands (test mode)
	// signerChains attaches the signer certificate chain to each signed
	// relay_response, as the dispatcher does for its commands (#5724), so a
	// steward that checks the chain accepts the response. Nil attaches none.
	signerChains *signerchain.SignerChainBuilder
	logger       logging.Logger
	// versions chooses the signing payload version from the target steward's
	// connection. Nil signs every relay_response over v2.
	versions cpTypes.SigningVersionSource
	// permissions turns each grant's scope into the relay principal's permissions:
	// exactly the scope's known permission IDs (Epic #6900). Nil refuses every relay
	// request.
	permissions RunPermissionFilter
	// terms stamps every relay_response with the current fencing term, exactly as
	// the dispatcher stamps its commands. Nil stamps term 0.
	terms RelayTermSource
	// liveness decides on every relay call whether the origin of the grant's run is
	// still live (Epic #6900). Nil refuses every relay request.
	liveness RunOriginChecker
	// lockdown decides on every relay call whether the calling steward is locked
	// down. Nil refuses every relay request.
	lockdown cpInterfaces.LockdownChecker
	// requestTimeout bounds each relayed request; the steward stops waiting for an
	// answer after relayRequestTimeout.
	requestTimeout time.Duration

	// inFlight holds the (device, execution) pairs with a relayed request being
	// served. A steward relays one request at a time per execution, so a second
	// concurrent one is never legitimate and would only hold another stream and
	// admission slot.
	inFlightMu sync.Mutex
	inFlight   map[relayExecutionKey]struct{}
}

// relayExecutionKey names one script execution on one device.
type relayExecutionKey struct{ deviceID, executionID string }

// relayRequestTimeout is how long a relayed request may run: the steward stops
// waiting for its answer after 30 seconds.
const relayRequestTimeout = 30 * time.Second

// RelayTermSource provides the current fencing term for outbound relay_response
// commands (ha.CommandTermSource satisfies it). A steward that has seen a stamped
// command refuses an unstamped one in cluster mode.
type RelayTermSource interface {
	GetTerm() uint64
}

// RunOriginChecker decides whether the origin of a run is still live in the run
// tenant: "" when it is, else the reason it is not; an error means it could not be
// decided. (*Server).RunOriginLive implements it.
type RunOriginChecker interface {
	RunOriginLive(ctx context.Context, origin business.RunOrigin, tenantID string) (string, error)
}

// SetRunOriginChecker binds the check made on every relay call that the origin of the
// grant's run is still live (the controller's *Server). Unset, every relay request is
// refused.
func (h *RelayHandler) SetRunOriginChecker(c RunOriginChecker) { h.liveness = c }

// SetLockdownChecker binds the predicate that says, on every relay call, whether the
// calling steward is locked down (the one the dispatcher is given). Unset, every
// relay request is refused.
func (h *RelayHandler) SetLockdownChecker(c cpInterfaces.LockdownChecker) { h.lockdown = c }

// SetTermSource binds the source of the fencing term stamped on each relay_response.
func (h *RelayHandler) SetTermSource(src RelayTermSource) { h.terms = src }

// SetSignerChains binds the builder of the signer certificate chain attached to
// each signed relay_response: the same builder the dispatcher attaches with.
func (h *RelayHandler) SetSignerChains(b *signerchain.SignerChainBuilder) { h.signerChains = b }

// maxRelayResponseParamsBytes is the size the steward accepts for a command's
// JSON-serialized params (features/steward/commands defaultMaxParamBytes). A
// relay_response whose params would exceed it is answered as a 502 with a short
// body instead.
const maxRelayResponseParamsBytes = 64 * 1024

// SetRunPermissionFilter binds the rule that turns each grant's scope into the
// relay principal's permissions (the controller's *Server). Unset, every relay
// request is refused.
func (h *RelayHandler) SetRunPermissionFilter(f RunPermissionFilter) { h.permissions = f }

// SetSigningVersionSource binds the source that chooses each relay_response's
// signing payload version from the target steward's connection: v1 for a
// floor-profile steward, v2 for every other. Unset, every response is signed v2.
func (h *RelayHandler) SetSigningVersionSource(src cpTypes.SigningVersionSource) { h.versions = src }

// NewRelayHandler creates a RelayHandler wired to the given control plane, run
// manager, and API HTTP handler. signer may be nil in test or unsecured mode.
func NewRelayHandler(
	controlPlane cpInterfaces.ControlPlaneProvider,
	runManager *controllerrun.Manager,
	apiHandler http.Handler,
	signer signature.Signer,
	logger logging.Logger,
) *RelayHandler {
	return &RelayHandler{
		controlPlane:   controlPlane,
		runManager:     runManager,
		apiHandler:     apiHandler,
		signer:         signer,
		logger:         logger,
		requestTimeout: relayRequestTimeout,
	}
}

// Start subscribes handleRelayEvent to EventRelayRequest events and returns at
// once. The subscription is only appended to the control plane's handler list and
// is not tied to ctx, so Start does not stop on cancellation. A control plane
// restart clears its handlers, so Start must be called again on every start of the
// transport services.
func (h *RelayHandler) Start(ctx context.Context) error {
	return h.controlPlane.SubscribeEvents(ctx, &cpTypes.EventFilter{
		EventTypes: []cpTypes.EventType{cpTypes.EventRelayRequest},
	}, h.handleRelayEvent)
}

// relayRequest is one relay_request read from its event. deviceID is the
// mTLS-verified event.StewardID, never a field of the message body.
type relayRequest struct {
	deviceID    string
	executionID string
	seq         float64
	method      string
	path        string
	rawBody     interface{}
	body        []byte
	headers     map[string]interface{}
}

// relayMethods are the HTTP methods a script may relay.
var relayMethods = map[string]bool{
	http.MethodGet: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true,
}

// relayPathPrefix is the only path space a script may relay to.
const relayPathPrefix = "/api/v1/"

// handleRelayEvent processes a single EventRelayRequest:
//  1. Reads deviceID (from event.StewardID — trusted) and the request fields.
//  2. Refuses a method, path or body a script may not relay.
//  3. Validates the grant keyed on (deviceID, executionID) and builds a scoped,
//     non-admin Principal holding exactly its scope's known permissions.
//  4. Builds the embedded HTTP request, locked to the grant's tenant.
//  5. Refuses a steward that is locked down, read as the last step before the call
//     is routed so the time between the state read and the routing is as short as
//     possible.
//  6. Routes the request through the REST handler.
//  7. Sends the response back as CommandRelayResponse.
func (h *RelayHandler) handleRelayEvent(ctx context.Context, event *cpTypes.Event) error {
	if event.Type != cpTypes.EventRelayRequest {
		return nil
	}
	rr, ok := h.readRelayRequest(event)
	if !ok {
		return nil
	}
	if status := h.validateRelayRequest(rr); status != 0 {
		return h.sendErrorResponse(ctx, rr.deviceID, rr.executionID, rr.seq, status)
	}
	release, ok := h.acquireExecution(rr)
	if !ok {
		return h.sendErrorResponse(ctx, rr.deviceID, rr.executionID, rr.seq, http.StatusTooManyRequests)
	}
	defer release()
	principal, status := h.relayPrincipal(ctx, rr)
	if principal == nil {
		return h.sendErrorResponse(ctx, rr.deviceID, rr.executionID, rr.seq, status)
	}
	reqCtx, cancel := context.WithTimeout(ctx, h.requestTimeout)
	defer cancel()
	req, err := h.buildRelayHTTPRequest(reqCtx, rr, principal)
	if err != nil {
		h.logger.Error("relay: build request failed",
			"device_id", logging.SanitizeLogValue(rr.deviceID),
			"path", logging.SanitizeLogValue(rr.path),
			"error", logging.SanitizeLogValue(err.Error()))
		return h.sendErrorResponse(ctx, rr.deviceID, rr.executionID, rr.seq, http.StatusInternalServerError)
	}
	if status := h.lockdownRefusal(ctx, rr); status != 0 {
		return h.sendErrorResponse(ctx, rr.deviceID, rr.executionID, rr.seq, status)
	}
	return h.serveRelayRequest(ctx, rr, req)
}

// readRelayRequest reads the relay fields from event. It reports false, after
// logging, for an event with no steward id or no details: there is no one to answer.
func (h *RelayHandler) readRelayRequest(event *cpTypes.Event) (*relayRequest, bool) {
	if event.StewardID == "" {
		h.logger.Warn("relay: received relay_request with empty steward_id — ignoring")
		return nil, false
	}
	if event.Details == nil {
		h.logger.Warn("relay: relay_request has no details", "device_id", logging.SanitizeLogValue(event.StewardID))
		return nil, false
	}
	rr := &relayRequest{deviceID: event.StewardID}
	rr.executionID, _ = event.Details["execution_id"].(string)
	rr.seq, _ = event.Details["sequence"].(float64)
	rr.method, _ = event.Details["method"].(string)
	rr.path, _ = event.Details["path"].(string)
	rr.rawBody = event.Details["body"]
	rr.headers, _ = event.Details["headers"].(map[string]interface{})
	return rr, true
}

// validateRelayRequest returns the status that refuses rr, or 0 when it may be
// routed: every required field is present, the method is a relayable one, the path
// is an origin-form request URI under /api/v1/ and the body is valid base64. It
// decodes the body into rr.body.
func (h *RelayHandler) validateRelayRequest(rr *relayRequest) int {
	status, reason := 0, ""
	switch {
	case rr.executionID == "" || rr.method == "" || rr.path == "":
		status, reason = http.StatusBadRequest, "missing_field"
	case !relayMethods[rr.method]:
		status, reason = http.StatusMethodNotAllowed, "method_not_relayable"
	case !relayPathAllowed(rr.path):
		status, reason = http.StatusBadRequest, "path_not_relayable"
	default:
		status, reason = decodeRelayRequestBody(rr)
	}
	if status != 0 {
		h.logger.Warn("relay: relay_request refused",
			"device_id", logging.SanitizeLogValue(rr.deviceID),
			"execution_id", logging.SanitizeLogValue(rr.executionID),
			"reason", reason)
	}
	return status
}

// decodeRelayRequestBody decodes rr.rawBody, in the form the steward sends
// (cpTypes.EncodeRelayBody), into rr.body. An absent or empty value is an empty
// body. It returns the refusing status and reason, or 0.
func decodeRelayRequestBody(rr *relayRequest) (int, string) {
	if rr.rawBody == nil || rr.rawBody == "" {
		return 0, ""
	}
	body, ok := cpTypes.DecodeRelayBody(rr.rawBody)
	if !ok {
		return http.StatusBadRequest, "body_not_relay_encoded"
	}
	rr.body = body
	return 0, ""
}

// acquireExecution marks rr's (device, execution) as in flight and returns the
// function that clears it. It reports false, after logging, when a request for the
// same pair is already in flight.
func (h *RelayHandler) acquireExecution(rr *relayRequest) (func(), bool) {
	key := relayExecutionKey{deviceID: rr.deviceID, executionID: rr.executionID}
	h.inFlightMu.Lock()
	defer h.inFlightMu.Unlock()
	if _, busy := h.inFlight[key]; busy {
		h.logger.Warn("relay: concurrent relay_request for one execution refused",
			"device_id", logging.SanitizeLogValue(rr.deviceID),
			"execution_id", logging.SanitizeLogValue(rr.executionID))
		return nil, false
	}
	if h.inFlight == nil {
		h.inFlight = make(map[relayExecutionKey]struct{})
	}
	h.inFlight[key] = struct{}{}
	return func() {
		h.inFlightMu.Lock()
		delete(h.inFlight, key)
		h.inFlightMu.Unlock()
	}, true
}

// relayPathAllowed reports whether path is an origin-form request URI (a path and
// optional query, no scheme, no host) whose path lies under /api/v1/.
func relayPathAllowed(path string) bool {
	if !strings.HasPrefix(path, "/") {
		return false
	}
	u, err := url.ParseRequestURI(path)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" {
		return false
	}
	return strings.HasPrefix(u.Path, relayPathPrefix) && strings.HasPrefix(pathpkg.Clean(u.Path)+"/", relayPathPrefix)
}

// relayPrincipal looks up the grant for (deviceID, executionID) and builds the relay
// principal from it. On refusal it returns nil and the status to answer: 403 for a
// missing, consumed or expired grant and for a run whose origin is no longer live,
// 503 when the origin check or the run permission rule is not wired or fails. The
// steward's state is not checked here: handleRelayEvent checks it after the request
// is built, as the last step before routing (lockdownRefusal).
func (h *RelayHandler) relayPrincipal(ctx context.Context, rr *relayRequest) (*Principal, int) {
	grant, err := h.runManager.LookupGrant(rr.deviceID, rr.executionID)
	if err != nil {
		h.logger.Info("relay: grant not found or consumed",
			"device_id", logging.SanitizeLogValue(rr.deviceID),
			"execution_id", logging.SanitizeLogValue(rr.executionID),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, http.StatusForbidden
	}
	if status := h.originRefusal(ctx, rr, grant); status != 0 {
		return nil, status
	}
	if h.permissions == nil {
		h.logger.Error("relay: run permission rule not wired; refusing relay request",
			"device_id", logging.SanitizeLogValue(rr.deviceID))
		return nil, http.StatusServiceUnavailable
	}
	// The grant's scope is the run's content permission list, decided when the
	// command was dispatched (Epic #6900); the relay serves exactly it.
	perms, err := h.permissions.RunGrantablePermissions(ctx, grant.TenantID, grant.Scope)
	if err != nil {
		h.logger.Error("relay: run permissions could not be decided; refusing relay request",
			"device_id", logging.SanitizeLogValue(rr.deviceID),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, http.StatusServiceUnavailable
	}
	if perms == nil {
		perms = []string{}
	}
	// TenantID comes from the grant (set at dispatch time from the run's tenant),
	// not from the event body. AssuranceMachine is deliberate: the principal fails
	// every Assurance >= AssuranceBasic check by construction (ADR-021, Issue
	// #2780) except requirePermission's floors for a permission on its own list
	// (relayListsPermission, Epic #6900). GlobalScope: false and the exact-tenant
	// lock confine it to the grant's tenant alone.
	return &Principal{
		Channel:     AuthChannelRelay,
		ID:          fmt.Sprintf("relay:%s:%s", rr.deviceID, rr.executionID),
		Name:        fmt.Sprintf("relay-script:%s", rr.deviceID),
		Assurance:   session.AssuranceMachine,
		GlobalScope: false,
		Permissions: perms,
		TenantID:    grant.TenantID,
		RunOrigin:   cloneRunOrigin(&grant.Origin),
	}, 0
}

// lockdownRefusal decides whether the calling steward may be served (Epic #6900),
// read fresh on every call, as the last step before the call is routed: this keeps
// the time between the state read and the routing as short as possible. It returns
// 0 when the steward is not locked down; 403 when it is, after ending the grant for
// good so no later call is served; 503 when the check is not wired or could not be
// made (the grant is kept: the decision is made again on the next call).
func (h *RelayHandler) lockdownRefusal(ctx context.Context, rr *relayRequest) int {
	if h.lockdown == nil {
		h.logger.Error("relay: steward state check not wired; refusing relay request",
			"device_id", logging.SanitizeLogValue(rr.deviceID))
		return http.StatusServiceUnavailable
	}
	locked, err := h.lockdown.IsLockedDown(ctx, rr.deviceID)
	if err != nil {
		h.logger.Error("relay: steward state could not be checked; refusing relay request",
			"device_id", logging.SanitizeLogValue(rr.deviceID),
			"execution_id", logging.SanitizeLogValue(rr.executionID),
			"error", logging.SanitizeLogValue(err.Error()))
		return http.StatusServiceUnavailable
	}
	if !locked {
		return 0
	}
	h.logger.Warn("relay: the steward is locked down; grant ended",
		"event", "relay_steward_locked",
		"device_id", logging.SanitizeLogValue(rr.deviceID),
		"execution_id", logging.SanitizeLogValue(rr.executionID))
	h.endRefusedGrant(rr)
	return http.StatusForbidden
}

// endRefusedGrant ends the grant of a refused call for good. A failure is logged: the
// call is refused either way.
func (h *RelayHandler) endRefusedGrant(rr *relayRequest) {
	if err := h.runManager.EndGrant(rr.deviceID, rr.executionID); err != nil {
		h.logger.Error("relay: ending the grant of a refused call failed",
			"device_id", logging.SanitizeLogValue(rr.deviceID),
			"execution_id", logging.SanitizeLogValue(rr.executionID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// originRefusal decides, before the principal is built, whether the origin of the
// grant's run is still live (Epic #6900), read fresh on every call. It returns 0 when
// it is; 403 when it is not, or the grant names no known origin (one stored before
// origins were recorded), after ending the grant for good so no later call is served;
// 503 when the check is not wired or could not be made (the grant is kept: the
// decision is made again on the next call).
func (h *RelayHandler) originRefusal(ctx context.Context, rr *relayRequest, grant *controllerrun.ExecutionGrant) int {
	if h.liveness == nil {
		h.logger.Error("relay: run origin check not wired; refusing relay request",
			"device_id", logging.SanitizeLogValue(rr.deviceID))
		return http.StatusServiceUnavailable
	}
	reason, err := h.liveness.RunOriginLive(ctx, grant.Origin, grant.TenantID)
	if err != nil {
		h.logger.Error("relay: run origin could not be checked; refusing relay request",
			"device_id", logging.SanitizeLogValue(rr.deviceID),
			"execution_id", logging.SanitizeLogValue(rr.executionID),
			"error", logging.SanitizeLogValue(err.Error()))
		return http.StatusServiceUnavailable
	}
	if reason == "" {
		return 0
	}
	h.logger.Warn("relay: the run's origin is no longer live; grant ended",
		"event", "relay_origin_revoked",
		"device_id", logging.SanitizeLogValue(rr.deviceID),
		"execution_id", logging.SanitizeLogValue(rr.executionID),
		"reason", logging.SanitizeLogValue(reason))
	h.endRefusedGrant(rr)
	return http.StatusForbidden
}

// relaySafeHeaders are the only request headers copied from a relay event. Auth
// tokens, correlation IDs and routing headers are dropped so a script cannot forge
// audit entries or widen scope.
var relaySafeHeaders = map[string]bool{"content-type": true, "accept": true}

// relayRemoteAddrPrefix starts the synthetic RemoteAddr of a relay request. It
// contains no colon and is not an IP, so no real client address equals it and the
// address parsers return it whole.
const relayRemoteAddrPrefix = "relay-device-"

// relayRemoteAddr is the synthetic RemoteAddr of a relay request from deviceID: one
// auth-defense bucket per device, so one script's failures do not throttle the
// relay calls of every other steward. The id is hashed, so a script cannot choose
// the value beyond its own device id.
func relayRemoteAddr(deviceID string) string {
	sum := sha256.Sum256([]byte(deviceID))
	return relayRemoteAddrPrefix + hex.EncodeToString(sum[:16])
}

// buildRelayHTTPRequest builds the synthetic HTTP request for rr carrying principal,
// locked to the principal's tenant.
func (h *RelayHandler) buildRelayHTTPRequest(ctx context.Context, rr *relayRequest, principal *Principal) (*http.Request, error) {
	var bodyReader io.Reader = http.NoBody
	if len(rr.body) > 0 {
		bodyReader = bytes.NewReader(rr.body)
	}
	req, err := http.NewRequestWithContext(ctx, rr.method, rr.path, bodyReader)
	if err != nil {
		return nil, err
	}
	req.RemoteAddr = relayRemoteAddr(rr.deviceID)
	for k, v := range rr.headers {
		if vs, ok := v.(string); ok && relaySafeHeaders[strings.ToLower(k)] {
			req.Header.Set(k, vs)
		}
	}

	// Inject the pre-built Principal into the request context so that
	// authenticationMiddleware bypasses normal credential checks.
	reqCtx := context.WithValue(req.Context(), relayPrincipalKey, principal)
	reqCtx = context.WithValue(reqCtx, principalContextKey, principal)
	reqCtx = context.WithValue(reqCtx, ctxkeys.UserIDKey, logging.SanitizeLogValue(principal.ID))
	reqCtx = context.WithValue(reqCtx, ctxkeys.TenantID, principal.TenantID)
	// The relay principal is confined to its tenant; carry the explicit scope the
	// authentication middleware sets for every other credential, so scope-based
	// tenant checks judge it the same way (Issue #4665).
	reqCtx = context.WithValue(reqCtx, ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope(principal.TenantID))
	reqCtx = ctxkeys.WithExactTenantLock(reqCtx, principal.TenantID)
	return req.WithContext(reqCtx), nil
}

// serveRelayRequest routes req through the REST handler and sends its response.
func (h *RelayHandler) serveRelayRequest(ctx context.Context, rr *relayRequest, req *http.Request) error {
	rw := httptest.NewRecorder()
	h.apiHandler.ServeHTTP(rw, req)
	resp := rw.Result()
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(resp.Body)

	respHeaders := make(map[string]interface{}, len(resp.Header))
	for k, vs := range resp.Header {
		if len(vs) > 0 {
			respHeaders[k] = vs[0]
		}
	}

	return h.sendRelayResponse(ctx, rr.deviceID, rr.executionID, rr.seq, resp.StatusCode, respHeaders, respBody)
}

// sendErrorResponse sends a CommandRelayResponse with the given HTTP status code
// and no body. Used for grant validation failures and malformed requests.
func (h *RelayHandler) sendErrorResponse(ctx context.Context, targetSteward, executionID string, seq float64, statusCode int) error {
	return h.sendRelayResponse(ctx, targetSteward, executionID, seq, statusCode, nil, []byte(http.StatusText(statusCode)))
}

// sendRelayResponse transmits a CommandRelayResponse to the target steward.
func (h *RelayHandler) sendRelayResponse(
	ctx context.Context,
	targetSteward, executionID string,
	seq float64,
	statusCode int,
	headers map[string]interface{},
	body []byte,
) error {
	if headers == nil {
		headers = map[string]interface{}{}
	}
	cmd := h.relayResponseCommand(targetSteward, executionID, seq, statusCode, headers, body)
	if paramsTooLarge(cmd.Params) {
		// The steward refuses a command whose params exceed its limit, which would
		// leave the script waiting for an answer that never comes. Answer 502 with a
		// short body instead.
		h.logger.Warn("relay: response too large for the steward; answering 502",
			"target_steward", logging.SanitizeLogValue(targetSteward),
			"execution_id", logging.SanitizeLogValue(executionID),
			"status", statusCode)
		statusCode = http.StatusBadGateway
		cmd = h.relayResponseCommand(targetSteward, executionID, seq, statusCode, nil, []byte("relay response too large"))
	}
	return h.signAndSend(ctx, cmd, targetSteward, executionID, statusCode)
}

// paramsTooLarge reports whether params, JSON-serialized, exceed what the steward accepts.
func paramsTooLarge(params map[string]interface{}) bool {
	b, err := json.Marshal(params)
	return err != nil || len(b) > maxRelayResponseParamsBytes
}

// relayResponseCommand builds the unsigned relay_response command, stamped with the
// current fencing term.
func (h *RelayHandler) relayResponseCommand(targetSteward, executionID string, seq float64, statusCode int, headers map[string]interface{}, body []byte) *cpTypes.Command {
	if headers == nil {
		headers = map[string]interface{}{}
	}
	var term uint64
	if h.terms != nil {
		term = h.terms.GetTerm()
	}
	return &cpTypes.Command{
		ID:        uuid.New().String(),
		Type:      cpTypes.CommandRelayResponse,
		StewardID: targetSteward,
		Timestamp: time.Now(),
		Params: map[string]interface{}{
			"execution_id": executionID,
			"sequence":     seq,
			"status":       float64(statusCode),
			"headers":      headers,
			"body":         cpTypes.EncodeRelayBody(body),
		},
		Term: term,
	}
}

// signAndSend signs cmd for its steward and sends it.
func (h *RelayHandler) signAndSend(ctx context.Context, cmd *cpTypes.Command, targetSteward, executionID string, statusCode int) error {
	signed, err := cpTypes.SignCommandForSteward(ctx, h.versions, cmd, h.signer)
	if err != nil {
		return fmt.Errorf("relay: sign response: %w", err)
	}
	// Fail closed, as the dispatcher does: a chain that cannot be built stops the
	// response rather than sending it unchained.
	if err := h.signerChains.Attach(signed, h.signer); err != nil {
		h.logger.Error("relay: signer certificate chain unavailable; response not sent",
			"target_steward", logging.SanitizeLogValue(targetSteward),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("relay: attach signer chain: %w", err)
	}

	// A relay_response never carries the operator-origin marker: a locked-down
	// steward receives no answer from the controller's API.
	if err := h.controlPlane.SendCommand(ctx, signed); err != nil {
		h.logger.Error("relay: failed to send relay response",
			"target_steward", logging.SanitizeLogValue(targetSteward),
			"execution_id", logging.SanitizeLogValue(executionID),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("relay: send command: %w", err)
	}

	h.logger.Debug("relay: sent relay response",
		"target_steward", logging.SanitizeLogValue(targetSteward),
		"execution_id", logging.SanitizeLogValue(executionID),
		"status", statusCode)

	return nil
}
