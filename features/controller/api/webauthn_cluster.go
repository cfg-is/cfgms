// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #4527 (ADR-031): cluster-shared WebAuthn ceremony state and throttles.
//
// In ClusterMode a ceremony's begin and finish can land on different controller nodes,
// so the pending state cannot live in a per-process sync.Map. In ClusterMode the seven
// single-use ceremony stores go through business.NonceStore (PutNonce at begin,
// GetAndConsumeNonce at finish: an atomic cross-node get-and-delete with the TTL
// enforced by the store), and the failed-attempt throttles go through
// business.RateCounterStore. Outside ClusterMode the node-local sync.Maps remain the
// default, matching how SetRateCounterStore is already ClusterMode-only.
//
// Fail closed: in ClusterMode a nil NonceStore or any store error refuses the request
// (503); the node-local map is never used as a fallback, because a ceremony stored
// locally could not be consumed by another node and could be replayed on this one.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/cfgis/cfgms/pkg/ha"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Per-ceremony NonceStore key prefixes. Distinct prefixes mean an entry begun by one
// ceremony type can never be consumed by another (a login challenge cannot finish an
// elevation, a presence entry cannot finish a payload-sign ceremony).
const (
	ceremonyPrefixRegister      = "webauthn-ceremony:register:"
	ceremonyPrefixPresence      = "webauthn-ceremony:presence:"
	ceremonyPrefixPresenceToken = "webauthn-ceremony:presence-token:"
	ceremonyPrefixElevate       = "webauthn-ceremony:elevate:"
	ceremonyPrefixPayloadSign   = "webauthn-ceremony:payload-sign:"
	ceremonyPrefixLogin         = "webauthn-ceremony:login:"
	ceremonyPrefixEnroll        = "webauthn-ceremony:enroll:"
	ceremonyPrefixEnrollKey     = "webauthn-ceremony:enroll-key:"
)

// SealedNonceKeyPrefixes returns the key prefixes of the pending records that the shared
// NonceStore keeps encrypted (run.NewSealedNonceStore): those bound to the content of a
// request. The others hold no request content.
func SealedNonceKeyPrefixes() []string {
	return []string{ceremonyPrefixPayloadSign, ceremonyPrefixPresence, ceremonyPrefixPresenceToken}
}

// RateCounterStore key prefixes for the cluster-shared throttles and the per-client
// passkey-login begin cap.
const (
	elevateThrottleKeyPrefix      = "webauthn-elevate:"
	passkeyLoginThrottleKeyPrefix = "passkey-login:"
	passkeyLoginBeginKeyPrefix    = "passkey-login-begin:"

	// webAuthnThrottleWindow is the fixed window for the shared failure counters. Equal to
	// webAuthnThrottleRecordRetention so the cluster path forgets failures on the same
	// schedule as the node-local one.
	webAuthnThrottleWindow = webAuthnThrottleRecordRetention

	// passkeyLoginBeginWindow is the window over which begin calls per client are counted.
	passkeyLoginBeginWindow = passkeyLoginCeremonyMaxAge * time.Second
)

// Wire structs. webauthn.SessionData and operatorpayload.Envelope are JSON-safe; the
// in-memory types carry unexported fields so each gets an exported-field twin.

type webAuthnPendingWire struct {
	Data    webauthn.SessionData   `json:"data"`
	Expires time.Time              `json:"expires"`
	Binding string                 `json:"binding"`
	Action  *presenceActionBinding `json:"action,omitempty"`
	// RelayRequestID is the cli_presence_request_id named at presence/begin (empty for
	// the browser step-up flow).
	RelayRequestID string `json:"relay_request_id,omitempty"`
	// TPMActivation is the root agent registration's TPM challenge state (Issue #6227).
	TPMActivation *tpmActivationState `json:"tpm_activation,omitempty"`
}

type passkeyLoginWire struct {
	Data         webauthn.SessionData `json:"data"`
	Expires      time.Time            `json:"expires"`
	AccountID    string               `json:"account_id"`
	Discoverable bool                 `json:"discoverable"`
	ClientKey    string               `json:"client_key"`
	// BeginWindowID names the begin-count window the begin was counted in (Issue #6519):
	// the window's start as the store holds it, in Unix nanoseconds (Issue #6524; before
	// that it was the window end). A ceremony begun before that change and finished after
	// it credits a key no begin reads, which fails closed: the begin keeps counting, and
	// no migration is needed.
	BeginWindowID int64 `json:"begin_window_id,omitempty"`
}

type presenceTokenWire struct {
	PrincipalID       string    `json:"principal_id"`
	Expires           time.Time `json:"expires"`
	BoundMethod       string    `json:"bound_method"`
	BoundPath         string    `json:"bound_path"`
	BoundBodyHash     string    `json:"bound_body_hash"`
	BoundPermissionID string    `json:"bound_permission_id"`
}

type webAuthnElevateWire struct {
	Data      webauthn.SessionData `json:"data"`
	Expires   time.Time            `json:"expires"`
	AccountID string               `json:"account_id"`
}

type operatorPayloadSignWire struct {
	Data      webauthn.SessionData     `json:"data"`
	Expires   time.Time                `json:"expires"`
	AccountID string                   `json:"account_id"`
	Envelope  operatorpayload.Envelope `json:"envelope"`
	Hash      [32]byte                 `json:"hash"`
	Version   int64                    `json:"version,omitempty"`
}

func (p *webAuthnPendingSession) toWire() webAuthnPendingWire {
	return webAuthnPendingWire{Data: p.data, Expires: p.expires, Binding: p.binding, Action: p.action, RelayRequestID: p.relayRequestID,
		TPMActivation: p.tpmActivation}
}

func (w webAuthnPendingWire) toSession() *webAuthnPendingSession {
	return &webAuthnPendingSession{data: w.Data, expires: w.Expires, binding: w.Binding, action: w.Action, relayRequestID: w.RelayRequestID,
		tpmActivation: w.TPMActivation}
}

func (p *passkeyLoginSession) toWire() passkeyLoginWire {
	return passkeyLoginWire{Data: p.data, Expires: p.expires, AccountID: p.accountID,
		Discoverable: p.discoverable, ClientKey: p.clientKey, BeginWindowID: p.beginWindowID}
}

func (w passkeyLoginWire) toSession() *passkeyLoginSession {
	return &passkeyLoginSession{data: w.Data, expires: w.Expires, accountID: w.AccountID,
		discoverable: w.Discoverable, clientKey: w.ClientKey, beginWindowID: w.BeginWindowID}
}

func (p *presenceTokenRecord) toWire() presenceTokenWire {
	return presenceTokenWire{PrincipalID: p.principalID, Expires: p.expires,
		BoundMethod: p.boundMethod, BoundPath: p.boundPath, BoundBodyHash: p.boundBodyHash,
		BoundPermissionID: p.boundPermissionID}
}

func (w presenceTokenWire) toRecord() *presenceTokenRecord {
	return &presenceTokenRecord{principalID: w.PrincipalID, expires: w.Expires,
		boundMethod: w.BoundMethod, boundPath: w.BoundPath, boundBodyHash: w.BoundBodyHash,
		boundPermissionID: w.BoundPermissionID}
}

// ceremonyOutcome is the result of taking a ceremony from the cluster store.
type ceremonyOutcome int

const (
	ceremonyOK          ceremonyOutcome = iota
	ceremonyNotFound                    // absent, already consumed, or expired
	ceremonyUnavailable                 // store unwired or erroring: refuse, response is the caller's 503
)

// webAuthnClusterMode reports whether this node serves a cluster, in which case the
// ceremony state and throttles must be cluster-shared.
func (s *Server) webAuthnClusterMode() bool {
	return s.haManager != nil && s.haManager.GetDeploymentMode() == ha.ClusterMode
}

// ceremonyNonceStore returns the wired NonceStore under the server lock.
func (s *Server) ceremonyNonceStore() business.NonceStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.nonceStore
}

// writeCeremonyUnavailable writes the fail-closed response for a ClusterMode request
// that could not reach the shared ceremony store.
func (s *Server) writeCeremonyUnavailable(w http.ResponseWriter) {
	s.writeErrorResponse(w, http.StatusServiceUnavailable,
		"WebAuthn ceremony store unavailable", "WEBAUTHN_CEREMONY_STORE_UNAVAILABLE")
}

// putClusterCeremony stores wire under prefix+id in the shared NonceStore with ttl.
// Callers must have checked webAuthnClusterMode. ceremonyUnavailable means nothing was
// stored and the request must be refused.
func (s *Server) putClusterCeremony(ctx context.Context, prefix, id string, wire any, ttl time.Duration) ceremonyOutcome {
	store := s.ceremonyNonceStore()
	if store == nil {
		s.logger.Error("WebAuthn ceremony store not wired in ClusterMode; refusing begin")
		return ceremonyUnavailable
	}
	entry, err := json.Marshal(wire)
	if err != nil {
		s.logger.Error("Failed to encode WebAuthn ceremony state",
			"error", logging.SanitizeLogValue(err.Error()))
		return ceremonyUnavailable
	}
	if err := store.PutNonce(ctx, prefix+id, entry, ttl); err != nil {
		s.logger.Error("Failed to store WebAuthn ceremony state",
			"error", logging.SanitizeLogValue(err.Error()))
		return ceremonyUnavailable
	}
	return ceremonyOK
}

// takeClusterCeremony atomically consumes prefix+id from the shared NonceStore and
// decodes it into a T. Single use cluster-wide: a second take on any node is
// ceremonyNotFound. The entry is consumed regardless of what the caller does next.
func takeClusterCeremony[T any](s *Server, ctx context.Context, prefix, id string) (*T, ceremonyOutcome) {
	store := s.ceremonyNonceStore()
	if store == nil {
		s.logger.Error("WebAuthn ceremony store not wired in ClusterMode; refusing finish")
		return nil, ceremonyUnavailable
	}
	entry, found, err := store.GetAndConsumeNonce(ctx, prefix+id)
	if err != nil {
		s.logger.Error("Failed to consume WebAuthn ceremony state",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, ceremonyUnavailable
	}
	if !found {
		return nil, ceremonyNotFound
	}
	var out T
	if err := json.Unmarshal(entry, &out); err != nil {
		// Consumed and unusable: refuse like an absent entry rather than expose detail.
		s.logger.Error("Failed to decode WebAuthn ceremony state",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, ceremonyNotFound
	}
	return &out, ceremonyOK
}

// --- per-ceremony helpers: route to the cluster store or the node-local map ---

// putPendingSession stores a registration/presence/enrol pending session.
func (s *Server) putPendingSession(ctx context.Context, local interface{ Store(k, v any) }, prefix, id string, sess *webAuthnPendingSession, ttl time.Duration) ceremonyOutcome {
	if s.webAuthnClusterMode() {
		return s.putClusterCeremony(ctx, prefix, id, sess.toWire(), ttl)
	}
	local.Store(id, sess)
	return ceremonyOK
}

// takePendingSession consumes a registration/presence/enrol pending session.
func (s *Server) takePendingSession(ctx context.Context, local interface{ LoadAndDelete(k any) (any, bool) }, prefix, id string) (*webAuthnPendingSession, ceremonyOutcome) {
	if s.webAuthnClusterMode() {
		w, out := takeClusterCeremony[webAuthnPendingWire](s, ctx, prefix, id)
		if out != ceremonyOK {
			return nil, out
		}
		return w.toSession(), ceremonyOK
	}
	raw, ok := local.LoadAndDelete(id)
	if !ok {
		return nil, ceremonyNotFound
	}
	sess, ok := raw.(*webAuthnPendingSession)
	if !ok {
		return nil, ceremonyNotFound
	}
	return sess, ceremonyOK
}

// putPresenceToken stores a minted presence token record keyed by token hash.
func (s *Server) putPresenceToken(ctx context.Context, tokenHash string, rec *presenceTokenRecord) ceremonyOutcome {
	if s.webAuthnClusterMode() {
		return s.putClusterCeremony(ctx, ceremonyPrefixPresenceToken, tokenHash, rec.toWire(), presenceTokenTTL)
	}
	s.presenceTokens.Store(tokenHash, rec)
	return ceremonyOK
}

// takePresenceToken consumes a presence token record (single use, any node).
func (s *Server) takePresenceToken(ctx context.Context, tokenHash string) (*presenceTokenRecord, ceremonyOutcome) {
	if s.webAuthnClusterMode() {
		w, out := takeClusterCeremony[presenceTokenWire](s, ctx, ceremonyPrefixPresenceToken, tokenHash)
		if out != ceremonyOK {
			return nil, out
		}
		return w.toRecord(), ceremonyOK
	}
	raw, ok := s.presenceTokens.LoadAndDelete(tokenHash)
	if !ok {
		return nil, ceremonyNotFound
	}
	rec, ok := raw.(*presenceTokenRecord)
	if !ok {
		return nil, ceremonyNotFound
	}
	return rec, ceremonyOK
}

// discardPresenceToken best-effort removes a just-minted token (persist-failure revert).
func (s *Server) discardPresenceToken(ctx context.Context, tokenHash string) {
	if s.webAuthnClusterMode() {
		if store := s.ceremonyNonceStore(); store != nil {
			_, _, _ = store.GetAndConsumeNonce(ctx, ceremonyPrefixPresenceToken+tokenHash)
		}
		return
	}
	s.presenceTokens.Delete(tokenHash)
}

// putElevateSession stores a step-up ceremony keyed by web session ID.
func (s *Server) putElevateSession(ctx context.Context, sessID string, sess *webAuthnElevateSession) ceremonyOutcome {
	if s.webAuthnClusterMode() {
		return s.putClusterCeremony(ctx, ceremonyPrefixElevate, sessID, webAuthnElevateWire{
			Data: sess.data, Expires: sess.expires, AccountID: sess.accountID}, webAuthnSessionTTL)
	}
	s.webAuthnElevateSessions.Store(sessID, sess)
	return ceremonyOK
}

// takeElevateSession consumes the step-up ceremony for sessID.
func (s *Server) takeElevateSession(ctx context.Context, sessID string) (*webAuthnElevateSession, ceremonyOutcome) {
	if s.webAuthnClusterMode() {
		w, out := takeClusterCeremony[webAuthnElevateWire](s, ctx, ceremonyPrefixElevate, sessID)
		if out != ceremonyOK {
			return nil, out
		}
		return &webAuthnElevateSession{data: w.Data, expires: w.Expires, accountID: w.AccountID}, ceremonyOK
	}
	raw, ok := s.webAuthnElevateSessions.LoadAndDelete(sessID)
	if !ok {
		return nil, ceremonyNotFound
	}
	sess, ok := raw.(*webAuthnElevateSession)
	if !ok {
		return nil, ceremonyNotFound
	}
	return sess, ceremonyOK
}

// putPayloadSignSession stores an operator-payload sign ceremony keyed by web session ID.
func (s *Server) putPayloadSignSession(ctx context.Context, sessID string, sess *operatorPayloadSignSession) ceremonyOutcome {
	if s.webAuthnClusterMode() {
		return s.putClusterCeremony(ctx, ceremonyPrefixPayloadSign, sessID, operatorPayloadSignWire{
			Data: sess.data, Expires: sess.expires, AccountID: sess.accountID,
			Envelope: sess.envelope, Hash: sess.hash, Version: sess.version}, webAuthnSessionTTL)
	}
	s.operatorPayloadSignSessions.Store(sessID, sess)
	return ceremonyOK
}

// takePayloadSignSession consumes the sign ceremony for sessID.
func (s *Server) takePayloadSignSession(ctx context.Context, sessID string) (*operatorPayloadSignSession, ceremonyOutcome) {
	if s.webAuthnClusterMode() {
		w, out := takeClusterCeremony[operatorPayloadSignWire](s, ctx, ceremonyPrefixPayloadSign, sessID)
		if out != ceremonyOK {
			return nil, out
		}
		return &operatorPayloadSignSession{data: w.Data, expires: w.Expires, accountID: w.AccountID,
			envelope: w.Envelope, hash: w.Hash, version: w.Version}, ceremonyOK
	}
	raw, ok := s.operatorPayloadSignSessions.LoadAndDelete(sessID)
	if !ok {
		return nil, ceremonyNotFound
	}
	sess, ok := raw.(*operatorPayloadSignSession)
	if !ok {
		return nil, ceremonyNotFound
	}
	return sess, ceremonyOK
}

// --- cluster-shared throttles ---

// throttleBlocked reports whether key is throttled. In ClusterMode the shared failure
// count is consulted first; whenever it does not itself block (miss, count below the
// first backoff tier, or a Peek error) the node-local record in m is read, because
// recordThrottleFailure writes there exactly when the shared counter could not take the
// failure. Same shape as checkSignThrottle.
func (s *Server) throttleBlocked(m *sync.Map, prefix, key string) (blocked bool, retryAfter time.Duration) {
	if s.webAuthnClusterMode() && s.rateCounterStore != nil {
		count, windowRemaining, found, err := s.rateCounterStore.Peek(
			context.Background(), prefix+key, webAuthnThrottleWindow)
		if err == nil && found {
			if delay := elevateBackoff(count); delay > 0 {
				if windowRemaining < delay {
					return true, windowRemaining
				}
				return true, delay
			}
		}
	}

	raw, ok := m.Load(key)
	if !ok {
		return false, 0
	}
	rec, ok := raw.(*elevateThrottleRecord)
	if !ok {
		return false, 0
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if !rec.nextAllowed.IsZero() && time.Now().Before(rec.nextAllowed) {
		return true, time.Until(rec.nextAllowed)
	}
	return false, 0
}

// recordThrottleFailure records one failed attempt against key. In ClusterMode it goes
// to the shared counter so failures spread across nodes accumulate into one count. When
// the store declines the key at its capacity backstop the key is denied (a node-local
// record at the longest cooldown tier); any other store error falls back to the
// ordinary node-local record, as recordSignFailure does.
func (s *Server) recordThrottleFailure(m *sync.Map, prefix, key string) {
	exhausted := false
	if s.webAuthnClusterMode() && s.rateCounterStore != nil {
		_, _, err := s.rateCounterStore.Increment(context.Background(), prefix+key, webAuthnThrottleWindow)
		if err == nil {
			return
		}
		exhausted = errors.Is(err, business.ErrRateCounterCapacityExhausted)
	}

	raw, _ := m.LoadOrStore(key, &elevateThrottleRecord{})
	rec := raw.(*elevateThrottleRecord)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.fails++
	rec.lastFailure = time.Now()
	if exhausted {
		rec.fails = max(rec.fails, webAuthnThrottleDenyFails)
	}
	if delay := elevateBackoff(rec.fails); delay > 0 {
		rec.nextAllowed = time.Now().Add(delay)
	}
}

// webAuthnThrottleDenyFails is a failure count in elevateBackoff's longest tier.
const webAuthnThrottleDenyFails = 12

// passkeyLoginBeginWindowDuration returns the effective begin-count window. A zero
// s.passkeyLoginBeginWindowOverride (the default) means passkeyLoginBeginWindow; tests
// shrink it so a begin window can elapse without waiting five minutes.
func (s *Server) passkeyLoginBeginWindowDuration() time.Duration {
	if s.passkeyLoginBeginWindowOverride > 0 {
		return s.passkeyLoginBeginWindowOverride
	}
	return passkeyLoginBeginWindow
}

// passkeyLoginCreditKey is the RateCounterStore key counting successful logins whose
// begin was counted for clientKey in the begin window named windowID.
func passkeyLoginCreditKey(clientKey string, windowID int64) string {
	return passkeyLoginBeginKeyPrefix + "client-ok:" + clientKey + ":" + strconv.FormatInt(windowID, 10)
}

// reservePasskeyLoginBegin counts one begin for clientKey, and one globally, in the
// shared RateCounterStore over the begin window (passkeyLoginBeginWindow). Issue #4527:
// in ClusterMode the node-local "currently pending" gauge cannot be released by a
// finish on another node, so the cap counts begins in the window instead.
//
// Issue #6519: a begin that ends in a successful login is given back, so the per-client
// cap counts only begins that did not end in a successful login (abandoned begins and
// begins whose finish failed). RateCounterStore has no decrement, so successes are
// counted on a second key (creditPasskeyLoginSuccess) named by the begin window's
// identity (the store's window start, from IncrementWindow), and the cap compares begins
// minus successes of the same window. Returns the
// capped result, or passkeyLoginStored when within limits, and the identity of the
// client's begin window (zero when clientKey is empty, which counts no per-client begin)
// for the caller to carry in the stored ceremony. The global counter is not credited.
// A begin refused here, whether by a cap or by a store error after it was counted, gives
// its per-client count back at once, as a single node releases its slot. A store error
// (including capacity exhaustion) refuses the begin.
func (s *Server) reservePasskeyLoginBegin(clientKey string) (passkeyLoginStoreResult, int64, error) {
	if s.rateCounterStore == nil {
		return passkeyLoginStored, 0, errCeremonyCounterUnavailable
	}
	ctx := context.Background()
	window := s.passkeyLoginBeginWindowDuration()
	var windowID int64
	if clientKey != "" {
		n, windowStart, err := s.rateCounterStore.IncrementWindow(ctx, passkeyLoginBeginKeyPrefix+"client:"+clientKey, window)
		if err != nil {
			return passkeyLoginStored, 0, err
		}
		// The store's own window start: identical for every begin in the window on
		// every node, whatever that node's clock reads (Issue #6524).
		windowID = windowStart.UnixNano()
		// Successes of this window only: the key embeds the window identity, so a success
		// credited against an earlier window is never read here. The credit can never
		// exceed the begins counted in its own window, since only a stored ceremony
		// credits and each is consumed once; min keeps that explicit.
		ok, _, _, err := s.rateCounterStore.Peek(ctx, passkeyLoginCreditKey(clientKey, windowID), window)
		if err != nil {
			// The begin was counted but is refused with no ceremony stored: give it back.
			s.creditPasskeyLoginBegin(clientKey, windowID)
			return passkeyLoginStored, 0, err
		}
		if int64(n)-min(int64(ok), int64(n)) > s.passkeyLoginSessionClientCapacity() {
			// A refused begin stores no ceremony, so it holds no slot, as on a single
			// node: give its count back so only stored, unfinished begins remain.
			s.creditPasskeyLoginBegin(clientKey, windowID)
			return passkeyLoginStoreClientCapped, 0, nil
		}
	}
	n, _, err := s.rateCounterStore.Increment(ctx, passkeyLoginBeginKeyPrefix+"global", window)
	if err != nil {
		s.creditPasskeyLoginBegin(clientKey, windowID)
		return passkeyLoginStored, 0, err
	}
	if int64(n) > s.passkeyLoginSessionCapacity() {
		s.creditPasskeyLoginBegin(clientKey, windowID)
		return passkeyLoginStoreGlobalCapped, 0, nil
	}
	return passkeyLoginStored, windowID, nil
}

// creditPasskeyLoginBegin gives back one per-client begin counted in the window named
// windowID. A no-op when no per-client begin was counted (windowID zero). A store
// failure is logged and leaves the begin counting, which only errs towards refusing.
func (s *Server) creditPasskeyLoginBegin(clientKey string, windowID int64) {
	if clientKey == "" || windowID == 0 {
		return
	}
	_, _, err := s.rateCounterStore.Increment(context.Background(),
		passkeyLoginCreditKey(clientKey, windowID), s.passkeyLoginBeginWindowDuration())
	if err != nil {
		s.logger.Warn("Passkey login begin credit not recorded; the begin keeps counting",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// creditPasskeyLoginSuccess gives back the per-client begin that pending's ceremony
// counted, after the login it began completed (assertion verified and session issued).
// It credits only pending.clientKey, only against pending.beginWindowID, so a ceremony
// that finishes after its begin window elapsed credits a key no later begin reads. It
// credits nothing for a ceremony with no counted begin. Single use per ceremony because
// takeClusterCeremony consumes the entry atomically. A store failure never fails the
// login, which has already succeeded: the begin simply keeps counting.
func (s *Server) creditPasskeyLoginSuccess(pending *passkeyLoginSession) {
	if !s.webAuthnClusterMode() || s.rateCounterStore == nil {
		return
	}
	s.creditPasskeyLoginBegin(pending.clientKey, pending.beginWindowID)
}

var errCeremonyCounterUnavailable = errors.New("rate counter store not wired")
