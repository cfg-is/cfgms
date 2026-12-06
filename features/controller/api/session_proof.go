// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Device-bound sessions (ADR-014 Amendment 1, Issue #6648): reading and verifying the
// DPoP proof of a request. The proof's signature, method, URL, token hash and age are
// checked here; pkg/session compares the key with the session's and spends the proof's
// one-time ID.
package api

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// dpopAuthPrefix starts the Authorization header of a device-bound bearer session.
const dpopAuthPrefix = dpop.AuthScheme + " "

// codeInvalidProof is the error code of a session-issuing request that came without a
// usable proof. A request that carries a session never gets it: there every refusal is
// the generic invalid-session answer (ADR-014 Amendment 1, A1.8).
const codeInvalidProof = "INVALID_DPOP_PROOF"

// authorizationToken returns the value of an Authorization header with the given
// scheme prefix ("Bearer " or dpopAuthPrefix), or "" when the header has another scheme.
func authorizationToken(r *http.Request, prefix string) string {
	header := r.Header.Get("Authorization")
	if prefix == dpopAuthPrefix {
		rest, _ := hasAuthScheme(header, dpop.AuthScheme)
		return rest
	}
	if !strings.HasPrefix(header, prefix) {
		return ""
	}
	return strings.TrimPrefix(header, prefix)
}

// hasAuthScheme reports whether header starts with the auth scheme followed by one
// space, matching the scheme case-insensitively (RFC 7235), and returns the rest.
func hasAuthScheme(header, scheme string) (rest string, ok bool) {
	n := len(scheme) + 1
	if len(header) < n || header[n-1] != ' ' || !strings.EqualFold(header[:n-1], scheme) {
		return "", false
	}
	return header[n:], true
}

// isDPoPScheme reports whether header uses the DPoP scheme, in any letter case.
func isDPoPScheme(header string) bool {
	_, ok := hasAuthScheme(header, dpop.AuthScheme)
	return ok
}

// requestSessionCredential returns the credential a proof's "ath" claim must cover for
// this request: the value of an Authorization header with the DPoP or Bearer scheme (a
// session token, or the verifier of a cli-login collect), else the web session cookie,
// else "". A request with an API key header carries no such credential. cfg applies
// the same rule when it makes the proof, on every endpoint, session-issuing ones
// included.
func requestSessionCredential(r *http.Request) string {
	for _, prefix := range []string{dpopAuthPrefix, "Bearer "} {
		if token := authorizationToken(r, prefix); token != "" {
			return token
		}
	}
	if r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
		return ""
	}
	if cookie, err := r.Cookie(cookieWebSession); err == nil {
		return cookie.Value
	}
	return ""
}

// requestURL returns the absolute URL the client asked this server for, without query:
// what a proof's "htu" claim must name. The REST listener serves TLS only; a request
// with no TLS state (a handler test) reads as http.
func requestURL(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + r.Host + r.URL.EscapedPath()
}

// answersTo reports whether hostport, the Host of a request, names this controller: a
// name its public API certificate covers, or the host of the configured external_url
// (a server that has not loaded its certificate knows only that one). The port is not
// compared. A proof is accepted only for such a host: the Host header is chosen by the
// client, so without this check a host that a cfg user was tricked into talking to
// could pass the user's proofs on to the real controller under its own name
// (RFC 9449 section 11.1). Every name of the certificate counts, because those are
// exactly the names a client that verifies TLS can have reached this controller
// under; a certificate shared with other hosts (a wildcard) therefore vouches for
// them too, which is the operator's choice when issuing it.
func (s *Server) answersTo(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return false
	}
	if s.publicAPILeaf != nil && s.publicAPILeaf.VerifyHostname(host) == nil {
		return true
	}
	if s.cfg == nil || s.cfg.ExternalURL == "" {
		return false
	}
	external, err := url.Parse(s.cfg.ExternalURL)
	return err == nil && strings.EqualFold(external.Hostname(), host)
}

// sessionKeyAlgorithms returns the device key algorithms this controller accepts
// (ADR-014 Amendment 1, A1.5): the configured allowlist, or the default one.
func (s *Server) sessionKeyAlgorithms() []string {
	if len(s.sessionKeyAlgs) > 0 {
		return s.sessionKeyAlgs
	}
	return session.DefaultKeyAlgorithms()
}

// proofNow is the clock a proof's age is measured with.
func (s *Server) proofNow() time.Time {
	if s.proofClock != nil {
		return s.proofClock()
	}
	return time.Now()
}

// requestProof verifies the DPoP proof of r for the session credential token ("" when
// the request carries none). It returns nil, nil when the request has no DPoP header,
// and dpop.ErrInvalidProof when it has more than one, when the request's host is not a
// name this controller answers to, or when the proof fails any check. The
// reason is logged at debug level and never returned to the client.
func (s *Server) requestProof(r *http.Request, token string) (*session.Proof, error) {
	values := r.Header.Values(dpop.HeaderName)
	if len(values) == 0 {
		return nil, nil
	}
	if len(values) > 1 || !s.answersTo(r.Host) {
		return nil, dpop.ErrInvalidProof
	}
	verified, err := dpop.Verify(values[0], dpop.Expect{
		Method:     r.Method,
		URL:        requestURL(r),
		Token:      token,
		Now:        s.proofNow(),
		Algorithms: s.sessionKeyAlgorithms(),
	})
	if err != nil {
		s.logger.Debug("Session proof refused", "reason", logging.SanitizeLogValue(err.Error()))
		return nil, err
	}
	return session.ProofOf(verified, token), nil
}

// withRequestProof returns ctx carrying the proof of r for token when r has a valid
// one. A missing or invalid proof leaves ctx as it is: the session manager then
// refuses a session that has a device key and accepts one that has none, so a browser
// session is never affected by this header.
func (s *Server) withRequestProof(ctx context.Context, r *http.Request, token string) context.Context {
	proof, err := s.requestProof(r, token)
	if err != nil || proof == nil {
		return ctx
	}
	return session.WithProof(ctx, proof)
}

// issuanceProof handles the proof of a request that creates a session or lodges a
// login. It returns the verified, spent proof; nil with ok true when the request
// carries no DPoP header; and ok false after it has written the refusal for a proof
// that is invalid or was used before.
func (s *Server) issuanceProof(w http.ResponseWriter, r *http.Request, mgr session.Manager) (proof *session.Proof, ok bool) {
	// A request authenticated by a session already had its proof verified by the
	// middleware, which is the only code that puts one in the request context and
	// builds it from this request's own DPoP header. That proof is reused: when the
	// session has a device key its ID is already spent and ConsumeProof accepts the
	// same object again; a second object from the same header would be refused.
	var err error
	if proof = session.ProofFromContext(r.Context()); proof == nil {
		proof, err = s.requestProof(r, requestSessionCredential(r))
	}
	if err == nil && proof != nil {
		err = mgr.ConsumeProof(r.Context(), proof)
	}
	if err != nil {
		s.writeProofRefusal(w)
		return nil, false
	}
	return proof, true
}

// cliIssuanceProof is issuanceProof for a request that creates a cfg session or lodges
// a cfg login. On a controller whose cfg sessions must be device-bound (production
// wiring, ADR-014 Amendment 1, A1.1 and A1.3) a request without a proof is refused here,
// before anything is issued or stored, with the same answer as an invalid proof; the
// session manager would refuse the keyless session too, but the answer must not depend
// on where it is refused.
func (s *Server) cliIssuanceProof(w http.ResponseWriter, r *http.Request) (*session.Proof, bool) {
	proof, ok := s.issuanceProof(w, r, s.sessionManager)
	if ok && proof == nil && s.cliSessionsRequireKey {
		s.writeProofRefusal(w)
		return nil, false
	}
	return proof, ok
}

// writeProofRefusal answers a session-issuing request whose proof is missing or
// unusable. It names the accepted algorithms (RFC 9449 section 5.1 form) so cfg can
// pick a key of an allowed algorithm; it does not say which check failed.
func (s *Server) writeProofRefusal(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", dpop.AuthScheme+` algs="`+strings.Join(s.sessionKeyAlgorithms(), " ")+`"`)
	s.writeErrorResponse(w, http.StatusUnauthorized, "Device key proof missing or invalid", codeInvalidProof)
}
