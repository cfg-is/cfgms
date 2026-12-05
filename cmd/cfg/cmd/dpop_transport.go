// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// proofRefusedCode is the API error code of a request whose DPoP proof the controller
// refused at sign-in.
const proofRefusedCode = "INVALID_DPOP_PROOF"

// clockMargin is how far toward retrying the retry decision leans, and the difference
// of clocks below which the client does not change the offset it uses: the Date header
// has one-second resolution.
const clockMargin = time.Second

// clockState is the controller's clock minus this host's clock as last learned
// (ADR-014 Amendment 1, A1.6).
type clockState struct {
	mu     sync.Mutex
	offset time.Duration
	notify func(offset time.Duration)
}

// clockOffset returns the controller's clock minus this host's clock as the client now
// holds it. A sign-in flow copies it into the session record it stores.
func (c *APIClient) clockOffset() time.Duration {
	c.clock.mu.Lock()
	defer c.clock.mu.Unlock()
	return c.clock.offset
}

// controllerNow is the controller's time by the client's offset.
func (c *APIClient) controllerNow() time.Time {
	return time.Now().Add(c.clockOffset())
}

// observeDate learns the clock offset from the Date header of a controller response
// received at arrival. Date is truncated to the second, so half a second is added to
// centre the estimate. The offset changes, and the callback runs, only when the
// estimate differs from the one in use by more than clockMargin.
func (c *APIClient) observeDate(resp *http.Response, arrival time.Time) {
	date, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return
	}
	observed := date.Add(500 * time.Millisecond).Sub(arrival)
	c.clock.mu.Lock()
	diff := observed - c.clock.offset
	changed := diff > clockMargin || diff < -clockMargin
	notify := c.clock.notify
	if changed {
		c.clock.offset = observed
	}
	c.clock.mu.Unlock()
	if changed && notify != nil {
		notify(observed)
	}
}

// proofOutsideWindow reports whether a proof made at iat would be refused by the
// controller's freshness window at its time as the client now knows it. It leans a
// second toward true, so a clock that is only just inside the window is still retried.
func (c *APIClient) proofOutsideWindow(iat time.Time) bool {
	now := c.controllerNow()
	return iat.After(now.Add(dpop.MaxFuture-clockMargin)) || iat.Before(now.Add(clockMargin-dpop.MaxAge))
}

// dpopTransport adds a DPoP proof to every request. It wraps the client's real
// transport, so the proof is made for the request exactly as it is sent: the cookies
// of the jar are already on it.
type dpopTransport struct {
	base   http.RoundTripper
	client *APIClient
}

// RoundTrip signs a copy of req (the caller's request is never changed) and sends it.
// A 401 that the controller's clock explains (the proof was too old or too far ahead)
// is sent once more with a proof on the corrected time.
func (t *dpopTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	iat := t.client.controllerNow()
	resp, err := t.sendSigned(req, iat)
	if err != nil {
		return nil, err
	}
	t.client.observeDate(resp, time.Now())
	if resp.StatusCode != http.StatusUnauthorized || !t.client.proofOutsideWindow(iat) || !refusesSessionOrProof(resp) {
		return resp, nil
	}
	retry, ok := replayable(req)
	if !ok {
		return resp, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	second, err := t.sendSigned(retry, t.client.controllerNow())
	if err != nil {
		return nil, err
	}
	t.client.observeDate(second, time.Now())
	return second, nil
}

// refusesSessionOrProof reports whether a 401 is the controller refusing the session or
// its proof (what a stale proof causes), as opposed to a step-up challenge or a
// handler's own refusal, which a new proof cannot change. It reads the error code
// without consuming the body for the caller.
func refusesSessionOrProof(resp *http.Response) bool {
	if strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "CFGMS-StepUp") {
		return false
	}
	switch peekAPIErrorCode(resp) {
	case "INVALID_SESSION_TOKEN", proofRefusedCode, "SESSION_INVALID":
		return true
	}
	return false
}

// sendSigned sends a clone of req carrying a proof made at iat.
func (t *dpopTransport) sendSigned(req *http.Request, iat time.Time) (*http.Response, error) {
	key := t.client.currentDeviceKey()
	if key == nil {
		return nil, fmt.Errorf("dpop: the client holds no device key")
	}
	proof, err := dpop.Sign(key.signer, dpop.Request{
		Method: req.Method,
		URL:    req.URL.String(),
		Token:  proofCredential(req),
		Time:   iat,
	})
	if err != nil {
		return nil, fmt.Errorf("dpop: make proof: %w", err)
	}
	clone := req.Clone(req.Context())
	clone.Header.Set(dpop.HeaderName, proof)
	return t.base.RoundTrip(clone)
}

// replayable returns a copy of req with a fresh body, or false when the body cannot be
// read again.
func replayable(req *http.Request) (*http.Request, bool) {
	retry := req.Clone(req.Context())
	if req.Body == nil || req.Body == http.NoBody {
		return retry, true
	}
	if req.GetBody == nil {
		return nil, false
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, false
	}
	retry.Body = body
	return retry, true
}

// proofCredential returns what the proof's token hash covers, by the controller's
// rule: the value of an Authorization header of the DPoP or Bearer scheme, else the
// web session cookie, else nothing. A request with another Authorization scheme or an
// API key header carries no such credential.
func proofCredential(req *http.Request) string {
	header := req.Header.Get("Authorization")
	for _, scheme := range []string{dpop.AuthScheme + " ", "Bearer "} {
		if len(header) > len(scheme) && strings.EqualFold(header[:len(scheme)], scheme) {
			return header[len(scheme):]
		}
	}
	if header != "" || req.Header.Get("X-API-Key") != "" {
		return ""
	}
	if cookie, err := req.Cookie(webSessionCookieName); err == nil {
		return cookie.Value
	}
	return ""
}

// withProofRefusal turns the generic error of a 401 INVALID_DPOP_PROOF response into a
// *proofRefusedError that keeps the generic text and carries the algorithms the
// controller accepts; any other response keeps generic. body is the response body
// already read. The web login ceremony calls it too.
func withProofRefusal(resp *http.Response, body []byte, generic error) error {
	if resp.StatusCode != http.StatusUnauthorized || apiErrorCodeFrom(bytes.NewReader(body)) != proofRefusedCode {
		return generic
	}
	return &proofRefusedError{algorithms: challengeAlgorithms(resp.Header.Get("WWW-Authenticate")), message: generic.Error()}
}

// challengeAlgorithms reads the algs parameter of a "DPoP algs="ES384 ES256"" challenge.
func challengeAlgorithms(challenge string) []string {
	rest, ok := strings.CutPrefix(challenge, dpop.AuthScheme+" ")
	if !ok {
		return nil
	}
	_, after, ok := strings.Cut(rest, `algs="`)
	if !ok {
		return nil
	}
	list, _, ok := strings.Cut(after, `"`)
	if !ok {
		return nil
	}
	return strings.Fields(list)
}
