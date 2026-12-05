// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// testSessionCookieName is the controller's web session cookie.
const testSessionCookieName = "__Host-cfgms_session"

// proofVerifier is the controller's side of device binding for the handwritten test
// servers of this package: the real dpop.Verify, a memory of used proof IDs and a clock
// a test can move. It is not a mock of a CFGMS component: the verification is the
// production code.
type proofVerifier struct {
	mu         sync.Mutex
	seen       map[string]struct{}
	skew       time.Duration
	algorithms []string
}

func newProofVerifier() *proofVerifier {
	return &proofVerifier{seen: map[string]struct{}{}, algorithms: []string{dpop.AlgES384, dpop.AlgES256}}
}

// setSkew moves the verifier's clock by d against this host's clock.
func (v *proofVerifier) setSkew(d time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.skew = d
}

// setAlgorithms replaces the accepted algorithms.
func (v *proofVerifier) setAlgorithms(algorithms ...string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.algorithms = algorithms
}

// now is the verifier's clock. A test server that models the controller's clock also
// writes it into the Date header of its responses (writeDate).
func (v *proofVerifier) now() time.Time {
	v.mu.Lock()
	defer v.mu.Unlock()
	return time.Now().Add(v.skew)
}

// writeDate sets the Date header of a response to the verifier's clock, as a
// controller whose clock is skewed would.
func (v *proofVerifier) writeDate(w http.ResponseWriter) {
	w.Header().Set("Date", v.now().UTC().Format(http.TimeFormat))
}

// acceptedAlgorithms returns the algs value a controller puts in WWW-Authenticate.
func (v *proofVerifier) acceptedAlgorithms() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return strings.Join(v.algorithms, " ")
}

// requestCredential applies the controller's rule for what a proof's token hash
// covers: an Authorization header of the DPoP or Bearer scheme, else the session
// cookie, else nothing; a request with another Authorization scheme or an API key
// header carries none (requestSessionCredential in features/controller/api).
func requestCredential(r *http.Request) string {
	header := r.Header.Get("Authorization")
	for _, scheme := range []string{"DPoP ", "Bearer "} {
		if len(header) > len(scheme) && strings.EqualFold(header[:len(scheme)], scheme) {
			return header[len(scheme):]
		}
	}
	if header != "" || r.Header.Get("X-API-Key") != "" {
		return ""
	}
	if cookie, err := r.Cookie(testSessionCookieName); err == nil {
		return cookie.Value
	}
	return ""
}

// errNoProof reports a request without a DPoP header.
var errNoProof = errors.New("request carries no DPoP proof")

// check verifies the DPoP proof of r as the controller does (one header, this
// request's method, URL and credential, the verifier's clock, one use) and returns the
// thumbprint and algorithm of the key that signed it.
func (v *proofVerifier) check(r *http.Request) (thumbprint, algorithm string, err error) {
	values := r.Header.Values(dpop.HeaderName)
	if len(values) == 0 {
		return "", "", errNoProof
	}
	if len(values) > 1 {
		return "", "", dpop.ErrInvalidProof
	}
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	v.mu.Lock()
	algorithms := append([]string(nil), v.algorithms...)
	now := time.Now().Add(v.skew)
	v.mu.Unlock()
	verified, err := dpop.Verify(values[0], dpop.Expect{
		Method:     r.Method,
		URL:        scheme + "://" + r.Host + r.URL.EscapedPath(),
		Token:      requestCredential(r),
		Now:        now,
		Algorithms: algorithms,
	})
	if err != nil {
		return "", "", err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	id := verified.Thumbprint + "\x00" + verified.ID
	if _, used := v.seen[id]; used {
		return "", "", dpop.ErrInvalidProof
	}
	v.seen[id] = struct{}{}
	return verified.Thumbprint, verified.Algorithm, nil
}

// newTestDeviceKey makes a device key of the strongest algorithm.
func newTestDeviceKey(t *testing.T) *deviceKey {
	t.Helper()
	key, err := newDeviceKey(deviceKeyAlgorithms[0])
	require.NoError(t, err)
	return key
}
