// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Helpers for the device-bound session tests of the web and cli-login channels
// (ADR-014 Amendment 1, Issue #6648): a client that signs DPoP proofs the way cfg does.
package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// sbHost is the origin of every request these tests build and the one a proof's URL
// names. Its host is the external_url host of the test server (setupTestServer), a name
// the controller answers to.
const sbHost = "http://localhost:8080"

func sbNewKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func sbThumbprint(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	thumb, err := dpop.Thumbprint(&key.PublicKey)
	require.NoError(t, err)
	return thumb
}

// sbProofAt signs a proof for method and path (on sbHost) covering token, made at at.
func sbProofAt(t *testing.T, key *ecdsa.PrivateKey, method, path, token string, at time.Time) string {
	t.Helper()
	proof, err := dpop.Sign(key, dpop.Request{Method: method, URL: sbHost + path, Token: token, Time: at})
	require.NoError(t, err)
	return proof
}

// sbProof signs a proof made now.
func sbProof(t *testing.T, key *ecdsa.PrivateKey, method, path, token string) string {
	t.Helper()
	return sbProofAt(t, key, method, path, token, time.Now())
}

// sbSessionCookie returns the session cookie value a response set, "" when it set none.
func sbSessionCookie(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieWebSession && c.MaxAge >= 0 {
			return c.Value
		}
	}
	return ""
}

// sbErrorBody decodes a response body without its timestamp, so two refusals compare equal.
func sbErrorBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	delete(body, "timestamp")
	return body
}

func sbErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	body := sbErrorBody(t, rec)
	errObj, _ := body["error"].(map[string]interface{})
	code, _ := errObj["code"].(string)
	return code
}

// sbAuthenticated runs one request through authenticationMiddleware and returns the response.
func sbAuthenticated(srv *Server, req *http.Request) *httptest.ResponseRecorder {
	handler := srv.authenticationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}
