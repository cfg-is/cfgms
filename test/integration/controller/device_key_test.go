// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// deviceKey is the private key of one cfg process (a device-bound session): every
// request of a bound session carries a DPoP proof made with it.
type deviceKey struct {
	key *ecdsa.PrivateKey
}

func newDeviceKey(t *testing.T) *deviceKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return &deviceKey{key: k}
}

// prove sets the DPoP header on req just before it is sent. The proof's token is the
// Authorization credential (DPoP or Bearer scheme) or, failing that, the session cookie
// the client's jar will send for the URL. A nil key sends no proof.
func (k *deviceKey) prove(t *testing.T, c *http.Client, req *http.Request) {
	t.Helper()
	if k == nil {
		return
	}
	token := ""
	if auth := req.Header.Get("Authorization"); auth != "" {
		if scheme, cred, ok := strings.Cut(auth, " "); ok &&
			(strings.EqualFold(scheme, "DPoP") || strings.EqualFold(scheme, "Bearer")) {
			token = cred
		}
	} else if c != nil && c.Jar != nil {
		for _, ck := range c.Jar.Cookies(req.URL) {
			if ck.Name == swaCookieSession {
				token = ck.Value
			}
		}
	}
	proof, err := dpop.Sign(k.key, dpop.Request{Method: req.Method, URL: req.URL.String(), Token: token, Time: time.Now()})
	require.NoError(t, err)
	req.Header.Set(dpop.HeaderName, proof)
}
