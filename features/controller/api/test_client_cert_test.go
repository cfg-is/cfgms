// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/pkg/cert"
)

// clientCertSigner is the signing call that *cert.Manager and *cert.CA share.
type clientCertSigner interface {
	SignClientCertificateRequest(pubKey crypto.PublicKey, config *cert.ClientCertConfig) (*cert.Certificate, error)
}

// issueTestClientCert issues a client certificate over a new ECDSA P-256 key, the
// kind a steward makes for itself. It is for a certificate that is only an
// identity. The returned certificate carries the key; no certificate store does.
//
//duplication:justified cmd/steward/test_ca_pool_test.go -- a test helper of package main cannot be imported
func issueTestClientCert(t *testing.T, signer clientCertSigner, config *cert.ClientCertConfig) *cert.Certificate {
	t.Helper()
	key, err := registration.GenerateStewardKeypair()
	require.NoError(t, err)
	issued, err := signer.SignClientCertificateRequest(&key.PublicKey, config)
	require.NoError(t, err)
	keyPEM, err := registration.EncodeECDSAPrivateKeyPEM(key)
	require.NoError(t, err)
	issued.PrivateKeyPEM = []byte(keyPEM)
	return issued
}

// operatorKeys holds the RSA keys of this test process that no test holds.
var operatorKeys struct {
	sync.Mutex
	free []*rsa.PrivateKey
}

// issueTestOperatorCert issues a client certificate over an RSA-2048 key, for a
// test that needs one, such as an operator's payload signature. No other live test holds the
// key. The returned certificate carries the key; no certificate store does.
func issueTestOperatorCert(t *testing.T, signer clientCertSigner, config *cert.ClientCertConfig) *cert.Certificate {
	t.Helper()
	key := borrowOperatorKey(t)
	issued, err := signer.SignClientCertificateRequest(&key.PublicKey, config)
	require.NoError(t, err)
	issued.PrivateKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return issued
}

// borrowOperatorKey returns a free key, or a new one when none is free. The key
// is free again when t ends.
func borrowOperatorKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	operatorKeys.Lock()
	var key *rsa.PrivateKey
	if n := len(operatorKeys.free); n > 0 {
		key, operatorKeys.free = operatorKeys.free[n-1], operatorKeys.free[:n-1]
	}
	operatorKeys.Unlock()
	if key == nil {
		var err error
		key, err = rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		operatorKeys.Lock()
		defer operatorKeys.Unlock()
		operatorKeys.free = append(operatorKeys.free, key)
	})
	return key
}
