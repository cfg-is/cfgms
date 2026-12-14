// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// selectAuthenticatorVia selects name the way an operator does: via "flag" sets
// --authenticator with CFGMS_AUTHENTICATOR empty, via "env" sets only CFGMS_AUTHENTICATOR.
func selectAuthenticatorVia(t *testing.T, via, name string) {
	t.Helper()
	orig := authenticatorSelection
	t.Cleanup(func() { authenticatorSelection = orig })
	switch via {
	case "flag":
		authenticatorSelection = name
		t.Setenv("CFGMS_AUTHENTICATOR", "")
	case "env":
		authenticatorSelection = ""
		t.Setenv("CFGMS_AUTHENTICATOR", name)
	default:
		t.Fatalf("unknown selection %q", via)
	}
}

func TestResolveSigningCredentialRef_Authenticator(t *testing.T) {
	require.Equal(t, "CFGMS_AUTHENTICATOR", authenticatorEnvVar)

	for _, via := range []string{"flag", "env"} {
		t.Run(via, func(t *testing.T) {
			t.Run("connect session of another connection is not used", func(t *testing.T) {
				env := newSigningTestEnv(t)
				env.connect(t, "conn-a")
				selectAuthenticatorVia(t, via, "A")

				ref, err := resolveSigningCredentialRef()
				require.NoError(t, err)
				assert.Equal(t, "signing-key.authenticator.A", ref.KeyName)
				assert.Equal(t, "A", ref.Authenticator)
				assert.Empty(t, ref.Connection)
			})

			t.Run("no session does not fall back to the legacy name", func(t *testing.T) {
				newSigningTestEnv(t)
				selectAuthenticatorVia(t, via, "A")

				ref, err := resolveSigningCredentialRef()
				require.NoError(t, err)
				assert.Equal(t, "signing-key.authenticator.A", ref.KeyName)
				assert.NotEqual(t, signingCredentialName, ref.KeyName)
			})

			t.Run("two authenticators resolve different credentials", func(t *testing.T) {
				env := newSigningTestEnv(t)
				env.connect(t, "conn-a")

				selectAuthenticatorVia(t, via, "A")
				refA, err := resolveSigningCredentialRef()
				require.NoError(t, err)
				selectAuthenticatorVia(t, via, "B")
				refB, err := resolveSigningCredentialRef()
				require.NoError(t, err)

				assert.Equal(t, "signing-key.authenticator.B", refB.KeyName)
				assert.NotEqual(t, refA.KeyName, refB.KeyName)
				assert.NotEqual(t, refA.CertPath, refB.CertPath)
				assert.Equal(t, filepath.Join(env.configDir, "cfgms", "signing-cert.authenticator.A.pem"), refA.CertPath)
				assert.True(t, strings.HasSuffix(filepath.ToSlash(refA.CertPath), "cfgms/signing-cert.authenticator.A.pem"), refA.CertPath)
			})

			t.Run("explicit selector wins", func(t *testing.T) {
				env := newSigningTestEnv(t)
				env.connect(t, "conn-a")
				selectAuthenticatorVia(t, via, "A")
				signingCredentialSelector = "X"

				ref, err := resolveSigningCredentialRef()
				require.NoError(t, err)
				assert.Equal(t, "X", ref.KeyName)
				assert.Empty(t, ref.Authenticator)
			})

			t.Run("invalid authenticator name is refused", func(t *testing.T) {
				newSigningTestEnv(t)
				selectAuthenticatorVia(t, via, "../x")
				want := validateAuthenticatorName("../x")
				require.Error(t, want)

				_, err := resolveSigningCredentialRef()
				require.Error(t, err)
				assert.Equal(t, want.Error(), err.Error())
			})

			t.Run("stored session is not read", func(t *testing.T) {
				env := newSigningTestEnv(t)
				require.NoError(t, env.sessions.StoreSecret(context.Background(),
					&interfaces.SecretRequest{Key: sessionTokenKey, Value: "not a session record"}))

				_, err := resolveSigningCredentialRef()
				require.Error(t, err, "without an authenticator the undecodable session record is read")

				selectAuthenticatorVia(t, via, "A")
				ref, err := resolveSigningCredentialRef()
				require.NoError(t, err)
				assert.Equal(t, "signing-key.authenticator.A", ref.KeyName)
			})
		})
	}

	t.Run("no authenticator: unchanged", func(t *testing.T) {
		env := newSigningTestEnv(t)
		require.Empty(t, authenticatorSelection)
		require.Empty(t, os.Getenv("CFGMS_AUTHENTICATOR"))

		ref, err := resolveSigningCredentialRef()
		require.NoError(t, err)
		assert.Equal(t, signingCredentialName, ref.KeyName)
		assert.Empty(t, ref.Authenticator)

		env.connect(t, "conn-a")
		ref, err = resolveSigningCredentialRef()
		require.NoError(t, err)
		assert.Equal(t, "signing-key.conn-a", ref.KeyName)
		assert.Equal(t, "conn-a", ref.Connection)
		assert.Empty(t, ref.Authenticator)
	})
}

func TestLoadSigningCredential_Authenticator(t *testing.T) {
	env := newSigningTestEnv(t)
	env.connect(t, "conn-a")
	// Credentials an authenticator must never sign with.
	env.issue(t, signingCredentialName, "")
	env.issue(t, "signing-key.conn-a", "")
	privA := env.issue(t, "signing-key.authenticator.A", "")

	selectAuthenticatorVia(t, "flag", "A")
	key, certPEM, err := loadSigningCredential()
	require.NoError(t, err)
	gotKey, ok := key.(*ecdsa.PrivateKey)
	require.True(t, ok, "key type %T", key)
	assert.True(t, gotKey.Equal(privA), "the authenticator's own key is loaded")
	wantCert, err := os.ReadFile(filepath.Join(env.configDir, "cfgms", "signing-cert.authenticator.A.pem"))
	require.NoError(t, err)
	assert.Equal(t, wantCert, certPEM)

	selectAuthenticatorVia(t, "flag", "B")
	_, _, err = loadSigningCredential()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cfg --authenticator B credential request-signing-cert")
	assert.NotContains(t, err.Error(), "--signing-credential signing-key")

	t.Run("key stored, certificate missing", func(t *testing.T) {
		env.issue(t, "signing-key.authenticator.C", "")
		require.NoError(t, os.Remove(filepath.Join(env.configDir, "cfgms", "signing-cert.authenticator.C.pem")))
		selectAuthenticatorVia(t, "env", "C")

		_, _, err := loadSigningCredential()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no signing certificate")
		assert.Contains(t, err.Error(), "cfg --authenticator C credential request-signing-cert")
		assert.NotContains(t, err.Error(), "--signing-credential signing-key")
	})
}

func TestPrintSigningCredentialIssued_Authenticator(t *testing.T) {
	env := newSigningTestEnv(t)
	env.connect(t, "conn-a")
	selectAuthenticatorVia(t, "flag", "A")
	ref, err := resolveSigningCredentialRef()
	require.NoError(t, err)

	var out bytes.Buffer
	printSigningCredentialIssued(&out, ref, ref.CertPath, signingCredentialResponseBody{
		SerialNumber: "42",
		ExpiresAt:    time.Now().Add(time.Hour),
	})

	assert.Contains(t, out.String(), "signing-key.authenticator.A")
	assert.Contains(t, out.String(), "chosen automatically while --authenticator A (or CFGMS_AUTHENTICATOR=A) is in effect")
	assert.NotContains(t, out.String(), "connection", "no connection line")
}

// TestCredentialRequestSigningCertCmd_AuthenticatorStoresUnderItsName runs the request
// as a registered authenticator with another connection's cfg connect session stored:
// the key and certificate land under the authenticator's name, and a signing command
// under the same --authenticator loads them.
func TestCredentialRequestSigningCertCmd_AuthenticatorStoresUnderItsName(t *testing.T) {
	f := newWebLoginFixture(t, nil)

	configDir := t.TempDir()
	origConfigDir := userConfigDirFn
	userConfigDirFn = func() (string, error) { return configDir, nil }
	origSelector := signingCredentialSelector
	origURL := credentialRequestSigningCertAPIURL
	origInsecure := credentialRequestSigningCertTLSInsecure
	origServerName := credentialRequestSigningCertServerName
	t.Cleanup(func() {
		userConfigDirFn = origConfigDir
		signingCredentialSelector = origSelector
		credentialRequestSigningCertAPIURL = origURL
		credentialRequestSigningCertTLSInsecure = origInsecure
		credentialRequestSigningCertServerName = origServerName
	})
	signingCredentialSelector = ""
	credentialRequestSigningCertAPIURL = ""
	credentialRequestSigningCertTLSInsecure = false
	credentialRequestSigningCertServerName = ""
	t.Setenv("CFGMS_SIGNING_CERT", "")
	setSigningCertOutputFlags(t, "", "", false)

	require.NoError(t, storeSessionToken(&sessionRecord{
		Token:          "tok",
		SessionID:      "sess",
		ControllerURL:  "https://controller.invalid",
		ConnectionName: "conn-a",
		AbsoluteExpiry: time.Now().Add(time.Hour),
	}))

	output := captureStdout(t, func() {
		require.NoError(t, runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil))
	})
	assert.Contains(t, output, `"signing-key.authenticator.agent-1"`)
	assert.Contains(t, output, "--authenticator agent-1")

	f.configure(func(s *webLoginServer) {
		assert.Equal(t, 1, s.paths[webLoginSigningCredPath], "the request was sent with the authenticator's session")
	})

	store, err := newCredentialStore()
	require.NoError(t, err)
	_, err = store.Load(context.Background(), "signing-key.authenticator.agent-1")
	require.NoError(t, err)
	_, err = store.Load(context.Background(), signingCredentialName)
	assert.Error(t, err, "the legacy name is not written")
	_, err = store.Load(context.Background(), "signing-key.conn-a")
	assert.Error(t, err, "the connect session's name is not written")

	certPath := filepath.Join(configDir, "cfgms", "signing-cert.authenticator.agent-1.pem")
	wantCert, err := os.ReadFile(certPath)
	require.NoError(t, err)
	for _, other := range []string{"signing-cert.pem", "signing-cert.conn-a.pem"} {
		_, err := os.Stat(filepath.Join(configDir, "cfgms", other))
		assert.True(t, os.IsNotExist(err), "%s is not written", other)
	}

	_, certPEM, err := loadSigningCredential()
	require.NoError(t, err)
	assert.Equal(t, wantCert, certPEM)
}

// signingCredential issues a payload-signing certificate for the posted public key to
// an authenticated web session, as the controller's issuance endpoint does. Callers
// hold mu.
func (s *webLoginServer) signingCredential(w http.ResponseWriter, r *http.Request) {
	session, ok := s.authenticate(w, r)
	if !ok {
		s.sessionUnauthorized(w, r)
		return
	}
	if !s.csrfOK(r, session) {
		s.fail(w, http.StatusForbidden, "CSRF token mismatch")
		return
	}
	var body signingCredentialRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.fail(w, http.StatusBadRequest, "invalid body")
		return
	}
	block, _ := pem.Decode([]byte(body.PublicKeyPEM))
	if block == nil {
		s.fail(w, http.StatusBadRequest, "invalid public key")
		return
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		s.fail(w, http.StatusBadRequest, "invalid public key")
		return
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "key generation failed")
		return
	}
	now := time.Now()
	issuer := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test signing issuer"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "test operator"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, pub, issuerKey)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "issuance failed")
		return
	}
	s.reply(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"certificate_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"serial_number":   "42",
		"expires_at":      leaf.NotAfter.UTC().Format(time.RFC3339),
	}})
}
