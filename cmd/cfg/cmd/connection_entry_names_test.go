// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
)

// connectionRefFor resolves the signing credential under a stored session of connection.
func connectionRefFor(t *testing.T, env *signingTestEnv, connection string) signingCredentialRef {
	t.Helper()
	authenticatorSelection = ""
	env.connect(t, connection)
	ref, err := resolveSigningCredentialRef()
	require.NoError(t, err)
	require.Equal(t, connection, ref.Connection)
	return ref
}

func authenticatorRefFor(t *testing.T, name string) signingCredentialRef {
	t.Helper()
	authenticatorSelection = name
	defer func() { authenticatorSelection = "" }()
	ref, err := resolveSigningCredentialRef()
	require.NoError(t, err)
	return ref
}

func TestSigningCredentialRef_ConnectionNeverSharesWithAuthenticator(t *testing.T) {
	env := newSigningTestEnv(t)

	loginConnectionName := func(given, url string) string {
		setLoginFlags(t)
		loginName, loginURL, loginTLSInsecure = given, url, false
		target, err := resolveLoginTarget()
		require.NoError(t, err)
		return target.name
	}

	for _, tc := range []struct {
		name          string
		connection    string
		authenticator string
	}{
		{"read from a stored session", "authenticator.A", "A"},
		{"given to login", loginConnectionName("authenticator.A", "https://ctrl.example.com"), "A"},
		{"derived from the URL", loginConnectionName("", "https://authenticator.msp.example:9443"), "msp.example"},
		{"other case, same file where the file system ignores case", "Authenticator.a", "A"},
		{"zero-width character, same file where the file system ignores it", "authen\u200cticator.A", "A"},
		{"the reserved form itself", "_connection.authenticator.A", "A"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := authenticatorRefFor(t, tc.authenticator)
			conn := connectionRefFor(t, env, tc.connection)

			plain := strings.NewReplacer("\u200c", "")
			assert.False(t, strings.EqualFold(plain.Replace(auth.KeyName), plain.Replace(conn.KeyName)),
				"key names %q and %q", auth.KeyName, conn.KeyName)
			assert.False(t, strings.EqualFold(plain.Replace(auth.CertPath), plain.Replace(conn.CertPath)),
				"certificate files %q and %q", auth.CertPath, conn.CertPath)
		})
	}

	t.Run("connections keep distinct names", func(t *testing.T) {
		seen := map[string]string{}
		for _, connection := range []string{
			"authenticator.A", "_connection.authenticator.A", "_connection._connection.authenticator.A",
			"_connection.A", "A", "authenticator", "connection.authenticator.A",
		} {
			ref := connectionRefFor(t, env, connection)
			assert.Empty(t, seen[ref.KeyName], "%q and %q share %q", connection, seen[ref.KeyName], ref.KeyName)
			seen[ref.KeyName] = connection
		}
	})

	t.Run("other connection names are unchanged", func(t *testing.T) {
		for _, connection := range []string{"conn-a", "ctrl.example.com", "authenticator", "authenticators.example.com", "authenticator-1.example.com", "authenticator\u00fc.example"} {
			assert.Equal(t, "signing-key."+connection, connectionRefFor(t, env, connection).KeyName)
		}
	})
}

// TestLoadSigningCredential_ConnectionNamedLikeAuthenticator holds a credential that the
// authenticator stored: the authenticator still signs with it, the connection does not,
// and the connection's own credential leaves it in place.
func TestLoadSigningCredential_ConnectionNamedLikeAuthenticator(t *testing.T) {
	srv, _ := newIssuingSigningCertServer(t)
	t.Cleanup(setCredentialRequestSigningCertFlags(t, srv.URL))
	env := newSigningTestEnv(t)
	authKey := env.issue(t, "signing-key.authenticator.A", "")
	env.connect(t, "authenticator.A")
	_, _, err := loadSigningCredential()
	require.Error(t, err, "the authenticator's credential is not used for the connection")
	assert.Contains(t, err.Error(), "run 'cfg credential request-signing-cert' to create it")

	_ = captureStdout(t, func() {
		require.NoError(t, runCredentialRequestSigningCert(credentialRequestSigningCertCmd, nil))
	})
	connKey, _, err := loadSigningCredential()
	require.NoError(t, err, "the connection's own credential loads")
	assert.False(t, authKey.Equal(connKey))

	authenticatorSelection = "A"
	gotKey, _, err := loadSigningCredential()
	require.NoError(t, err)
	assert.True(t, authKey.Equal(gotKey), "the authenticator's stored credential still loads")
}

// reservedConnectionNameCases are the connection names whose store entry would be a
// signing key or an authenticator record.
var reservedConnectionNameCases = []struct{ name, given, url string }{
	{"legacy signing key", "signing-key", "https://ctrl.example.com:9443"},
	{"signing key of a connection", "signing-key.conn-a", "https://ctrl.example.com:9443"},
	{"signing key of an authenticator", "signing-key.authenticator.A", "https://ctrl.example.com:9443"},
	{"authenticator record", "authenticator.A", "https://ctrl.example.com:9443"},
	{"other case", "Signing-Key.Authenticator.A", "https://ctrl.example.com:9443"},
	{"case fold of a non-ASCII letter", "\u017figning-\u212aey.authenticator.A", "https://ctrl.example.com:9443"},
	{"zero-width character", "authen\u200cticator.A", "https://ctrl.example.com:9443"},
	{"Windows short name of an authenticator record", "AUTHEN~1", "https://ctrl.example.com:9443"},
	{"Windows short name of a signing key", "SIGNIN~2", "https://ctrl.example.com:9443"},
	{"Windows hashed short name", "AU1B2C~1", "https://ctrl.example.com:9443"},
	{"derived from the URL", "", "https://authenticator.A:9443"},
}

// credentialFiles returns the contents of every credential file by file name.
func credentialFiles(t *testing.T) map[string]string {
	t.Helper()
	dir, err := credentialsDirFn()
	require.NoError(t, err)
	paths, err := filepath.Glob(filepath.Join(dir, "*.enc"))
	require.NoError(t, err)
	files := map[string]string{}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		files[filepath.Base(p)] = string(data)
	}
	return files
}

// storeReservedEntries stores a signing key under each kind of name and an
// authenticator record, and returns the resulting credential files.
func storeReservedEntries(t *testing.T, env *signingTestEnv) map[string]string {
	t.Helper()
	for _, name := range []string{"signing-key", "signing-key.conn-a", "signing-key.authenticator.A"} {
		env.issue(t, name, "")
	}
	store, err := newCredentialStore()
	require.NoError(t, err)
	rec, err := newAuthenticatorRecordWithoutKey("A")
	require.NoError(t, err)
	require.NoError(t, rec.setStoreKey())
	require.NoError(t, saveAuthenticatorRecord(context.Background(), store, rec))
	files := credentialFiles(t)
	require.Len(t, files, 4)
	return files
}

func requireNoConnections(t *testing.T) {
	t.Helper()
	reg, err := newConnectionRegistry()
	require.NoError(t, err)
	entries, err := reg.List()
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestConnectFirstTime_RefusesReservedConnectionName(t *testing.T) {
	env := newSigningTestEnv(t)
	withTempConfigDir(t)
	overrideConnectFlags(t)
	files := storeReservedEntries(t, env)

	certs := generateConnectTestCerts(t, "https://ctrl.example.com:9443")
	bundleFile := filepath.Join(t.TempDir(), "admin.bundle.yaml")
	require.NoError(t, certbundle.Write(bundleFile, certs.clientCert))

	refused := func(t *testing.T, args []string) {
		t.Helper()
		err := runConnect(connectCmd, args)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is reserved")
		assert.Contains(t, err.Error(), "--name <other>")
		assert.Equal(t, files, credentialFiles(t), "stored entries are unchanged")
		requireNoConnections(t)
	}
	for _, tc := range reservedConnectionNameCases {
		t.Run(tc.name, func(t *testing.T) {
			connectBundlePath, connectURL, connectName = bundleFile, tc.url, tc.given
			refused(t, nil)
		})
	}
	t.Run("as the argument", func(t *testing.T) {
		connectBundlePath, connectURL, connectName = bundleFile, "https://ctrl.example.com:9443", ""
		refused(t, []string{"authenticator.A"})
	})
}

func TestCredentialEnrol_RefusesReservedConnectionName(t *testing.T) {
	env := newSigningTestEnv(t)
	withTempConfigDir(t)
	setCredentialEnrolFlags(t)
	files := storeReservedEntries(t, env)

	credentialEnrolToken = "test-enrolment-token-value"
	for _, tc := range reservedConnectionNameCases {
		t.Run(tc.name, func(t *testing.T) {
			capt := &enrolCapture{}
			srv := newEnrolFlowServer(t, "cr-reserved", "secret", capt, []func(http.ResponseWriter){collectDenied})
			credentialEnrolURL, credentialEnrolName = srv.URL, tc.given
			if tc.given == "" {
				credentialEnrolURL = tc.url
			}

			err := runCredentialEnrol(credentialEnrolCmd, nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "is reserved")
			assert.Contains(t, err.Error(), "--name <other>")
			capt.mu.Lock()
			assert.Empty(t, capt.lodgeAuth, "the single-use token is not spent")
			capt.mu.Unlock()
			assert.Equal(t, files, credentialFiles(t), "stored entries are unchanged")
			requireNoConnections(t)
		})
	}
}

func TestBundleConnectionName_HostBeginningWithAuthenticatorIsUsableUnderAnotherName(t *testing.T) {
	for _, given := range []string{"prod", "prod~1", "signing-key\u00e9"} {
		name, err := bundleConnectionName(given, "https://authenticator.msp.example:9443")
		require.NoError(t, err)
		assert.Equal(t, given, name)
	}

	for _, url := range []string{"https://authenticators.example.com", "https://authenticator", "https://ctrl.example.com"} {
		name, err := bundleConnectionName("", url)
		require.NoError(t, err)
		assert.Equal(t, deriveConnectionName(url), name)
	}
}
