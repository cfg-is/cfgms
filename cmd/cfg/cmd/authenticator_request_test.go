// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/softauthn"
)

// requestLines splits plain request output into its lines.
func requestLines(out string) []string {
	return strings.Split(strings.TrimRight(out, "\n"), "\n")
}

// Required: plain output is the request text alone on the first line, then the
// fingerprint, then one line telling the operator what to do; the text parses and
// verifies, names this authenticator's key, and holds no private material.
func TestAuthenticatorRequest_PlainOutputParsesAndHoldsNoPrivateMaterial(t *testing.T) {
	_, store := authTestStore(t)
	createAuth(t, "agent-1")

	out, err := runRequest(t, "agent-1", "--account", testEnrollAccount)
	require.NoError(t, err, out)
	lines := requestLines(out)
	require.Len(t, lines, 3, out)

	req, err := softauthn.ParseEnrollmentRequest(lines[0])
	require.NoError(t, err, "the first line is the request alone")
	assert.True(t, strings.HasPrefix(lines[0], softauthn.EnrollmentRequestPrefix))
	assert.Equal(t, "Fingerprint: "+req.Fingerprint, lines[1])
	assert.Regexp(t, `^Fingerprint: [A-Z2-7]{4}(-[A-Z2-7]{4}){3}$`, lines[1])
	assert.Contains(t, lines[2], "administrator")
	assert.Contains(t, lines[2], "fingerprint")

	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.Equal(t, testEnrollAccount, req.Account)
	assert.Equal(t, rec.RPID, req.RPID)
	assert.Equal(t, rec.CredentialID, req.CredentialID)
	signer, err := rec.signer()
	require.NoError(t, err)
	_, want, err := softauthn.NewEnrollmentRequest(signer, rec.RPID, testEnrollAccount, rec.CredentialID)
	require.NoError(t, err)
	assert.Equal(t, want.Fingerprint, req.Fingerprint, "the request names the record's own key")
	assert.Equal(t, testEnrollAccount, rec.EnrollAccount, "the account is stored for enroll")

	assertNoPrivateMaterial(t, out, rec)
}

// assertNoPrivateMaterial fails when out holds the record's private key in any
// encoding cfg could plausibly print.
func assertNoPrivateMaterial(t *testing.T, out string, rec *authenticatorRecord) {
	t.Helper()
	if len(rec.KeyPKCS8) == 0 {
		return
	}
	key, err := rec.signer()
	require.NoError(t, err)
	priv := key.(*ecdsa.PrivateKey)
	for name, enc := range map[string]string{
		"pkcs8 std":    base64.StdEncoding.EncodeToString(rec.KeyPKCS8),
		"pkcs8 url":    base64.RawURLEncoding.EncodeToString(rec.KeyPKCS8),
		"d (base64)":   base64.RawURLEncoding.EncodeToString(priv.D.Bytes()),
		"d (decimal)":  priv.D.String(),
		"d (hex)":      strings.ToLower(priv.D.Text(16)),
		"pem marker":   "PRIVATE KEY",
		"record field": "key_pkcs8",
	} {
		assert.NotContains(t, out, enc, name)
	}
}

func TestAuthenticatorRequest_JSONOutput(t *testing.T) {
	_, store := authTestStore(t)
	createAuth(t, "agent-1")

	out, err := runRequest(t, "agent-1", "--account", testEnrollAccount, "--json")
	require.NoError(t, err, out)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.ElementsMatch(t, []string{"account", "authenticator", "credential_id", "fingerprint", "enrollment_request"}, keysOf(got))

	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.Equal(t, testEnrollAccount, got["account"])
	assert.Equal(t, "agent-1", got["authenticator"])
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(rec.CredentialID), got["credential_id"])
	req, err := softauthn.ParseEnrollmentRequest(got["enrollment_request"].(string))
	require.NoError(t, err)
	assert.Equal(t, req.Fingerprint, got["fingerprint"])
	assertNoPrivateMaterial(t, out, rec)
}

func keysOf(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// Required: --output writes the request text and a newline to a new 0600 file, prints
// only the fingerprint and the path, and never overwrites an existing file.
func TestAuthenticatorRequest_OutputFile(t *testing.T) {
	_, store := authTestStore(t)
	createAuth(t, "agent-1")
	path := filepath.Join(t.TempDir(), "agent-1.request")

	out, err := runRequest(t, "agent-1", "--account", testEnrollAccount, "--output", path)
	require.NoError(t, err, out)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(string(data), "\n"))
	req, err := softauthn.ParseEnrollmentRequest(strings.TrimSuffix(string(data), "\n"))
	require.NoError(t, err)
	assert.Equal(t, "Fingerprint: "+req.Fingerprint+"\nEnrollment request written to "+path+"\n", out)
	assert.NotContains(t, out, softauthn.EnrollmentRequestPrefix, "the text goes to the file, not stdout")
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	}

	out, err = runRequest(t, "agent-1", "--account", testEnrollAccount, "--output", path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already exists")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, data, after, "an existing file is never overwritten")
	assert.NotContains(t, out, softauthn.EnrollmentRequestPrefix)

	// With --json the object still has every field, including the request text, and
	// names the file, which holds the same text.
	path2 := filepath.Join(t.TempDir(), "agent-1.json.request")
	out, err = runRequest(t, "agent-1", "--account", testEnrollAccount, "--output", path2, "--json")
	require.NoError(t, err, out)
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &raw))
	assert.ElementsMatch(t, []string{"account", "authenticator", "credential_id", "fingerprint", "enrollment_request", "output_file"},
		keysOf(raw))
	var got authenticatorRequestOutput
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.Equal(t, path2, got.OutputFile)
	written, err := os.ReadFile(path2)
	require.NoError(t, err)
	assert.Equal(t, string(written), got.EnrollmentRequest+"\n", "the JSON carries the text the file holds")

	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.Equal(t, testEnrollAccount, rec.EnrollAccount)
}

// A refused output file leaves the record as it was.
func TestAuthenticatorRequest_UnwritableOutputLeavesRecordUnchanged(t *testing.T) {
	_, store := authTestStore(t)
	createAuth(t, "agent-1")
	existing := filepath.Join(t.TempDir(), "taken")
	require.NoError(t, os.WriteFile(existing, []byte("x"), 0o600))

	_, err := runRequest(t, "agent-1", "--account", testEnrollAccount, "--output", existing)
	require.Error(t, err)
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.Empty(t, rec.EnrollAccount)
}

// Required: a registered record is refused: the request is for a first registration.
func TestAuthenticatorRequest_RefusedForRegisteredRecord(t *testing.T) {
	_, store := authTestStore(t)
	createAuth(t, "agent-1")
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	rec.Registered = true
	require.NoError(t, saveAuthenticatorRecord(context.Background(), store, rec))

	out, err := runRequest(t, "agent-1", "--account", testEnrollAccount)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already registered")
	assert.NotContains(t, out, softauthn.EnrollmentRequestPrefix)
	rec, err = loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.Empty(t, rec.EnrollAccount)
}

func TestAuthenticatorRequest_InputRefusals(t *testing.T) {
	authTestStore(t)
	createAuth(t, "agent-1")

	_, err := runRequest(t, "agent-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--account is required")

	_, err = runRequest(t, "agent-1", "--account", "has space")
	require.Error(t, err, "an account name with whitespace is not a username")

	_, err = runRequest(t, "missing", "--account", testEnrollAccount)
	require.Error(t, err)

	_, err = runRequest(t, "../escape", "--account", testEnrollAccount)
	require.Error(t, err)
}

// Required: every key protection that can run on this host signs the request; the
// keychain-held key is used the same way as a file-store key.
func TestAuthenticatorRequest_KeychainKey(t *testing.T) {
	useAuthenticatorKeychain(t, newTestSessionStore())
	useUnixDefaultSelection(t, "linux")
	useTPMOpener(t, noTPM)
	_, store := authTestStore(t)
	out, err := runAuthenticator(t, "", "create", "agent-1", "--url", testAuthURL)
	require.NoError(t, err, out)
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	require.Equal(t, authenticatorProtectionKeychain, rec.Protection)

	out, err = runRequest(t, "agent-1", "--account", testEnrollAccount)
	require.NoError(t, err, out)
	req, err := softauthn.ParseEnrollmentRequest(requestLines(out)[0])
	require.NoError(t, err)
	assert.Equal(t, rec.CredentialID, req.CredentialID)
}

// The new record field is additive: a record written without it reads back, and one
// without an account does not write the key, so an older cfg reads every record.
func TestAuthenticatorRecord_EnrollAccountIsAdditive(t *testing.T) {
	_, store := authTestStore(t)
	createAuth(t, "agent-1")
	raw, err := store.Load(context.Background(), authenticatorCredentialName("agent-1"))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "enroll_account")
	rec, err := decodeAuthenticatorRecord("agent-1", raw)
	require.NoError(t, err)
	assert.Empty(t, rec.EnrollAccount)
	assert.Equal(t, authenticatorRecordVersion, rec.Version, "no version bump: an older cfg still reads the record")

	_, err = runRequest(t, "agent-1", "--account", testEnrollAccount)
	require.NoError(t, err)
	raw, err = store.Load(context.Background(), authenticatorCredentialName("agent-1"))
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"enroll_account":"`+testEnrollAccount+`"`)
	var older struct {
		Version int    `json:"version"`
		Name    string `json:"name"`
	}
	require.NoError(t, json.Unmarshal(raw, &older), "a reader that does not know the field decodes the record")
	assert.Equal(t, "agent-1", older.Name)
}

// create points the operator at the next step.
func TestAuthenticatorCreate_NamesTheRequestCommand(t *testing.T) {
	authTestStore(t)
	out := createAuth(t, "agent-1")
	assert.Contains(t, out, "cfg authenticator request agent-1 --account <username>")
	assert.NotContains(t, strings.ToLower(out), "enrollment link")
}

// Required: --account is checked with the controller's username rule (3-64 characters:
// alphanumerics, '.', '_', '-', starting with an alphanumeric) before anything is
// built or stored: a refused name leaves no output file and no account in the record.
func TestAuthenticatorRequest_AccountMustBeAControllerUsername(t *testing.T) {
	_, store := authTestStore(t)
	createAuth(t, "agent-1")

	for name, account := range map[string]string{
		"too short":          "ab",
		"too long":           strings.Repeat("a", 65),
		"leading dot":        ".agent-1",
		"leading hyphen":     "-agent-1",
		"leading underscore": "_agent-1",
		"slash":              "agent/1",
		"at sign":            "agent@acme",
		"colon":              "agent:1",
		"whitespace":         "agent 1",
		"non-ascii":          "agént-1",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent-1.request")
			out, err := runRequest(t, "agent-1", "--account", account, "--output", path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--account")
			assert.Contains(t, err.Error(), "3-64 characters")
			assert.NotContains(t, out, softauthn.EnrollmentRequestPrefix)
			assert.NoFileExists(t, path, "nothing is written for a refused account")
			rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
			require.NoError(t, err)
			assert.Empty(t, rec.EnrollAccount, "nothing is stored for a refused account")
		})
	}

	for _, account := range []string{"abc", "a.b_c-d", "0agent", strings.Repeat("a", 64)} {
		out, err := runRequest(t, "agent-1", "--account", account)
		require.NoError(t, err, "%q is a controller username: %s", account, out)
		req, err := softauthn.ParseEnrollmentRequest(requestLines(out)[0])
		require.NoError(t, err)
		assert.Equal(t, account, req.Account)
	}
}

// The help and the behaviour of --output with --json agree: the JSON object still
// carries the request text.
func TestAuthenticatorRequest_HelpStatesOutputWithJSON(t *testing.T) {
	long := newAuthenticatorRequestCmd().Long
	assert.Contains(t, long, "With --json the full object is printed, request text included")
	assert.Contains(t, long, "output_file")
}
