// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/softauthn"
)

// enrollRequestFor creates a file-store authenticator in a fresh credential store and
// returns the enrollment request it builds for account.
func enrollRequestFor(t *testing.T, account string) (text string, req *softauthn.EnrollmentRequest) {
	t.Helper()
	authTestStore(t)
	createAuth(t, "agent-1")
	text = requestTextFor(t, "agent-1", account)
	req, err := softauthn.ParseEnrollmentRequest(text)
	require.NoError(t, err)
	return text, req
}

// createRecorder is an accountServerConfig hook that records every create it sees.
type createRecorder struct {
	mu   sync.Mutex
	seen []apiAccountCreateRequest
}

func (c *createRecorder) hook(req *apiAccountCreateRequest, _ *apiAccountCreateResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, *req)
}

func (c *createRecorder) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

// runAccountCreateFlags runs `cfg account create <args...>` with the create flag
// variables reset first, so one test can run it more than once.
func runAccountCreateFlags(t *testing.T, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	accountUsername, accountTenantID, accountRootScope, accountPermissions = "", "", false, nil
	accountEnrollmentRequest, accountEnrollmentRequestFile = "", ""
	accountResetCredentials, accountJSONOutput = false, false
	if stdin != "" {
		return executeAccountCommandStdin(t, stdin, append([]string{"account", "create"}, args...)...)
	}
	return executeAccountCommandSplit(t, append([]string{"account", "create"}, args...)...)
}

// executeAccountCommandStdin is executeAccountCommandSplit with standard input given to
// the command.
func executeAccountCommandStdin(t *testing.T, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	rootCmd.SetIn(strings.NewReader(stdin))
	t.Cleanup(func() { rootCmd.SetIn(nil) })
	return executeAccountCommandSplit(t, args...)
}

// Required: create with a request sends it, shows the fingerprint before anything else,
// takes the username from the request, and prints no link.
func TestAccountCreate_EnrollmentRequestIsSentAndNoLinkPrinted(t *testing.T) {
	text, req := enrollRequestFor(t, testEnrollAccount)
	rec := &createRecorder{}
	srv, restore := setupAccountTest(t, accountServerConfig{createHook: rec.hook})
	defer restore()

	stdout, stderr, err := runAccountCreateFlags(t, "", "--enrollment-request", text, "--tenant-id", "acme-corp", "--url", srv.URL)
	require.NoError(t, err, stderr)
	require.Equal(t, 1, rec.count())
	sent := rec.seen[0]
	assert.Equal(t, text, sent.EnrollmentRequest)
	assert.Equal(t, testEnrollAccount, sent.Username, "the username comes from the request")
	assert.Equal(t, "acme-corp", sent.TenantID)
	assert.False(t, sent.ResetCredentials)

	notice := strings.Index(stdout, "key fingerprint: "+req.Fingerprint)
	provisioned := strings.Index(stdout, "Account provisioned: "+testEnrollAccount)
	require.GreaterOrEqual(t, notice, 0, "the local fingerprint is shown: %s", stdout)
	require.GreaterOrEqual(t, provisioned, 0)
	assert.Less(t, notice, provisioned, "the fingerprint is shown before the result")
	assert.Contains(t, stdout, "Approved key fingerprint: "+req.Fingerprint)
	assert.Contains(t, stdout, "key approved, fingerprint "+req.Fingerprint)
	assert.Contains(t, stdout, "No enrollment link was issued")
	for name, stream := range map[string]string{"stdout": stdout, "stderr": stderr} {
		assert.NotContains(t, stream, "Enrollment link:", name)
		assert.NotContains(t, stream, "/enroll/", name)
		assert.NotContains(t, stream, text, "%s must not echo the request", name)
	}
}

// Required: --json prints no link, emits the response with enrollment_key, and keeps
// stdout a single JSON document: the fingerprint notice goes to stderr.
func TestAccountCreate_EnrollmentRequestJSON(t *testing.T) {
	text, req := enrollRequestFor(t, testEnrollAccount)
	srv, restore := setupAccountTest(t, accountServerConfig{})
	defer restore()

	stdout, stderr, err := runAccountCreateFlags(t, "", "--enrollment-request", text, "--json", "--url", srv.URL)
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &got), stdout)
	key, ok := got["enrollment_key"].(map[string]any)
	require.True(t, ok, "the response carries enrollment_key: %s", stdout)
	assert.Equal(t, req.Fingerprint, key["fingerprint"])
	assert.NotContains(t, got, "enrollment_magic_link")
	assert.NotContains(t, stdout, "/enroll/")
	assert.Contains(t, stderr, "key fingerprint: "+req.Fingerprint, "the notice goes to stderr in --json mode")
	assert.NotContains(t, stdout, "key fingerprint: ")
}

func TestAccountCreate_EnrollmentRequestFromFileAndStdin(t *testing.T) {
	text, _ := enrollRequestFor(t, testEnrollAccount)
	rec := &createRecorder{}
	srv, restore := setupAccountTest(t, accountServerConfig{createHook: rec.hook})
	defer restore()

	path := filepath.Join(t.TempDir(), "agent-1.request")
	// A request a terminal or chat wrapped still parses.
	require.NoError(t, os.WriteFile(path, []byte(text[:40]+"\n"+text[40:]+"\n"), 0o600))
	_, stderr, err := runAccountCreateFlags(t, "", "--enrollment-request-file", path, "--url", srv.URL)
	require.NoError(t, err, stderr)

	_, stderr, err = runAccountCreateFlags(t, text+"\n", "--enrollment-request-file", "-", "--url", srv.URL)
	require.NoError(t, err, stderr)

	require.Equal(t, 2, rec.count())
	for _, sent := range rec.seen {
		assert.Equal(t, testEnrollAccount, sent.Username)
		_, err := softauthn.ParseEnrollmentRequest(sent.EnrollmentRequest)
		assert.NoError(t, err)
	}
}

func TestAccountCreate_EnrollmentRequestSourcesAreExclusiveAndBounded(t *testing.T) {
	text, _ := enrollRequestFor(t, testEnrollAccount)
	rec := &createRecorder{}
	srv, restore := setupAccountTest(t, accountServerConfig{createHook: rec.hook})
	defer restore()
	path := filepath.Join(t.TempDir(), "r")
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))

	_, _, err := runAccountCreateFlags(t, "", "--enrollment-request", text, "--enrollment-request-file", path, "--url", srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mutually exclusive")

	_, _, err = runAccountCreateFlags(t, "", "--enrollment-request-file", filepath.Join(t.TempDir(), "missing"), "--url", srv.URL)
	require.Error(t, err)
	_, _, err = runAccountCreateFlags(t, "", "--enrollment-request-file", t.TempDir(), "--url", srv.URL)
	require.Error(t, err, "a directory is not a request file")
	_, _, err = runAccountCreateFlags(t, strings.Repeat("a", maxEnrollmentRequestInput+10), "--enrollment-request-file", "-", "--url", srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "longer than")
	assert.Zero(t, rec.count(), "nothing was sent")
}

// Required: a username that differs from the request's account is refused before any
// HTTP call; a matching one is accepted.
func TestAccountCreate_UsernameMismatchRefusedBeforeAnyRequest(t *testing.T) {
	text, _ := enrollRequestFor(t, testEnrollAccount)
	rec := &createRecorder{}
	srv, restore := setupAccountTest(t, accountServerConfig{createHook: rec.hook})
	defer restore()

	stdout, _, err := runAccountCreateFlags(t, "", "--username", "someone-else", "--enrollment-request", text, "--url", srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not the account the enrollment request was made for")
	assert.Contains(t, err.Error(), "nothing was sent")
	assert.Zero(t, rec.count(), "no HTTP call was made")
	assert.NotContains(t, stdout, "fingerprint", "nothing is shown for a refused create")

	_, stderr, err := runAccountCreateFlags(t, "", "--username", testEnrollAccount, "--enrollment-request", text, "--url", srv.URL)
	require.NoError(t, err, stderr)
	assert.Equal(t, 1, rec.count())
}

// A request that does not verify is refused locally, without echoing it.
func TestAccountCreate_InvalidEnrollmentRequestRefusedBeforeAnyRequest(t *testing.T) {
	text, _ := enrollRequestFor(t, testEnrollAccount)
	rec := &createRecorder{}
	srv, restore := setupAccountTest(t, accountServerConfig{createHook: rec.hook})
	defer restore()

	// Same account and key material with a flipped payload byte: the signature fails.
	tampered := []rune(text)
	idx := len(softauthn.EnrollmentRequestPrefix) + 12
	if tampered[idx] == 'A' {
		tampered[idx] = 'B'
	} else {
		tampered[idx] = 'A'
	}
	for _, bad := range []string{string(tampered), "CFGMS-ENROLL-1.garbage.garbage", "not a request"} {
		stdout, stderr, err := runAccountCreateFlags(t, "", "--enrollment-request", bad, "--url", srv.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "enrollment request is not valid")
		assert.NotContains(t, err.Error()+stdout+stderr, bad, "the request is not echoed")
	}
	assert.Zero(t, rec.count())
}

// Required: --reset-credentials on create is refused without a request, and with one it
// is sent (re-approving an existing agent account).
func TestAccountCreate_ResetCredentialsNeedsAnEnrollmentRequest(t *testing.T) {
	text, _ := enrollRequestFor(t, testEnrollAccount)
	rec := &createRecorder{}
	srv, restore := setupAccountTest(t, accountServerConfig{createHook: rec.hook})
	defer restore()

	_, _, err := runAccountCreateFlags(t, "", "--username", "alice", "--reset-credentials", "--url", srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--reset-credentials")
	assert.Contains(t, err.Error(), "enrollment request")
	assert.Zero(t, rec.count(), "nothing was sent")

	_, stderr, err := runAccountCreateFlags(t, "", "--enrollment-request", text, "--reset-credentials", "--url", srv.URL)
	require.NoError(t, err, stderr)
	require.Equal(t, 1, rec.count())
	assert.True(t, rec.seen[0].ResetCredentials)

	// Without it the field is omitted from the wire body.
	rec.seen = nil
	_, stderr, err = runAccountCreateFlags(t, "", "--enrollment-request", text, "--url", srv.URL)
	require.NoError(t, err, stderr)
	assert.False(t, rec.seen[0].ResetCredentials)
}

// A re-key (a request with --reset-credentials) clears the account's
// software-authenticator flag on the controller, so cfg says it must be set again
// before the agent enrolls. Plain output carries the reminder after the result; in
// --json mode stdout keeps the response shape unchanged and the reminder goes to
// stderr. A create with a request and no reset prints no reminder.
func TestAccountCreate_ResetWithRequestRemindsTheFlagIsCleared(t *testing.T) {
	text, _ := enrollRequestFor(t, testEnrollAccount)
	srv, restore := setupAccountTest(t, accountServerConfig{})
	defer restore()
	setAgain := "cfg account software-authenticator " + testEnrollAccount + " --enabled=true"

	stdout, stderr, err := runAccountCreateFlags(t, "", "--enrollment-request", text, "--reset-credentials", "--url", srv.URL)
	require.NoError(t, err, stderr)
	approved := strings.Index(stdout, "Approved key fingerprint: ")
	reminder := strings.Index(stdout, "A credential reset clears the account's software-authenticator flag; if it was set,")
	require.GreaterOrEqual(t, approved, 0, stdout)
	require.GreaterOrEqual(t, reminder, 0, "the reminder is printed: %s", stdout)
	assert.Less(t, approved, reminder, "the reminder follows the result")
	assert.Contains(t, stdout, setAgain)
	assert.Contains(t, stdout, "root-scope operator")
	assert.Contains(t, stdout, "before the agent runs 'cfg authenticator enroll'")

	plain, _, err := runAccountCreateFlags(t, "", "--enrollment-request", text, "--json", "--url", srv.URL)
	require.NoError(t, err)
	stdout, stderr, err = runAccountCreateFlags(t, "", "--enrollment-request", text, "--reset-credentials", "--json", "--url", srv.URL)
	require.NoError(t, err, stderr)
	var withReset, withoutReset map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &withReset), "stdout is one JSON document: %s", stdout)
	require.NoError(t, json.Unmarshal([]byte(plain), &withoutReset))
	assert.Equal(t, withoutReset, withReset, "--json keeps the response shape")
	assert.NotContains(t, stdout, "software-authenticator flag")
	assert.Contains(t, stderr, setAgain, "in --json mode the reminder goes to stderr")

	stdout, stderr, err = runAccountCreateFlags(t, "", "--enrollment-request", text, "--url", srv.URL)
	require.NoError(t, err, stderr)
	assert.NotContains(t, stdout+stderr, "software-authenticator flag", "no reset, no reminder")
}

// A create without a request is as it was: it mints and prints a link, sends no request
// field, and still needs --username.
func TestAccountCreate_WithoutRequestIsUnchanged(t *testing.T) {
	rec := &createRecorder{}
	srv, restore := setupAccountTest(t, accountServerConfig{createHook: rec.hook})
	defer restore()

	stdout, _, err := runAccountCreateFlags(t, "", "--username", "alice", "--url", srv.URL)
	require.NoError(t, err)
	assert.Contains(t, stdout, "Enrollment link: ")
	assert.Empty(t, rec.seen[0].EnrollmentRequest)

	_, _, err = runAccountCreateFlags(t, "", "--url", srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--username is required")
}

// Required: whatever the controller answers, cfg never prints a link for a create that
// sent a request: an unexpected link is an error and appears nowhere.
func TestAccountCreate_UnexpectedLinkForRequestIsNeverPrinted(t *testing.T) {
	text, _ := enrollRequestFor(t, testEnrollAccount)
	// The link token is generated per run: a literal would read as a committed secret.
	tokenBytes := make([]byte, 16)
	_, err := rand.Read(tokenBytes)
	require.NoError(t, err)
	token := hex.EncodeToString(tokenBytes)
	hook := func(_ *apiAccountCreateRequest, resp *apiAccountCreateResponse) { resp.EnrollmentMagicLink = token }
	srv, restore := setupAccountTest(t, accountServerConfig{createHook: hook})
	defer restore()

	for _, extra := range [][]string{nil, {"--json"}} {
		args := append([]string{"--enrollment-request", text, "--url", srv.URL}, extra...)
		stdout, stderr, err := runAccountCreateFlags(t, "", args...)
		require.Error(t, err, extra)
		assert.Contains(t, err.Error(), "enrollment link")
		for name, stream := range map[string]string{"stdout": stdout, "stderr": stderr, "error": err.Error()} {
			assert.NotContains(t, stream, token, "%s must not carry the link token", name)
			assert.NotContains(t, stream, "/enroll/", name)
		}
		assert.NotContains(t, stdout, "enrollment_magic_link")
	}
}

func TestAccountCreate_ResponseWithoutOrWithOtherKeyIsAnError(t *testing.T) {
	text, req := enrollRequestFor(t, testEnrollAccount)

	t.Run("no key reported", func(t *testing.T) {
		hook := func(_ *apiAccountCreateRequest, resp *apiAccountCreateResponse) { resp.EnrollmentKey = nil }
		srv, restore := setupAccountTest(t, accountServerConfig{createHook: hook})
		defer restore()
		_, _, err := runAccountCreateFlags(t, "", "--enrollment-request", text, "--url", srv.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "did not report an approved key")
	})
	t.Run("another key reported", func(t *testing.T) {
		hook := func(_ *apiAccountCreateRequest, resp *apiAccountCreateResponse) {
			resp.EnrollmentKey.Fingerprint = "AAAA-BBBB-CCCC-DDDD"
		}
		srv, restore := setupAccountTest(t, accountServerConfig{createHook: hook})
		defer restore()
		_, _, err := runAccountCreateFlags(t, "", "--enrollment-request", text, "--url", srv.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not the requested "+req.Fingerprint)
		assert.Contains(t, err.Error(), "revoke-enrollment-key")
	})
}

// get and list show an approved key.
func TestAccountGetAndList_ShowApprovedKey(t *testing.T) {
	acct := apiAccountInfo{
		ID: "id-1", Username: "agent-1-acme", TenantID: "acme-corp", CreatedAt: "2026-08-01T00:00:00Z",
		EnrollmentKey: &apiEnrollmentKeyInfo{Fingerprint: "ABCD-EFGH-IJKL-MNOP", ExpiresAt: "2026-08-02T00:00:00Z"},
	}
	srv, restore := setupAccountTest(t, accountServerConfig{accounts: []apiAccountInfo{acct}})
	defer restore()
	want := "Enrollment:  key approved, fingerprint ABCD-EFGH-IJKL-MNOP (expires 2026-08-02T00:00:00Z)"

	stdout, _, err := executeAccountCommandSplit(t, "account", "get", "agent-1-acme", "--url", srv.URL)
	require.NoError(t, err)
	assert.Contains(t, stdout, want)

	stdout, _, err = executeAccountCommandSplit(t, "account", "list", "--url", srv.URL)
	require.NoError(t, err)
	assert.Contains(t, stdout, want)

	stdout, _, err = executeAccountCommandSplit(t, "account", "get", "agent-1-acme", "--json", "--url", srv.URL)
	require.NoError(t, err)
	assert.Contains(t, stdout, `"enrollment_key"`)
	assert.Contains(t, stdout, "ABCD-EFGH-IJKL-MNOP")
}

// Required, end to end: request, approve by `cfg account create`, enroll. The approval
// the account create sends is the approval the enroll routes check, and the record ends
// registered.
func TestAgentEnrollment_RequestApproveEnrollChain(t *testing.T) {
	es := newEnrollTestServer(t)
	store := enrollTestRecord(t, es, "agent-1")
	path := filepath.Join(t.TempDir(), "agent-1.request")
	out, err := runRequest(t, "agent-1", "--account", testEnrollAccount, "--output", path)
	require.NoError(t, err, out)

	hook := func(req *apiAccountCreateRequest, _ *apiAccountCreateResponse) {
		es.approveRequest(t, req.EnrollmentRequest)
	}
	srv, restore := setupAccountTest(t, accountServerConfig{createHook: hook})
	defer restore()
	stdout, stderr, err := runAccountCreateFlags(t, "", "--enrollment-request-file", path, "--url", srv.URL)
	require.NoError(t, err, stderr)
	assert.Contains(t, stdout, "Approved key fingerprint: ")

	out, err = runEnroll(t, "agent-1")
	require.NoError(t, err, out)
	assert.Contains(t, out, "as account "+testEnrollAccount)
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.True(t, rec.Registered)
	es.mu.Lock()
	defer es.mu.Unlock()
	require.NotNil(t, es.registered)
	assert.Equal(t, rec.CredentialID, es.registered.ID)
}
