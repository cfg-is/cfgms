// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// Every cfg account verb that puts a <username> into the request path refuses a name the
// controller does not accept before anything is sent (Issue #7172). A dot segment such as
// ".." would otherwise be cleaned out of the path by the controller's router and come back
// as a bare 301.

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// usernameRuleText is the part of the refusal that states the rule.
const usernameRuleText = "must be an account username: 3-64 characters: alphanumerics, '.', '_', '-', starting with an alphanumeric"

// accountUsernameVerb is one username-taking account verb: its arguments around the
// username, and the request it sends for a valid name.
type accountUsernameVerb struct {
	verb   string
	before []string // arguments between the verb and the username (none today)
	after  []string // arguments and flags after the username
	method string
	suffix string // path after /api/v1/accounts/<username>
}

var accountUsernameVerbs = []accountUsernameVerb{
	{verb: "get", method: http.MethodGet},
	{verb: "update", after: []string{"--disabled=true"}, method: http.MethodPut},
	{verb: "delete", after: []string{"--force"}, method: http.MethodDelete},
	{verb: "bind-cert", after: []string{"--serial", "0a1b"}, method: http.MethodPost, suffix: "/certs/bind"},
	{verb: "certs", method: http.MethodGet, suffix: "/certs"},
	// The serials hold a '/' so the rows also show that they stay one escaped path segment.
	{verb: "revoke-cert", after: []string{"0a/1b", "--force"}, method: http.MethodPost, suffix: "/certs/revoke/0a%2F1b"},
	{verb: "rotate-cert", after: []string{"0a/1b", "--new-serial", "0c2d", "--force"}, method: http.MethodPost, suffix: "/certs/rotate/0a%2F1b"},
	{verb: "revoke-enrollment-link", method: http.MethodPost, suffix: "/enrollment-link/revoke"},
	{verb: "revoke-enrollment-key", method: http.MethodPost, suffix: "/enrollment-key/revoke"},
	{verb: "software-authenticator", after: []string{"--enabled=true"}, method: http.MethodPut, suffix: "/software-authenticator"},
	{verb: "set-up", method: http.MethodGet, suffix: "/set-up"},
	{verb: "revoke-set-up", after: []string{"--force"}, method: http.MethodPost, suffix: "/revoke-set-up"},
	{verb: "show-query-set", method: http.MethodGet},
	{verb: "set-query-set", after: []string{"--remove", "--justification", "on-call rotation change"}, method: http.MethodGet},
}

// countingServer records every request it receives and answers each with 404, so a
// valid name is seen on the wire exactly once whatever the verb does with the answer.
type countingServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []triggerRequest
}

func newCountingServer(t *testing.T) *countingServer {
	t.Helper()
	restore := saveAccountFlags(t)
	origSelection := authenticatorSelection
	authenticatorSelection = ""
	t.Cleanup(func() { restore(); authenticatorSelection = origSelection })
	s := &countingServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, triggerRequest{r.Method, r.URL.EscapedPath(), r.URL.RawQuery})
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"NOT_FOUND","message":"not found"}}`))
	}))
	t.Cleanup(s.Close)
	bundlePath = writeBundleFile(t, generateWebAuthnBundle(t), s.URL)
	return s
}

func (s *countingServer) requests() []triggerRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]triggerRequest(nil), s.reqs...)
}

// runAccountVerb runs cfg account <args> through the root command with every account
// verb's flags back at their defaults, and returns standard error and the error.
func runAccountVerb(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetIn(strings.NewReader(""))
	rootCmd.SetArgs(append([]string{"account"}, args...))
	t.Cleanup(func() { rootCmd.SetOut(nil); rootCmd.SetErr(nil); rootCmd.SetIn(nil); rootCmd.SetArgs(nil) })
	for _, c := range accountCmd.Commands() {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if sv, ok := f.Value.(pflag.SliceValue); ok {
				_ = sv.Replace(nil)
			} else {
				_ = f.Value.Set(f.DefValue)
			}
			f.Changed = false
		})
	}
	err := rootCmd.Execute()
	return errOut.String(), err
}

func (v accountUsernameVerb) args(username, serverURL string) []string {
	args := append([]string{v.verb}, v.before...)
	args = append(args, username)
	args = append(args, v.after...)
	return append(args, "--url", serverURL)
}

func TestAccountVerbs_RefuseInvalidUsernameBeforeSending(t *testing.T) {
	for _, v := range accountUsernameVerbs {
		for _, bad := range []string{".", "..", "../x", "a b", "ab", "_abc", "a/b"} {
			t.Run(v.verb+"/"+bad, func(t *testing.T) {
				s := newCountingServer(t)
				errOut, err := runAccountVerb(t, v.args(bad, s.URL)...)
				require.Error(t, err)
				assert.Equal(t, "<username> "+usernameRuleText+"; nothing was sent", err.Error())
				if bad != "." { // the rule text itself names '.'
					assert.NotContains(t, err.Error(), bad, "the refused value is not echoed")
					assert.NotContains(t, errOut, bad)
				}
				assert.Empty(t, s.requests(), "no request is sent for a refused name")
			})
		}
	}
}

func TestAccountVerbs_ValidUsernameSendsOneRequest(t *testing.T) {
	for _, v := range accountUsernameVerbs {
		t.Run(v.verb, func(t *testing.T) {
			s := newCountingServer(t)
			_, err := runAccountVerb(t, v.args("infra.admin-1", s.URL)...)
			if err != nil {
				assert.NotContains(t, err.Error(), usernameRuleText)
			}
			assert.Equal(t, []triggerRequest{{v.method, "/api/v1/accounts/infra.admin-1" + v.suffix, ""}}, s.requests())
		})
	}
}

// TestAccountVerbs_UsernameTableCoversEveryVerb keeps the table above complete: an account
// verb whose usage names a <username> argument must be in it.
func TestAccountVerbs_UsernameTableCoversEveryVerb(t *testing.T) {
	var want, got []string
	for _, c := range accountCmd.Commands() {
		if strings.Contains(c.Use, "<username>") {
			want = append(want, c.Name())
		}
	}
	for _, v := range accountUsernameVerbs {
		got = append(got, v.verb)
	}
	sort.Strings(want)
	sort.Strings(got)
	assert.Equal(t, want, got)
	assert.Len(t, got, 14)
}

// TestCheckAccountUsername pins the shared rule at its edges; validateEnrollAccount and
// the account verbs both use it.
func TestCheckAccountUsername(t *testing.T) {
	for _, ok := range []string{"abc", "infra.admin-1", "A_b", "0ab", strings.Repeat("a", 64)} {
		assert.NoError(t, checkAccountUsername("<username>", ok), ok)
	}
	for _, bad := range []string{"", ".", "..", "../x", "ab", "a b", ".abc", "_abc", "a/b", "ab\x00c", strings.Repeat("a", 65)} {
		err := checkAccountUsername("--account", bad)
		require.Error(t, err, bad)
		assert.Equal(t, "--account "+usernameRuleText, err.Error())
	}
}

// TestAccountPath_EscapesTheUsername: every account verb builds its path with accountPath,
// which keeps the username one escaped path segment.
func TestAccountPath_EscapesTheUsername(t *testing.T) {
	assert.Equal(t, "/api/v1/accounts/infra.admin-1", accountPath("infra.admin-1", ""))
	assert.Equal(t, "/api/v1/accounts/a%2Fb%20c/certs", accountPath("a/b c", "/certs"))
}
