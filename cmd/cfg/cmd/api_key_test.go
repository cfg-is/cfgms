// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	apiKeyTestCreated = "2030-01-02T03:04:05Z"
	apiKeyTestExpires = "2031-01-02T03:04:05Z"
)

// newTestAPIKeySecret returns a run-time random value standing in for an API key.
func newTestAPIKeySecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return "test-" + hex.EncodeToString(b)
}

// apiKeyRun is what one cfg api-key invocation printed.
type apiKeyRun struct {
	stdout, stderr string
}

func (r apiKeyRun) all() string { return r.stdout + "\n" + r.stderr }

// resetAPIKeyFlags puts every flag of the api-key tree and the root persistent flags
// it reads back to its default with Changed cleared. Cobra commands are package
// singletons, and a StringArray flag appends across Execute calls unless replaced.
func resetAPIKeyFlags() {
	reset := func(f *pflag.Flag) {
		if sv, ok := f.Value.(pflag.SliceValue); ok {
			_ = sv.Replace(nil)
		} else {
			_ = f.Value.Set(f.DefValue)
		}
		f.Changed = false
	}
	apiKeyCmd.PersistentFlags().VisitAll(reset)
	for _, sub := range apiKeyCmd.Commands() {
		sub.Flags().VisitAll(reset)
	}
	for _, name := range []string{"output", "verbose", "authenticator", "bundle", "no-bundle"} {
		reset(rootCmd.PersistentFlags().Lookup(name))
	}
}

// executeAPIKeyCommand runs cfg with args through the real root command. stdout is
// cobra's output plus the process stdout, stderr is cobra's error output plus the
// process stderr.
func executeAPIKeyCommand(t *testing.T, args ...string) (apiKeyRun, error) {
	t.Helper()
	resetAPIKeyFlags()
	t.Cleanup(func() {
		resetAPIKeyFlags()
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})

	var cobraErr bytes.Buffer
	got, err := captureCommand(t, func(out io.Writer) error {
		rootCmd.SetOut(out)
		rootCmd.SetErr(&cobraErr)
		rootCmd.SetArgs(args)
		return rootCmd.Execute()
	})
	stderr := got.stderr
	if err != nil {
		// captureCommand appends the error the way main prints it; the error is
		// asserted on separately, so stderr here is only what the command wrote.
		stderr = strings.TrimSuffix(stderr, "\nError: "+err.Error())
	}
	return apiKeyRun{stdout: got.stdout, stderr: stderr + cobraErr.String() + got.warn}, err
}

// recordedRequest is one request the test controller received.
type recordedRequest struct {
	method, path, presence string
	body                   []byte
}

type apiKeyRequests struct {
	mu   sync.Mutex
	list []recordedRequest
}

func (q *apiKeyRequests) record(r *http.Request) recordedRequest {
	body, _ := io.ReadAll(r.Body)
	rec := recordedRequest{method: r.Method, path: r.URL.EscapedPath(), presence: r.Header.Get("X-Presence-Token"), body: body}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.list = append(q.list, rec)
	return rec
}

func (q *apiKeyRequests) all() []recordedRequest {
	q.mu.Lock()
	defer q.mu.Unlock()
	return append([]recordedRequest(nil), q.list...)
}

func (q *apiKeyRequests) count(method string) int {
	n := 0
	for _, r := range q.all() {
		if r.method == method {
			n++
		}
	}
	return n
}

// apiKeyHarness is a TLS test controller and a generated admin bundle; every run
// passes --url, --tls-insecure and --bundle.
type apiKeyHarness struct {
	t      *testing.T
	url    string
	bundle string
	reqs   *apiKeyRequests
}

func newAPIKeyHarness(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, rec recordedRequest)) *apiKeyHarness {
	t.Helper()
	reqs := &apiKeyRequests{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r, reqs.record(r))
	}))
	t.Cleanup(srv.Close)
	bundle := filepath.Join(t.TempDir(), "admin.bundle.yaml")
	generateTestBundleFile(t, bundle, "https://placeholder.local:9443")
	t.Setenv("CFGMS_API_URL", "")
	t.Setenv("CFGMS_TLS_INSECURE", "")
	t.Setenv(authenticatorEnvVar, "")
	t.Chdir(t.TempDir())
	return &apiKeyHarness{t: t, url: srv.URL, bundle: bundle, reqs: reqs}
}

func (h *apiKeyHarness) run(args ...string) (apiKeyRun, error) {
	h.t.Helper()
	full := append(append([]string{"api-key"}, args...), "--url", h.url, "--tls-insecure", "--bundle", h.bundle)
	return executeAPIKeyCommand(h.t, full...)
}

func apiKeyMetadata(id string) map[string]any {
	return map[string]any{
		"id": id, "name": "nightly", "tenant_id": "tenant-a",
		"permissions": []string{"steward:read", "config:read"},
		"created_at":  apiKeyTestCreated, "expires_at": apiKeyTestExpires,
	}
}

func apiKeyCreatedData(id, secret string) map[string]any {
	data := apiKeyMetadata(id)
	data["key"] = secret
	return data
}

func writeAPIKeyError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":     map[string]string{"code": code, "message": message},
		"timestamp": time.Now().UTC(),
	})
}

func createdHandler(secret string) func(http.ResponseWriter, *http.Request, recordedRequest) {
	return func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
		writeAutomationData(w, http.StatusCreated, apiKeyCreatedData("key-1", secret))
	}
}

// forbidPresenceRelay fails the test if the browser presence relay starts or a
// browser is launched, as authenticatorClient does in stepup_test.go.
func forbidPresenceRelay(t *testing.T) {
	t.Helper()
	origFlow, origTerm, origBrowser := presenceBrowserFlowFn, isTerminalFn, presenceOpenBrowserFn
	t.Cleanup(func() { presenceBrowserFlowFn, isTerminalFn, presenceOpenBrowserFn = origFlow, origTerm, origBrowser })
	presenceBrowserFlowFn = func(*APIClient, string, string, []byte, string) (string, error) {
		t.Error("the browser presence relay must not start")
		return "", nil
	}
	isTerminalFn = func() bool { return false }
	presenceOpenBrowserFn = func(u string) error {
		t.Errorf("a browser must not be launched (url %q)", u)
		return nil
	}
}

func assertSecretNowhere(t *testing.T, secret string, out apiKeyRun, err error) {
	t.Helper()
	assert.NotContains(t, out.stdout, secret, "stdout")
	assert.NotContains(t, out.stderr, secret, "stderr")
	if err != nil {
		assert.NotContains(t, err.Error(), secret, "error")
	}
}

func TestAPIKeyCreate_PresenceChallengeAndRetry(t *testing.T) {
	secret := newTestAPIKeySecret(t)
	h := newAPIKeyHarness(t, func(w http.ResponseWriter, r *http.Request, rec recordedRequest) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/api-keys" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			return
		}
		switch rec.presence {
		case "":
			challengePresence(w, "api-key:create")
		case automationTestPresenceToken:
			writeAutomationData(w, http.StatusCreated, apiKeyCreatedData("key-1", secret))
		default:
			t.Errorf("unexpected presence token %q", rec.presence)
		}
	})
	permission := answerPresenceWith(t, automationTestPresenceToken)

	before := time.Now()
	out, err := h.run("create", "--name", "nightly", "--permission", "steward:read",
		"--permission", "config:read", "--expires", "720h", "--tenant", "tenant-a")
	require.NoError(t, err, out.stderr)

	posts := h.reqs.all()
	require.Len(t, posts, 2, "one challenged POST and exactly one retry")
	assert.Empty(t, posts[0].presence)
	assert.Equal(t, automationTestPresenceToken, posts[1].presence)
	assert.Equal(t, posts[0].body, posts[1].body, "the retry replays the same body")
	assert.Equal(t, "api-key:create", *permission)
	assert.Equal(t, secret+"\n", out.stdout)
	assert.NotContains(t, out.stderr, secret)

	var body map[string]any
	require.NoError(t, json.Unmarshal(posts[1].body, &body))
	assert.Equal(t, "nightly", body["name"])
	assert.Equal(t, []any{"steward:read", "config:read"}, body["permissions"])
	assert.Equal(t, "tenant-a", body["tenant_id"])
	expires, err := time.Parse(time.RFC3339, body["expires_at"].(string))
	require.NoError(t, err)
	assert.WithinDuration(t, before.Add(720*time.Hour), expires, time.Minute)
}

// apiKeyPresenceGuard is the controller's presence-gated POST /api/v1/api-keys in front
// of a presenceController: a token is single use and bound to the exact request.
type apiKeyPresenceGuard struct {
	pc     *presenceController
	secret string
	tokens []string // X-Presence-Token of each POST, "" for none
}

const apiKeyCreateChallenge = `CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="api-key:create"`

func (g *apiKeyPresenceGuard) serve(w http.ResponseWriter, r *http.Request) {
	session, ok := g.pc.session(w, r)
	if !ok {
		return
	}
	body, _ := io.ReadAll(r.Body)
	token := r.Header.Get("X-Presence-Token")
	g.pc.mu.Lock()
	g.tokens = append(g.tokens, token)
	rec, live := g.pc.tokens[token]
	delete(g.pc.tokens, token)
	g.pc.mu.Unlock()

	want := PresenceActionBinding{Method: r.Method, Path: r.URL.Path, BodyHash: sha256Hex(body), PermissionID: "api-key:create"}
	if token == "" || !live || rec.principal != session || rec.action != want {
		w.Header().Set("WWW-Authenticate", apiKeyCreateChallenge)
		g.pc.f.fail(w, http.StatusUnauthorized, "step_up_required")
		return
	}
	g.pc.f.reply(w, http.StatusCreated, map[string]any{"data": apiKeyCreatedData("key-1", g.secret)})
}

func (g *apiKeyPresenceGuard) seen() []string {
	g.pc.mu.Lock()
	defer g.pc.mu.Unlock()
	return append([]string(nil), g.tokens...)
}

func TestAPIKeyCreate_AuthenticatorAnswersPresence(t *testing.T) {
	pc := newPresenceController(t)
	guard := &apiKeyPresenceGuard{pc: pc, secret: newTestAPIKeySecret(t)}
	var relayCalls atomic.Int32
	inner := pc.f.srv.Config.Handler
	pc.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/cli-presence/"):
			relayCalls.Add(1)
			inner.ServeHTTP(w, r)
		case r.URL.Path == "/api/v1/api-keys":
			guard.serve(w, r)
		default:
			inner.ServeHTTP(w, r)
		}
	})
	forbidPresenceRelay(t)
	t.Chdir(t.TempDir())

	out, err := executeAPIKeyCommand(t, "api-key", "create", "--name", "nightly",
		"--permission", "steward:read", "--authenticator", "agent-1")
	require.NoError(t, err, out.stderr)

	assert.Equal(t, guard.secret+"\n", out.stdout)
	begins, finishes, _, _, minted := pc.snapshot()
	require.Len(t, begins, 1)
	assert.Equal(t, 1, finishes)
	require.Len(t, minted, 1)
	assert.Equal(t, []string{"", minted[0]}, guard.seen(), "sent once without a token, then once with the minted token")
	assert.Equal(t, "api-key:create", begins[0].action.PermissionID)
	assert.Equal(t, "/api/v1/api-keys", begins[0].action.Path)
	assert.Zero(t, relayCalls.Load(), "no request may reach the presence relay")
	assert.Zero(t, pc.f.count("/api/v1/cli-presence/lodge"))
}

func TestAPIKeyCreate_SecretOnlyOnStdout(t *testing.T) {
	createArgs := []string{"create", "--name", "nightly", "--permission", "steward:read"}
	for _, extra := range [][]string{nil, {"--verbose"}} {
		t.Run("success"+strings.Join(extra, ""), func(t *testing.T) {
			secret := newTestAPIKeySecret(t)
			h := newAPIKeyHarness(t, createdHandler(secret))

			out, err := h.run(append(append([]string{}, createArgs...), extra...)...)
			require.NoError(t, err, out.stderr)
			assert.Equal(t, secret+"\n", out.stdout)
			assert.NotContains(t, out.stderr, secret)
			assert.Contains(t, out.stderr, "key-1")
		})
	}

	cases := []struct {
		name   string
		status int
		body   func(secret string) string
		want   []string
	}{
		{"400", http.StatusBadRequest, func(s string) string {
			return `{"error":{"code":"INVALID_REQUEST","message":"bad ` + s + `"}}`
		}, []string{"400", "INVALID_REQUEST"}},
		{"403", http.StatusForbidden, func(s string) string {
			return `{"error":{"code":"PERMISSION_ESCALATION","message":"no ` + s + `"}}`
		}, []string{"403", "PERMISSION_ESCALATION"}},
		{"500 message", http.StatusInternalServerError, func(s string) string {
			return `{"error":{"code":"INTERNAL_ERROR","message":"` + s + `"}}`
		}, []string{"500"}},
		{"500 extra field", http.StatusInternalServerError, func(s string) string {
			return `{"error":{"code":"INTERNAL_ERROR","message":"x","key":"` + s + `"},"key":"` + s + `"}`
		}, []string{"500"}},
		{"500 code", http.StatusInternalServerError, func(s string) string {
			return `{"error":{"code":"` + s + `","message":"x"}}`
		}, []string{"500"}},
		{"500 plain text", http.StatusInternalServerError, func(s string) string { return s }, []string{"500"}},
	}
	for _, tc := range cases {
		for _, extra := range [][]string{nil, {"--verbose"}} {
			t.Run(tc.name+strings.Join(extra, ""), func(t *testing.T) {
				secret := newTestAPIKeySecret(t)
				h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body(secret))
				})

				out, err := h.run(append(append([]string{}, createArgs...), extra...)...)
				require.Error(t, err)
				assertSecretNowhere(t, secret, out, err)
				assert.Empty(t, out.stdout)
				for _, want := range tc.want {
					assert.Contains(t, err.Error(), want)
				}
				assert.Contains(t, err.Error(), "failed to create API key")
			})
		}
	}
}

func TestAPIKeyListGet_NeverShowSecret(t *testing.T) {
	secret := newTestAPIKeySecret(t)
	h := newAPIKeyHarness(t, func(w http.ResponseWriter, r *http.Request, _ recordedRequest) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
		}
		withRole := apiKeyCreatedData("key-1", secret)
		withRole["role_id"] = "role-a"
		switch r.URL.Path {
		case "/api/v1/api-keys":
			open := apiKeyCreatedData("key-2", secret)
			delete(open, "expires_at")
			writeAutomationData(w, http.StatusOK, []any{withRole, open})
		case "/api/v1/api-keys/key-1":
			writeAutomationData(w, http.StatusOK, withRole)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})

	for _, args := range [][]string{{"list"}, {"get", "key-1"}} {
		for _, format := range []string{"text", "json"} {
			out, err := h.run(append(append([]string{}, args...), "--output", format)...)
			require.NoError(t, err, out.stderr)
			assert.NotContains(t, out.all(), secret, "%v %s", args, format)
			assert.NotContains(t, out.all(), `"key"`, "%v %s", args, format)
		}
	}

	out, err := h.run("list")
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(out.stdout), "\n")
	require.Len(t, lines, 3)
	assert.Equal(t, []string{"ID", "NAME", "TENANT", "PERMISSIONS", "CREATED", "EXPIRES"}, strings.Fields(lines[0]))
	assert.Equal(t, []string{"key-1", "nightly", "tenant-a", "steward:read,config:read", apiKeyTestCreated, apiKeyTestExpires}, strings.Fields(lines[1]))
	assert.Equal(t, []string{"key-2", "nightly", "tenant-a", "steward:read,config:read", apiKeyTestCreated, "never"}, strings.Fields(lines[2]))

	out, err = h.run("get", "key-1")
	require.NoError(t, err)
	assert.Equal(t, "ID: key-1\nName: nightly\nTenant: tenant-a\nPermissions: steward:read,config:read\nRole: role-a\nCreated: "+
		apiKeyTestCreated+"\nExpires: "+apiKeyTestExpires+"\n", out.stdout)

	out, err = h.run("get", "key-1", "--output", "json")
	require.NoError(t, err)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(out.stdout), &parsed))
	assert.Equal(t, "key-1", parsed["id"])
	assert.Equal(t, "role-a", parsed["role_id"])
	assert.NotContains(t, parsed, "key")
}

func TestAPIKeyRevoke(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		h := newAPIKeyHarness(t, func(w http.ResponseWriter, r *http.Request, _ recordedRequest) {
			writeAutomationData(w, http.StatusOK, map[string]any{"id": "key-1", "deleted": true})
		})
		out, err := h.run("revoke", "key-1")
		require.NoError(t, err, out.stderr)
		reqs := h.reqs.all()
		require.Len(t, reqs, 1)
		assert.Equal(t, http.MethodDelete, reqs[0].method)
		assert.Equal(t, "/api/v1/api-keys/key-1", reqs[0].path)
		assert.Equal(t, "API key key-1 revoked.\n", out.stdout)
	})
	t.Run("presence challenge", func(t *testing.T) {
		h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, rec recordedRequest) {
			if rec.presence != automationTestPresenceToken {
				challengePresence(w, "api-key:delete")
				return
			}
			writeAutomationData(w, http.StatusOK, map[string]any{"id": "key-1", "deleted": true})
		})
		permission := answerPresenceWith(t, automationTestPresenceToken)
		out, err := h.run("revoke", "key-1")
		require.NoError(t, err, out.stderr)
		assert.Equal(t, "api-key:delete", *permission)
		assert.Equal(t, 2, h.reqs.count(http.MethodDelete))
		assert.Equal(t, "API key key-1 revoked.\n", out.stdout)
	})
	t.Run("not found", func(t *testing.T) {
		h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
			writeAPIKeyError(w, http.StatusNotFound, "KEY_NOT_FOUND", "API key not found")
		})
		out, err := h.run("revoke", "key-9")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "404")
		assert.Contains(t, err.Error(), "KEY_NOT_FOUND")
		assert.NotContains(t, err.Error(), "API key not found", "the message field is never shown")
		assert.Empty(t, out.stdout)
	})
}

func TestAPIKeyCreate_BasicSessionRefusal(t *testing.T) {
	const challenge = `CFGMS-StepUp realm="cfgms", required="strong"`
	for _, terminal := range []bool{true, false} {
		t.Run(fmt.Sprintf("terminal=%v", terminal), func(t *testing.T) {
			h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
				w.Header().Set("WWW-Authenticate", challenge)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"step_up_required","required_assurance":"strong"}`)
			})
			forbidPresenceRelay(t)
			isTerminalFn = func() bool { return terminal }
			_, wantErr := presencePermissionFromChallenge(challenge)
			require.Error(t, wantErr)

			out, err := h.run("create", "--name", "nightly", "--permission", "steward:read")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "step-up required")
			assert.Contains(t, err.Error(), "strong")
			assert.Contains(t, err.Error(), wantErr.Error())
			assert.Equal(t, 1, h.reqs.count(http.MethodPost), "no retry")
			assert.Empty(t, out.stdout)
			assert.NotContains(t, out.all(), `"key"`)
		})
	}
}

func TestAPIKeyCreate_InvalidInputMakesNoRequest(t *testing.T) {
	base := []string{"create", "--permission", "steward:read"}
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"empty name", []string{"create", "--name", "", "--permission", "p"}, "--name"},
		{"whitespace name", []string{"create", "--name", "  ", "--permission", "p"}, "--name"},
		{"no permission", []string{"create", "--name", "n"}, "permission"},
		{"empty permission entry", append(append([]string{}, base...), "--name", "n", "--permission", " "), "--permission"},
		{"unparsable expires", append(append([]string{}, base...), "--name", "n", "--expires", "tomorrow"), "--expires"},
		{"empty expires", append(append([]string{}, base...), "--name", "n", "--expires", ""), "--expires"},
		{"zero duration", append(append([]string{}, base...), "--name", "n", "--expires", "0s"), "--expires"},
		{"negative duration", append(append([]string{}, base...), "--name", "n", "--expires=-1h"), "--expires"},
		{"past time", append(append([]string{}, base...), "--name", "n", "--expires", "2020-01-01T00:00:00Z"), "--expires"},
		{"empty tenant", append(append([]string{}, base...), "--name", "n", "--tenant", ""), "--tenant"},
	}
	cases = append(cases, invalidStoreCredentialCases(base)...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAPIKeyStore(t, newTestSessionStore())
			h := newAPIKeyHarness(t, func(w http.ResponseWriter, r *http.Request, _ recordedRequest) {
				t.Errorf("no request may be sent, got %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusTeapot)
			})

			out, err := h.run(tc.args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Empty(t, h.reqs.all())
			assert.Empty(t, out.stdout)
		})
	}
}

func TestAPIKeyCommandTree(t *testing.T) {
	cases := []struct {
		args       []string
		permission string
		strong     bool
	}{
		{[]string{"api-key", "list"}, "api-key:list", false},
		{[]string{"api-key", "get", "key-1"}, "api-key:read", false},
		{[]string{"api-key", "create"}, "api-key:create", true},
		{[]string{"api-key", "revoke", "key-1"}, "api-key:delete", true},
	}
	for _, tc := range cases {
		found, _, err := rootCmd.Find(tc.args)
		require.NoError(t, err, "%v", tc.args)
		require.NotNil(t, found.RunE, "%v must be runnable", tc.args)
		assert.Contains(t, found.Long, tc.permission)
		if tc.strong {
			assert.Contains(t, found.Long, "--authenticator")
			assert.Contains(t, found.Long, "admin bundle")
		}
	}
	create, _, err := rootCmd.Find([]string{"api-key", "create"})
	require.NoError(t, err)
	for _, want := range []string{"--output json", "720h", "RFC 3339", "no expiry", "shown once"} {
		assert.Contains(t, create.Long, want)
	}
}

func TestAPIKeyExpiry(t *testing.T) {
	now := time.Date(2030, 6, 1, 12, 0, 0, 0, time.FixedZone("x", 3600))

	got, err := apiKeyExpiry("", false, now)
	require.NoError(t, err)
	assert.Nil(t, got, "not given means no expiry")

	got, err = apiKeyExpiry("720h", true, now)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, now.Add(720*time.Hour).UTC(), *got)
	assert.Equal(t, time.UTC, got.Location())

	got, err = apiKeyExpiry("2030-06-02T00:00:00+02:00", true, now)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2030, 6, 1, 22, 0, 0, 0, time.UTC), *got)

	for _, bad := range []string{"", "tomorrow", "0", "0s", "-1h", "2030-06-01T11:00:00Z", "2030-06-01T12:00:00+01:00", "2030-06-02"} {
		_, err := apiKeyExpiry(bad, true, now)
		assert.Error(t, err, "%q", bad)
	}
}

func TestAPIKeyResponseError(t *testing.T) {
	render := func(status int, body string) string {
		return apiKeyResponseError(&http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}).Error()
	}
	assert.Equal(t, "the controller answered 403 PERMISSION_ESCALATION",
		render(http.StatusForbidden, `{"error":{"code":"PERMISSION_ESCALATION","message":"nope"}}`))
	assert.Equal(t, "the controller answered 500", render(http.StatusInternalServerError, `{"error":{"code":"lower_case","message":"m"}}`))
	assert.Equal(t, "the controller answered 500", render(http.StatusInternalServerError, `{"error":{"code":"BAD CODE"}}`))
	assert.Equal(t, "the controller answered 500", render(http.StatusInternalServerError, `{"error":{"code":"`+strings.Repeat("A", 65)+`"}}`))
	assert.Equal(t, "the controller answered 502", render(http.StatusBadGateway, "<html>gateway</html>"))
	assert.Equal(t, "the controller answered 401", render(http.StatusUnauthorized, `{"error":"step_up_required"}`))
	oversize := `{"error":{"code":"TOO_BIG","message":"` + strings.Repeat("x", 70<<10) + `"}}`
	assert.Equal(t, "the controller answered 500", render(http.StatusInternalServerError, oversize))
}

func TestAPIKeyGetListAndPaths(t *testing.T) {
	t.Run("get unknown", func(t *testing.T) {
		h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
			writeAPIKeyError(w, http.StatusNotFound, "KEY_NOT_FOUND", "API key not found")
		})
		out, err := h.run("get", "key-9")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "404 KEY_NOT_FOUND")
		assert.Empty(t, out.stdout)
	})
	t.Run("list empty", func(t *testing.T) {
		h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
			writeAutomationData(w, http.StatusOK, []any{})
		})
		out, err := h.run("list")
		require.NoError(t, err)
		assert.Equal(t, "No API keys found.\n", out.stdout)

		out, err = h.run("list", "--output", "json")
		require.NoError(t, err)
		assert.JSONEq(t, "[]", out.stdout)
	})
	t.Run("path escape", func(t *testing.T) {
		h := newAPIKeyHarness(t, func(w http.ResponseWriter, r *http.Request, _ recordedRequest) {
			if r.Method == http.MethodDelete {
				writeAutomationData(w, http.StatusOK, map[string]any{"id": "a/b", "deleted": true})
				return
			}
			writeAutomationData(w, http.StatusOK, apiKeyMetadata("a/b"))
		})
		_, err := h.run("get", "a/b")
		require.NoError(t, err)
		_, err = h.run("revoke", "a/b")
		require.NoError(t, err)
		reqs := h.reqs.all()
		require.Len(t, reqs, 2)
		assert.Equal(t, "/api/v1/api-keys/a%2Fb", reqs[0].path)
		assert.Equal(t, "/api/v1/api-keys/a%2Fb", reqs[1].path)
	})
	t.Run("blank or dot id", func(t *testing.T) {
		h := newAPIKeyHarness(t, func(w http.ResponseWriter, r *http.Request, _ recordedRequest) {
			t.Errorf("no request may be sent, got %s %s", r.Method, r.URL.Path)
		})
		for _, cmd := range []string{"get", "revoke"} {
			for _, id := range []string{"  ", ".", ".."} {
				_, err := h.run(cmd, id)
				require.Error(t, err, "%s %q", cmd, id)
			}
		}
		assert.Empty(t, h.reqs.all())
	})
	t.Run("null data", func(t *testing.T) {
		h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
			writeAutomationData(w, http.StatusOK, nil)
		})
		out, err := h.run("get", "key-1")
		require.Error(t, err)
		assert.Contains(t, err.Error(), errAPIKeyResponse.Error())
		assert.Empty(t, out.stdout)

		out, err = h.run("get", "key-1", "--output", "json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), errAPIKeyResponse.Error())
		assert.Empty(t, out.stdout)

		out, err = h.run("list")
		require.NoError(t, err, out.stderr)
		assert.Equal(t, "No API keys found.\n", out.stdout)

		out, err = h.run("list", "--output", "json")
		require.NoError(t, err, out.stderr)
		assert.JSONEq(t, "[]", out.stdout)
	})
}

func TestAPIKeyRevoke_SuccessDoesNotNeedABody(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"200 empty", http.StatusOK, ""},
		{"200 not json", http.StatusOK, "revoked <html>"},
		{"204", http.StatusNoContent, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			out, err := h.run("revoke", "key-1")
			require.NoError(t, err, out.stderr)
			assert.Equal(t, 1, h.reqs.count(http.MethodDelete))
			assert.Equal(t, "API key key-1 revoked.\n", out.stdout)
		})
	}
}

func TestAPIKeyCreate_Unreadable201(t *testing.T) {
	for _, extra := range [][]string{nil, {"--verbose"}, {"--output", "json"}} {
		t.Run(strings.Join(extra, ""), func(t *testing.T) {
			secret := newTestAPIKeySecret(t)
			h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, secret+` {"data":`)
			})
			args := append([]string{"create", "--name", "nightly", "--permission", "steward:read"}, extra...)
			out, err := h.run(args...)
			require.Error(t, err)
			assertSecretNowhere(t, secret, out, err)
			assert.Empty(t, out.stdout)
			assert.Equal(t, 1, h.reqs.count(http.MethodPost))
			for _, want := range []string{"201", "could not be read", "may have been created", "cfg api-key list"} {
				assert.Contains(t, err.Error(), want)
			}
		})
	}
}

func TestAPIKeyCreate_EmptyKeyIsAnError(t *testing.T) {
	h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
		writeAutomationData(w, http.StatusCreated, apiKeyCreatedData("key-1", ""))
	})
	out, err := h.run("create", "--name", "nightly", "--permission", "steward:read")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key-1")
	assert.Empty(t, out.stdout)
}

type invalidAPIKeyCase = struct {
	name    string
	args    []string
	wantErr string
}

// invalidStoreCredentialCases are --store-credential targets that fail the target
// check; the tests inject a working store so only the target can be at fault.
func invalidStoreCredentialCases(base []string) []invalidAPIKeyCase {
	targets := []struct{ name, target string }{
		{"empty", ""},
		{"slash", "a/b"},
		{"dot-dot", ".."},
		{"dot", "."},
		{"129 characters", strings.Repeat("a", 129)},
		{"space", "my key"},
	}
	var out []invalidAPIKeyCase
	for _, tt := range targets {
		args := append(append([]string{}, base...), "--name", "n", "--store-credential", tt.target)
		out = append(out, invalidAPIKeyCase{"store-credential " + tt.name, args, "--store-credential"})
	}
	return out
}

// useAPIKeyStore injects store as the OS secret store for --store-credential.
func useAPIKeyStore(t *testing.T, store secretsif.SecretStore) {
	t.Helper()
	orig := apiKeyStoreFn
	t.Cleanup(func() { apiKeyStoreFn = orig })
	apiKeyStoreFn = func() (secretsif.SecretStore, error) { return store, nil }
}

func useUnavailableAPIKeyStore(t *testing.T) {
	t.Helper()
	orig := apiKeyStoreFn
	t.Cleanup(func() { apiKeyStoreFn = orig })
	apiKeyStoreFn = func() (secretsif.SecretStore, error) { return nil, nil }
}

func storedAPIKey(t *testing.T, store *testSessionStore, target string) (string, bool) {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	v, ok := store.secrets[apiKeyStoreItemPrefix+target]
	return v, ok
}

func storeCreateArgs(target string, extra ...string) []string {
	return append([]string{"create", "--name", "nightly", "--permission", "steward:read", "--store-credential", target}, extra...)
}

func TestAPIKeyCreate_StoreCredential(t *testing.T) {
	t.Run("text", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		store := newTestSessionStore()
		useAPIKeyStore(t, store)
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs("nightly-report")...)
		require.NoError(t, err)
		got, ok := storedAPIKey(t, store, "nightly-report")
		require.True(t, ok)
		assert.Equal(t, secret, got)
		assert.Equal(t, "key-1 "+apiKeyTestExpires+"\n", out.stdout)
		assert.NotContains(t, out.all(), secret)
		assert.Contains(t, out.stderr, "cfgms/api-key/nightly-report")
		assert.Equal(t, 1, h.reqs.count("POST"))
		store.mu.Lock()
		defer store.mu.Unlock()
		assert.Equal(t, secret, store.secrets["cfgms/api-key/nightly-report"], "the item name is fixed by the spec")
	})
	t.Run("json", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		store := newTestSessionStore()
		useAPIKeyStore(t, store)
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs("nightly-report", "--output", "json")...)
		require.NoError(t, err)
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(out.stdout), &rec))
		assert.NotContains(t, rec, "key")
		assert.Equal(t, "key-1", rec["id"])
		assert.NotContains(t, out.all(), secret)
		got, ok := storedAPIKey(t, store, "nightly-report")
		require.True(t, ok)
		assert.Equal(t, secret, got)
	})
}

// apiKeyWriteFailStore fails every write with an error message that contains message.
type apiKeyWriteFailStore struct {
	*testSessionStore
	message string
}

func (s apiKeyWriteFailStore) StoreSecret(context.Context, *secretsif.SecretRequest) error {
	return errors.New(s.message)
}

// apiKeyAppearingStore reports the item absent on the first read and present after.
type apiKeyAppearingStore struct {
	*testSessionStore
	mu2   sync.Mutex
	reads int
}

func (s *apiKeyAppearingStore) GetSecret(ctx context.Context, key string) (*secretsif.Secret, error) {
	s.mu2.Lock()
	s.reads++
	first := s.reads == 1
	s.mu2.Unlock()
	if first {
		return nil, secretsif.ErrSecretNotFound
	}
	return s.testSessionStore.GetSecret(ctx, key)
}

// apiKeyReadFailStore fails every read with something other than not-found.
type apiKeyReadFailStore struct{ *testSessionStore }

func (apiKeyReadFailStore) GetSecret(context.Context, string) (*secretsif.Secret, error) {
	return nil, errors.New("keychain is locked")
}

func assertStoreFailure(t *testing.T, secret string, out apiKeyRun, err error) {
	t.Helper()
	require.Error(t, err)
	assertSecretNowhere(t, secret, out, err)
	assert.Empty(t, out.stdout, "a failed create prints nothing on stdout")
}

func TestAPIKeyCreate_StoreFailureNeverPrintsSecret(t *testing.T) {
	t.Run("write fails and the error contains the secret", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		store := apiKeyWriteFailStore{newTestSessionStore(), "cannot write " + secret}
		useAPIKeyStore(t, store)
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs("nightly-report")...)
		assertStoreFailure(t, secret, out, err)
		assert.Contains(t, err.Error(), "cfg api-key revoke key-1")
		assert.Equal(t, 1, h.reqs.count("POST"))
		assert.Zero(t, secretCount(store.testSessionStore), "nothing is stored")
	})
	t.Run("store unavailable", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		useUnavailableAPIKeyStore(t)
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs("nightly-report")...)
		assertStoreFailure(t, secret, out, err)
		assert.Empty(t, h.reqs.all())
	})
	t.Run("item appears between the check and the write", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		store := &apiKeyAppearingStore{testSessionStore: newTestSessionStore()}
		store.secrets[apiKeyStoreItemPrefix+"nightly-report"] = "pre-existing"
		useAPIKeyStore(t, store)
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs("nightly-report")...)
		assertStoreFailure(t, secret, out, err)
		assert.Contains(t, err.Error(), "cfg api-key revoke key-1")
		got, _ := storedAPIKey(t, store.testSessionStore, "nightly-report")
		assert.Equal(t, "pre-existing", got)
		assert.Equal(t, 1, h.reqs.count("POST"))
	})
	t.Run("read fails", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		useAPIKeyStore(t, apiKeyReadFailStore{newTestSessionStore()})
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs("nightly-report")...)
		assertStoreFailure(t, secret, out, err)
		assert.Empty(t, h.reqs.all())
	})
}

func TestAPIKeyCreate_InvalidPermission(t *testing.T) {
	h := newAPIKeyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
		writeAPIKeyError(w, http.StatusBadRequest, "INVALID_PERMISSION", "unknown permission")
	})

	out, err := h.run("create", "--name", "nightly", "--permission", "bogus:perm")
	require.Error(t, err, "main exits 1 on any error returned from Execute")
	assert.Equal(t, "failed to create API key: the controller answered 400 INVALID_PERMISSION", err.Error())
	assert.Empty(t, out.stdout)

	reqs := h.reqs.all()
	require.Len(t, reqs, 1, "a 400 is not retried")
	assert.Equal(t, http.MethodPost, reqs[0].method)
	assert.Equal(t, "/api/v1/api-keys", reqs[0].path)
	var body struct {
		Permissions []string `json:"permissions"`
	}
	require.NoError(t, json.Unmarshal(reqs[0].body, &body))
	assert.Equal(t, []string{"bogus:perm"}, body.Permissions)
}

func TestAPIKeyCreate_StoreCredentialExistingItemMakesNoRequest(t *testing.T) {
	secret := newTestAPIKeySecret(t)
	store := newTestSessionStore()
	store.secrets[apiKeyStoreItemPrefix+"nightly-report"] = "pre-existing"
	useAPIKeyStore(t, store)
	h := newAPIKeyHarness(t, createdHandler(secret))

	out, err := h.run(storeCreateArgs("nightly-report")...)
	assertStoreFailure(t, secret, out, err)
	assert.Contains(t, err.Error(), apiKeyStoreItemPrefix+"nightly-report")
	assert.Empty(t, h.reqs.all())
	got, _ := storedAPIKey(t, store, "nightly-report")
	assert.Equal(t, "pre-existing", got)
}
