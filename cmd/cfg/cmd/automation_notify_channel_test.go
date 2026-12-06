// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	notifyTestSecretURL = "https://hooks.example.com/services/T000/B000/tokenvalue-6490"
	notifyTestDisplay   = "https://hooks.example.com"
)

func resetNotifyChannelFlags() {
	reset := func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	}
	automationCmd.PersistentFlags().VisitAll(reset)
	automationNotifyChannelCmd.Flags().VisitAll(reset)
	for _, sub := range automationNotifyChannelCmd.Commands() {
		sub.Flags().VisitAll(reset)
	}
}

// notifyHarness is a recording TLS test controller and a generated admin bundle. The
// controller URL goes in CFGMS_API_URL; one test passes it with --url instead.
type notifyHarness struct {
	t      *testing.T
	bundle string
	mu     sync.Mutex
	reqs   []recordedRequest
}

func newNotifyHarness(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, rec recordedRequest)) *notifyHarness {
	t.Helper()
	h := &notifyHarness{t: t}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := &apiKeyRequests{}
		rec := q.record(r)
		h.mu.Lock()
		h.reqs = append(h.reqs, rec)
		h.mu.Unlock()
		handler(w, r, rec)
	}))
	t.Cleanup(srv.Close)
	h.bundle = filepath.Join(t.TempDir(), "admin.bundle.yaml")
	generateTestBundleFile(t, h.bundle, "https://placeholder.local:9443")
	t.Setenv("CFGMS_API_URL", srv.URL)
	t.Setenv("CFGMS_TLS_INSECURE", "true")
	t.Setenv(authenticatorEnvVar, "")
	t.Chdir(t.TempDir())
	return h
}

func (h *notifyHarness) requests() []recordedRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]recordedRequest(nil), h.reqs...)
}

func (h *notifyHarness) run(args ...string) (apiKeyRun, error) {
	h.t.Helper()
	resetNotifyChannelFlags()
	h.t.Cleanup(resetNotifyChannelFlags)
	full := append(append([]string{"automation", "notify-channel"}, args...), "--bundle", h.bundle)
	return executeAPIKeyCommand(h.t, full...)
}

func notifyChannelData(id string) map[string]any {
	return map[string]any{
		"id": id, "tenant_id": "acme-corp", "name": "ops-alerts", "display": notifyTestDisplay,
		"created_by": "admin-1",
	}
}

func TestAutomationNotifyChannelCommandTree(t *testing.T) {
	for _, path := range [][]string{
		{"automation", "notify-channel", "add"},
		{"automation", "notify-channel", "list"},
		{"automation", "notify-channel", "remove", "c-1"},
	} {
		found, _, err := rootCmd.Find(path)
		require.NoError(t, err, "%v", path)
		assert.NotNil(t, found.RunE, "%v must be runnable", path)
	}
}

func TestAutomationNotifyChannelAdd_RelaysPresenceAndNeverPrintsURL(t *testing.T) {
	h := newNotifyHarness(t, func(w http.ResponseWriter, r *http.Request, rec recordedRequest) {
		if r.Header.Get("X-Presence-Token") != automationTestPresenceToken {
			challengePresence(w, "notify-channel:create")
			return
		}
		writeAutomationData(w, http.StatusCreated, notifyChannelData("chan-1"))
	})
	permission := answerPresenceWith(t, automationTestPresenceToken)

	got, err := h.run("add", "--name", "ops-alerts", "--channel-url", notifyTestSecretURL, "--tenant", "acme-corp")
	require.NoError(t, err)

	assert.Equal(t, "notify-channel:create", *permission)
	var posts []recordedRequest
	for _, r := range h.requests() {
		if r.method == http.MethodPost && r.presence == automationTestPresenceToken {
			posts = append(posts, r)
		}
	}
	require.Len(t, posts, 1)
	assert.Equal(t, "/api/v1/automation/notify-channels", posts[0].path)
	var body map[string]any
	require.NoError(t, json.Unmarshal(posts[0].body, &body))
	assert.Equal(t, map[string]any{"name": "ops-alerts", "url": notifyTestSecretURL, "tenant_id": "acme-corp"}, body)

	assert.Contains(t, got.stdout, "chan-1")
	assert.Contains(t, got.stdout, "ops-alerts")
	assert.Contains(t, got.stdout, notifyTestDisplay)
	assert.NotContains(t, got.all(), "tokenvalue-6490", "the URL is never printed back")
	assert.NotContains(t, got.all(), "/services/")
}

func TestAutomationNotifyChannelAdd_OmitsTenantByDefaultAndPrintsJSON(t *testing.T) {
	h := newNotifyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
		writeAutomationData(w, http.StatusCreated, notifyChannelData("chan-1"))
	})
	got, err := h.run("add", "--name", "ops-alerts", "--channel-url", notifyTestSecretURL, "--output", "json")
	require.NoError(t, err)
	reqs := h.requests()
	require.Len(t, reqs, 1)
	var body map[string]any
	require.NoError(t, json.Unmarshal(reqs[0].body, &body))
	assert.NotContains(t, body, "tenant_id")
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(got.stdout), &out), got.stdout)
	assert.Equal(t, "chan-1", out["id"])
	assert.NotContains(t, got.all(), "tokenvalue-6490")
}

func TestAutomationNotifyChannelAdd_ErrorsNeverCarryTheURL(t *testing.T) {
	for name, handler := range map[string]func(http.ResponseWriter, *http.Request, recordedRequest){
		"controller echoes the url": func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
			writeAPIKeyError(w, http.StatusBadRequest, "INVALID_NOTIFY_CHANNEL", "invalid url "+notifyTestSecretURL)
		},
		"conflict": func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
			writeAPIKeyError(w, http.StatusConflict, "NOTIFY_CHANNEL_EXISTS", "already registered")
		},
		"server error with a raw body": func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream failed for " + notifyTestSecretURL))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newNotifyHarness(t, handler)
			got, err := h.run("add", "--name", "ops-alerts", "--channel-url", notifyTestSecretURL)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "tokenvalue-6490")
			assert.NotContains(t, got.all(), "tokenvalue-6490")
		})
	}
}

func TestAutomationNotifyChannelAdd_ConflictShowsCode(t *testing.T) {
	h := newNotifyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
		writeAPIKeyError(w, http.StatusConflict, "NOTIFY_CHANNEL_EXISTS", "already registered")
	})
	_, err := h.run("add", "--name", "ops-alerts", "--channel-url", notifyTestSecretURL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to add notify channel")
}

func TestAutomationNotifyChannelAdd_RequiresNameAndURL(t *testing.T) {
	h := newNotifyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
		writeAutomationData(w, http.StatusCreated, notifyChannelData("chan-1"))
	})
	_, err := h.run("add", "--channel-url", notifyTestSecretURL)
	require.Error(t, err)
	_, err = h.run("add", "--name", "ops-alerts")
	require.Error(t, err)
	_, err = h.run("add", "--name", "  ", "--channel-url", notifyTestSecretURL)
	require.Error(t, err)
	_, err = h.run("add", "--name", "ops-alerts", "--channel-url", "")
	require.Error(t, err)
	assert.Empty(t, h.requests(), "nothing is sent for a local usage error")
}

func TestAutomationNotifyChannelList(t *testing.T) {
	h := newNotifyHarness(t, func(w http.ResponseWriter, r *http.Request, _ recordedRequest) {
		writeAutomationData(w, http.StatusOK, map[string]any{
			"channels": []any{notifyChannelData("chan-1"), notifyChannelData("chan-\x1b[31m2")}, "count": 2,
		})
	})
	got, err := h.run("list", "--tenant", "acme-corp")
	require.NoError(t, err)
	reqs := h.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, http.MethodGet, reqs[0].method)
	assert.Equal(t, "/api/v1/automation/notify-channels", reqs[0].path)
	assert.Contains(t, got.stdout, "chan-1")
	assert.Contains(t, got.stdout, "ops-alerts")
	assert.Contains(t, got.stdout, notifyTestDisplay)
	assert.NotContains(t, got.stdout, "\x1b", "control characters are escaped")
	assert.NotContains(t, got.all(), "deadbeef", "the hash is not shown")
}

func TestAutomationNotifyChannelList_TenantQueryAndEmpty(t *testing.T) {
	var query string
	h := newNotifyHarness(t, func(w http.ResponseWriter, r *http.Request, _ recordedRequest) {
		query = r.URL.RawQuery
		writeAutomationData(w, http.StatusOK, map[string]any{"channels": []any{}, "count": 0})
	})
	got, err := h.run("list", "--tenant", "acme corp&x=1")
	require.NoError(t, err)
	assert.Equal(t, "tenant=acme+corp%26x%3D1", query)
	assert.Contains(t, got.stdout, "No notify channels found.")

	_, err = h.run("list", "--output", "json")
	require.NoError(t, err)
	assert.Equal(t, "", query, "no tenant query without --tenant")
}

func TestAutomationNotifyChannelRemove(t *testing.T) {
	h := newNotifyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
		writeAutomationData(w, http.StatusOK, map[string]any{"deleted": "chan-1"})
	})
	got, err := h.run("remove", "chan-1")
	require.NoError(t, err)
	reqs := h.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, http.MethodDelete, reqs[0].method)
	assert.Equal(t, "/api/v1/automation/notify-channels/chan-1", reqs[0].path)
	assert.Empty(t, reqs[0].presence, "removal needs no presence token")
	assert.Contains(t, got.stdout, "Removed notify channel chan-1.")

	_, err = h.run("remove", "a/b")
	require.NoError(t, err)
	assert.Equal(t, "/api/v1/automation/notify-channels/a%2Fb", h.requests()[1].path, "the id is path-escaped")
}

func TestAutomationNotifyChannelRemove_RefusesParentRouteIDs(t *testing.T) {
	h := newNotifyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
		writeAutomationData(w, http.StatusOK, map[string]any{})
	})
	for _, id := range []string{".", ".."} {
		_, err := h.run("remove", id)
		require.Error(t, err, id)
	}
	assert.Empty(t, h.requests())
}

func TestAutomationNotifyChannelRemove_NotFound(t *testing.T) {
	h := newNotifyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
		writeAPIKeyError(w, http.StatusNotFound, "NOTIFY_CHANNEL_NOT_FOUND", "Notify channel not found")
	})
	_, err := h.run("remove", "nope")
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "Notify channel not found") || strings.Contains(err.Error(), "NOTIFY_CHANNEL_NOT_FOUND"), err.Error())
}

func TestAutomationNotifyChannelAdd_URLFlagIsControllerChannelURLIsBody(t *testing.T) {
	h := newNotifyHarness(t, func(w http.ResponseWriter, _ *http.Request, _ recordedRequest) {
		writeAutomationData(w, http.StatusCreated, notifyChannelData("chan-1"))
	})
	// The environment names no controller: only --url does.
	controller := os.Getenv("CFGMS_API_URL")
	t.Setenv("CFGMS_API_URL", "")
	got, err := h.run("add", "--name", "ops-alerts", "--url", controller, "--channel-url", notifyTestSecretURL)
	require.NoError(t, err)
	reqs := h.requests()
	require.Len(t, reqs, 1, "the request went to the controller named by --url")
	assert.Equal(t, "/api/v1/automation/notify-channels", reqs[0].path)
	var body map[string]any
	require.NoError(t, json.Unmarshal(reqs[0].body, &body))
	assert.Equal(t, notifyTestSecretURL, body["url"], "the channel URL is in the body")
	assert.NotContains(t, got.all(), "tokenvalue-6490")
}

func TestAutomationNotifyChannel_JSONOutputNeverShowsURLHash(t *testing.T) {
	// A controller that (wrongly) returns the hash must not get it printed.
	withHash := func(id string) map[string]any {
		d := notifyChannelData(id)
		d["url_hash"] = "deadbeef-hash"
		return d
	}
	h := newNotifyHarness(t, func(w http.ResponseWriter, r *http.Request, _ recordedRequest) {
		if r.Method == http.MethodPost {
			writeAutomationData(w, http.StatusCreated, withHash("chan-1"))
			return
		}
		writeAutomationData(w, http.StatusOK, map[string]any{"channels": []any{withHash("chan-1")}, "count": 1})
	})
	got, err := h.run("add", "--name", "ops-alerts", "--channel-url", notifyTestSecretURL, "--output", "json")
	require.NoError(t, err)
	assert.NotContains(t, got.all(), "deadbeef-hash")
	assert.NotContains(t, got.all(), "url_hash")
	assert.Contains(t, got.stdout, "chan-1")

	got, err = h.run("list", "--output", "json")
	require.NoError(t, err)
	assert.NotContains(t, got.all(), "deadbeef-hash")
	assert.NotContains(t, got.all(), "url_hash")
	assert.Contains(t, got.stdout, "chan-1")
}
