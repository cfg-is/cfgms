// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow/trigger"
)

// createTriggerController answers POST /api/v1/triggers the way the controller's create
// route does: 201 with the stored trigger (owner and content hash set by the server), or
// the set-up refusal body {"error", "code"} with its status. It keeps the body cfg sent.
type createTriggerController struct {
	*triggerServer
	mu     sync.Mutex
	sent   []byte
	status int
	refuse map[string]any
}

func newCreateTriggerController(t *testing.T) *createTriggerController {
	t.Helper()
	c := &createTriggerController{status: http.StatusCreated}
	c.triggerServer = newTriggerServer(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.sent = raw
		if c.refuse != nil {
			writeTriggerJSON(t, w, c.status, c.refuse)
			return
		}
		// The controller decodes the body into its Trigger, sets the server fields and answers it.
		var tr trigger.Trigger
		if err := json.Unmarshal(raw, &tr); err != nil {
			writeTriggerJSON(t, w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON payload"})
			return
		}
		tr.ID, tr.Status, tr.TenantID = "trigger_1", trigger.TriggerStatusActive, "acme-corp"
		tr.Owner, tr.AuthorizedBy, tr.WorkflowHash = "acct-alice", "acct-alice", "sha256:5e1f"
		writeTriggerJSON(t, w, http.StatusCreated, tr)
	})
	return c
}

// decoded is the body cfg sent, decoded into the controller's Trigger type.
func (c *createTriggerController) decoded(t *testing.T) trigger.Trigger {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var tr trigger.Trigger
	require.NoError(t, json.Unmarshal(c.sent, &tr), string(c.sent))
	return tr
}

func TestWorkflowTriggerCreate_ScriptSchedule(t *testing.T) {
	c := newCreateTriggerController(t)
	out, err := runTriggerCmd(t, "workflow", "trigger", "create", "nightly-probe", "--script", "patch-probe", "--version", "1.2.0",
		"--target", "tag:web", "--param", "zone=eu", "--param", "note=a=b", "--cron", "0 2 * * *", "--timezone", "Europe/Berlin",
		"--url", c.URL)
	require.NoError(t, err)
	assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/triggers", ""}}, c.requests())

	got := c.decoded(t)
	assert.Equal(t, "nightly-probe", got.Name)
	assert.Equal(t, trigger.TriggerTypeSchedule, got.Type)
	assert.Equal(t, "script-run-patch-probe", got.WorkflowName)
	assert.Equal(t, "1.2.0", got.WorkflowVersion)
	assert.Equal(t, map[string]interface{}{"targets": "tag:web", "param_zone": "eu", "param_note": "a=b"}, got.Variables)
	require.NotNil(t, got.Schedule)
	assert.Equal(t, trigger.ScheduleConfig{CronExpression: "0 2 * * *", Timezone: "Europe/Berlin", Enabled: true}, *got.Schedule)
	assert.Nil(t, got.Webhook)
	assert.Nil(t, got.Scope, "the default scope is the trigger's own tenant")

	for _, want := range []string{`(?m)^Trigger created$`, `(?m)^id:\s+trigger_1$`, `(?m)^type:\s+schedule$`,
		`(?m)^workflow:\s+script-run-patch-probe$`, `(?m)^version:\s+1\.2\.0$`, `(?m)^content_hash:\s+sha256:5e1f$`,
		`(?m)^cron:\s+0 2 \* \* \* \(Europe/Berlin\)$`, `(?m)^input:\s+param_note=a=b$`, `(?m)^input:\s+param_zone=eu$`,
		`(?m)^input:\s+targets=tag:web$`, `(?m)^owner:\s+acct-alice$`, `(?m)^runs_in:\s+own$`, `(?m)^runs_as:\s+owner$`} {
		assert.Regexp(t, want, out)
	}
}

func TestWorkflowTriggerCreate_ScriptEvent(t *testing.T) {
	c := newCreateTriggerController(t)
	out, err := runTriggerCmd(t, "workflow", "trigger", "create", "on-ticket", "--script", "patch-probe", "--version", "1.2.0",
		"--target", "os:linux", "--webhook-path", "/hooks/on-ticket", "--tenants", "client-1,client-2", "--url", c.URL)
	require.NoError(t, err)
	got := c.decoded(t)
	assert.Equal(t, trigger.TriggerTypeWebhook, got.Type)
	require.NotNil(t, got.Webhook)
	assert.Equal(t, "/hooks/on-ticket", got.Webhook.Path)
	assert.True(t, got.Webhook.Enabled)
	assert.Nil(t, got.Schedule)
	assert.Equal(t, map[string]interface{}{"targets": "os:linux"}, got.Variables)
	require.NotNil(t, got.Scope)
	assert.Equal(t, []string{"client-1", "client-2"}, got.Scope.Tenants)
	assert.Regexp(t, `(?m)^webhook_path:\s+/hooks/on-ticket$`, out)
	assert.Regexp(t, `(?m)^version:\s+1\.2\.0$`, out)
	assert.Regexp(t, `(?m)^content_hash:\s+sha256:5e1f$`, out)
}

func TestWorkflowTriggerCreate_GenericWorkflowAndJSON(t *testing.T) {
	c := newCreateTriggerController(t)
	out, err := runTriggerCmd(t, "workflow", "trigger", "create", "weekly", "--workflow", "report", "--version", "2.0.0",
		"--input", "period=week", "--cron", "0 6 * * 1", "--grant", "grant-7", "--tenant", "client-1", "--output", "json", "--url", c.URL)
	require.NoError(t, err)
	assert.Equal(t, "tenant=client-1", c.requests()[0].query)
	got := c.decoded(t)
	assert.Equal(t, "report", got.WorkflowName)
	assert.Equal(t, map[string]interface{}{"period": "week"}, got.Variables)
	require.NotNil(t, got.Authority)
	assert.Equal(t, "grant-7", got.Authority.GrantID)
	var answered map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &answered))
	assert.Equal(t, "trigger_1", answered["id"])
	assert.Equal(t, "sha256:5e1f", answered["workflow_hash"])
}

func TestWorkflowTriggerCreate_ControllerRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   map[string]any
		want   []string
	}{
		{"unpublished workflow", http.StatusForbidden,
			map[string]any{"error": "the pinned workflow version is not published", "code": "version_not_published"},
			[]string{"create trigger: the version is not published", "(version_not_published)"}},
		{"undeclared param", http.StatusBadRequest,
			map[string]any{"error": "invalid workflow inputs: param_bogus: is not a parameter of the script version", "code": "inputs_invalid"},
			[]string{"the pinned version does not take the trigger's stored inputs", "param_bogus: is not a parameter of the script version", "(inputs_invalid)"}},
		{"a schedule that never comes", http.StatusBadRequest,
			map[string]any{"error": "the schedule cannot run: it names a date that never comes", "code": "schedule_invalid"},
			[]string{"create trigger: controller returned status 400: the schedule cannot run: it names a date that never comes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateTriggerController(t)
			c.status, c.refuse = tc.status, tc.body
			_, err := runTriggerCmd(t, "workflow", "trigger", "create", "p", "--script", "patch-probe", "--version", "1.2.0",
				"--target", "all", "--param", "bogus=x", "--cron", "0 2 * * *", "--url", c.URL)
			require.Error(t, err)
			for _, w := range tc.want {
				assert.Contains(t, err.Error(), w)
			}
		})
	}
}

func TestWorkflowTriggerCreate_LocalRefusals(t *testing.T) {
	base := []string{"workflow", "trigger", "create", "p", "--version", "1.2.0"}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no target", []string{"--script", "s", "--cron", "0 2 * * *"}, "--target is required"},
		{"target names a tenant", []string{"--script", "s", "--target", "acme-corp/web-01", "--cron", "0 2 * * *"}, "names a tenant"},
		{"bad param", []string{"--script", "s", "--target", "all", "--param", "zone", "--cron", "0 2 * * *"}, "expected name=value"},
		{"param twice", []string{"--script", "s", "--target", "all", "--param", "a=1", "--param", "a=2", "--cron", "0 2 * * *"}, "twice"},
		{"bad version", []string{"--script", "s", "--target", "all", "--cron", "0 2 * * *", "--version", "1.2"}, "MAJOR.MINOR.PATCH"},
		{"timezone on an event", []string{"--script", "s", "--target", "all", "--webhook-path", "/h", "--timezone", "UTC"}, "--timezone"},
		{"relative webhook path", []string{"--script", "s", "--target", "all", "--webhook-path", "h"}, "must start with '/'"},
		{"empty cron", []string{"--script", "s", "--target", "all", "--cron", ""}, "--cron must not be blank"},
		{"empty cron with a time zone", []string{"--script", "s", "--target", "all", "--cron", "", "--timezone", "UTC"}, "--cron must not be blank"},
		{"empty webhook path", []string{"--script", "s", "--target", "all", "--webhook-path", ""}, "--webhook-path"},
		{"schedule and event", []string{"--script", "s", "--target", "all", "--cron", "0 2 * * *", "--webhook-path", "/h"}, "none of the others"},
		{"neither schedule nor event", []string{"--script", "s", "--target", "all"}, "at least one of the flags"},
		{"workflow and script", []string{"--script", "s", "--workflow", "w", "--cron", "0 2 * * *"}, "none of the others"},
		{"input with script", []string{"--script", "s", "--target", "all", "--input", "a=1", "--cron", "0 2 * * *"}, "none of the others"},
		{"one-step workflow targets a tenant", []string{"--workflow", "script-run-x", "--input", "targets=acme-corp/web-01", "--cron", "0 2 * * *"}, "names a tenant"},
		{"one-step workflow without targets", []string{"--workflow", "script-run-x", "--cron", "0 2 * * *"}, "--target is required"},
		{"target with workflow", []string{"--workflow", "w", "--target", "all", "--cron", "0 2 * * *"}, "none of the others"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCreateTriggerController(t)
			args := append(append(append([]string{}, base...), tc.args...), "--url", c.URL)
			_, err := runTriggerCmd(t, args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.Empty(t, c.requests(), "nothing is sent")
		})
	}
}
