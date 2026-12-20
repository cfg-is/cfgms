// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
)

// An outbound step writes the scheme, host and port of its URL literally. The workflow
// API refuses a definition that builds them from a template when it is created or
// updated, stores nothing, and reports the same defect as an issue on the dry-run routes.

const outboundRuleText = "must be written literally"

func outboundTemplatedRequests() map[string]CreateWorkflowRequest {
	return map[string]CreateWorkflowRequest{
		"http templated host": {Name: "o-http", Steps: []workflow.Step{
			{Name: "call", Type: workflow.StepTypeHTTP, HTTP: &workflow.HTTPConfig{URL: "https://{{ .host }}/x", Method: "GET"}}}},
		"webhook whole url": {Name: "o-webhook", Steps: []workflow.Step{
			{Name: "call", Type: workflow.StepTypeWebhook, Webhook: &workflow.WebhookConfig{URL: "{{ .url }}"}}}},
		"notify templated port, nested": {Name: "o-notify", Steps: []workflow.Step{
			{Name: "outer", Type: workflow.StepTypeSequential, Steps: []workflow.Step{
				{Name: "tell", Type: workflow.StepTypeNotify, Notify: &workflow.NotifyConfig{URL: "https://h.example.com:{{ .port }}/x", Title: "t"}}}}}},
	}
}

func TestWorkflow_OutboundDestination_CreateAndUpdateRefused(t *testing.T) {
	const tenant = "tenant-a"
	for name, req := range outboundTemplatedRequests() {
		t.Run(name+" create", func(t *testing.T) {
			h, configStore := newTestWorkflowHandler(t)
			router := newWorkflowRouter(h)
			rec := postWorkflowAsTenant(t, router, http.MethodPost, "/workflows", tenant, mustMarshal(req))
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), outboundRuleText)
			_, err := workflow.NewWorkflowStore(configStore, tenant).GetLatestWorkflow(context.Background(), req.Name)
			assert.Error(t, err, "a refused definition is not stored")
		})
		t.Run(name+" update", func(t *testing.T) {
			h, configStore := newTestWorkflowHandler(t)
			router := newWorkflowRouter(h)
			require.Equal(t, http.StatusCreated, postWorkflowAsTenant(t, router, http.MethodPost, "/workflows", tenant, minimalWorkflowBody("upd")).Code)
			rec := postWorkflowAsTenant(t, router, http.MethodPut, "/workflows/upd", tenant, mustMarshal(req))
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), outboundRuleText)
			stored, err := workflow.NewWorkflowStore(configStore, tenant).GetLatestWorkflow(context.Background(), "upd")
			require.NoError(t, err)
			assert.Equal(t, workflow.StepTypeDelay, stored.Steps[0].Type, "the stored definition is unchanged")
		})
	}
}

func TestWorkflow_OutboundDestination_LiteralHostWithTemplatedPathAllowed(t *testing.T) {
	const tenant = "tenant-a"
	h, _ := newTestWorkflowHandler(t)
	router := newWorkflowRouter(h)
	req := CreateWorkflowRequest{Name: "ok", Steps: []workflow.Step{
		{Name: "call", Type: workflow.StepTypeHTTP, HTTP: &workflow.HTTPConfig{URL: "https://h.example.com:8443/x/{{ .id }}?k={{ .k }}", Method: "GET"}}}}
	rec := postWorkflowAsTenant(t, router, http.MethodPost, "/workflows", tenant, mustMarshal(req))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
}

func TestWorkflow_OutboundDestination_DryRunRoutesReportIssue(t *testing.T) {
	const tenant = "tenant-a"
	h, _ := newTestWorkflowHandler(t)
	router := newWorkflowRouter(h)

	for name, req := range outboundTemplatedRequests() {
		t.Run("validate "+name, func(t *testing.T) {
			rec := postWorkflowAsTenant(t, router, http.MethodPost, "/workflows/validate", tenant, mustMarshal(req))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var resp ValidateWorkflowResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.False(t, resp.Valid)
			assert.Contains(t, rec.Body.String(), outboundRuleText)
		})
	}

	// The parse-yaml document format carries notify steps; it has no http or webhook
	// step (those are reported as an invalid step type), so notify is the case here.
	docs := map[string]string{
		"notify": `    - name: tell
      type: notify
      notify:
        title: t
        url: "https://h.example.com:{{ .port }}/x"
`,
		"notify nested": `    - name: outer
      type: sequential
      steps:
        - name: tell
          type: notify
          notify:
            title: t
            url: "{{ .base }}/x"
`,
	}
	for kind, step := range docs {
		t.Run("parse-yaml "+kind, func(t *testing.T) {
			doc := []byte("workflow:\n  name: y\n  steps:\n" + step)
			rec := postWorkflowAsTenant(t, router, http.MethodPost, "/workflows/parse-yaml", tenant, doc)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var resp ParseYAMLResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.False(t, resp.Valid)
			assert.Contains(t, rec.Body.String(), outboundRuleText)
		})
	}
}
