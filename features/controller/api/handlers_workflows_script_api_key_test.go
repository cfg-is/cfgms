// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
)

// A script run is never given an API key. The workflow API refuses a definition
// whose script step, at any depth, sets generate_api_key or api_key_ttl when it is
// created or updated, and stores nothing. The same key on a step of another type is
// author data and is not refused. These tests run the real handler over real
// storage, as TestWorkflow_FilesystemReference_Refused does.

func apiKeyScriptStep(name, key string, value interface{}) workflow.Step {
	return workflow.Step{Name: name, Type: workflow.StepTypeScript, Config: map[string]interface{}{
		"script_id": "inventory", "script_version": "1.0.0", "devices": []interface{}{"dev-1"}, key: value,
	}}
}

// scriptAPIKeyRefusedDefinitions are the definitions create and update refuse, with
// the key each must name.
func scriptAPIKeyRefusedDefinitions() map[string]struct {
	req CreateWorkflowRequest
	key string
} {
	delay := workflow.Step{Name: "pause", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: time.Millisecond}}
	return map[string]struct {
		req CreateWorkflowRequest
		key string
	}{
		"top-level script step": {
			req: CreateWorkflowRequest{Name: "top", Steps: []workflow.Step{apiKeyScriptStep("collect", "generate_api_key", false)}},
			key: "generate_api_key",
		},
		"script step nested in sequential and parallel blocks": {
			req: CreateWorkflowRequest{Name: "nested", Steps: []workflow.Step{{Name: "outer", Type: workflow.StepTypeSequential, Steps: []workflow.Step{
				{Name: "fan", Type: workflow.StepTypeParallel, Steps: []workflow.Step{delay, apiKeyScriptStep("collect", "api_key_ttl", "1h")}},
			}}}},
			key: "api_key_ttl",
		},
		"script step in a foreach loop body": {
			req: CreateWorkflowRequest{Name: "loop", Steps: []workflow.Step{{Name: "each-device", Type: workflow.StepTypeForeach,
				Loop:  &workflow.LoopConfig{Type: workflow.LoopTypeForeach, Variable: "item", Items: []interface{}{"a", "b"}},
				Steps: []workflow.Step{apiKeyScriptStep("collect", "generate_api_key", true)}}}},
			key: "generate_api_key",
		},
		"script step in a try block": {
			req: CreateWorkflowRequest{Name: "try", Steps: []workflow.Step{{Name: "guarded", Type: workflow.StepTypeTry,
				Try: &workflow.TryConfig{Try: []workflow.Step{apiKeyScriptStep("collect", "api_key_ttl", 0)}}}}},
			key: "api_key_ttl",
		},
	}
}

func requireScriptAPIKeyRefused(t *testing.T, body, key string) {
	t.Helper()
	assert.Contains(t, body, `script step sets \"`+key+`\"`)
	assert.Contains(t, body, "relay")
}

func TestWorkflow_ScriptAPIKey_CreateRefused(t *testing.T) {
	const tenant = "tenant-a"
	for name, tc := range scriptAPIKeyRefusedDefinitions() {
		t.Run(name, func(t *testing.T) {
			h, configStore := newTestWorkflowHandler(t)
			router := newWorkflowRouter(h)

			rec := postWorkflowAsTenant(t, router, http.MethodPost, "/workflows", tenant, mustMarshal(tc.req))

			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			requireScriptAPIKeyRefused(t, rec.Body.String(), tc.key)
			_, err := workflow.NewWorkflowStore(configStore, tenant).GetLatestWorkflow(context.Background(), tc.req.Name)
			assert.Error(t, err, "a refused definition is not stored")
		})
	}
}

func TestWorkflow_ScriptAPIKey_UpdateRefused(t *testing.T) {
	t.Parallel()
	const tenant = "tenant-a"
	for name, tc := range scriptAPIKeyRefusedDefinitions() {
		t.Run(name, func(t *testing.T) {
			h, configStore := newTestWorkflowHandler(t)
			router := newWorkflowRouter(h)
			require.Equal(t, http.StatusCreated, postWorkflowAsTenant(t, router, http.MethodPost, "/workflows", tenant, minimalWorkflowBody("upd")).Code)

			rec := postWorkflowAsTenant(t, router, http.MethodPut, "/workflows/upd", tenant, mustMarshal(tc.req))

			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			requireScriptAPIKeyRefused(t, rec.Body.String(), tc.key)
			stored, err := workflow.NewWorkflowStore(configStore, tenant).GetLatestWorkflow(context.Background(), "upd")
			require.NoError(t, err)
			require.Len(t, stored.Steps, 1)
			assert.Equal(t, workflow.StepTypeDelay, stored.Steps[0].Type, "the stored definition is unchanged")
		})
	}
}

// The rule is about script steps: the same keys in a task step's module config are
// author data, and the definition is created and updated.
func TestWorkflow_ScriptAPIKey_KeyOnNonScriptStepAllowed(t *testing.T) {
	const tenant = "tenant-a"
	h, configStore := newTestWorkflowHandler(t)
	router := newWorkflowRouter(h)
	req := CreateWorkflowRequest{Name: "task-config", Steps: []workflow.Step{
		{Name: "t", Type: workflow.StepTypeTask, Module: "file", Config: map[string]interface{}{"generate_api_key": true, "api_key_ttl": "1h"}},
	}}

	rec := postWorkflowAsTenant(t, router, http.MethodPost, "/workflows", tenant, mustMarshal(req))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	rec = postWorkflowAsTenant(t, router, http.MethodPut, "/workflows/task-config", tenant, mustMarshal(req))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	_, err := workflow.NewWorkflowStore(configStore, tenant).GetLatestWorkflow(context.Background(), "task-config")
	assert.NoError(t, err)
}

// The dry-run routes report the refusal as a validation issue and store nothing.
func TestWorkflow_ScriptAPIKey_DryRunRoutesReportIssue(t *testing.T) {
	const tenant = "tenant-a"
	h, _ := newTestWorkflowHandler(t)
	router := newWorkflowRouter(h)

	t.Run("validate", func(t *testing.T) {
		req := CreateWorkflowRequest{Name: "v", Steps: []workflow.Step{apiKeyScriptStep("collect", "generate_api_key", true)}}
		rec := postWorkflowAsTenant(t, router, http.MethodPost, "/workflows/validate", tenant, mustMarshal(req))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp ValidateWorkflowResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.False(t, resp.Valid)
		requireScriptAPIKeyRefused(t, rec.Body.String(), "generate_api_key")
	})

	t.Run("parse-yaml nested in a sequential block", func(t *testing.T) {
		doc := []byte(`workflow:
  name: y-nested
  steps:
    - name: outer
      type: sequential
      steps:
        - name: pause
          type: delay
          delay:
            duration: 1ms
        - name: collect
          type: script
          config:
            script_id: inventory
            script_version: "1.0.0"
            generate_api_key: false
`)
		rec := postWorkflowAsTenant(t, router, http.MethodPost, "/workflows/parse-yaml", tenant, doc)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp ParseYAMLResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.Len(t, resp.Workflow.Steps, 1)
		require.Len(t, resp.Workflow.Steps[0].Steps, 2, "the nested script step is parsed")
		assert.False(t, resp.Valid)
		requireScriptAPIKeyRefused(t, rec.Body.String(), "generate_api_key")
	})

	t.Run("parse-yaml", func(t *testing.T) {
		doc := []byte(`workflow:
  name: y
  steps:
    - name: collect
      type: script
      config:
        script_id: inventory
        script_version: "1.0.0"
        api_key_ttl: 1h
`)
		rec := postWorkflowAsTenant(t, router, http.MethodPost, "/workflows/parse-yaml", tenant, doc)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp ParseYAMLResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.False(t, resp.Valid)
		requireScriptAPIKeyRefused(t, rec.Body.String(), "api_key_ttl")
	})
}
