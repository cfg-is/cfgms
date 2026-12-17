// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/security"
)

// A script's one-step workflow is named script-run-<script id>, and a script id may be 64
// characters, so the {id} of every /api/v1/workflows/{id}/... route must admit 75. These
// tests send the requests through the validation middleware (the handler tests serve the
// handlers without it, which is how the 400 VALIDATION_ERROR on these routes was missed).

const wfIDMaxScriptID = "s" + "0123456789012345678901234567890123456789012345678901234567890123"

func TestValidationMiddleware_ScriptRunWorkflowRoutesReachHandler(t *testing.T) {
	srv := &Server{logger: logging.NewNoopLogger()}
	wfID := workflow.ScriptRunWorkflowName(wfIDMaxScriptID[:64])
	require.Greater(t, len(wfID), 64)

	routes := []struct{ method, template, path string }{
		{http.MethodPost, "/api/v1/workflows/{id}/execute", "/api/v1/workflows/" + wfID + "/execute"},
		{http.MethodPost, "/api/v1/workflows/{id}/versions/{version}/publish/begin", "/api/v1/workflows/" + wfID + "/versions/1.0.0/publish/begin"},
		{http.MethodPost, "/api/v1/workflows/{id}/versions/{version}/publish/finish", "/api/v1/workflows/" + wfID + "/versions/1.0.0/publish/finish"},
		{http.MethodGet, "/api/v1/workflows/{id}/versions/{version}/permissions", "/api/v1/workflows/" + wfID + "/versions/1.0.0/permissions"},
		{http.MethodPut, "/api/v1/workflows/{id}/versions/{version}/permissions", "/api/v1/workflows/" + wfID + "/versions/1.0.0/permissions"},
	}
	for _, rt := range routes {
		t.Run(rt.method+" "+rt.template, func(t *testing.T) {
			reached := false
			router := mux.NewRouter()
			router.Handle(rt.template, srv.validationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusNoContent)
			}))).Methods(rt.method)
			body := ""
			if rt.method != http.MethodGet {
				body = "{}"
			}
			req := httptest.NewRequest(rt.method, rt.path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			assert.True(t, reached, "status %d: %s", rec.Code, rec.Body.String())
		})
	}
}

func TestValidateURLParameters_WorkflowIDLength(t *testing.T) {
	s := &Server{}
	validator := security.NewEnhancedValidator(nil)
	id64 := strings.Repeat("a", 64)
	tests := []struct {
		name  string
		path  string
		id    string
		valid bool
	}{
		{"script-run id of a 64-char script under workflows", "/api/v1/workflows/x/execute", "script-run-" + id64, true},
		{"128 chars under workflows", "/api/v1/workflows/x/execute", strings.Repeat("a", 128), true},
		{"64 chars elsewhere", "/api/v1/scripts/x", id64, true},
		{"dot under workflows", "/api/v1/workflows/x/execute", "script-run.probe", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, nil)
			req = mux.SetURLVars(req, map[string]string{"id": tc.id})
			result := &security.ValidationResult{Valid: true}
			s.validateURLParameters(validator, result, req)
			assert.Equal(t, tc.valid, result.Valid, "errors=%v", result.Errors)
		})
	}
}
