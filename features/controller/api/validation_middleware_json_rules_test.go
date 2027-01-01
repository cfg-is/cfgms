// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJSONBodyRules_RaisesTheCapOnlyForThePublishPaths(t *testing.T) {
	raised := []string{"required", "max_string_length:2097152"}
	for _, path := range []string{"/api/v1/scripts", "/api/v1/scripts/s1/versions"} {
		assert.Equal(t, raised, jsonBodyRules(path), path)
	}
	for _, path := range []string{
		"/api/v1/scripts/", "/api/v1/scripts/s1", "/api/v1/scripts/s1/privilege", "/api/v1/scripts/a/b/versions",
		"/api/v1/scripts/s1/versions/x", "/x/api/v1/scripts", "/api/v1/scripts/s1/versions/", "/api/v1/stewards",
		"/api/v1/automation/approvals/scripts", "/api/v1/runs/command",
	} {
		assert.Equal(t, []string{"required"}, jsonBodyRules(path), path)
	}
}

// TestValidationMiddleware_JSONStringCapPerPath sends bodies through the real
// validation middleware: a JSON string above the default 64 KiB cap passes only
// on the two script publish paths, and those paths still have a cap.
func TestValidationMiddleware_JSONStringCapPerPath(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	reached := false
	handler := server.validationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	}))
	bodyWith := func(n int) string {
		raw, err := json.Marshal(map[string]string{"content": strings.Repeat("a", n)})
		require.NoError(t, err)
		return string(raw)
	}
	const overDefault = 200 << 10 // above the default 65536, far below the raised cap
	const overRaised = publishJSONStringRunes + 1

	cases := []struct {
		name, method, path string
		size               int
		wantPass           bool
	}{
		{"publish path takes a string above the default cap", http.MethodPost, "/api/v1/scripts", overDefault, true},
		{"versions path takes a string above the default cap", http.MethodPost, "/api/v1/scripts/s1/versions", overDefault, true},
		{"publish path refuses a string above the raised cap", http.MethodPost, "/api/v1/scripts", overRaised, false},
		{"versions path refuses a string above the raised cap", http.MethodPost, "/api/v1/scripts/s1/versions", overRaised, false},
		{"privilege route under the same prefix keeps the default cap", http.MethodPut, "/api/v1/scripts/s1/privilege", overDefault, false},
		{"command run route keeps the default cap", http.MethodPost, "/api/v1/runs/command", overDefault, false},
		{"approval route keeps the default cap", http.MethodPost, "/api/v1/automation/approvals/scripts", overDefault, false},
		{"default cap still accepts its limit elsewhere", http.MethodPost, "/api/v1/runs/command", 65536, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reached = false
			req := httptest.NewRequest(tc.method, "http://localhost:8080"+tc.path, strings.NewReader(bodyWith(tc.size)))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if tc.wantPass {
				require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
				assert.True(t, reached)
				return
			}
			require.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Equal(t, "VALIDATION_ERROR", codeOf(t, rec))
			assert.Contains(t, rec.Body.String(), "json_string_length")
			assert.False(t, reached, "a refused body must not reach the handler")
		})
	}
}
