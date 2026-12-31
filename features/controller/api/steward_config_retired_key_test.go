// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

const retiredUploadMessage = "Uploaded configuration has a retired setting; it is not stored"

func retiredYAML(id, keyLine string) string {
	return "steward:\n  id: " + id + "\n" + keyLine + "  converge_interval: 17m\n  logging:\n    level: debug\n" +
		"resources:\n  - name: motd\n    module: file\n    config:\n      path: /tmp/motd\n      content: hello\n"
}

func uploadAsAdmin(t *testing.T, s *Server, method, path, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := makeAdminRequest(t, method, path, strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

func storedDocument(t *testing.T, s *Server, namespace, name string) string {
	t.Helper()
	entry, err := s.configService.GetConfigStore().GetConfig(context.Background(),
		&cfgconfig.ConfigKey{TenantID: testRootTenantID, Namespace: namespace, Name: name})
	require.NoError(t, err)
	return string(entry.Data)
}

// requireRetiredLogged checks that exactly n uploads were noted, each with the
// key name and without its value.
func requireRetiredLogged(t *testing.T, logger *logging.CapturingLogger, n int, value string) {
	t.Helper()
	found := 0
	for i, msg := range logger.InfoMessages {
		if msg != retiredUploadMessage {
			continue
		}
		found++
		assert.Equal(t, stewardtypes.RetiredKeys()[0].String(), logger.InfoEntries[i]["key"])
		assert.NotContains(t, fmt.Sprint(logger.InfoEntries[i]), value)
	}
	assert.Equal(t, n, found)
}

func TestUploadWithRetiredKey_AcceptedAndNotStored(t *testing.T) {
	const value = "whenever-it-suits"
	name := stewardtypes.RetiredKeys()[0].Name
	jsonBody := func(id, field string) string {
		return `{"steward":{"id":"` + id + `",` + field + `"converge_interval":"17m","logging":{"level":"debug"}},` +
			`"resources":[{"name":"motd","module":"file","config":{"path":"/tmp/motd","content":"hello"}}]}`
	}
	for label, tc := range map[string]struct{ contentType, body, value string }{
		"yaml":          {"application/yaml", retiredYAML("s-yaml", "  "+name+": 30m\n"), "30m"},
		"yaml bad":      {"application/yaml", retiredYAML("s-yaml-bad", "  "+name+": "+value+"\n"), value},
		"yaml merge":    {"application/yaml", retiredYAML("s-merge", "  <<: {"+name+": "+value+"}\n"), value},
		"json":          {"application/json", jsonBody("s-json", `"`+name+`":"`+value+`",`), value},
		"json a number": {"application/json", jsonBody("s-num", `"`+name+`":987654,`), "987654"},
	} {
		t.Run(label, func(t *testing.T) {
			logger := logging.NewCapturingLogger()
			server := setupTestServerWithLogger(t, logger)
			id := "steward-" + strings.ReplaceAll(label, " ", "-")

			rec := uploadAsAdmin(t, server, http.MethodPut, "/api/v1/stewards/"+id+"/config", tc.contentType, tc.body)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			doc := storedDocument(t, server, "stewards", id)
			assert.NotContains(t, doc, name)
			assert.Contains(t, doc, "17m")
			requireRetiredLogged(t, logger, 1, tc.value)
		})
	}
}

func TestUploadWithoutRetiredKey_NotNoted(t *testing.T) {
	logger := logging.NewCapturingLogger()
	server := setupTestServerWithLogger(t, logger)

	rec := uploadAsAdmin(t, server, http.MethodPut, "/api/v1/stewards/steward-plain/config", "application/yaml", retiredYAML("steward-plain", ""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	requireRetiredLogged(t, logger, 0, "")
}

func TestRoleUploadWithRetiredKey_AcceptedAndNotStored(t *testing.T) {
	logger := logging.NewCapturingLogger()
	server := setupTestServerWithLogger(t, logger)
	server.SetRoleConfigStore(server.configService.GetConfigStore())
	name := stewardtypes.RetiredKeys()[0].Name

	body := `{"name":"web","selector":"os:linux","fragment":{"steward":{"` + name + `":"987654","converge_interval":"17m"}}}`
	req := makeAdminRequestWithPresence(t, server, http.MethodPost, "/api/v1/roles?tenant="+testRootTenantID,
		strings.NewReader(body), "role:write")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Less(t, rec.Code, http.StatusMultipleChoices, rec.Body.String())

	doc := storedDocument(t, server, "role-policies", "web")
	assert.NotContains(t, doc, name)
	assert.Contains(t, doc, "17m")
	requireRetiredLogged(t, logger, 1, "987654")
}

func TestDocumentStoredWithRetiredKey_DeliveredWithItsOtherSettings(t *testing.T) {
	server := setupTestServer(t)
	store := server.configService.GetConfigStore()
	name := stewardtypes.RetiredKeys()[0].Name

	delivered := func(id, keyLine string) map[string]interface{} {
		require.NoError(t, server.controllerService.RegisterSteward(id, testRootTenantID, "", "active"))
		require.NoError(t, store.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
			Key:    &cfgconfig.ConfigKey{TenantID: testRootTenantID, Namespace: "stewards", Name: id},
			Data:   []byte(retiredYAML("steward-old", keyLine)),
			Format: cfgconfig.ConfigFormatYAML,
		}))
		rec := uploadAsAdmin(t, server, http.MethodGet, "/api/v1/stewards/"+id+"/config", "", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp struct {
			Data ConfigurationInfo `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		return resp.Data.Config
	}

	without := delivered("steward-old-clean", "")
	with := delivered("steward-old-key", "  "+name+": whenever-it-suits\n")
	assert.Equal(t, without, with)
	assert.Contains(t, fmt.Sprint(with), "17m")
	assert.Contains(t, fmt.Sprint(with), "motd")
}
