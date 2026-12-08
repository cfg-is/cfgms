// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// triggerSetupCodes and triggerFireCodes are every refusal code of the trigger REST contract.
var (
	triggerSetupCodes = []string{"not_a_person", "not_owner", "permission_missing", "not_pinned", "version_not_found",
		"version_not_published", "version_not_approved", "scope_mode_invalid", "scope_tenants_empty", "scope_tenants_too_many",
		"scope_tenant_duplicate", "scope_tenants_unexpected", "scope_root_unsupported", "scope_tenant_unavailable",
		"grant_unavailable", "audit_failed"}
	triggerFireCodes = []string{"trigger_not_active", "owner_unknown", "no_pinned_version", "owner_deleted", "owner_disabled",
		"owner_lost_access", "version_not_found", "version_not_verified", "authorization_unavailable", "tenant_unavailable",
		"over_limit", "no_target", "record_unavailable", "grant_revoked", "grant_expired", "grant_unavailable",
		"outside_grant_reach", "version_not_approved", "event_tenant_outside_scope", "grant_run_refused", "start_failed",
		"setup_grant_permission_lost", "setup_grant_not_allowed"}
)

// ownedTrigger is a trigger with every ownership field the controller can report.
func ownedTrigger(id string) map[string]any {
	return map[string]any{
		"id": id, "name": "nightly", "type": "schedule", "status": "active", "workflow_name": "backup-wf",
		"owner": "alice", "workflow_version": "1.2.0", "workflow_hash": "sha256:abc",
		"scope":         map[string]any{"mode": "tenants", "tenants": []string{"client-1", "client-2"}},
		"authority":     map[string]any{"kind": "grant", "grant_id": "grant-7", "grant_tenant": "msp-a"},
		"authorized_by": "bob", "authorized_at": "2030-01-02T03:04:05Z",
		"setup_grant": map[string]any{"permissions": []string{"workflow:read", "device:read"}, "set_by": "carol", "set_at": "2030-01-02T03:05:06Z"},
		"attention":   []string{"stopped"},
		"stopped":     map[string]any{"reason": "owner_disabled", "at": "2030-01-03T00:00:00Z"},
		"last_fire": map[string]any{
			"at": "2030-01-04T00:00:00Z", "outcome": "failed", "reason": "grant_expired", "since": "2030-01-01T00:00:00Z",
			"targets": []string{"client-1", "client-2", "client-3"},
			"dropped": []any{map[string]any{"tenant": "client-3", "reason": "tenant_unavailable"}},
			"runs": []any{map[string]any{"tenant": "client-1", "execution_id": "exec-1"},
				map[string]any{"tenant": "client-2", "error_reason": "start_failed"}},
			"fanout_id": "fan-9",
		},
	}
}

func TestTriggerCodeSentence_EveryCodeHasASentence(t *testing.T) {
	for _, code := range append(append([]string{}, triggerSetupCodes...), triggerFireCodes...) {
		t.Run(code, func(t *testing.T) {
			s, ok := triggerCodeSentences[code]
			require.True(t, ok, "code %s has no sentence", code)
			assert.NotEmpty(t, s)
			assert.Equal(t, s, triggerCodeSentence(code, "controller text"))
		})
	}
	t.Run("grant_unavailable does not say whether the grant exists", func(t *testing.T) {
		s := triggerCodeSentence("grant_unavailable", "")
		assert.NotContains(t, s, "not exist")
		assert.NotContains(t, s, "not found")
	})
	t.Run("scope_tenant_unavailable does not say which tenant", func(t *testing.T) {
		assert.NotContains(t, triggerCodeSentence("scope_tenant_unavailable", "client-9 is gone"), "client-9")
	})
	t.Run("unknown code prints the controller text escaped", func(t *testing.T) {
		got := triggerCodeSentence("brand_new", "bad \x1b[31mthing")
		assert.NotContains(t, got, "\x1b")
		assert.Contains(t, got, "bad ")
	})
}

func TestWorkflowTriggerList_OwnershipColumnsAndAttention(t *testing.T) {
	plain := scheduleTrigger("trg-own", "own-one", nil)
	plain["owner"], plain["workflow_version"] = "carol", "2.0.0"
	plain["scope"] = map[string]any{"mode": "clients"}
	plain["authority"] = map[string]any{"kind": "owner"}
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{
		"triggers": []any{ownedTrigger("trg-grant"), plain}}))

	out, err := runTriggerCmd(t, "workflow", "trigger", "list", "--attention", "any", "--url", ts.URL)
	require.NoError(t, err)
	assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers", "attention=any"}}, ts.requests())
	assert.Regexp(t, `1\.2\.0\s+alice\s+2 tenants\s+grant grant-7\s+2\s+stopped$`, rowWith(t, out, "trg-grant"))
	assert.Regexp(t, `2\.0\.0\s+carol\s+clients\s+owner\s+-\s+-$`, rowWith(t, out, "trg-own"))

	for _, v := range []string{"owner_unknown", "not_pinned", "stopped"} {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{}}))
		_, err := runTriggerCmd(t, "workflow", "trigger", "list", "--attention", v, "--url", ts.URL)
		require.NoError(t, err)
		assert.Equal(t, "attention="+v, ts.requests()[0].query)
	}

	t.Run("bad value refused locally", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{}}))
		_, err := runTriggerCmd(t, "workflow", "trigger", "list", "--attention", "everything", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--attention")
		assert.Empty(t, ts.requests())
	})

	t.Run("json prints the controller's objects", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{ownedTrigger("trg-grant")}}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "list", "--output", "json", "--url", ts.URL)
		require.NoError(t, err)
		assert.Contains(t, out, `"grant_id"`)
	})
}

func TestWorkflowTriggerShow_EveryOwnershipField(t *testing.T) {
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, ownedTrigger("trg-1")))
	out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-1", "--url", ts.URL)
	require.NoError(t, err)
	for _, want := range []string{
		`(?m)^owner:\s+alice$`, `(?m)^version:\s+1\.2\.0$`, `(?m)^runs_in:\s+2 tenants \(client-1,client-2\)$`,
		`(?m)^runs_as:\s+grant grant-7 \(tenant msp-a\)$`, `(?m)^authorized_by:\s+bob$`, `(?m)^authorized_at:\s+2030-01-02T03:04:05Z$`,
		`(?m)^setup_grant:\s+workflow:read,device:read$`, `(?m)^setup_grant_set_by:\s+carol$`,
		`(?m)^setup_grant_set_at:\s+2030-01-02T03:05:06Z$`,
		`(?m)^attention:\s+stopped$`, `(?m)^stopped:\s+the owner's account is disabled \(2030-01-03T00:00:00Z\)$`,
		`(?m)^last_fire:\s+2030-01-04T00:00:00Z failed: the automation grant the trigger runs as has expired$`,
		`(?m)^  since:\s+2030-01-01T00:00:00Z$`, `(?m)^  run:\s+client-1 execution exec-1$`,
		`(?m)^  run:\s+client-2 failed: the workflow failed to start$`,
		`(?m)^  dropped:\s+client-3 a tenant the trigger runs in is not available$`,
		`(?m)^  fanout:\s+fan-9 \(cfg workflow fanout-status fan-9\)$`,
	} {
		assert.Regexp(t, want, out)
	}
}

func TestWorkflowTriggerClaim_Bodies(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"version only", nil, `{"workflow_version":"1.2.0"}`},
		{"scope clients", []string{"--scope", "clients"}, `{"workflow_version":"1.2.0","scope":{"mode":"clients"}}`},
		{"tenants", []string{"--tenants", "client-1,client-2"}, `{"workflow_version":"1.2.0","scope":{"mode":"tenants","tenants":["client-1","client-2"]}}`},
		{"grant", []string{"--grant", "grant-7"}, `{"workflow_version":"1.2.0","authority":{"kind":"grant","grant_id":"grant-7"}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bs := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, ownedTrigger("trg-1")))
			args := append([]string{"workflow", "trigger", "claim", "trg-1", "--version", "1.2.0", "--url", bs.URL}, c.args...)
			out, err := runTriggerCmd(t, args...)
			require.NoError(t, err)
			assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/triggers/trg-1/claim", ""}}, bs.requests())
			assert.JSONEq(t, c.want, bs.lastBody())
			assert.Contains(t, out, "Trigger claimed")
			assert.Regexp(t, `(?m)^owner:\s+alice$`, out)
			assert.Regexp(t, `(?m)^version:\s+1\.2\.0$`, out)
			assert.Regexp(t, `(?m)^runs_in:\s+2 tenants$`, out)
			assert.Regexp(t, `(?m)^runs_as:\s+grant grant-7$`, out)
			assert.Regexp(t, `(?m)^status:\s+active$`, out)
		})
	}
}

func TestWorkflowTriggerClaim_AnswersPresenceChallenge(t *testing.T) {
	const path = "/api/v1/triggers/trg-1/claim"
	pc := newPresenceController(t)
	g := guardPresenceRoute(t, pc, path, "workflow:trigger", http.StatusOK, ownedTrigger("trg-1"))

	out, err := runTriggerCmd(t, "workflow", "trigger", "claim", "trg-1", "--version", "1.2.0", "--authenticator", "agent-1")
	require.NoError(t, err)
	assert.Contains(t, out, "Trigger claimed")
	g.assertAnswered(t, pc, "workflow:trigger", path, []byte(`{"workflow_version":"1.2.0"}`))
}

func TestWorkflowTriggerClaim_EachRefusalPrintsItsSentence(t *testing.T) {
	for _, code := range append(append([]string{}, triggerSetupCodes...), triggerFireCodes...) {
		t.Run(code, func(t *testing.T) {
			status := http.StatusConflict
			switch code {
			case "scope_tenant_unavailable", "grant_unavailable":
				status = http.StatusNotFound
			case "audit_failed":
				status = http.StatusServiceUnavailable
			}
			ts := newTriggerServer(t, respondTriggerJSON(t, status, map[string]any{"error": "raw controller text", "code": code}))
			_, err := runTriggerCmd(t, "workflow", "trigger", "claim", "trg-1", "--version", "1.2.0", "--url", ts.URL)
			require.Error(t, err)
			if code == "not_owner" {
				assert.Contains(t, err.Error(), "Only the owner can change this trigger. Take it over with: cfg workflow trigger claim trg-1 --version <version>")
				return
			}
			assert.Contains(t, err.Error(), triggerCodeSentences[code])
			assert.NotContains(t, err.Error(), "raw controller text")
		})
	}
	t.Run("unknown trigger", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusNotFound, triggerNotFoundBody()))
		_, err := runTriggerCmd(t, "workflow", "trigger", "claim", "trg-1", "--version", "1.2.0", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `trigger "trg-1" not found`)
	})
}

func TestWorkflowTriggerClaim_LocalValidation(t *testing.T) {
	many := make([]string, 201)
	for i := range many {
		many[i] = "t" + strconv.Itoa(i)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no version", []string{"claim", "trg-1"}, `required flag(s) "version" not set`},
		{"bad version", []string{"claim", "trg-1", "--version", "1.2"}, "MAJOR.MINOR.PATCH"},
		{"suffix version", []string{"claim", "trg-1", "--version", "1.2.0-rc1"}, "MAJOR.MINOR.PATCH"},
		{"both scope flags", []string{"claim", "trg-1", "--version", "1.2.0", "--scope", "own", "--tenants", "a"},
			"if any flags in the group [scope tenants] are set none of the others can be; [scope tenants] were all set"},
		{"bad scope", []string{"claim", "trg-1", "--version", "1.2.0", "--scope", "tenants"}, "--scope"},
		{"201 tenants", []string{"claim", "trg-1", "--version", "1.2.0", "--tenants", strings.Join(many, ",")}, "at most 200"},
		{"duplicate tenant", []string{"claim", "trg-1", "--version", "1.2.0", "--tenants", "a,b,a"}, "twice"},
		{"slash id", []string{"claim", "a/b", "--version", "1.2.0"}, "invalid"},
		{"dotdot id", []string{"claim", "a..b", "--version", "1.2.0"}, "invalid"},
		{"control id", []string{"claim", "a\x1bb", "--version", "1.2.0"}, "control"},
		{"set slash id", []string{"set", "a/b", "--version", "1.2.0"}, "invalid"},
		{"set control id", []string{"set", "a\nb", "--version", "1.2.0"}, "control"},
		{"run dotdot id", []string{"run", ".."}, "invalid"},
		{"run control id", []string{"run", "a\x07"}, "control"},
		{"set nothing", []string{"set", "trg-1"}, "nothing to change"},
		{"set grant and owner authority", []string{"set", "trg-1", "--grant", "g", "--owner-authority"}, "grant"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, ownedTrigger("trg-1")))
			args := append(append([]string{"workflow", "trigger"}, c.args...), "--url", ts.URL)
			_, err := runTriggerCmd(t, args...)
			require.Error(t, err)
			if strings.HasPrefix(c.name, "no version") || strings.HasPrefix(c.name, "both scope") {
				assert.Equal(t, c.want, err.Error())
			} else {
				assert.Contains(t, err.Error(), c.want)
			}
			assert.Empty(t, ts.requests())
		})
	}
}

func TestWorkflowTrigger_MalformedTenantAndGrantValuesRefusedLocally(t *testing.T) {
	cases := []struct {
		flag, value, bad string
	}{
		{"--tenants", "a, b", `--tenants value " b" invalid`},
		{"--tenants", " a", `--tenants value " a" invalid`},
		{"--tenants", "a ", `--tenants value "a " invalid`},
		{"--tenants", "a\tb", `--tenants value "a\tb" invalid`},
		{"--tenants", "a\x1bb", `--tenants value "a\x1bb" invalid`},
		{"--grant", "g 1", `--grant value "g 1" invalid`},
		{"--grant", " g", `--grant value " g" invalid`},
		{"--grant", "g\n", `--grant value "g\n" invalid`},
	}
	for _, verb := range []string{"claim", "set"} {
		for _, c := range cases {
			t.Run(verb+" "+c.flag+" "+strconv.Quote(c.value), func(t *testing.T) {
				ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, ownedTrigger("trg-1")))
				_, err := runTriggerCmd(t, "workflow", "trigger", verb, "trg-1", "--version", "1.2.0", c.flag, c.value, "--url", ts.URL)
				require.Error(t, err)
				assert.Contains(t, err.Error(), c.bad)
				assert.Empty(t, ts.requests())
			})
		}
	}
}

func TestWorkflowTriggerClaim_NotFoundWithKnownCodePrintsItsSentence(t *testing.T) {
	for _, code := range []string{"version_not_found", "version_not_published", "scope_tenant_unavailable", "grant_unavailable"} {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusNotFound, map[string]any{"error": "x", "code": code}))
		_, err := runTriggerCmd(t, "workflow", "trigger", "claim", "trg-1", "--version", "1.2.0", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), triggerCodeSentences[code], code)
		assert.NotContains(t, err.Error(), "not found\"", code)
	}
}

func TestWorkflowTriggerClaim_AnswerWithoutIDIsAnError(t *testing.T) {
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"owner": "alice"}))
	_, err := runTriggerCmd(t, "workflow", "trigger", "claim", "trg-1", "--version", "1.2.0", "--url", ts.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no trigger id")
}

// fetchedTrigger is the compact body the set tests serve on GET, with a field the CLI does not know.
const fetchedTrigger = `{"id":"trg-1","name":"nightly","owner":"alice","workflow_version":"1.2.0",` +
	`"scope":{"mode":"own"},"authority":{"kind":"owner"},"future_field":{"nested":[1,2,{"x":"<&>"}]},` +
	`"schedule":{"cron_expression":"0 2 * * *","enabled":true}}`

// setServer answers GET with fetchedTrigger and PUT with the trigger it was sent.
func setServer(t *testing.T) *bodyServer {
	var bs *bodyServer
	bs = newBodyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(fetchedTrigger))
			return
		}
		_, _ = w.Write([]byte(bs.lastBody()))
	})
	return bs
}

func TestWorkflowTriggerSet_ChangesOnlyWhatWasGiven(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		changed map[string]string
	}{
		{"version", []string{"--version", "1.3.0"}, map[string]string{"workflow_version": `"1.3.0"`}},
		{"scope clients", []string{"--scope", "clients"}, map[string]string{"scope": `{"mode":"clients"}`}},
		{"tenants and grant", []string{"--tenants", "c1,c2", "--grant", "grant-7"}, map[string]string{
			"scope": `{"mode":"tenants","tenants":["c1","c2"]}`, "authority": `{"kind":"grant","grant_id":"grant-7"}`}},
		{"owner authority", []string{"--owner-authority"}, map[string]string{"authority": `{"kind":"owner"}`}},
	}
	var fetched map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(fetchedTrigger), &fetched))
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bs := setServer(t)
			args := append([]string{"workflow", "trigger", "set", "trg-1", "--url", bs.URL}, c.args...)
			out, err := runTriggerCmd(t, args...)
			require.NoError(t, err)
			assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers/trg-1", ""},
				{http.MethodPut, "/api/v1/triggers/trg-1", ""}}, bs.requests())
			var sent map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(bs.lastBody()), &sent))
			require.Len(t, sent, len(fetched))
			for k, v := range fetched {
				if want, ok := c.changed[k]; ok {
					assert.JSONEq(t, want, string(sent[k]), k)
					continue
				}
				assert.Equal(t, string(v), string(sent[k]), "field %s preserved byte-for-byte", k)
			}
			assert.Contains(t, out, "Trigger changed")
		})
	}
}

func TestWorkflowTriggerSet_NotOwnerAndMissingTrigger(t *testing.T) {
	t.Run("not_owner", func(t *testing.T) {
		bs := newBodyServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(fetchedTrigger))
				return
			}
			writeTriggerJSON(t, w, http.StatusConflict, map[string]any{"error": "not the owner", "code": "not_owner"})
		})
		_, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--version", "1.3.0", "--url", bs.URL)
		require.Error(t, err)
		assert.Equal(t, "Only the owner can change this trigger. Take it over with: cfg workflow trigger claim trg-1 --version <version>", err.Error())
	})
	t.Run("GET answers another id", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"id": "other"}))
		_, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--version", "1.3.0", "--url", ts.URL)
		require.Error(t, err)
		assert.Len(t, ts.requests(), 1, "nothing is PUT")
	})
	t.Run("PUT answer without id", func(t *testing.T) {
		bs := newBodyServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(fetchedTrigger))
				return
			}
			writeTriggerJSON(t, w, http.StatusOK, map[string]any{"owner": "alice"})
		})
		_, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--version", "1.3.0", "--url", bs.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no trigger id")
	})
}

func TestWorkflowTriggerRun_FiresAndPrintsRefusal(t *testing.T) {
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"id": "texec-9", "trigger_id": "trg-1", "workflow_execution_id": "exec-1", "status": "running"}))
	out, err := runTriggerCmd(t, "workflow", "trigger", "run", "trg-1", "--url", ts.URL)
	require.NoError(t, err)
	assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/triggers/trg-1/execute", ""}}, ts.requests())
	assert.Equal(t, "Trigger trg-1 fired (workflow execution: exec-1) (runs on the trigger's authority)\nEvery run of this fire: cfg workflow trigger show trg-1\n", out)

	refused := newTriggerServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{"error": "x", "code": "owner_unknown"}))
	_, err = runTriggerCmd(t, "workflow", "trigger", "run", "trg-1", "--url", refused.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), triggerCodeSentences["owner_unknown"])
}

// boundTrigger is a pretty-printed fetched trigger with a tenant scope, a grant authority and values whose
// text must survive: null, 1.50, an integer beyond float64 precision and a nested array.
const boundTrigger = `{
  "id": "trg-1",
  "owner": "alice",
  "workflow_version": "1.2.0",
  "scope": {"mode": "tenants", "tenants": ["c1", "c2"]},
  "authority": {"kind": "grant", "grant_id": "old", "grant_tenant": "msp-a"},
  "n": null,
  "f": 1.50,
  "big": 12345678901234567890,
  "nested": [[1, [2, 3]], {"k": [true, false, null]}]
}`

// boundServer answers GET with boundTrigger and PUT with the trigger it was sent.
func boundServer(t *testing.T) *bodyServer {
	var bs *bodyServer
	bs = newBodyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(boundTrigger))
			return
		}
		_, _ = w.Write([]byte(bs.lastBody()))
	})
	return bs
}

// compactJSON is s without insignificant whitespace; numbers and strings keep their exact text.
func compactJSON(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	require.NoError(t, json.Compact(&b, []byte(s)))
	return b.String()
}

func TestWorkflowTriggerSet_ReplacesScopeAndAuthorityWhole(t *testing.T) {
	cases := []struct {
		name             string
		args             []string
		scope, authority string
	}{
		{"own and owner authority", []string{"--scope", "own", "--owner-authority"}, `{"mode":"own"}`, `{"kind":"owner"}`},
		{"new grant", []string{"--grant", "new"}, `{"mode":"tenants","tenants":["c1","c2"]}`, `{"kind":"grant","grant_id":"new"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bs := boundServer(t)
			_, err := runTriggerCmd(t, append([]string{"workflow", "trigger", "set", "trg-1", "--url", bs.URL}, c.args...)...)
			require.NoError(t, err)
			var sent map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(bs.lastBody()), &sent))
			assert.Equal(t, c.scope, compactJSON(t, string(sent["scope"])))
			assert.Equal(t, c.authority, compactJSON(t, string(sent["authority"])))
		})
	}
}

func TestWorkflowTriggerSet_PreservesValuesOfAPrettyPrintedTrigger(t *testing.T) {
	bs := boundServer(t)
	_, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--version", "1.3.0", "--url", bs.URL)
	require.NoError(t, err)
	var fetched, sent map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(boundTrigger), &fetched))
	require.NoError(t, json.Unmarshal([]byte(bs.lastBody()), &sent))
	require.Len(t, sent, len(fetched))
	for k, v := range fetched {
		if k == "workflow_version" {
			assert.Equal(t, `"1.3.0"`, string(sent[k]))
			continue
		}
		assert.Equal(t, compactJSON(t, string(v)), string(sent[k]), "value of %s survives exactly", k)
	}
	assert.Equal(t, "null", string(sent["n"]))
	assert.Equal(t, "1.50", string(sent["f"]))
	assert.Equal(t, "12345678901234567890", string(sent["big"]))
	dec := json.NewDecoder(strings.NewReader(bs.lastBody()))
	dec.UseNumber()
	var numbers map[string]any
	require.NoError(t, dec.Decode(&numbers))
	assert.Equal(t, json.Number("12345678901234567890"), numbers["big"])
	assert.Equal(t, json.Number("1.50"), numbers["f"])
}

func TestWorkflowTriggerSet_AnswersPresenceChallenge(t *testing.T) {
	const path = "/api/v1/triggers/trg-1"
	pc := newPresenceController(t)
	putReply := ownedTrigger("trg-1")
	g := guardPresenceRoute(t, pc, path, "trigger:update", http.StatusOK, putReply)
	guarded := pc.f.srv.Config.Handler
	pc.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.EscapedPath() == path {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(fetchedTrigger))
			return
		}
		guarded.ServeHTTP(w, r)
	})

	out, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--version", "1.3.0", "--authenticator", "agent-1")
	require.NoError(t, err)
	assert.Contains(t, out, "Trigger changed")
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(fetchedTrigger), &fields))
	fields["workflow_version"] = json.RawMessage(`"1.3.0"`)
	want, err := encodeTriggerFields(fields)
	require.NoError(t, err)
	g.assertAnswered(t, pc, "trigger:update", path, want)
}

func TestWorkflowTriggerRun_AnswersPresenceChallenge(t *testing.T) {
	const path = "/api/v1/triggers/trg-1/execute"
	pc := newPresenceController(t)
	g := guardPresenceRoute(t, pc, path, "trigger:manage", http.StatusOK, map[string]any{"execution_id": "exec-1"})

	out, err := runTriggerCmd(t, "workflow", "trigger", "run", "trg-1", "--authenticator", "agent-1")
	require.NoError(t, err)
	assert.Contains(t, out, "runs on the trigger's authority")
	g.assertAnswered(t, pc, "trigger:manage", path, nil)
}

func TestWorkflowTrigger_EveryVerbSendsTenantQuery(t *testing.T) {
	verbs := []struct {
		args   []string
		method string
		path   string
		query  string
	}{
		{[]string{"list"}, http.MethodGet, "/api/v1/triggers", ""},
		{[]string{"show", "trg-1"}, http.MethodGet, "/api/v1/triggers/trg-1", ""},
		{[]string{"executions", "trg-1"}, http.MethodGet, "/api/v1/triggers/trg-1/executions", "limit=50"},
		{[]string{"enable", "trg-1"}, http.MethodPost, "/api/v1/triggers/trg-1/enable", ""},
		{[]string{"disable", "trg-1"}, http.MethodPost, "/api/v1/triggers/trg-1/disable", ""},
		{[]string{"claim", "trg-1", "--version", "1.2.0"}, http.MethodPost, "/api/v1/triggers/trg-1/claim", ""},
		{[]string{"run", "trg-1"}, http.MethodPost, "/api/v1/triggers/trg-1/execute", ""},
	}
	for _, v := range verbs {
		for _, withTenant := range []bool{false, true} {
			t.Run(v.args[0]+" tenant="+strconv.FormatBool(withTenant), func(t *testing.T) {
				ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, ownedTrigger("trg-1")))
				args := append(append([]string{"workflow", "trigger"}, v.args...), "--url", ts.URL)
				want := v.query
				if withTenant {
					args = append(args, "--tenant", "client-1/x")
					want = strings.TrimPrefix(v.query+"&tenant=client-1%2Fx", "&")
				}
				_, err := runTriggerCmd(t, args...)
				require.NoError(t, err)
				require.NotEmpty(t, ts.requests())
				assert.Equal(t, triggerRequest{v.method, v.path, want}, ts.requests()[0])
			})
		}
	}
	t.Run("set sends it on the GET and the PUT", func(t *testing.T) {
		bs := setServer(t)
		_, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--version", "1.3.0", "--tenant", "client-1", "--url", bs.URL)
		require.NoError(t, err)
		assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers/trg-1", "tenant=client-1"},
			{http.MethodPut, "/api/v1/triggers/trg-1", "tenant=client-1"}}, bs.requests())
	})
	t.Run("attention and tenant combine", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{}}))
		_, err := runTriggerCmd(t, "workflow", "trigger", "list", "--attention", "any", "--tenant", "client-1", "--url", ts.URL)
		require.NoError(t, err)
		assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers", "attention=any&tenant=client-1"}}, ts.requests())
	})
}

func TestWorkflowTrigger_MalformedTenantRefusedLocally(t *testing.T) {
	verbs := [][]string{{"list"}, {"show", "trg-1"}, {"executions", "trg-1"}, {"enable", "trg-1"}, {"disable", "trg-1"},
		{"claim", "trg-1", "--version", "1.2.0"}, {"set", "trg-1", "--version", "1.2.0"}, {"run", "trg-1"}}
	for _, v := range verbs {
		for _, bad := range []string{"", "client 1", " c", "c\x1b"} {
			t.Run(v[0]+" "+strconv.Quote(bad), func(t *testing.T) {
				ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, ownedTrigger("trg-1")))
				args := append(append([]string{"workflow", "trigger"}, v...), "--tenant", bad, "--url", ts.URL)
				_, err := runTriggerCmd(t, args...)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "--tenant")
				assert.Empty(t, ts.requests())
			})
		}
	}
}

func TestWorkflowTrigger_NextRunOnlyWhenActive(t *testing.T) {
	next := "2030-05-06T07:08:09Z"
	for _, status := range []string{"active", "inactive", "paused", "error"} {
		t.Run(status, func(t *testing.T) {
			trg := map[string]any{"id": "trg-1", "name": "n", "type": "schedule", "status": status,
				"schedule": map[string]any{"cron_expression": "0 2 * * *", "enabled": true, "next_execution": next}}
			want := "-"
			if status == "active" {
				want = next
			}
			ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{trg}}))
			out, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
			require.NoError(t, err)
			assert.Regexp(t, `^trg-1\s+n\s+schedule\s+`+status+`\s+-\s+`+regexp.QuoteMeta(want)+`\s`, rowWith(t, out, "trg-1"))

			ts = newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, trg))
			out, err = runTriggerCmd(t, "workflow", "trigger", "show", "trg-1", "--url", ts.URL)
			require.NoError(t, err)
			assert.Regexp(t, `(?m)^next_run:\s+`+regexp.QuoteMeta(want)+`$`, out)
		})
	}
}

// grantedFetched is a fetched trigger that carries script API access, as the controller stamps it.
const grantedFetched = `{"id":"trg-1","name":"nightly","owner":"alice","workflow_version":"1.2.0",` +
	`"scope":{"mode":"own"},"authority":{"kind":"owner"},` +
	`"setup_grant":{"permissions":["workflow:read","device:read"],"set_by":"carol","set_at":"2030-01-02T03:05:06Z"}}`

func grantedServer(t *testing.T) *bodyServer {
	var bs *bodyServer
	bs = newBodyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(grantedFetched))
			return
		}
		_, _ = w.Write([]byte(bs.lastBody()))
	})
	return bs
}

func sentSetupGrant(t *testing.T, body string) (json.RawMessage, bool) {
	var sent map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(body), &sent))
	g, ok := sent["setup_grant"]
	return g, ok
}

func TestWorkflowTriggerClaim_SendsGrantPermissions(t *testing.T) {
	bs := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, ownedTrigger("trg-1")))
	out, err := runTriggerCmd(t, "workflow", "trigger", "claim", "trg-1", "--version", "1.2.0",
		"--grant-permission", "workflow:read", "--grant-permission", "device:read", "--url", bs.URL)
	require.NoError(t, err)
	assert.JSONEq(t, `{"workflow_version":"1.2.0","setup_grant":{"permissions":["workflow:read","device:read"]}}`, bs.lastBody())
	assert.Regexp(t, `(?m)^setup_grant:\s+workflow:read,device:read$`, out)
}

func TestWorkflowTriggerSet_GrantPermissionsReplaceTheList(t *testing.T) {
	bs := grantedServer(t)
	_, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--grant-permission", "script:read", "--url", bs.URL)
	require.NoError(t, err)
	g, ok := sentSetupGrant(t, bs.lastBody())
	require.True(t, ok)
	assert.JSONEq(t, `{"permissions":["script:read"]}`, string(g))
}

func TestWorkflowTriggerSet_KeepsCurrentGrantWhenNotNamed(t *testing.T) {
	bs := grantedServer(t)
	_, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--version", "1.3.0", "--url", bs.URL)
	require.NoError(t, err)
	g, ok := sentSetupGrant(t, bs.lastBody())
	require.True(t, ok, "an update without setup_grant would remove it")
	// Only the permissions go back: the controller stamps set_by and set_at.
	assert.JSONEq(t, `{"permissions":["workflow:read","device:read"]}`, string(g))
}

func TestWorkflowTriggerSet_ClearGrantRemovesIt(t *testing.T) {
	bs := grantedServer(t)
	_, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--clear-grant", "--url", bs.URL)
	require.NoError(t, err)
	_, ok := sentSetupGrant(t, bs.lastBody())
	assert.False(t, ok)
	assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers/trg-1", ""},
		{http.MethodPut, "/api/v1/triggers/trg-1", ""}}, bs.requests())
}

func TestWorkflowTriggerSet_GrantFlagsRefusedLocally(t *testing.T) {
	many := make([]string, 0, 66)
	for i := 0; i < 33; i++ {
		many = append(many, "--grant-permission", "p:"+strconv.Itoa(i))
	}
	cases := map[string][]string{
		"both flags":   {"--grant-permission", "a:b", "--clear-grant"},
		"empty id":     {"--grant-permission", ""},
		"space in id":  {"--grant-permission", "a b"},
		"duplicate id": {"--grant-permission", "a:b", "--grant-permission", "a:b"},
		"more than 32": many,
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			bs := grantedServer(t)
			_, err := runTriggerCmd(t, append([]string{"workflow", "trigger", "set", "trg-1", "--url", bs.URL}, args...)...)
			require.Error(t, err)
			assert.Empty(t, bs.requests())
		})
	}
}

func TestWorkflowTriggerSet_GrantRefusalReasonShown(t *testing.T) {
	codes := []string{"setup_grant_too_many", "setup_grant_permission_invalid", "setup_grant_with_grant_authority",
		"setup_grant_unknown_permission", "setup_grant_never_list", "setup_grant_needs_presence", "setup_grant_permission_held",
		"setup_grant_permission_missing", "setup_grant_unavailable", "setup_grant_owner_only"}
	for _, code := range codes {
		t.Run(code, func(t *testing.T) {
			bs := newBodyServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet {
					_, _ = w.Write([]byte(grantedFetched))
					return
				}
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"raw controller text","code":"` + code + `"}`))
			})
			_, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--grant-permission", "a:b", "--url", bs.URL)
			require.Error(t, err)
			assert.Contains(t, err.Error(), triggerCodeSentences[code])
			assert.Contains(t, err.Error(), code)
			assert.NotContains(t, err.Error(), "raw controller text")
		})
	}
}

func TestWorkflowTriggerRun_GrantOwnerOnlyRefusalShown(t *testing.T) {
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusForbidden, map[string]any{"error": "raw", "code": "setup_grant_owner_only"}))
	_, err := runTriggerCmd(t, "workflow", "trigger", "run", "trg-1", "--url", ts.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "only its owner can run it now")
}

// TestWorkflowTrigger_SetupGrantFireDropsShownInWords renders the two set-up grant fire-time reasons
// where cfg shows a fire-time code: a last fire's reason and dropped tenants in show, and a refused run.
func TestWorkflowTrigger_SetupGrantFireDropsShownInWords(t *testing.T) {
	lost := "the owner no longer holds a permission of the set-up grant in a tenant the trigger runs in"
	notAllowed := "the controller no longer allows a permission of the set-up grant in a tenant the trigger runs in"

	trg := ownedTrigger("trg-1")
	trg["last_fire"] = map[string]any{
		"at": "2030-01-04T00:00:00Z", "outcome": "refused", "reason": "setup_grant_permission_lost",
		"dropped": []any{
			map[string]any{"tenant": "client-1", "reason": "setup_grant_permission_lost"},
			map[string]any{"tenant": "client-2", "reason": "setup_grant_not_allowed"},
		},
	}
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, trg))
	out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-1", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^last_fire:\s+2030-01-04T00:00:00Z refused: `+regexp.QuoteMeta(lost)+`$`, out)
	assert.Regexp(t, `(?m)^  dropped:\s+client-1 `+regexp.QuoteMeta(lost)+`$`, out)
	assert.Regexp(t, `(?m)^  dropped:\s+client-2 `+regexp.QuoteMeta(notAllowed)+`$`, out)
	assert.NotContains(t, out, "setup_grant_permission_lost")
	assert.NotContains(t, out, "setup_grant_not_allowed")

	for code, sentence := range map[string]string{"setup_grant_permission_lost": lost, "setup_grant_not_allowed": notAllowed} {
		t.Run("run refused with "+code, func(t *testing.T) {
			refused := newTriggerServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{"error": "raw controller text", "code": code}))
			_, err := runTriggerCmd(t, "workflow", "trigger", "run", "trg-1", "--url", refused.URL)
			require.Error(t, err)
			assert.Contains(t, err.Error(), sentence)
			assert.NotContains(t, err.Error(), "raw controller text")
		})
	}
}

// TestWorkflowTriggerFlags_SetupGrantTextClaimsNoAccessNow checks the flag and column words never say
// scripts are given API access now: the grant is stored and checked, and script runs do not use it yet.
func TestWorkflowTriggerFlags_SetupGrantTextClaimsNoAccessNow(t *testing.T) {
	for _, c := range []*cobra.Command{workflowTriggerClaimCmd, workflowTriggerSetCmd} {
		usage := c.Flags().Lookup("grant-permission").Usage
		assert.NotContains(t, strings.ToLower(usage), "give scripts", c.Name())
		assert.Contains(t, usage, "script runs do not use it yet", c.Name())
	}
	assert.NotContains(t, strings.ToLower(workflowTriggerSetCmd.Flags().Lookup("clear-grant").Usage), "script api access")
	assert.NotContains(t, workflowTriggerListCmd.Long, "SCRIPT API")
	assert.Contains(t, workflowTriggerListCmd.Long, "SETUP GRANT")
}
