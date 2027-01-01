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

	"github.com/cfgis/cfgms/features/workflow"
)

// triggerSetupCodes and triggerFireCodes are every refusal code of the trigger REST contract.
var (
	triggerSetupCodes = []string{"not_a_person", "not_owner", "permission_missing", "not_pinned", "version_not_found",
		"version_not_published", "version_not_approved", "scope_mode_invalid", "scope_tenants_empty", "scope_tenants_too_many",
		"scope_tenant_duplicate", "scope_tenants_unexpected", "scope_root_unsupported", "scope_tenant_unavailable",
		"grant_unavailable", "audit_failed", "inputs_invalid", "calls_other_workflows"}
	triggerFireCodes = []string{"trigger_not_active", "owner_unknown", "no_pinned_version", "owner_deleted", "owner_disabled",
		"owner_lost_access", "version_not_found", "version_not_verified", "authorization_unavailable", "tenant_unavailable",
		"over_limit", "no_target", "record_unavailable", "grant_revoked", "grant_expired", "grant_unavailable",
		"outside_grant_reach", "version_not_approved", "event_tenant_outside_scope", "grant_run_refused", "start_failed",
		"run_now_not_permitted", "calls_other_workflows"}
)

// ownedTrigger is a trigger with every ownership field the controller can report.
func ownedTrigger(id string) map[string]any {
	return map[string]any{
		"id": id, "name": "nightly", "type": "schedule", "status": "active", "workflow_name": "backup-wf",
		"owner": "alice", "workflow_version": "1.2.0", "workflow_hash": "sha256:abc",
		"scope":         map[string]any{"mode": "tenants", "tenants": []string{"client-1", "client-2"}},
		"authority":     map[string]any{"kind": "grant", "grant_id": "grant-7", "grant_tenant": "msp-a"},
		"authorized_by": "bob", "authorized_at": "2030-01-02T03:04:05Z",
		"attention": []string{"stopped"},
		"stopped":   map[string]any{"reason": "owner_disabled", "at": "2030-01-03T00:00:00Z"},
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
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
	plain := scheduleTrigger("trg-own", "own-one", nil)
	plain["owner"], plain["workflow_version"] = "carol", "2.0.0"
	plain["scope"] = map[string]any{"mode": "clients"}
	plain["authority"] = map[string]any{"kind": "owner"}
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{
		"triggers": []any{ownedTrigger("trg-grant"), plain}}))

	out, err := runTriggerCmd(t, "workflow", "trigger", "list", "--attention", "any", "--url", ts.URL)
	require.NoError(t, err)
	assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers", "attention=any"}}, ts.requests())
	assert.Regexp(t, `1\.2\.0\s+alice\s+2 tenants\s+grant grant-7\s+stopped$`, rowWith(t, out, "trg-grant"))
	assert.Regexp(t, `2\.0\.0\s+carol\s+clients\s+owner\s+-$`, rowWith(t, out, "trg-own"))

	flagHelp := workflowTriggerListCmd.Flags().Lookup("attention").Usage
	for _, v := range []string{"owner_unknown", "not_pinned", "stopped", "schedule_off", "cannot_run", "any"} {
		assert.Contains(t, flagHelp, v, "the help of the flag names every value it takes")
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
	ciReportOnFailure(t)
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, ownedTrigger("trg-1")))
	out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-1", "--url", ts.URL)
	require.NoError(t, err)
	for _, want := range []string{
		`(?m)^owner:\s+alice$`, `(?m)^version:\s+1\.2\.0$`, `(?m)^runs_in:\s+2 tenants \(client-1,client-2\)$`,
		`(?m)^runs_as:\s+grant grant-7 \(tenant msp-a\)$`, `(?m)^authorized_by:\s+bob$`, `(?m)^authorized_at:\s+2030-01-02T03:04:05Z$`,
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
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
	const path = "/api/v1/triggers/trg-1/claim"
	pc := newPresenceController(t)
	g := guardPresenceRoute(t, pc, path, "workflow:trigger", http.StatusOK, ownedTrigger("trg-1"))

	out, err := runTriggerCmd(t, "workflow", "trigger", "claim", "trg-1", "--version", "1.2.0", "--authenticator", "agent-1")
	require.NoError(t, err)
	assert.Contains(t, out, "Trigger claimed")
	g.assertAnswered(t, pc, "workflow:trigger", path, []byte(`{"workflow_version":"1.2.0"}`))
}

func TestWorkflowTriggerClaim_EachRefusalPrintsItsSentence(t *testing.T) {
	ciReportOnFailure(t)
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
			if code == "inputs_invalid" {
				// The controller's text names the refused inputs; the operator needs it to fix them.
				assert.Contains(t, err.Error(), "raw controller text")
				return
			}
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
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
	for _, code := range []string{"version_not_found", "version_not_published", "scope_tenant_unavailable", "grant_unavailable"} {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusNotFound, map[string]any{"error": "x", "code": code}))
		_, err := runTriggerCmd(t, "workflow", "trigger", "claim", "trg-1", "--version", "1.2.0", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), triggerCodeSentences[code], code)
		assert.NotContains(t, err.Error(), "not found\"", code)
	}
}

func TestWorkflowTriggerClaim_AnswerWithoutIDIsAnError(t *testing.T) {
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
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
		{"schedule off", []string{"--schedule-enabled=false"}, map[string]string{"schedule": `{"cron_expression":"0 2 * * *","enabled":false}`}},
		{"schedule on", []string{"--schedule-enabled"}, map[string]string{"schedule": `{"cron_expression":"0 2 * * *","enabled":true}`}},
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

func TestWorkflowTriggerSet_ScheduleOfATriggerWithoutOne(t *testing.T) {
	ciReportOnFailure(t)
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, ownedTrigger("trg-1")))
	_, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--schedule-enabled", "--url", ts.URL)
	require.ErrorContains(t, err, "the trigger has no schedule")
	assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers/trg-1", ""}}, ts.requests(), "nothing is written")
}

func TestWorkflowTriggerSet_NotOwnerAndMissingTrigger(t *testing.T) {
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"id": "texec-9", "trigger_id": "trg-1", "workflow_execution_id": "exec-1", "status": "running"}))
	out, err := runTriggerCmd(t, "workflow", "trigger", "run", "trg-1", "--url", ts.URL)
	require.NoError(t, err)
	assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/triggers/trg-1/execute", ""}}, ts.requests())
	assert.Equal(t, "Trigger trg-1 fired (workflow execution: exec-1) (started by the trigger)\nEvery run of this fire: cfg workflow trigger show trg-1\n", out)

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
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
	const path = "/api/v1/triggers/trg-1/execute"
	pc := newPresenceController(t)
	g := guardPresenceRoute(t, pc, path, "trigger:manage", http.StatusOK, map[string]any{"execution_id": "exec-1"})

	out, err := runTriggerCmd(t, "workflow", "trigger", "run", "trg-1", "--authenticator", "agent-1")
	require.NoError(t, err)
	assert.Contains(t, out, "started by the trigger")
	g.assertAnswered(t, pc, "trigger:manage", path, nil)
}

func TestWorkflowTrigger_EveryVerbSendsTenantQuery(t *testing.T) {
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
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
	ciReportOnFailure(t)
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

// TestWorkflowTrigger_SetupGrantFlagsRemoved: a trigger decides who may start which workflow
// version where; what a run may do comes from the version's permission list. claim and set have no
// set-up grant flags, list has no SETUP GRANT column, and an old flag is refused before any request.
func TestWorkflowTrigger_SetupGrantFlagsRemoved(t *testing.T) {
	ciReportOnFailure(t)
	for _, c := range []*cobra.Command{workflowTriggerClaimCmd, workflowTriggerSetCmd} {
		assert.Nil(t, c.Flags().Lookup("grant-permission"), c.Name())
		assert.Nil(t, c.Flags().Lookup("clear-grant"), c.Name())
		assert.NotContains(t, c.Long, "set-up grant", c.Name())
		assert.Contains(t, c.Long, "permission list of the workflow version", c.Name())
	}
	assert.NotContains(t, workflowTriggerListCmd.Long, "SETUP GRANT")
	assert.NotContains(t, workflowTriggerShowCmd.Long, "set-up grant")

	for name, args := range map[string][]string{
		"claim --grant-permission": {"claim", "trg-1", "--version", "1.2.0", "--grant-permission", "a:b"},
		"set --grant-permission":   {"set", "trg-1", "--grant-permission", "a:b"},
		"set --clear-grant":        {"set", "trg-1", "--clear-grant"},
	} {
		t.Run(name, func(t *testing.T) {
			bs := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, ownedTrigger("trg-1")))
			_, err := runTriggerCmd(t, append(append([]string{"workflow", "trigger"}, args...), "--url", bs.URL)...)
			require.Error(t, err)
			assert.Empty(t, bs.requests())
		})
	}
}

// TestWorkflowTriggerSet_SendsNoSetupGrant: set writes back the fetched trigger with only the named
// changes and never sends a setup_grant field, even one an earlier controller returned.
func TestWorkflowTriggerSet_SendsNoSetupGrant(t *testing.T) {
	ciReportOnFailure(t)
	var bs *bodyServer
	bs = newBodyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			// An earlier controller still returns the removed setup_grant field.
			_, _ = w.Write([]byte(`{"id":"trg-1","name":"nightly","owner":"alice","workflow_version":"1.2.0","scope":{"mode":"own"},"authority":{"kind":"owner"},` +
				`"setup_grant":{"permissions":["workflow:read"],"set_by":"carol","set_at":"2030-01-02T03:05:06Z"}}`))
			return
		}
		_, _ = w.Write([]byte(bs.lastBody()))
	})
	out, err := runTriggerCmd(t, "workflow", "trigger", "set", "trg-1", "--version", "1.3.0", "--url", bs.URL)
	require.NoError(t, err)
	var sent map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(bs.lastBody()), &sent))
	assert.NotContains(t, sent, "setup_grant")
	assert.JSONEq(t, `"1.3.0"`, string(sent["workflow_version"]))
	assert.NotContains(t, out, "setup_grant")
}

// TestWorkflowTriggerRun_NotPermittedRefusalShown: a run now by a person who is not the trigger's
// owner and may not run its workflow in a tenant it runs in is answered in words.
func TestWorkflowTriggerRun_NotPermittedRefusalShown(t *testing.T) {
	ciReportOnFailure(t)
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusForbidden, map[string]any{"error": "raw controller text", "code": "run_now_not_permitted"}))
	_, err := runTriggerCmd(t, "workflow", "trigger", "run", "trg-1", "--url", ts.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), triggerCodeSentences["run_now_not_permitted"])
	assert.NotContains(t, err.Error(), "raw controller text")
}

func TestTriggerRefusal_VersionNotApprovedNamesTheReason(t *testing.T) {
	body := []byte(`{"success":false,"error":{"code":"version_not_approved","message":"the pinned workflow version is not approved for automation: script header does not request pre-approval for automation: add the line ` + "`# cfgms-preapproved: automation`" + ` at the top of the script"}}`)
	err := triggerRefusal("set trigger", "", &workflowResult{status: 422, body: body})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the version is not approved: script header does not request pre-approval")
	assert.Contains(t, err.Error(), "# cfgms-preapproved: automation")
}

const notOptedInReason = workflow.ApprovalReasonNotOptedIn

// A claim under a grant of a version that does not opt in prints what to add.
func TestWorkflowTriggerClaim_GrantRefusalNamesTheOptIn(t *testing.T) {
	ciReportOnFailure(t)
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusBadRequest, map[string]any{"success": false, "error": map[string]any{
		"code": "version_not_approved", "message": "the pinned workflow version is not approved for automation: " + notOptedInReason}}))

	_, err := runTriggerCmd(t, "workflow", "trigger", "claim", "trg-1", "--version", "1.2.0", "--grant", "grant-7", "--url", ts.URL)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "the version is not approved: "+notOptedInReason)
}

// publicationStateBody is a publication state as the controller answers it: middle has
// no published version that verifies, then the version is published again.
func publicationStateBody() map[string]any {
	return map[string]any{"verifies": false, "reason": "calls_not_bound",
		"publish_first": []any{map[string]any{"name": "middle"}},
		"message":       "This version's publication does not bind the workflows it calls. Publish middle first, then publish this version again."}
}

// The trigger list notes, in ATTENTION, what to publish for an enabled trigger whose
// pinned version's publication does not verify; show prints the last fire's publication
// sentence; a refused run now prints the controller's sentence after the code's.
func TestWorkflowTrigger_PinnedPublicationIsShown(t *testing.T) {
	ciReportOnFailure(t)
	affected := scheduleTrigger("trg-old", "old", nil)
	affected["pinned_publication"] = publicationStateBody()
	fine := scheduleTrigger("trg-ok", "ok", nil)
	fine["pinned_publication"] = map[string]any{"verifies": true}
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{affected, fine}, "count": 2}))
	out, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `publish again after: middle \(calls_not_bound\)$`, rowWith(t, out, "trg-old"))
	assert.Regexp(t, `\s-$`, rowWith(t, out, "trg-ok"))

	shown := scheduleTrigger("trg-old", "old", nil)
	shown["last_fire"] = map[string]any{"at": "2030-01-02T03:04:05Z", "outcome": "refused", "reason": "calls_other_workflows",
		"publication": publicationStateBody()}
	ts = newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, shown))
	out, err = runTriggerCmd(t, "workflow", "trigger", "show", "trg-old", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^  publication:\s+This version's publication does not bind the workflows it calls\. Publish middle first, then publish this version again\.$`, out)

	ts = newTriggerServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{"error": "The trigger may not start a run now",
		"code": "calls_other_workflows", "publication": publicationStateBody()}))
	_, err = runTriggerCmd(t, "workflow", "trigger", "run", "trg-old", "--url", ts.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Publish middle first, then publish this version again.")
	assert.Contains(t, err.Error(), "calls_other_workflows")
}

// show marks an enabled trigger whose pinned version does not verify as the list does, and
// prints why.
func TestWorkflowTriggerShow_PinnedPublication(t *testing.T) {
	ciReportOnFailure(t)
	shown := scheduleTrigger("trg-old", "old", nil)
	shown["pinned_publication"] = publicationStateBody()
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, shown))
	out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-old", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^attention:\s+publish again after: middle \(calls_not_bound\)$`, out)
	assert.Regexp(t, `(?m)^pinned_publication:\s+This version's publication does not bind the workflows it calls\. Publish middle first`, out)

	shown["pinned_publication"] = map[string]any{"verifies": true}
	ts = newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, shown))
	out, err = runTriggerCmd(t, "workflow", "trigger", "show", "trg-old", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^attention:\s+-$`, out)
	assert.NotContains(t, out, "pinned_publication:")
}

// show says why each run of a failed last fire did not start, with the controller's
// sentence and the refused execution; executions lists such a run as failed with its
// reason code and execution id.
func TestWorkflowTrigger_FailedStartSaysWhy(t *testing.T) {
	ciReportOnFailure(t)
	detail := `step "tell" (type "notify") needs permission "workflow:notify"`
	shown := scheduleTrigger("trg-1", "nightly", nil)
	shown["last_fire"] = map[string]any{"at": "2030-01-02T03:04:05Z", "outcome": "failed", "reason": "step_not_permitted",
		"runs": []any{
			map[string]any{"tenant": "client-1", "execution_id": "exec_1", "error_reason": "step_not_permitted", "error_detail": detail + "\x1b[31m"},
			map[string]any{"tenant": "client-2", "error_reason": "start_failed"},
		}}
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, shown))
	out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-1", "--url", ts.URL)
	require.NoError(t, err)
	sentence := triggerCodeSentences["step_not_permitted"]
	require.NotEmpty(t, sentence)
	assert.Regexp(t, `(?m)^last_fire:\s+2030-01-02T03:04:05Z failed: `+regexp.QuoteMeta(sentence)+`$`, out)
	assert.Contains(t, out, "client-1 failed: "+sentence+": "+detail)
	assert.Contains(t, out, "(execution exec_1)")
	assert.Regexp(t, `(?m)^  run:\s+client-2 failed: the workflow failed to start$`, out)
	assert.NotContains(t, out, "\x1b")

	for _, code := range []string{"step_permissions_unavailable", "inputs_invalid", "version_not_verified"} {
		assert.NotEmpty(t, triggerCodeSentences[code], code)
	}

	ts = newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"executions": []any{map[string]any{
		"id": "exec_1", "status": "failed", "error": "step_not_permitted", "workflow_execution_id": "exec_1", "start_time": "2030-01-02T03:04:05Z"}}}))
	out, err = runTriggerCmd(t, "workflow", "trigger", "executions", "trg-1", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `failed\s.*exec_1\s+step_not_permitted`, out)
}

// An active trigger whose schedule error_handling stopped is marked in the list with no next
// run, and show says why.
func TestWorkflowTrigger_ScheduleStoppedByErrorHandling(t *testing.T) {
	ciReportOnFailure(t)
	const why = "error_handling stopped the schedule at 2030-01-02T02:00:00Z after 1 failed start"
	stopped := scheduleTrigger("trg-1", "nightly", nil)
	stopped["status"], stopped["attention"], stopped["status_reason"] = "active", []string{"stopped"}, why
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, stopped))
	out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-1", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^attention:\s+stopped$`, out)
	assert.Regexp(t, `(?m)^status_reason:\s+`+why+`$`, out)

	ts = newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{stopped}}))
	out, err = runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `trg-1\s+nightly\s+schedule\s+active\s+\S+\s+-\s.*stopped`, out)
}

// A trigger whose schedule cannot run is marked in the list, and show says why; enabling one
// is refused with the controller's sentence.
func TestWorkflowTrigger_ScheduleThatCannotRun(t *testing.T) {
	ciReportOnFailure(t)
	const why = "the schedule cannot run: it names a date that never comes"
	broken := scheduleTrigger("trg-1", "feb", nil)
	broken["status"], broken["attention"], broken["status_reason"] = "error", []string{"cannot_run"}, why
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, broken))
	out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-1", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^attention:\s+cannot_run$`, out)
	assert.Regexp(t, `(?m)^status_reason:\s+`+why+`$`, out)

	for _, verb := range []string{"claim", "set"} {
		ts = newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, broken))
		out, err = runTriggerCmd(t, "workflow", "trigger", verb, "trg-1", "--version", "1.2.0", "--url", ts.URL)
		require.NoError(t, err)
		assert.Regexp(t, `(?m)^status:\s+error$`, out)
		assert.Regexp(t, `(?m)^status_reason:\s+`+why+`$`, out)
	}

	ts = newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{broken}}))
	out, err = runTriggerCmd(t, "workflow", "trigger", "list", "--attention", "cannot_run", "--url", ts.URL)
	require.NoError(t, err)
	assert.Contains(t, out, "cannot_run")
	assert.Equal(t, "attention=cannot_run", ts.requests()[0].query)

	ts = newTriggerServer(t, respondTriggerJSON(t, http.StatusBadRequest, map[string]any{"error": why, "code": "schedule_invalid"}))
	_, err = runTriggerCmd(t, "workflow", "trigger", "enable", "trg-1", "--url", ts.URL)
	require.EqualError(t, err, "trigger trg-1: "+why)
}
