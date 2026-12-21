// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package cmd

// TestWorkflowVerbs_AgainstRealController runs cfg workflow verbs through cfg's root
// command against a real running controller: the controller of the approved-key journey
// (approved_key_journey_linux_test.go), started by initialization.Run and server.New, so
// the workflow handler, engine, publication check, share store and fan-out store are wired
// by the controller's own startup code. The stub tests (workflow_stored_test.go,
// workflow_fanout_test.go) prove what cfg sends; these prove the controller accepts it and
// that cfg reads the real answer. Controller state is read from its stores (workflow,
// share, fan-out), its execution and fan-out routes, and its audit trail (workflow.run
// carries the execution id and the tenant).
//
// Tenants: root -> msp-a -> client-1, client-2; root -> msp-b -> client-b1. Callers:
//   - the root operator: the journey's admin bundle; cfg's presence relay asks for each
//     tap and the journey's browser approves it with the operator's passkey. It holds a
//     tenant crossing into msp-a and none into msp-b;
//   - msp-admin: an agent account in msp-a signed in with a software authenticator
//     (cfg --authenticator), holding the workflow permissions including share and publish;
//   - client-user: an agent account in client-1 that may list, read and run workflows.
//
// Driven through cfg:
//   - as the root operator: run (a file, in the root tenant, and two refused files),
//     execute --tenant (text and --output json, and a tenant with no crossing), and
//     fanout (refused for a root caller);
//   - as msp-admin: publish, unshare (text, --output json, and a workflow not shared) and
//     fanout-status (a real fan-out, --output json, and an unknown id);
//   - as client-user: list (text and --output json) of a workflow msp-a shares.
//
// Seeded outside cfg, because a tenant account cannot give a presence tap (it cannot hold
// webauthn:assert-presence; docs/security/architecture.md, "Who can give a tap"), so cfg
// share, cfg fanout and cfg execute fail at the tap for msp-admin and client-user:
//   - the share: PUT /api/v1/workflows/{id}/share?tenant=msp-a by the root operator inside
//     its crossing (cfg workflow share names no tenant, and the root tenant cannot share);
//   - the fan-out: POST /api/v1/workflows/{id}/fanout with an msp-a API key, which takes no
//     tap (cfg has no API-key credential);
//   - the tenant tree, through the controller's tenant manager, and the workflows the
//     subtests act on, through its workflow store (seedWorkflow says why).
//
// Each subtest uses workflows of its own name, so it runs alone as it runs with the others.
// Every run a subtest starts is waited for until it reaches a terminal status. Linux
// only, for the reason the journey is.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	wfRealClient1       = "client-1"
	wfRealClient2       = "client-2"
	wfRealSiblingMSP    = "msp-b"
	wfRealSiblingClient = "client-b1"
	wfRealAdmin         = "msp-admin"
	wfRealClientUser    = "client-user"
	wfRealWorkflow      = "patch-fleet"
	wfRealVersion       = "1.0.0"
)

// wfRealAdminPermissions are the MSP administrator's: write, run, publish and share. Write,
// run and share take a tap the account cannot give; publish and unshare take none.
var wfRealAdminPermissions = []string{"workflow:list", "workflow:read", "workflow:write", "workflow:execute",
	"workflow:cancel", "workflow:share", workflow.PublishPermission}

// wfRealClientPermissions are the client user's: read and run, no write and no share.
var wfRealClientPermissions = []string{"workflow:list", "workflow:read", "workflow:execute"}

// startWorkflowRealController starts the journey controller with the tenant tree and the
// two enrolled people.
func startWorkflowRealController(t *testing.T) *journeyController {
	t.Helper()
	c := startJourneyController(t)
	c.setupJourney(t)
	// The rest of the tree is the fixture, made through the controller's tenant manager as
	// setupJourney makes the root tenant: no crossing into msp-b is needed for its client.
	for _, tn := range []struct{ id, parent string }{
		{wfRealClient1, journeyTenant}, {wfRealClient2, journeyTenant},
		{wfRealSiblingMSP, journeyRootTenant}, {wfRealSiblingClient, wfRealSiblingMSP},
	} {
		_, err := c.ctrl.GetTenantManager().CreateTenant(context.Background(),
			&tenant.TenantRequest{ID: tn.id, Name: tn.id, ParentID: tn.parent})
		require.NoError(t, err)
	}
	c.api.SetSoftwareAuthenticatorTenants([]string{journeyTenant, wfRealClient1})
	c.enrollAgent(t, wfRealAdmin, journeyTenant, wfRealAdminPermissions...)
	c.enrollAgent(t, wfRealClientUser, wfRealClient1, wfRealClientPermissions...)
	return c
}

// enrollAgent creates an agent account name in tenantID with perms and registers a
// software authenticator of the same name for it, in one administrator run.
func (c *journeyController) enrollAgent(t *testing.T, name, tenantID string, perms ...string) {
	t.Helper()
	c.createAgentAuthenticator(t, name)
	args := []string{"account", "create", "--username", name, "--tenant-id", tenantID, "--enroll-authenticator", name}
	for _, p := range perms {
		args = append(args, "--permission", p)
	}
	_, stderr, err := c.runAdmin(t, args...)
	require.NoError(t, err, "enroll %s: %s", name, stderr)
}

// runWorkflowAs runs `cfg --authenticator <name> workflow <args...> --url <controller>`
// through runWithAuthenticator.
func (c *journeyController) runWorkflowAs(t *testing.T, name string, args ...string) (captured, error) {
	t.Helper()
	argv := append([]string{"workflow"}, args...)
	return runWithAuthenticator(t, name, append(argv, "--url", c.base)...)
}

// runAuditRows returns the workflow.run audit entries recorded under tenantID for name.
func (c *journeyController) runAuditRows(t *testing.T, tenantID, name string) []*business.AuditEntry {
	t.Helper()
	return c.auditEntries(t, "workflow.run", func(en *business.AuditEntry) bool {
		return en.TenantID == tenantID && en.Details["workflow_name"] == name
	})
}

// ranExecution reports whether a successful workflow.run of name with execID is recorded under tenantID.
func (c *journeyController) ranExecution(t *testing.T, tenantID, name string, execID any) bool {
	t.Helper()
	for _, row := range c.runAuditRows(t, tenantID, name) {
		if row.Details["execution_id"] == execID && row.Result == business.AuditResultSuccess {
			return true
		}
	}
	return false
}

// printedField returns the value after "<label>:" in cfg's output.
func printedField(t *testing.T, out, label string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(label) + `:\s+(\S+)`).FindStringSubmatch(out)
	require.NotNil(t, m, "no %q in: %s", label, out)
	return m[1]
}

// runWorkflowAdmin runs `cfg --bundle <admin bundle> workflow <args...> --url <controller>`
// as the root operator, whose presence taps the journey's browser approves.
func (c *journeyController) runWorkflowAdmin(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	resetWorkflowStoredFlags()
	t.Cleanup(resetWorkflowStoredFlags)
	return c.runAdmin(t, append([]string{"workflow"}, args...)...)
}

// storedWorkflow reads version of name from tenantID's workflow store; err is the store's.
func (c *journeyController) storedWorkflow(t *testing.T, tenantID, name, version string) (*workflow.VersionedWorkflow, error) {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	return workflow.NewWorkflowStore(c.ctrl.GetConfigStore(), tenantID).GetWorkflow(context.Background(), name, *sv)
}

// delayWorkflowYAML is a workflow of one short delay step: control flow, which every run
// may take whatever its version's permission list holds.
func delayWorkflowYAML(name string) string {
	return "name: " + name + "\nversion: \"" + wfRealVersion + "\"\nsteps:\n  - name: pause\n    type: delay\n    delay:\n      duration: 10ms\n"
}

// tenantQuery is the ?tenant= a root operator names a tenant with; the root tenant is its own.
func tenantQuery(tenantID string) string {
	if tenantID == journeyRootTenant {
		return ""
	}
	return "?tenant=" + tenantID
}

// seedWorkflow stores the delay workflow name in tenantID's workflow store, built by
// workflow.SavedVersion exactly as POST /api/v1/workflows builds it. Saving it over REST
// would take the root operator's tap, and the controller lodges at most 20 presence
// requests a minute from one source, which this test would otherwise exceed.
func (c *journeyController) seedWorkflow(t *testing.T, tenantID, name string) {
	t.Helper()
	vw, err := workflow.SavedVersion(workflow.Workflow{Name: name, Version: wfRealVersion, Steps: []workflow.Step{
		{Name: "pause", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: 10 * time.Millisecond}},
	}}, false)
	require.NoError(t, err)
	require.NoError(t, workflow.NewWorkflowStore(c.ctrl.GetConfigStore(), tenantID).StoreWorkflow(context.Background(), vw))
}

// waitTerminal polls status, at most 15 s, until it reports a terminal execution status,
// so no run outlives the test, and returns that status.
func waitTerminal(t *testing.T, what string, status func() (workflow.ExecutionStatus, bool)) workflow.ExecutionStatus {
	t.Helper()
	var last workflow.ExecutionStatus
	require.Eventually(t, func() bool {
		s, ok := status()
		if !ok {
			return false
		}
		last = s
		return s.IsTerminal()
	}, 15*time.Second, 20*time.Millisecond, "%s did not finish", what)
	return last
}

// waitRunFinished waits, through the controller's execution route as the root operator,
// until the run execID of name in tenantID (the root tenant or one it holds a crossing
// for) reaches a terminal status.
func (c *journeyController) waitRunFinished(t *testing.T, tenantID, name, execID string) workflow.ExecutionStatus {
	t.Helper()
	client, err := newClientFromBundle(c.bundlePath, c.base, false, "")
	require.NoError(t, err)
	path := "/api/v1/workflows/" + name + "/executions/" + execID + tenantQuery(tenantID)
	return waitTerminal(t, "run "+execID, func() (workflow.ExecutionStatus, bool) {
		res, err := workflowClientRequest(context.Background(), client, http.MethodGet, path, nil)
		if err != nil || res.status != http.StatusOK {
			return "", false
		}
		var ex struct {
			Status workflow.ExecutionStatus `json:"status"`
		}
		return ex.Status, json.Unmarshal(res.body, &ex) == nil
	})
}

// apiKeyCaller sends requests with an API key of one tenant, minted by the root operator:
// an API key is the one caller the controller lets start a fan-out without a tap. It
// uses the transport of cfg's own API client, built with the controller CA from the
// operator's bundle and no credential of its own; the key goes in X-API-Key.
type apiKeyCaller struct {
	client *APIClient
	base   string
	key    string
}

func (c *journeyController) newAPIKeyCaller(t *testing.T, tenantID, keyName string) *apiKeyCaller {
	t.Helper()
	raw := c.adminCall(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name": keyName, "tenant_id": tenantID, "permissions": []string{"workflow:read", "workflow:execute"},
	}, http.StatusCreated)
	var created struct {
		Data struct {
			Key string `json:"key"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(raw, &created), string(raw))
	require.NotEmpty(t, created.Data.Key, string(raw))
	b, err := certbundle.Read(c.bundlePath)
	require.NoError(t, err)
	client, err := NewAPIClient(&APIClientConfig{BaseURL: c.base, CACertPEM: []byte(b.CAPEM)})
	require.NoError(t, err)
	return &apiKeyCaller{client: client, base: c.base, key: created.Data.Key}
}

// do sends one request and reads the whole answer.
func (k *apiKeyCaller) do(method, path string, body []byte) (*workflowResult, error) {
	req, err := http.NewRequest(method, k.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", k.key)
	resp, err := k.client.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &workflowResult{status: resp.StatusCode, body: out}, nil
}

// waitFanoutTarget waits, through the controller's fan-out route, until the run of the
// fan-out id in tenantID reaches a terminal status.
func (k *apiKeyCaller) waitFanoutTarget(t *testing.T, id, tenantID string) workflow.ExecutionStatus {
	t.Helper()
	return waitTerminal(t, "the run of "+id+" in "+tenantID, func() (workflow.ExecutionStatus, bool) {
		res, err := k.do(http.MethodGet, "/api/v1/workflows/fanouts/"+id, nil)
		if err != nil || res.status != http.StatusOK {
			return "", false
		}
		var rec workflowFanoutRecord
		if json.Unmarshal(res.body, &rec) != nil {
			return "", false
		}
		for _, target := range rec.Targets {
			if target.TenantID == tenantID && target.Execution != nil {
				return workflow.ExecutionStatus(target.Execution.Status), true
			}
		}
		return "", false
	})
}

func TestWorkflowVerbs_AgainstRealController(t *testing.T) {
	c := startWorkflowRealController(t)
	ctx := context.Background()
	logger := logging.NewNoopLogger()
	shares := workflow.NewWorkflowShareStore(c.ctrl.GetConfigStore(), logger)
	fanouts := workflow.NewRunFanoutStore(c.ctrl.GetConfigStore(), logger)

	t.Run("run creates the workflow and starts a run", func(t *testing.T) {
		const name = "run-check"
		file := filepath.Join(t.TempDir(), name+".yaml")
		require.NoError(t, os.WriteFile(file, []byte(delayWorkflowYAML(name)), 0o600))
		before := len(c.tapped())
		stdout, stderr, err := c.runWorkflowAdmin(t, "run", file)
		require.NoError(t, err, stderr)
		assert.Contains(t, stdout, "Workflow submitted: "+name)
		execID := printedField(t, stdout, "Execution ID")
		stored, err := c.storedWorkflow(t, journeyRootTenant, name, wfRealVersion)
		require.NoError(t, err, "the controller stored the definition the file declared")
		assert.Equal(t, name, stored.Name)
		rows := c.runAuditRows(t, journeyRootTenant, name)
		require.Len(t, rows, 1, "one run started")
		assert.Equal(t, execID, rows[0].Details["execution_id"], "cfg printed the execution the controller started")
		assert.Equal(t, business.AuditResultSuccess, rows[0].Result)
		assert.Equal(t, []string{"workflow:write POST /api/v1/workflows", "workflow:execute POST /api/v1/workflows/" + name + "/execute"},
			c.sameHostTaps(t, before), "the create and the run were each approved with a tap")
		assert.Equal(t, workflow.StatusCompleted, c.waitRunFinished(t, journeyRootTenant, name, execID))
	})

	t.Run("run refuses a malformed file before sending and reports the controller's refusal", func(t *testing.T) {
		dir := t.TempDir()
		typo := filepath.Join(dir, "typo.yaml")
		require.NoError(t, os.WriteFile(typo, []byte("name: run-typo\nsteps:\n  - name: s\n    type: delay\n    delai: {}\n"), 0o600))
		before := len(c.tapped())
		_, stderr, err := c.runWorkflowAdmin(t, "run", typo)
		require.Error(t, err, stderr)
		assert.Contains(t, err.Error(), "failed to parse workflow YAML")
		assert.Empty(t, c.sameHostTaps(t, before), "nothing was sent: no tap was asked")
		_, err = c.storedWorkflow(t, journeyRootTenant, "run-typo", "1.0.0")
		assert.Error(t, err, "nothing was stored")

		// A file cfg parses and the controller stores, but whose run it refuses: a step
		// type with no row in the step permission table. Nothing runs.
		const unknownName = "run-unknown-step"
		unknown := filepath.Join(dir, "unknown-step.yaml")
		require.NoError(t, os.WriteFile(unknown, []byte("name: "+unknownName+"\nversion: \"1.0.0\"\nsteps:\n  - name: s\n    type: no-such-type\n"), 0o600))
		_, stderr, err = c.runWorkflowAdmin(t, "run", unknown)
		require.Error(t, err, stderr)
		assert.Contains(t, err.Error(), "failed to execute workflow: 403 Forbidden")
		assert.Contains(t, err.Error(), "STEP_NOT_PERMITTED")
		_, err = c.storedWorkflow(t, journeyRootTenant, unknownName, "1.0.0")
		assert.NoError(t, err, "the create was accepted")
		for _, row := range c.runAuditRows(t, journeyRootTenant, unknownName) {
			assert.NotEqual(t, business.AuditResultSuccess, row.Result, "no run started")
		}
	})

	t.Run("execute --tenant runs in that tenant and prints the controller's answer", func(t *testing.T) {
		const name = "execute-check"
		c.seedWorkflow(t, journeyTenant, name)
		stdout, stderr, err := c.runWorkflowAdmin(t, "execute", name, "--tenant", journeyTenant)
		require.NoError(t, err, stderr)
		assert.Contains(t, stdout, "Workflow execution started")
		execID := printedField(t, stdout, "Execution ID")
		assert.Equal(t, journeyTenant, printedField(t, stdout, "Tenant"))
		assert.Equal(t, wfRealVersion, printedField(t, stdout, "Version"))
		assert.NotContains(t, stdout, "Owner tenant", "the version is the tenant's own")
		assert.Len(t, c.runAuditRows(t, journeyTenant, name), 1)
		assert.True(t, c.ranExecution(t, journeyTenant, name, execID), "the run was recorded in msp-a")

		stdout, stderr, err = c.runWorkflowAdmin(t, "execute", name, "--tenant", journeyTenant, "--output", "json")
		require.NoError(t, err, stderr)
		var body map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &body), stdout)
		assert.Equal(t, journeyTenant, body["tenant_id"])
		assert.Equal(t, name, body["workflow_name"])
		assert.NotEmpty(t, body["start_time"], "fields cfg does not print are passed through")
		rec, _ := body["run_record"].(map[string]any)
		require.NotNil(t, rec, stdout)
		assert.Equal(t, wfRealVersion, rec["version"])
		assert.Len(t, c.runAuditRows(t, journeyTenant, name), 2)
		jsonExecID, _ := body["execution_id"].(string)
		assert.True(t, c.ranExecution(t, journeyTenant, name, jsonExecID), "the run was recorded in msp-a")

		// A tenant the operator holds no crossing for: the controller's crossing challenge,
		// which comes after the tap, is cfg's refusal with its remedy, and nothing starts.
		_, stderr, err = c.runWorkflowAdmin(t, "execute", name, "--tenant", wfRealSiblingClient)
		require.Error(t, err, stderr)
		assert.Contains(t, err.Error(), "request refused: tenant_crossing_required; ask an administrator of the target tenant")
		assert.Contains(t, err.Error(), "(break-glass endpoint: /api/v1/tenants/"+wfRealSiblingMSP+"/break-glass)")
		assert.Empty(t, c.runAuditRows(t, wfRealSiblingClient, name), "nothing ran in the sibling MSP's client")

		for _, id := range []string{execID, jsonExecID} {
			assert.Equal(t, workflow.StatusCompleted, c.waitRunFinished(t, journeyTenant, name, id))
		}
	})

	t.Run("a version shared by msp-a is listed for its client and unshare withdraws it", func(t *testing.T) {
		const name = "share-check"
		c.seedWorkflow(t, journeyTenant, name)
		ran, err := c.runWorkflowAs(t, wfRealAdmin, "publish", name, wfRealVersion)
		require.NoError(t, err, ran.all())
		assert.Contains(t, ran.stdout, "Workflow published")
		hash := printedField(t, ran.stdout, "Content hash")
		published, err := c.storedWorkflow(t, journeyTenant, name, wfRealVersion)
		require.NoError(t, err)
		require.NotNil(t, published.Publication, "the version carries the publication cfg made")

		// The share is made over REST by the root operator inside its crossing: msp-admin
		// cannot give the share's tap, and cfg workflow share names no tenant.
		c.adminCall(http.MethodPut, "/api/v1/workflows/"+name+"/share"+tenantQuery(journeyTenant),
			map[string]string{"version": wfRealVersion}, http.StatusOK)
		got, err := shares.Get(ctx, journeyTenant, name)
		require.NoError(t, err)
		assert.Equal(t, wfRealVersion, got.Version)
		assert.Equal(t, hash, got.ContentHash, "the share pins the content cfg published")

		ran, err = c.runWorkflowAs(t, wfRealClientUser, "list")
		require.NoError(t, err, ran.all())
		assert.Regexp(t, `(?m)^NAME\s+VERSION\s+STEPS\s+ORIGIN\s+NOTE$`, ran.stdout)
		assert.Regexp(t, `(?m)^`+name+`\s+1\.0\.0\s+1\s+msp-a\s+inherited, shared 1\.0\.0, read-only$`, ran.stdout,
			"the client sees the shared version with its origin and that it cannot change it")

		ran, err = c.runWorkflowAs(t, wfRealClientUser, "list", "--output", "json")
		require.NoError(t, err, ran.all())
		var list struct {
			Workflows []map[string]any `json:"workflows"`
		}
		require.NoError(t, json.Unmarshal([]byte(ran.stdout), &list), ran.stdout)
		var entry map[string]any
		for _, w := range list.Workflows {
			if w["name"] == name {
				entry = w
			}
		}
		require.NotNil(t, entry, ran.stdout)
		assert.Equal(t, journeyTenant, entry["origin_tenant"])
		assert.Equal(t, wfRealVersion, entry["shared_version"])
		assert.NotContains(t, entry, "publication", "the client never sees the owner's publication")

		// unshare takes no tap, so the MSP administrator withdraws it through cfg.
		ran, err = c.runWorkflowAs(t, wfRealAdmin, "unshare", name)
		require.NoError(t, err, ran.all())
		assert.Contains(t, ran.stdout, "Workflow "+name+" is no longer shared (was version 1.0.0). Runs already started continue.")
		_, err = shares.Get(ctx, journeyTenant, name)
		require.Error(t, err, "the share record is gone")
		assert.Len(t, c.auditEntries(t, "workflow.unshare", func(en *business.AuditEntry) bool {
			return en.TenantID == journeyTenant && en.ResourceID == name && en.Result == business.AuditResultSuccess
		}), 1, "the withdrawal is audited under msp-a")
		ran, err = c.runWorkflowAs(t, wfRealClientUser, "list")
		require.NoError(t, err, ran.all())
		assert.NotContains(t, ran.stdout, name, "the client no longer sees it")

		// --output json passes the controller's unshare body through. The same share record
		// is put back through the share store, sparing a second tap.
		require.NoError(t, shares.Put(ctx, got))
		ran, err = c.runWorkflowAs(t, wfRealAdmin, "unshare", name, "--output", "json")
		require.NoError(t, err, ran.all())
		var unshared map[string]any
		require.NoError(t, json.Unmarshal([]byte(ran.stdout), &unshared), ran.stdout)
		assert.Equal(t, map[string]any{"unshared": name, "version": wfRealVersion}, unshared)

		// A workflow that is not shared: the controller's 404 is cfg's refusal.
		ran, err = c.runWorkflowAs(t, wfRealAdmin, "unshare", name)
		require.Error(t, err, ran.all())
		assert.Equal(t, `unshare workflow: controller returned status 404: workflow "`+name+`" is not shared`, err.Error())
	})

	t.Run("fanout-status shows each target of a real fan-out", func(t *testing.T) {
		const name = "fanout-check"
		c.seedWorkflow(t, journeyTenant, name)
		key := c.newAPIKeyCaller(t, journeyTenant, "fanout-"+name)
		res, err := key.do(http.MethodPost, "/api/v1/workflows/"+name+"/fanout",
			[]byte(`{"tenants":["`+wfRealClient1+`","`+wfRealClient2+`"]}`))
		require.NoError(t, err)
		require.Equal(t, http.StatusAccepted, res.status, string(res.body))
		var started workflowFanoutRecord
		require.NoError(t, json.Unmarshal(res.body, &started))
		stored, err := fanouts.Get(ctx, journeyTenant, started.FanoutID)
		require.NoError(t, err, "the controller stored the fan-out record")
		require.Len(t, stored.Targets, 2)
		for _, target := range stored.Targets {
			require.Equal(t, workflow.RunFanoutTargetStatus("started"), target.Status, "target %s", target.TenantID)
			assert.Equal(t, workflow.StatusCompleted, key.waitFanoutTarget(t, started.FanoutID, target.TenantID))
		}

		ran, err := c.runWorkflowAs(t, wfRealAdmin, "fanout-status", started.FanoutID)
		require.NoError(t, err, ran.all())
		assert.Equal(t, started.FanoutID, printedField(t, ran.stdout, "Fan-out ID"))
		assert.Equal(t, name, printedField(t, ran.stdout, "Workflow"))
		assert.Equal(t, wfRealVersion, printedField(t, ran.stdout, "Version"))
		for _, target := range stored.Targets {
			assert.Regexp(t, `(?m)^`+regexp.QuoteMeta(target.TenantID)+`\s+started\s+`+regexp.QuoteMeta(target.ExecutionID)+`\s+completed\s`,
				ran.stdout, "one row per target with the execution it started and its live status")
			rows := c.runAuditRows(t, target.TenantID, name)
			require.Len(t, rows, 1, "one run in %s", target.TenantID)
			assert.Equal(t, target.ExecutionID, rows[0].Details["execution_id"])
			assert.Equal(t, started.FanoutID, rows[0].Details["fanout_id"])
		}

		ran, err = c.runWorkflowAs(t, wfRealAdmin, "fanout-status", started.FanoutID, "--output", "json")
		require.NoError(t, err, ran.all())
		var shown map[string]any
		require.NoError(t, json.Unmarshal([]byte(ran.stdout), &shown), ran.stdout)
		assert.Equal(t, started.FanoutID, shown["fanout_id"])
		assert.Equal(t, journeyTenant, shown["origin_tenant"])

		const unknown = "fo_0123456789abcdef0123456789abcdef"
		ran, err = c.runWorkflowAs(t, wfRealAdmin, "fanout-status", unknown)
		require.Error(t, err, ran.all())
		assert.Equal(t, `fan-out "`+unknown+`" not found`, err.Error())
	})

	t.Run("fanout by the root operator is refused with cfg's sentence and nothing starts", func(t *testing.T) {
		// The refusal comes before the workflow is resolved, so the name is never stored.
		const name = "root-fanout-check"
		before, err := fanouts.List(ctx, journeyRootTenant, 100)
		require.NoError(t, err)
		_, stderr, err := c.runWorkflowAdmin(t, "fanout", name, "--all-clients")
		require.Error(t, err, stderr)
		assert.Equal(t, "fan out workflow: a caller of the root tenant cannot fan out; run the workflow in one tenant at a time "+
			"with 'cfg workflow execute --tenant' (FANOUT_UNAVAILABLE)", err.Error())
		after, err := fanouts.List(ctx, journeyRootTenant, 100)
		require.NoError(t, err)
		assert.Len(t, after, len(before), "no fan-out record")
		for _, tn := range []string{journeyRootTenant, journeyTenant, wfRealSiblingMSP} {
			assert.Empty(t, c.runAuditRows(t, tn, name), "nothing ran in %s", tn)
		}
	})
}
