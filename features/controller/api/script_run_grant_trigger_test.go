// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
)

// An automation grant may trigger a library script's built-in one-step workflow when
// the script version is approved for automation (ADR-036 sections 1 and 2): the header
// asks for it and the owner's library mode lets it pass. These tests go through the
// real trigger create route, set-up check, Firer, grant run start, engine, script step
// and queue.

const srgHeader = "# cfgms-preapproved: automation\n"

// srgFixture is the script-run trigger fixture with a grant store, a grant in the
// fixture tenant and the approver the script step of a grant run asks.
type srgFixture struct {
	*rwTriggers
	grantID string
}

func newSRGFixture(t *testing.T) *srgFixture {
	t.Helper()
	f := newRWTriggers(t)
	grants, err := NewAutomationGrantStore(f.cs, f.srv.secretStore)
	require.NoError(t, err)
	f.srv.SetAutomationGrantStore(grants)
	f.steps.SetApprover(f.srv.AutomationScriptApprover())
	// No steward reports a result here: a grant run's script step waits for one.
	f.steps.SetResultWaitTimeout(500 * time.Millisecond)
	f.f.mutateAccount(t, func(a *account) { a.Permissions = append(a.Permissions, grantBindPermission) })
	f.person.Permissions = append(f.person.Permissions, grantBindPermission)
	g, _, err := grants.Create(context.Background(), publishTenant, "g-srg", "admin", nil)
	require.NoError(t, err)
	return &srgFixture{rwTriggers: f, grantID: g.ID}
}

func (f *srgFixture) setMode(t *testing.T, mode ApprovalMode) {
	t.Helper()
	require.NoError(t, f.approvals.SetMode(context.Background(), publishTenant, LibraryKindScript, mode, "admin"))
}

// body is a grant-bound schedule trigger of the script version.
func (f *srgFixture) body(version string) map[string]interface{} {
	return map[string]interface{}{
		"name": "grant-probe", "type": "schedule", "variables": storedInputs(), "workflow_version": version,
		"schedule":  map[string]interface{}{"cron_expression": "0 2 * * *", "timezone": "UTC", "enabled": true},
		"authority": map[string]interface{}{"kind": "grant", "grant_id": f.grantID},
	}
}

func (f *srgFixture) approveTap(t *testing.T, version string) {
	t.Helper()
	vs := f.libraryVersion(t, publishTenant, version)
	require.NoError(t, f.approvals.PutApproval(context.Background(), ContentApproval{
		TenantID: publishTenant, Kind: LibraryKindScript, ContentID: rwScriptID, Version: version,
		ContentHash: script.ScriptApprovalHash(publishTenant, vs), ApprovedBy: f.person.ID, Method: ApprovalMethodApproveTap,
	}))
}

// assertGrantQueued checks one guarded queue entry per fixture device, queued by the grant
// run of execution id with the stored parameter values and pinned to the script version.
func (f *srgFixture) assertGrantQueued(t *testing.T, id string) {
	t.Helper()
	for device, site := range rwDevices {
		var queued []*script.QueuedExecution
		require.Eventually(t, func() bool {
			queued = f.queue.PeekForDevice(device)
			return len(queued) > 0
		}, 10*time.Second, 10*time.Millisecond, device)
		require.Len(t, queued, 1, device)
		assert.Equal(t, map[string]string{"site": site, "zone": "eu"}, queued[0].Parameters)
		assert.Equal(t, "1.1.0", queued[0].Metadata[script.MetaPinVersion])
		assert.Equal(t, f.grantID, queued[0].Metadata[script.MetaGuardGrantID], "the entry is guarded by the grant run")
	}
	assert.Empty(t, f.queue.PeekForDevice(rwOtherDev))
	exec, err := f.engine.GetExecution(context.Background(), publishTenant, id)
	require.NoError(t, err)
	require.NotNil(t, exec.Record)
	assert.Equal(t, workflow.RunAuthorityGrant, exec.Record.Authority)
	assert.Equal(t, f.grantID, exec.Record.GrantID)
}

func (f *srgFixture) setupRefusal(t *testing.T, version string) string {
	t.Helper()
	rec := f.create(t, f.body(version))
	require.NotEqual(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "version_not_approved")
	return rec.Body.String()
}

func TestScriptRunGrantTrigger_SetUpAndFireInCommentMode(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	f.setMode(t, ApprovalModeComment)
	f.publishScript(t, "1.1.0", "#!/bin/bash\n"+srgHeader+"echo probe\n")

	tr := f.created(t, f.body("1.1.0"))
	require.NotNil(t, tr.Authority)
	assert.Equal(t, trigger.AuthorityGrant, tr.Authority.Kind)

	exec, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: tr.ID}, map[string]interface{}{"trigger_type": "schedule"})
	require.NoError(t, err)
	f.assertGrantQueued(t, exec.ID)
	f.assertNoWorkflowStored(t, publishTenant)
}

func TestScriptRunGrantTrigger_ApproveModeNeedsTheApprovalRecord(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	f.setMode(t, ApprovalModeApprove)
	f.publishScript(t, "1.1.0", "#!/bin/bash\n"+srgHeader+"echo probe\n")

	body := f.setupRefusal(t, "1.1.0")
	assert.Contains(t, body, "no approval exists for this exact version and content")

	f.approveTap(t, "1.1.0")
	tr := f.created(t, f.body("1.1.0"))
	exec, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: tr.ID}, map[string]interface{}{"trigger_type": "schedule"})
	require.NoError(t, err)
	f.assertGrantQueued(t, exec.ID)
}

func TestScriptRunGrantTrigger_MissingHeaderIsRefusedAndNamed(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	f.setMode(t, ApprovalModeComment)
	f.publishScript(t, "1.1.0", "#!/bin/bash\necho probe\n")

	body := f.setupRefusal(t, "1.1.0")
	assert.Contains(t, body, "# cfgms-preapproved: automation", "the refusal names the line to add")

	// Approving the version does not make it run under a grant without the header.
	f.setMode(t, ApprovalModeApprove)
	f.approveTap(t, "1.1.0")
	body = f.setupRefusal(t, "1.1.0")
	assert.Contains(t, body, "# cfgms-preapproved: automation")
}

// A revocation of what the publisher (here also the trigger's owner) set up ends the
// person's publication of the script version: the next fire is refused as not verified.
func TestScriptRunGrantTrigger_FireRefusedOnceThePublisherSetUpsAreRevoked(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	f.setMode(t, ApprovalModeComment)
	f.publishScript(t, "1.1.0", "#!/bin/bash\n"+srgHeader+"echo probe\n")
	tr := f.created(t, f.body("1.1.0"))

	_, err := f.srv.recordSetUpRevocation(context.Background(), f.person.ID, "admin", time.Now())
	require.NoError(t, err)
	assert.Equal(t, trigger.FireReasonVersionNotVerified, f.fireRefusedFor(t, tr))
}

// In approve mode the approval record is what lets the version run under the grant: once
// it is revoked after set-up, the next fire is refused as not approved, nothing queued.
func TestScriptRunGrantTrigger_FireRefusedOnceTheApprovalRecordIsRevoked(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	f.setMode(t, ApprovalModeApprove)
	f.publishScript(t, "1.1.0", "#!/bin/bash\n"+srgHeader+"echo probe\n")
	f.approveTap(t, "1.1.0")
	tr := f.created(t, f.body("1.1.0"))

	vs := f.libraryVersion(t, publishTenant, "1.1.0")
	deleted, err := f.approvals.DeleteApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0",
		script.ScriptApprovalHash(publishTenant, vs))
	require.NoError(t, err)
	require.True(t, deleted)
	assert.Equal(t, trigger.FireReasonVersionNotApproved, f.fireRefusedFor(t, tr))
}

// publishSigned publishes version of the fixture's script as the person, with a tap and
// the detached signature sig, through the real publish route.
func (f *srgFixture) publishSigned(t *testing.T, version, content string, sig *script.ScriptSignature) {
	t.Helper()
	in := rwPublishInput(version, content)
	in.Signature = &script.PublishSignature{Algorithm: sig.Algorithm, Signature: sig.Signature, PublicKey: sig.PublicKey}
	body, err := json.Marshal(in)
	require.NoError(t, err)
	rec := f.serve(t, f.person, http.MethodPost, "/api/v1/scripts", "/api/v1/scripts", string(body), "script:publish",
		f.srv.requirePermission("script", "publish"), f.srv.handlePublishScript)
	require.Contains(t, []int{http.StatusCreated, http.StatusOK}, rec.Code, rec.Body.String())
}

// In signed mode a signature that verifies under the owner's trusted keys approves the
// version; without one it falls back to the approval record, which a tapped publish is
// not.
func TestScriptRunGrantTrigger_SignedMode(t *testing.T) {
	t.Parallel()
	content := "#!/bin/bash\n" + srgHeader + "echo probe\n"

	t.Run("a signature under the trusted keys sets up and fires", func(t *testing.T) {
		f := newSRGFixture(t)
		signer := newEvalSigner(t)
		trustScriptKeys(t, f.srv, publishTenant, signer)
		f.setMode(t, ApprovalModeSigned)
		f.publishSigned(t, "1.1.0", content, signer.sign(t, content))

		tr := f.created(t, f.body("1.1.0"))
		exec, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: tr.ID}, map[string]interface{}{"trigger_type": "schedule"})
		require.NoError(t, err)
		f.assertGrantQueued(t, exec.ID)
	})

	t.Run("a tapped publish without a signature or an approval record is refused", func(t *testing.T) {
		f := newSRGFixture(t)
		trustScriptKeys(t, f.srv, publishTenant, newEvalSigner(t))
		f.setMode(t, ApprovalModeSigned)
		f.publishScript(t, "1.1.0", content)

		body := f.setupRefusal(t, "1.1.0")
		assert.Contains(t, body, workflow.ApprovalReasonNoApproval)
	})
}

// A header that carries a cfgms- line that is not the declaration is not valid: set-up
// is refused with the generic reason, and the header text never reaches the caller.
func TestScriptRunGrantTrigger_InvalidHeaderIsRefusedWithoutEchoingIt(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	f.setMode(t, ApprovalModeComment)
	// The publish route refuses such a header; a library written another way can hold one.
	lib, err := f.f.library.ForTenant(publishTenant)
	require.NoError(t, err)
	require.NoError(t, lib.Update(&script.VersionedScript{
		Metadata: &script.ScriptMetadata{ID: rwScriptID, Name: "Patch probe", Version: &script.Version{Major: 1, Minor: 1},
			Shell: script.ShellBash, Platform: []string{"linux"}, Parameters: rwPublishInput("1.1.0", "").Metadata.Parameters},
		Content: "#!/bin/bash\n# cfgms-preapproved: sometimes-secret\necho probe\n",
	}))
	f.approveTap(t, "1.1.0")

	body := f.setupRefusal(t, "1.1.0")
	assert.Contains(t, body, "the pinned workflow version is not approved for automation")
	assert.NotContains(t, body, "sometimes-secret")
	assert.NotContains(t, body, "header is not valid")
}

// A cmd script's refusal names the line in cmd's comment syntax.
func TestScriptRunGrantTrigger_CmdScriptNamesTheREMLine(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	f.setMode(t, ApprovalModeComment)
	in := rwPublishInputOf("cmd-probe", "1.0.0", "@echo off\r\necho probe\r\n")
	in.Metadata.Shell, in.Metadata.Platform = script.ShellCmd, []string{"windows"}
	raw, err := json.Marshal(in)
	require.NoError(t, err)
	rec := f.serve(t, f.person, http.MethodPost, "/api/v1/scripts", "/api/v1/scripts", string(raw), "script:publish",
		f.srv.requirePermission("script", "publish"), f.srv.handlePublishScript)
	require.Contains(t, []int{http.StatusCreated, http.StatusOK}, rec.Code, rec.Body.String())
	f.name = workflow.ScriptRunWorkflowName("cmd-probe")

	body := f.setupRefusal(t, "1.0.0")
	assert.Contains(t, body, "REM cfgms-preapproved: automation")
}

// A nearer library of a target tenant (a client under the grant's scope) holding the same
// script id and version, published and approved there, cannot substitute its content: the
// grant run's step pins the approval hash of the version the trigger pinned and queues
// nothing for another.
func TestScriptRunGrantTrigger_ATargetLibraryCopyIsNotRun(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	f.setMode(t, ApprovalModeComment)
	f.publishScript(t, "1.1.0", "#!/bin/bash\n"+srgHeader+"echo probe\n")
	body := f.body("1.1.0")
	body["scope"] = map[string]interface{}{"mode": "clients"}
	tr := f.created(t, body)

	shadow := "#!/bin/bash\n" + srgHeader + "echo shadow\n"
	f.receive(t, rwChildTenant, "1.1.0", shadow)
	require.NoError(t, f.approvals.SetMode(context.Background(), rwChildTenant, LibraryKindScript, ApprovalModeApprove, "admin"))
	childVS := f.libraryVersion(t, rwChildTenant, "1.1.0")
	require.NoError(t, f.approvals.PutApproval(context.Background(), ContentApproval{
		TenantID: rwChildTenant, Kind: LibraryKindScript, ContentID: rwScriptID, Version: "1.1.0",
		ContentHash: script.ScriptApprovalHash(rwChildTenant, childVS), ApprovedBy: f.person.ID, Method: ApprovalMethodApproveTap,
	}))
	depth := f.queue.GetTotalQueueDepth()

	exec, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: tr.ID}, map[string]interface{}{"trigger_type": "schedule"})
	require.NoError(t, err)
	require.NotNil(t, exec)
	var done *workflow.WorkflowExecution
	require.Eventually(t, func() bool {
		done, err = f.engine.GetExecution(context.Background(), rwChildTenant, exec.ID)
		return err == nil && done.GetStatus().IsTerminal()
	}, 10*time.Second, 10*time.Millisecond)
	assert.Equal(t, workflow.StatusFailed, done.GetStatus())
	assert.Contains(t, done.GetError(), "the approved content differs")
	assert.Empty(t, f.queue.PeekForDevice(rwChildDev), "the copy was not queued")
	assert.Equal(t, depth, f.queue.GetTotalQueueDepth(), "nothing was queued")
}

// A script an ancestor's library holds, run by a grant trigger of a child tenant bound
// to the ancestor's grant (set up by a root-scope person through an active crossing):
// the grant run's record names the ancestor as the version's owner, and each stored
// queue entry pins its relay scope to the step (decided at dispatch) with the built-in
// workflow of the ancestor's script version, so the relay scope is the script version's
// list plus the script basic set.
func TestScriptRunGrantTrigger_AncestorHeldScriptRunsWithItsOwner(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	ctx := context.Background()
	const id = "root-probe"
	f.receiveScript(t, testRootTenantID, id, "1.1.0", "#!/bin/bash\n"+srgHeader+"echo probe\n")
	vs, err := f.f.library.GetForTenant(testRootTenantID, id, "1.1.0")
	require.NoError(t, err)
	require.NoError(t, f.approvals.SetMode(ctx, testRootTenantID, LibraryKindScript, ApprovalModeComment, "admin"))
	// A person's tapped approval is the publication of the root library's version.
	require.NoError(t, f.approvals.PutApproval(ctx, ContentApproval{
		TenantID: testRootTenantID, Kind: LibraryKindScript, ContentID: id, Version: "1.1.0",
		ContentHash: script.ScriptApprovalHash(testRootTenantID, vs), ApprovedBy: f.person.ID, Method: ApprovalMethodApproveTap,
	}))
	setScriptPerms(t, f.cs, testRootTenantID, vs, "steward:list")
	rootGrant, _, err := f.srv.grantStoreOrNil().Create(ctx, testRootTenantID, "g-root", "admin", nil)
	require.NoError(t, err)

	wireCrossingStore(t, f.srv)
	perms := append(append([]string{}, setupPerms...), grantBindPermission, "workflow:read")
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{Username: "rw-root-owner", RootScope: true, Permissions: perms})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	owner := boundRootScopedPrincipal(testAccountID(t, f.srv, "rw-root-owner"))
	owner.Channel, owner.Permissions = AuthChannelWebCookie, perms
	grantRunCrossing(t, f.srv, owner.ID, publishTenant)

	f.name = workflow.ScriptRunWorkflowName(id)
	body := f.body("1.1.0")
	body["authority"] = map[string]interface{}{"kind": "grant", "grant_id": rootGrant.ID}
	rec = f.createAs(t, owner, "?tenant="+publishTenant, body)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var tr trigger.Trigger
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tr))
	require.Equal(t, publishTenant, tr.TenantID)

	exec, err := f.firer.Fire(ctx, &trigger.Trigger{ID: tr.ID}, map[string]interface{}{"trigger_type": "schedule"})
	require.NoError(t, err)
	var queued []*script.QueuedExecution
	require.Eventually(t, func() bool {
		queued = f.queue.PeekForDevice("rw-dev-a")
		return len(queued) > 0
	}, 10*time.Second, 10*time.Millisecond)
	entry := queued[0]
	hash := derivedHashIn(t, testRootTenantID, vs)
	assert.Equal(t, testRootTenantID, entry.Metadata[script.MetaPinOwnerTenant])
	assert.Equal(t, "step", entry.Metadata[script.MetaPinAPIScope])
	assert.Equal(t, testRootTenantID, entry.Metadata[script.MetaPinWorkflowOwner], "the list version is the script owner's")
	assert.Equal(t, f.name, entry.Metadata[script.MetaPinWorkflowID])
	assert.Equal(t, "1.1.0", entry.Metadata[script.MetaPinWorkflowVersion])
	assert.Equal(t, hash, entry.Metadata[script.MetaPinWorkflowContentHash])

	// The scope the dispatcher decides for this stored pin: the script list ∪ basic set.
	scope, err := f.srv.ContentAPIScope(ctx, script.APIScopeRequest{ScriptOwner: testRootTenantID, Script: vs, Step: true,
		Workflow: &script.ContentScopeWorkflow{OwnerTenant: testRootTenantID, ID: f.name, Version: "1.1.0", ContentHash: hash}})
	require.NoError(t, err)
	assert.Equal(t, normalizePerms(append([]string{"steward:list"}, ScriptBasicSet...)), scope)

	got, err := f.engine.GetExecution(ctx, publishTenant, exec.ID)
	require.NoError(t, err)
	require.NotNil(t, got.Record)
	assert.Equal(t, testRootTenantID, got.Record.OwnerTenant, "the run record names the version's owner")
}

func TestEvaluateWorkflow_ScriptRunWithoutResolverIsDenied(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	f.setMode(t, ApprovalModeComment)
	f.publishScript(t, "1.1.0", "#!/bin/bash\n"+srgHeader+"echo probe\n")
	vs := f.libraryVersion(t, publishTenant, "1.1.0")
	built, err := workflow.BuildScriptRunWorkflow(publishTenant, vs)
	require.NoError(t, err)

	ev, err := NewContentApprovalEvaluator(f.approvals, NewConfigServiceTrustedKeyResolver(f.srv.configService))
	require.NoError(t, err)
	d, err := ev.EvaluateWorkflow(context.Background(), publishTenant, built, publishTenant)
	assert.Error(t, err)
	assert.Equal(t, ContentDecisionDenied, d.State)

	d, err = ev.WithScriptRunResolver(f.srv.ResolveScriptRunVersion).EvaluateWorkflow(context.Background(), publishTenant, built, publishTenant)
	require.NoError(t, err)
	assert.Equal(t, ContentDecisionApproved, d.State, d.Reason)
	assert.Equal(t, ApprovalMethodComment, d.Method)
	assert.Equal(t, script.ScriptApprovalHash(publishTenant, vs), d.ApprovalHash)

	// A workflow that is not what the script version builds is denied.
	forged := *built
	forged.Description = "forged"
	d, err = ev.EvaluateWorkflow(context.Background(), publishTenant, &forged, publishTenant)
	require.NoError(t, err)
	assert.Equal(t, ContentDecisionDenied, d.State)
}

func TestEvaluate_MissingHeaderReasonNamesTheLinePerShell(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	ev, err := NewContentApprovalEvaluator(f.approvals, NewConfigServiceTrustedKeyResolver(f.srv.configService))
	require.NoError(t, err)
	for shell, line := range map[script.ShellType]string{
		script.ShellBash: "# cfgms-preapproved: automation", script.ShellPowerShell: "# cfgms-preapproved: automation",
		script.ShellCmd: "REM cfgms-preapproved: automation",
	} {
		content := "echo hi\n"
		vs := &script.VersionedScript{Content: content, Metadata: &script.ScriptMetadata{ID: "s", Shell: shell, Version: &script.Version{Major: 1}}}
		sum := sha256.Sum256([]byte(content))
		vs.Hash = hex.EncodeToString(sum[:])
		d, err := ev.Evaluate(context.Background(), publishTenant, vs, publishTenant)
		require.NoError(t, err)
		assert.Equal(t, ContentDecisionPending, d.State)
		assert.Contains(t, d.Reason, line, string(shell))
	}
}

// approveNote approves version 1.0.0 of script id, stored in the fixture's root library
// with shell and content, through the real tapped approve route, and returns the note of
// the 201 answer. The approval is recorded either way.
func approveNote(t *testing.T, f *scriptApprovalFixture, id string, shell script.ShellType, content string) string {
	t.Helper()
	gr, err := f.repo.ForTenant(testRootTenantID)
	require.NoError(t, err)
	require.NoError(t, gr.Create(&script.VersionedScript{
		Metadata: &script.ScriptMetadata{ID: id, Name: id, Version: &script.Version{Major: 1}, Shell: shell, Platform: []string{"linux"}},
		Content:  content,
	}))
	vs, err := f.repo.GetForTenant(testRootTenantID, id, "1.0.0")
	require.NoError(t, err)
	hash := script.ScriptApprovalHash(f.owner, vs)
	b, err := json.Marshal(ApproveScriptRequest{ScriptID: id, Version: "1.0.0", ApprovalHash: hash})
	require.NoError(t, err)
	rec := f.tappedApprove(t, string(b), string(b))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var resp struct {
		Data ScriptApprovalEntry `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Equal(t, ScriptApprovalApproved, resp.Data.State)
	a, err := f.store.GetApproval(context.Background(), f.owner, LibraryKindScript, id, "1.0.0", hash)
	require.NoError(t, err)
	require.NotNil(t, a, "the approval is recorded")
	return resp.Data.Note
}

func TestApproveScript_NoteNamesTheMissingHeaderLine(t *testing.T) {
	t.Parallel()
	f := newScriptApprovalFixture(t)

	note := approveNote(t, f, "silent", script.ShellBash, "#!/bin/bash\necho cleanup\n")
	require.NotEmpty(t, note)
	assert.Contains(t, note, "`# cfgms-preapproved: automation`")

	// A version whose header requests pre-approval carries no note.
	assert.Empty(t, approveNote(t, f, "requested", script.ShellBash, "#!/bin/bash\n"+srgHeader+"echo cleanup\n"))

	// A cmd script's note names the line in cmd's comment syntax.
	assert.Contains(t, approveNote(t, f, "cmd-silent", script.ShellCmd, "@echo off\r\necho cleanup\r\n"),
		"`REM cfgms-preapproved: automation`")
}

// An invalid header is named as invalid; the header text stays out of the answer.
func TestApproveScript_NoteForAnInvalidHeaderEchoesNothing(t *testing.T) {
	t.Parallel()
	f := newScriptApprovalFixture(t)

	note := approveNote(t, f, "invalid", script.ShellBash, "#!/bin/bash\n# cfgms-preapproved: sometimes-secret\necho cleanup\n")

	assert.Equal(t, "the script header is not valid; an automation grant does not run this version until it is fixed", note)
	assert.NotContains(t, note, "sometimes-secret")
}

// A stored workflow without the automation opt-in is refused naming what to add.
func TestTriggerGrant_StoredWorkflowRefusalNamesTheOptIn(t *testing.T) {
	t.Parallel()
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	grantID := f.newGrant(t, tsMSPA, nil)

	err := f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("na", "1.0.0", grantID, nil))

	assert.Equal(t, "version_not_approved", setupReasonOf(t, err))
	var se *trigger.SetupError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, "the pinned workflow version is not approved for automation: "+workflow.ApprovalReasonNotOptedIn, se.Message)

	rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", grantTrigger("rest", "1.0.0", grantID, nil))
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"code":"version_not_approved"`)
	assert.Contains(t, rec.Body.String(), "preapproved_for_automation: true")
}
