// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package nodes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// Script steps outside an automation grant (Issue #5899). These tests run the real
// workflow engine, execution queue, tenant script library (over real storage) and
// fleet query. A Publication is a real signature over the version's envelope from a
// real P-256 key, verified through workflow.VerifyPublication; the WebAuthn ceremony
// that produces one in production is covered by the controller API tests.

// testPublisher is a signer account holding a real P-256 key. It implements
// workflow.PublicationSigner: it verifies a stored signature under its own public key.
type testPublisher struct {
	key       *ecdsa.PrivateKey
	accountID string
	// setUpRevokedAt, when set, is when an administrator revoked what the publisher set
	// up.
	setUpRevokedAt atomic.Pointer[time.Time]
	// library is the tenant script library the publisher binds script steps against.
	library script.TenantScriptResolver
}

func newTestPublisher(t *testing.T) *testPublisher {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &testPublisher{key: key, accountID: "publisher-1"}
}

func (p *testPublisher) VerifyAssertion(envelope operatorpayload.Envelope, pub *workflow.Publication) error {
	hash, err := operatorpayload.ChallengeHash(envelope)
	if err != nil {
		return err
	}
	sig, err := base64.RawURLEncoding.DecodeString(pub.Signature)
	if err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(&p.key.PublicKey, hash[:], sig) {
		return errors.New("signature does not verify")
	}
	return nil
}

// publish signs vw in tenantID and stores the Publication on it, binding the library
// script versions its script steps reference as they are in tenantID's library now.
func (p *testPublisher) publish(t *testing.T, tenantID string, vw *workflow.VersionedWorkflow) {
	t.Helper()
	bindings, err := workflow.ResolveScriptBindings(tenantID, vw, p.library)
	require.NoError(t, err)
	p.publishBound(t, tenantID, vw, bindings)
}

// publishBound signs vw in tenantID with exactly the given script bindings.
func (p *testPublisher) publishBound(t *testing.T, tenantID string, vw *workflow.VersionedWorkflow, bindings []workflow.ScriptBinding) {
	t.Helper()
	// The ceremony expiry the controller sets: the publish ceremony's TTL from now.
	expires := time.Now().Add(operatorpayload.WorkflowEnvelopeMaxTTL).UTC()
	env, hash, err := workflow.PublicationEnvelope(tenantID, vw, bindings, nil, "nonce-1", expires)
	require.NoError(t, err)
	challenge, err := operatorpayload.ChallengeHash(env)
	require.NoError(t, err)
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, challenge[:])
	require.NoError(t, err)
	vw.Publication = &workflow.Publication{
		ContentHash: hash, Nonce: "nonce-1", ExpiresAt: expires,
		Signature: base64.RawURLEncoding.EncodeToString(sig), SignerAccountID: p.accountID, SignedAt: time.Now().UTC(),
		ScriptBindings: bindings,
	}
}

// verifier is the engine's publication verifier, as the controller builds it: the
// tenant is the one on the context.
func (p *testPublisher) verifier() workflow.PublicationVerifier {
	return func(ctx context.Context, vw *workflow.VersionedWorkflow) error {
		// The tenant the composition root's verifier uses: the owner tenant of the
		// version when the caller named one, else the execution's tenant.
		tenantID := workflow.PublicationTenant(ctx)
		return workflow.VerifyPublication(ctx, tenantID, vw,
			func(_ context.Context, id string) (workflow.PublicationSigner, error) {
				if id != p.accountID {
					return nil, nil
				}
				return p, nil
			},
			func(_ context.Context, id string) (time.Time, bool, error) {
				if at := p.setUpRevokedAt.Load(); at != nil && id == p.accountID {
					return *at, true, nil
				}
				return time.Time{}, false, nil
			})
	}
}

// publishedFixture is a restrictedFixture whose library holds two scripts in the run
// tenant and whose engine can verify Publications.
type publishedFixture struct {
	*restrictedFixture
	publisher *testPublisher
	engine    *workflow.Engine
}

func newPublishedFixture(t *testing.T) *publishedFixture {
	t.Helper()
	f := &publishedFixture{restrictedFixture: newRestrictedFixture(t), publisher: newTestPublisher(t)}
	f.publisher.library = f.repo
	f.put(t, rsRunTenant, "inventory", "echo inventory\n")
	f.put(t, rsRunTenant, "patch-check", "echo patch\n")
	f.engine = workflow.NewEngine(nil, logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithScriptStepExecutor(f.executor()),
		workflow.WithPublicationVerifier(f.publisher.verifier()))
	t.Cleanup(f.engine.Shutdown)
	return f
}

// publishedStep is a script step selecting devices by a fleet filter in the run tenant.
func publishedStep(name, scriptID string) workflow.Step {
	return workflow.Step{Name: name, Type: workflow.StepTypeScript, Config: map[string]interface{}{
		"script_id": scriptID, "script_version": "1.0.0",
		"device_filter": map[string]interface{}{"status": "online"},
	}}
}

// twoScriptVersion is a version with two script steps.
func twoScriptVersion(version int) *workflow.VersionedWorkflow {
	return &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "gather-and-check", Steps: []workflow.Step{
			publishedStep("collect", "inventory"),
			publishedStep("check", "patch-check"),
		}},
		SemanticVersion: workflow.SemanticVersion{Major: version},
	}
}

// start runs vw outside a grant, naming it as the version being run, the way the
// execute handler and the trigger adapter do.
func (f *publishedFixture) start(t *testing.T, vw *workflow.VersionedWorkflow) (*workflow.WorkflowExecution, error) {
	t.Helper()
	return f.engine.ExecuteWorkflow(workflow.WithExecutingVersion(tenantCtx(), vw), vw.Workflow, nil)
}

// stewardRuns collects n runs a steward session receives for the run-tenant device.
func stewardRuns(t *testing.T, runs <-chan stewardRun, n int) []stewardRun {
	t.Helper()
	got := make([]stewardRun, 0, n)
	for len(got) < n {
		select {
		case r := <-runs:
			got = append(got, r)
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of %d queued runs reached the steward", len(got), n)
		}
	}
	return got
}

// [REQUIRED TEST] A human-started execution of a published workflow with two script
// steps queues both library runs, with no approval evaluation and no further check.
func TestPublished_TwoScriptStepsQueueBothLibraryRuns(t *testing.T) {
	f := newPublishedFixture(t)
	vw := twoScriptVersion(1)
	f.publisher.publish(t, rsRunTenant, vw)

	exec, err := f.start(t, vw)
	require.NoError(t, err)
	waitExecution(t, exec)

	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.True(t, exec.PublicationVerified)
	assert.Zero(t, f.approver.askedCount(), "a published run never consults the approval evaluator")
	assert.Equal(t, 2, f.queued(), "both library runs are queued")

	// The steward connects once the run has queued: a step sets the queue's tracker as
	// it starts, which must not overlap a steward acknowledging.
	got := stewardRuns(t, f.serveSteward(t, rsDevice, "ok\n"), 2)
	contents := map[string]string{}
	for _, r := range got {
		require.NoError(t, r.prepErr, "the steward receives the library script the step pinned")
		assert.Equal(t, "1.0.0", r.prepared.ScriptVersion)
		assert.Equal(t, rsRunTenant, r.entry.Metadata["tenant_id"], "the library is the execution's tenant")
		contents[r.entry.ScriptRef] = r.prepared.ScriptContent
	}
	assert.Equal(t, map[string]string{"inventory": "echo inventory\n", "patch-check": "echo patch\n"}, contents)
}

// [REQUIRED TEST] A scheduled or API-key-started execution of the same published
// version queues its script steps with no tap. Such a run has no principal on its
// context, only the tenant and the version the caller loaded.
func TestPublished_UnattendedStartQueuesScriptSteps(t *testing.T) {
	f := newPublishedFixture(t)
	vw := twoScriptVersion(1)
	f.publisher.publish(t, rsRunTenant, vw)

	// What workflowEngineAdapter.TriggerWorkflow builds: detached from any request,
	// carrying the trigger's tenant and the stored version.
	ctx := context.WithValue(context.WithoutCancel(context.Background()), ctxkeys.TenantID, rsRunTenant)
	ctx = workflow.WithExecutingVersion(ctx, vw)
	exec, err := f.engine.ExecuteWorkflow(ctx, vw.Workflow, nil)
	require.NoError(t, err)
	waitExecution(t, exec)

	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Equal(t, 2, f.queued())
	assert.Len(t, stewardRuns(t, f.serveSteward(t, rsDevice, "ok\n"), 2), 2)
}

// A revocation of what the publisher set up, made more than the skew allowance before
// the version's publish ceremony began, does not reach it: the person published again
// after the revocation, and that version runs.
func TestPublished_RevocationBeforeTheCeremonyDoesNotReachIt(t *testing.T) {
	f := newPublishedFixture(t)
	vw := twoScriptVersion(1)
	f.publisher.publish(t, rsRunTenant, vw)
	earlier := vw.Publication.ExpiresAt.Add(-operatorpayload.WorkflowEnvelopeMaxTTL - workflow.PublicationRevocationSkew - time.Second)
	f.publisher.setUpRevokedAt.Store(&earlier)

	ctx := context.WithValue(context.WithoutCancel(context.Background()), ctxkeys.TenantID, rsRunTenant)
	exec, err := f.engine.ExecuteWorkflow(workflow.WithExecutingVersion(ctx, vw), vw.Workflow, nil)
	require.NoError(t, err)
	waitExecution(t, exec)

	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Equal(t, 2, f.queued())
}

// [REQUIRED TEST] A version with a script step and no Publication, a tampered
// Publication, or a Publication over another version's hash is refused before any
// step runs, and nothing is queued.
func TestPublished_RefusedWithoutValidPublication(t *testing.T) {
	f := newPublishedFixture(t)

	published := twoScriptVersion(1)
	f.publisher.publish(t, rsRunTenant, published)

	tampered := twoScriptVersion(1)
	tampered.Publication = published.Publication
	tampered.Steps[0].Config["script_id"] = "patch-check" // edited after it was published

	otherVersion := twoScriptVersion(2)
	otherVersion.Publication = published.Publication // a Publication over version 1's hash

	forged := twoScriptVersion(3)
	f.publisher.publish(t, rsRunTenant, forged)
	forged.Publication.Signature = published.Publication.Signature

	revoked := twoScriptVersion(4)
	f.publisher.publish(t, rsRunTenant, revoked)

	cases := map[string]*workflow.VersionedWorkflow{
		"no publication":                 twoScriptVersion(1),
		"edited after publishing":        tampered,
		"publication over other version": otherVersion,
		"signature of another version":   forged,
	}
	for name, vw := range cases {
		t.Run(name, func(t *testing.T) {
			exec, err := f.start(t, vw)

			require.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)
			require.NotNil(t, exec)
			assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
			assert.Empty(t, exec.GetExecutionTrace(), "no step ran")
			assert.Zero(t, f.queued())
			assert.Zero(t, f.approver.askedCount())
		})
	}

	t.Run("what the signer set up was revoked", func(t *testing.T) {
		now := time.Now().UTC()
		f.publisher.setUpRevokedAt.Store(&now)
		defer f.publisher.setUpRevokedAt.Store(nil)

		_, err := f.start(t, revoked)

		require.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)
		assert.Zero(t, f.queued())
	})

	t.Run("caller names no version", func(t *testing.T) {
		exec, err := f.engine.ExecuteWorkflow(tenantCtx(), published.Workflow, nil)

		require.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)
		require.NotNil(t, exec)
		assert.Zero(t, f.queued())
	})

	t.Run("version names a different definition", func(t *testing.T) {
		// A verified Publication speaks only for the definition it signed.
		_, err := f.engine.ExecuteWorkflow(workflow.WithExecutingVersion(tenantCtx(), published), tampered.Workflow, nil)

		require.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)
		assert.Zero(t, f.queued())
	})
}

// [REQUIRED TEST] Editing a published workflow produces a version that cannot run its
// script steps outside a grant until it is published again.
func TestPublished_EditedVersionNeedsPublishingAgain(t *testing.T) {
	f := newPublishedFixture(t)
	v1 := twoScriptVersion(1)
	f.publisher.publish(t, rsRunTenant, v1)

	exec, err := f.start(t, v1)
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	require.Equal(t, 2, f.queued())

	// The edit is stored as a new version: it carries no Publication.
	v2 := twoScriptVersion(2)
	v2.Steps = append(v2.Steps, publishedStep("again", "inventory"))
	_, err = f.start(t, v2)
	require.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)

	f.publisher.publish(t, rsRunTenant, v2)
	exec, err = f.start(t, v2)
	require.NoError(t, err)
	waitExecution(t, exec)
	assert.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
}

// [REQUIRED TEST] In a non-restricted execution, a script step with an empty version,
// with SecretBindings, or with a fleet filter naming another tenant is refused, with
// nothing queued.
func TestPublished_StepRefusals(t *testing.T) {
	f := newPublishedFixture(t)
	f.put(t, "client-2", "inventory", "echo other\n")

	filterOf := func(m map[string]interface{}) map[string]interface{} { return m }
	cases := map[string]map[string]interface{}{
		"empty version": {
			"script_id": "inventory", "device_filter": filterOf(map[string]interface{}{"status": "online"}),
		},
		"secret bindings": {
			"script_id": "inventory", "script_version": "1.0.0", "device_filter": filterOf(map[string]interface{}{"status": "online"}),
			"secret_bindings": []interface{}{map[string]interface{}{"name": "TOKEN", "from": "secret", "key": "api-token"}},
		},
		"filter naming another tenant": {
			"script_id": "inventory", "script_version": "1.0.0",
			"device_filter": filterOf(map[string]interface{}{"tenant_id": "client-2"}),
		},
		"no script id": {
			"script_version": "1.0.0", "device_filter": filterOf(map[string]interface{}{"status": "online"}),
		},
		"inline script": {
			"script_id": "inventory", "script_version": "1.0.0", "inline_script": "echo hi",
			"device_filter": filterOf(map[string]interface{}{"status": "online"}),
		},
		"version missing from the tenant's library": {
			"script_id": "inventory", "script_version": "9.9.9", "device_filter": filterOf(map[string]interface{}{"status": "online"}),
		},
		"script only in another tenant's library": {
			"script_id": "other-tenant-only", "script_version": "1.0.0", "device_filter": filterOf(map[string]interface{}{"status": "online"}),
		},
		"explicit device of another tenant": {
			"script_id": "inventory", "script_version": "1.0.0", "devices": []interface{}{"dev-of-client-2"},
		},
	}
	executor := NewScriptStepExecutor(f.repo, f.monitor)
	executor.SetExecutionQueue(f.queue)
	executor.SetFleetQuery(fleetOf(map[string]string{rsDevice: rsRunTenant, "dev-of-client-2": "client-2"}))

	// The publication binds inventory 1.0.0, so a refusal below is the step's own.
	bound, err := workflow.ResolveScriptBindings(rsRunTenant, &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Steps: []workflow.Step{publishedStep("collect", "inventory")}},
	}, f.repo)
	require.NoError(t, err)

	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			exec := &workflow.WorkflowExecution{
				ID: "exec-1", TenantID: rsRunTenant, PublicationVerified: true, PublishedScripts: bound,
				StepResults: map[string]workflow.StepResult{}, Variables: map[string]interface{}{}, Done: make(chan struct{}),
			}

			res, err := executor.ExecuteStep(context.Background(), workflow.Step{Name: "collect", Type: workflow.StepTypeScript, Config: cfg}, exec)

			require.Error(t, err)
			assert.Equal(t, workflow.StatusFailed, res.Status)
			assert.Zero(t, f.queued(), "a refused step leaves nothing queued")
			assert.Empty(t, f.monitor.ListExecutions(""), "no execution was started")
		})
	}
}

// The library script is resolved from the execution's tenant, never from the step:
// a tenant named in the step's filter or a script that exists only in another
// tenant's library does not run.
func TestPublished_LibraryIsTheExecutionTenants(t *testing.T) {
	f := newPublishedFixture(t)
	f.put(t, "client-2", "other-only", "echo other\n")
	vw := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "cross", Steps: []workflow.Step{publishedStep("collect", "other-only")}},
	}
	// The reference resolves only in client-2's library, so it is bound there.
	bindings, err := workflow.ResolveScriptBindings("client-2", vw, f.repo)
	require.NoError(t, err)
	f.publisher.publishBound(t, rsRunTenant, vw, bindings)

	exec, err := f.start(t, vw)
	require.NoError(t, err)
	waitExecution(t, exec)

	assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
	assert.Contains(t, exec.GetError(), "could not be read from the tenant's library")
	assert.Zero(t, f.queued())
}

// [REQUIRED TEST] A restricted (grant) execution still goes through the approval
// evaluator: a Publication alone does not let a grant run an unapproved script.
func TestPublished_GrantStillNeedsApproval(t *testing.T) {
	f := newPublishedFixture(t)
	f.put(t, rsOwnerTenant, "inventory", "echo inventory\n")
	f.approver.state = workflow.ScriptApprovalPending
	vw := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "grant-run", Steps: []workflow.Step{{
			Name: "collect", Type: workflow.StepTypeScript, Config: map[string]interface{}{
				"script_id": "inventory", "script_version": "1.0.0", "devices": []interface{}{rsDevice},
			},
		}}},
	}
	f.publisher.publish(t, rsRunTenant, vw)

	// The caller names the published version, as a grant run's caller might.
	ctx := workflow.WithExecutingVersion(tenantCtx(), vw)
	exec, err := f.engine.ExecuteRestrictedWorkflow(ctx, vw.Workflow, nil,
		workflow.RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: rsOwnerTenant})
	require.NoError(t, err)
	waitExecution(t, exec)

	assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
	assert.Contains(t, exec.GetError(), "pending approval")
	assert.False(t, exec.PublicationVerified, "a restricted run never takes the publication path")
	assert.Equal(t, 1, f.approver.askedCount(), "the approval evaluator decided")
	assert.Zero(t, f.queued())

	// The node of a restricted execution also ignores the flag when it is set.
	res, err := f.executor().ExecuteStep(context.Background(), vw.Steps[0], &workflow.WorkflowExecution{
		ID: "exec-2", TenantID: rsRunTenant, PublicationVerified: true,
		Restricted:  &workflow.RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: rsOwnerTenant},
		StepResults: map[string]workflow.StepResult{}, Variables: map[string]interface{}{}, Done: make(chan struct{}),
	})
	require.Error(t, err)
	assert.Equal(t, workflow.StatusFailed, res.Status)
	assert.Equal(t, 2, f.approver.askedCount())
	assert.Zero(t, f.queued())
}

// A published step queues the library version it read, pinned by content hash: a
// version edited after the step queued never reaches the steward.
func TestPublished_QueuedCommandIsPinnedToTheVersionRead(t *testing.T) {
	f := newPublishedFixture(t)
	vw := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "pinned", Steps: []workflow.Step{publishedStep("collect", "inventory")}},
	}
	f.publisher.publish(t, rsRunTenant, vw)

	exec, err := f.start(t, vw)
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	require.Equal(t, 1, f.queued())

	f.replace(t, rsRunTenant, "inventory", "echo tampered\n")

	entries, err := f.queue.DequeueForDevice(rsDevice)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	_, err = f.queue.PrepareExecutionForDevice(context.Background(), rsDevice, rsRunTenant, entries[0])
	require.ErrorIs(t, err, script.ErrPinMismatch, "the edited script must not be delivered")
}

// dequeuePublished publishes and starts a one-step workflow and returns the single
// command it queued for the run-tenant device, dequeued.
func (f *publishedFixture) dequeuePublished(t *testing.T, step workflow.Step) *script.QueuedExecution {
	t.Helper()
	return f.dequeueVersion(t, &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "api-access", Steps: []workflow.Step{step}},
	})
}

// dequeueVersion publishes and starts vw and returns the single command it queued
// for the run-tenant device, dequeued.
func (f *publishedFixture) dequeueVersion(t *testing.T, vw *workflow.VersionedWorkflow) *script.QueuedExecution {
	t.Helper()
	f.publisher.publish(t, rsRunTenant, vw)
	exec, err := f.start(t, vw)
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	entries, err := f.queue.DequeueForDevice(rsDevice)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	return entries[0]
}

// withVersionLists rebuilds the fixture's engine with a workflow version list
// lookup that reports every version's list as set (with no items).
func (f *publishedFixture) withVersionLists(t *testing.T) {
	t.Helper()
	f.engine = workflow.NewEngine(nil, logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithScriptStepExecutor(f.executor()),
		workflow.WithPublicationVerifier(f.publisher.verifier()),
		workflow.WithContentPermissionLookup(func(context.Context, string, string, string, string) (bool, []string, error) {
			return true, nil, nil
		}))
	t.Cleanup(f.engine.Shutdown)
}

// A published step's command carries the pinned script version and the pinned
// workflow version: its relay scope is decided from both lists at dispatch, and a
// script that has a list is delivered (Epic #6900).
func TestPublished_StepPinsBothVersionsForItsRelayScope(t *testing.T) {
	f := newPublishedFixture(t)
	f.withVersionLists(t)
	f.queue.SetPrivilegeScopeLookup(func(context.Context, string, *script.VersionedScript) ([]string, error) {
		return []string{"steward:read-scripts"}, nil
	})
	vw := &workflow.VersionedWorkflow{
		Workflow:        workflow.Workflow{Name: "api-access", Steps: []workflow.Step{publishedStep("collect", "inventory")}},
		SemanticVersion: workflow.SemanticVersion{Major: 2},
	}
	hash, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	entry := f.dequeueVersion(t, vw)
	assert.Equal(t, "step", entry.Metadata[script.MetaPinAPIScope])

	prepared, err := f.queue.PrepareExecutionForDevice(context.Background(), rsDevice, rsRunTenant, entry)
	require.NoError(t, err, "a script with a permission list is delivered; the old refusal is gone")
	assert.True(t, prepared.APIScopeDecided)
	reqs := f.scopeRequests()
	require.Len(t, reqs, 1)
	assert.True(t, reqs[0].Step)
	assert.Equal(t, rsRunTenant, reqs[0].ScriptOwner)
	assert.Equal(t, "1.0.0", reqs[0].Script.Metadata.Version.String())
	assert.Equal(t, &script.ContentScopeWorkflow{OwnerTenant: rsRunTenant, ID: "api-access", Version: "2.0.0", ContentHash: hash}, reqs[0].Workflow)
}

// An engine without version lists names no workflow version: the step's relay
// scope is then the script basic set.
func TestPublished_StepWithoutAWorkflowListPinsNoWorkflowVersion(t *testing.T) {
	f := newPublishedFixture(t)
	entry := f.dequeuePublished(t, publishedStep("collect", "inventory"))
	assert.Equal(t, "step", entry.Metadata[script.MetaPinAPIScope])
	assert.NotContains(t, entry.Metadata, script.MetaPinWorkflowID)

	_, err := f.queue.PrepareExecutionForDevice(context.Background(), rsDevice, rsRunTenant, entry)
	require.NoError(t, err)
	reqs := f.scopeRequests()
	require.Len(t, reqs, 1)
	assert.True(t, reqs[0].Step)
	assert.Nil(t, reqs[0].Workflow)
}

// A restricted (grant-started) step pins the version its run names for its list,
// keeps its guard, and is decided the same way.
func TestRestricted_StepPinsTheRunsListVersionAndKeepsItsGuard(t *testing.T) {
	f := newRestrictedFixture(t)
	f.put(t, rsOwnerTenant, "inventory", "echo hello\n")
	engine := workflow.NewEngine(nil, logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithScriptStepExecutor(f.executor()),
		workflow.WithContentPermissionLookup(func(context.Context, string, string, string, string) (bool, []string, error) {
			return true, nil, nil
		}))
	t.Cleanup(engine.Shutdown)
	steward := f.serveSteward(t, rsDevice, "hello\n")
	vw := &workflow.VersionedWorkflow{Workflow: scriptWorkflow(), SemanticVersion: workflow.SemanticVersion{Major: 1}}
	hash, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)

	exec, err := engine.ExecuteRestrictedWorkflow(workflow.WithPermissionListOf(tenantCtx(), vw, rsOwnerTenant), vw.Workflow, nil,
		workflow.RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: rsOwnerTenant})
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())

	run := receive(t, steward)
	require.NoError(t, run.prepErr)
	assert.Equal(t, "step", run.entry.Metadata[script.MetaPinAPIScope])
	assert.Equal(t, "run-1", run.entry.Metadata[script.MetaGuardRunID])
	reqs := f.scopeRequests()
	require.Len(t, reqs, 1)
	assert.Equal(t, rsOwnerTenant, reqs[0].ScriptOwner)
	assert.Equal(t, &script.ContentScopeWorkflow{OwnerTenant: rsOwnerTenant, ID: "gather-inventory", Version: "1.0.0", ContentHash: hash}, reqs[0].Workflow)
}

// startOwnedBy runs vw in the run tenant as a version owned by owner, the way the
// execute handler starts a targeted manual run.
func (f *publishedFixture) startOwnedBy(t *testing.T, vw *workflow.VersionedWorkflow, owner string) (*workflow.WorkflowExecution, error) {
	t.Helper()
	ctx := workflow.WithExecutingVersionOwnedBy(tenantCtx(), vw, owner)
	ctx = workflow.WithRunRecord(ctx, workflow.RunRecord{
		StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "msp-operator"},
		Authority: workflow.RunAuthorityCaller, Version: vw.SemanticVersion.String(), OwnerTenant: owner,
	})
	return f.engine.ExecuteWorkflow(ctx, vw.Workflow, nil)
}

// [REQUIRED TEST] A published version owned by the MSP tenant, run in a client tenant,
// dispatches the MSP's script content even when the client's library holds a script
// with the same id and version: the script is read, pinned and re-read at dispatch in
// the owner tenant, while the device is the client's.
func TestPublished_OwnerTenantScriptIsDispatchedNotTheRunTenants(t *testing.T) {
	f := newPublishedFixture(t)
	// The client's library already holds "inventory" 1.0.0 ("echo inventory\n").
	f.put(t, rsOwnerTenant, "inventory", "echo msp-inventory\n")
	vw := &workflow.VersionedWorkflow{
		Workflow:        workflow.Workflow{Name: "msp-owned", Steps: []workflow.Step{publishedStep("collect", "inventory")}},
		SemanticVersion: workflow.SemanticVersion{Major: 1},
	}
	f.publisher.publish(t, rsOwnerTenant, vw)

	exec, err := f.startOwnedBy(t, vw, rsOwnerTenant)
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.True(t, exec.PublicationVerified)

	got := stewardRuns(t, f.serveSteward(t, rsDevice, "ok\n"), 1)
	require.NoError(t, got[0].prepErr)
	assert.Equal(t, "echo msp-inventory\n", got[0].prepared.ScriptContent, "the owner's content is dispatched")
	assert.Equal(t, rsOwnerTenant, got[0].entry.Metadata[script.MetaPinOwnerTenant])
	assert.Equal(t, rsRunTenant, got[0].entry.Metadata["tenant_id"], "the command runs in the run tenant")
}

// A script that exists only in the run tenant's library is not found for a version the
// MSP owns: nothing is queued.
func TestPublished_RunTenantOnlyScriptIsNotFoundForOwnerVersion(t *testing.T) {
	f := newPublishedFixture(t)
	vw := &workflow.VersionedWorkflow{
		Workflow:        workflow.Workflow{Name: "msp-owned", Steps: []workflow.Step{publishedStep("collect", "patch-check")}},
		SemanticVersion: workflow.SemanticVersion{Major: 1},
	}
	// "patch-check" exists only in the run tenant's library, so it is bound there.
	bindings, err := workflow.ResolveScriptBindings(rsRunTenant, vw, f.repo)
	require.NoError(t, err)
	f.publisher.publishBound(t, rsOwnerTenant, vw, bindings)

	exec, err := f.startOwnedBy(t, vw, rsOwnerTenant)
	require.NoError(t, err)
	waitExecution(t, exec)
	assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
	assert.Contains(t, exec.GetError(), "could not be read from the tenant's library")
	assert.Zero(t, f.queued())
}

// A version owned by the run tenant itself, named as its owner, behaves exactly like
// one started without an owner: the run tenant's library.
func TestPublished_OwnVersionNamedAsOwnerUsesRunTenantLibrary(t *testing.T) {
	f := newPublishedFixture(t)
	vw := twoScriptVersion(1)
	f.publisher.publish(t, rsRunTenant, vw)

	exec, err := f.startOwnedBy(t, vw, rsRunTenant)
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	for _, r := range stewardRuns(t, f.serveSteward(t, rsDevice, "ok\n"), 2) {
		require.NoError(t, r.prepErr)
		assert.Equal(t, rsRunTenant, r.entry.Metadata[script.MetaPinOwnerTenant])
	}
}

// [REQUIRED TEST] Naming the MSP as the version's owner without a run record that
// names the same owner is refused before any step: the Publication would verify in
// the MSP while the script would be read from the run tenant, so the planted run-tenant
// script never reaches the steward.
func TestPublished_VersionOwnerWithoutMatchingRecordIsRefused(t *testing.T) {
	f := newPublishedFixture(t)
	f.put(t, rsOwnerTenant, "inventory", "echo msp-inventory\n")
	vw := &workflow.VersionedWorkflow{
		Workflow:        workflow.Workflow{Name: "msp-owned", Steps: []workflow.Step{publishedStep("collect", "inventory")}},
		SemanticVersion: workflow.SemanticVersion{Major: 1},
	}
	f.publisher.publish(t, rsOwnerTenant, vw)

	exec, err := f.engine.ExecuteWorkflow(workflow.WithExecutingVersionOwnedBy(tenantCtx(), vw, rsOwnerTenant), vw.Workflow, nil)
	require.ErrorIs(t, err, workflow.ErrExecutingVersionOwnerMismatch)
	require.NotNil(t, exec)
	assert.False(t, exec.PublicationVerified)
	assert.Zero(t, f.queued(), "nothing is queued")
}

func publishedStepOutput(t *testing.T, exec *workflow.WorkflowExecution, step string) map[string]interface{} {
	t.Helper()
	res, ok := exec.GetStepResults()[step]
	require.True(t, ok, "step result %q", step)
	return res.Output
}

func TestPublished_StepOutputRecordsPinnedVersionAndHash(t *testing.T) {
	f := newPublishedFixture(t)
	_, hash := storedLibraryHash(t, f.repo, rsRunTenant, "inventory", "1.0.0")
	f.putNewer(t, rsRunTenant, "inventory", 1, "echo newer\n") // the latest is not the pinned version
	_, latestHash := storedLibraryHash(t, f.repo, rsRunTenant, "inventory", "1.1.0")
	require.NotEqual(t, hash, latestHash)
	vw := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{Name: "recorded", Steps: []workflow.Step{publishedStep("collect", "inventory")}},
	}
	f.publisher.publish(t, rsRunTenant, vw)
	exec, err := f.start(t, vw)
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())

	out := publishedStepOutput(t, exec, "s0")
	assert.Equal(t, "1.0.0", out["script_version"])
	assert.Equal(t, hash, out["script_hash"])
	assert.NotEqual(t, latestHash, out["script_hash"])

	entries, err := f.queue.DequeueForDevice(rsDevice)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	prepared, err := f.queue.PrepareExecutionForDevice(context.Background(), rsDevice, rsRunTenant, entries[0])
	require.NoError(t, err)
	assert.Equal(t, out["script_version"], prepared.ScriptVersion)
}

func TestPublished_OwnerTenantStepOutputRecordsOwnersHash(t *testing.T) {
	f := newPublishedFixture(t)
	f.put(t, rsOwnerTenant, "inventory", "echo msp-inventory\n")
	_, ownerHash := storedLibraryHash(t, f.repo, rsOwnerTenant, "inventory", "1.0.0")
	_, runHash := storedLibraryHash(t, f.repo, rsRunTenant, "inventory", "1.0.0")
	require.NotEqual(t, runHash, ownerHash)
	f.putNewer(t, rsOwnerTenant, "inventory", 1, "echo msp-newer\n")
	_, ownerLatest := storedLibraryHash(t, f.repo, rsOwnerTenant, "inventory", "1.1.0")
	vw := &workflow.VersionedWorkflow{
		Workflow:        workflow.Workflow{Name: "msp-owned", Steps: []workflow.Step{publishedStep("collect", "inventory")}},
		SemanticVersion: workflow.SemanticVersion{Major: 1},
	}
	f.publisher.publish(t, rsOwnerTenant, vw)
	exec, err := f.startOwnedBy(t, vw, rsOwnerTenant)
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())

	out := publishedStepOutput(t, exec, "s0")
	assert.Equal(t, ownerHash, out["script_hash"], "the hash is the owner tenant's library object")
	assert.NotEqual(t, ownerLatest, out["script_hash"])
	assert.Equal(t, "1.0.0", out["script_version"])
}

// publishedOneStep is a one-step version running inventory 1.0.0, owned by the run tenant.
func publishedOneStep() *workflow.VersionedWorkflow {
	return &workflow.VersionedWorkflow{
		Workflow:        workflow.Workflow{Name: "bound", Steps: []workflow.Step{publishedStep("collect", "inventory")}},
		SemanticVersion: workflow.SemanticVersion{Major: 1},
	}
}

// runRefused starts vw and asserts the script step was refused with nothing queued,
// returning the execution error.
func (f *publishedFixture) runRefused(t *testing.T, vw *workflow.VersionedWorkflow) string {
	t.Helper()
	exec, err := f.start(t, vw)
	require.NoError(t, err)
	waitExecution(t, exec)
	assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
	assert.True(t, exec.PublicationVerified, "the publication verified; the step refused on its binding")
	assert.Zero(t, f.queued(), "a refused step leaves nothing queued")
	res, ok := exec.GetStepResults()["s0"]
	require.True(t, ok, "the refused step records a result")
	assert.Equal(t, workflow.StatusFailed, res.Status)
	return exec.GetError()
}

// rewrite replaces inventory 1.0.0 in the tenant's library with the same content
// after mutate changed its metadata.
func (f *publishedFixture) rewrite(t *testing.T, tenant string, mutate func(*script.VersionedScript)) {
	t.Helper()
	gr, err := f.repo.ForTenant(tenant)
	require.NoError(t, err)
	require.NoError(t, gr.Delete("inventory", "1.0.0"))
	vs := libraryScript("inventory", "echo inventory\n")
	mutate(vs)
	require.NoError(t, gr.Create(vs))
}
