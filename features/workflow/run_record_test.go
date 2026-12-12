// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// A manual run by a person in a client tenant of a version the MSP tenant owns.
var manualRunRecord = RunRecord{
	StartedBy:   RunInitiator{Kind: RunInitiatorUser, ID: "operator-1"},
	Authority:   RunAuthorityCaller,
	Version:     "1.2.0",
	OwnerTenant: "msp-a",
}

func runRecordCtx(tenantID string, rec RunRecord) context.Context {
	return WithRunRecord(execStoreCtx(tenantID), rec)
}

// The record a caller names is stored with the execution, read back on every node and
// after a restart over the same store, and listed.
func TestRunRecord_PersistedAndSurvivesEngineRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms.db")
	first := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	exec := runToCompletion(t, first, runRecordCtx("client-1", manualRunRecord), twoStepWorkflow("recorded-wf"))
	require.NotNil(t, exec.Record)
	assert.Equal(t, manualRunRecord, *exec.Record)
	first.Shutdown()

	restarted := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	got, err := restarted.GetExecution(context.Background(), "client-1", exec.ID)
	require.NoError(t, err)
	require.NotNil(t, got.Record, "the run record survives the restart")
	assert.Equal(t, manualRunRecord, *got.Record)

	list, err := restarted.ListExecutions(context.Background(), "client-1")
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.NotNil(t, list[0].Record)
	assert.Equal(t, manualRunRecord, *list[0].Record)

	body, err := json.Marshal(got)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"run_record":{"started_by":{"kind":"user","id":"operator-1"},"authority":"caller","version":"1.2.0","owner_tenant":"msp-a"}`)
}

// The owner tenant is recorded only when it is not the run tenant.
func TestRunRecord_OwnerTenantClearedWhenItIsTheRunTenant(t *testing.T) {
	e := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db")))
	rec := manualRunRecord
	rec.OwnerTenant = "client-1"
	exec := runToCompletion(t, e, runRecordCtx("client-1", rec), twoStepWorkflow("own-wf"))
	require.NotNil(t, exec.Record)
	assert.Empty(t, exec.Record.OwnerTenant)
	assert.Equal(t, "1.2.0", exec.Record.Version)
}

// A start path that names no record stores none, and its JSON carries no run_record.
func TestRunRecord_AbsentWithoutCaller(t *testing.T) {
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := newExecutionStoreEngine(t, store)
	exec := runToCompletion(t, e, execStoreCtx("client-1"), twoStepWorkflow("plain-wf"))
	assert.Nil(t, exec.Record)

	stored, err := store.Get(context.Background(), "client-1", exec.ID)
	require.NoError(t, err)
	assert.NotContains(t, string(stored.Payload), "run_record")
	body, err := json.Marshal(exec)
	require.NoError(t, err)
	assert.NotContains(t, string(body), "run_record")
}

// A run refused before it starts keeps the record of who tried.
func TestRunRecord_RejectedRunKeepsRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms.db")
	e := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	wf := twoStepWorkflow("inputs-wf")
	wf.Inputs = []InputSpec{{Name: "required_in", Type: "string", Required: true}}
	exec, err := e.ExecuteWorkflow(runRecordCtx("client-1", manualRunRecord), wf, nil)
	require.Error(t, err)
	require.NotNil(t, exec)

	other := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	got, err := other.GetExecution(context.Background(), "client-1", exec.ID)
	require.NoError(t, err)
	require.NotNil(t, got.Record)
	assert.Equal(t, manualRunRecord, *got.Record)
}

// previousExecutionPayload is executionPayload as it was before the run record (N-1).
type previousExecutionPayload struct {
	CurrentStep    string                `json:"current_step,omitempty"`
	StepResults    map[string]StepResult `json:"step_results,omitempty"`
	ExecutionTrace []ExecutionStep       `json:"execution_trace,omitempty"`
	Error          string                `json:"error,omitempty"`
	ErrorDetails   *WorkflowError        `json:"error_details,omitempty"`
}

// openFlatfileExecutionStore opens the registered flatfile provider's execution store
// over root.
func openFlatfileExecutionStore(t *testing.T, root string) business.WorkflowExecutionStore {
	t.Helper()
	provider, err := interfaces.GetStorageProvider("flatfile")
	require.NoError(t, err)
	store, err := provider.CreateWorkflowExecutionStore(map[string]interface{}{"root": root})
	require.NoError(t, err)
	return store
}

// executionStoreProviders opens a fresh durable execution store of each OSS provider.
func executionStoreProviders() map[string]func(t *testing.T) business.WorkflowExecutionStore {
	return map[string]func(t *testing.T) business.WorkflowExecutionStore{
		"sqlite": func(t *testing.T) business.WorkflowExecutionStore {
			return openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
		},
		"flatfile": func(t *testing.T) business.WorkflowExecutionStore {
			return openFlatfileExecutionStore(t, t.TempDir())
		},
	}
}

// Schema evolution (N/N-1), on every OSS execution store: a payload written without
// the new field loads with no record, and the payload this code writes still decodes
// into the previous shape.
func TestRunRecord_PayloadSchemaEvolution(t *testing.T) {
	for name, open := range executionStoreProviders() {
		t.Run(name, func(t *testing.T) {
			store := open(t)
			e := newExecutionStoreEngine(t, store)

			old, err := json.Marshal(previousExecutionPayload{CurrentStep: "second", Error: ""})
			require.NoError(t, err)
			require.NoError(t, store.Save(context.Background(), &business.WorkflowExecutionRecord{
				TenantID: "client-1", ExecutionID: "exec-old-1", WorkflowName: "old-wf",
				Status: string(StatusCompleted), StartTime: time.Now().UTC(), EndTime: time.Now().UTC(), Payload: old,
			}))
			got, err := e.GetExecution(context.Background(), "client-1", "exec-old-1")
			require.NoError(t, err)
			assert.Nil(t, got.Record)
			assert.Equal(t, "second", got.CurrentStep)

			exec := runToCompletion(t, e, runRecordCtx("client-1", manualRunRecord), twoStepWorkflow("new-wf"))
			written, err := store.Get(context.Background(), "client-1", exec.ID)
			require.NoError(t, err)
			assert.Contains(t, string(written.Payload), `"run_record"`)
			var previous previousExecutionPayload
			require.NoError(t, json.Unmarshal(written.Payload, &previous), "the previous reader decodes the new payload")
			assert.Len(t, previous.StepResults, 2)

			reread, err := newExecutionStoreEngine(t, store).GetExecution(context.Background(), "client-1", exec.ID)
			require.NoError(t, err)
			require.NotNil(t, reread.Record)
			assert.Equal(t, manualRunRecord, *reread.Record)
		})
	}
}

// previousApprovalCheckpoint is approvalCheckpoint as it was before the run record (N-1).
type previousApprovalCheckpoint struct {
	Version          int                   `json:"version"`
	Workflow         Workflow              `json:"workflow"`
	GateIndex        int                   `json:"gate_index"`
	GateStepID       string                `json:"gate_step_id"`
	Variables        map[string]any        `json:"variables"`
	StepResults      map[string]StepResult `json:"step_results"`
	CompletedStepIDs []string              `json:"completed_step_ids"`
	StartTime        time.Time             `json:"start_time"`
}

// suspendWithRecord runs the gated workflow with rec to its gate and returns the
// execution and its pending approval.
func suspendWithRecord(t *testing.T, h *approvalHarness, e *Engine, rec RunRecord) (*WorkflowExecution, *business.WorkflowApproval) {
	t.Helper()
	exec, err := e.ExecuteWorkflow(WithRunRecord(tenantCtx(), rec), gatedWorkflow(time.Millisecond), nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), exec.GetError())
	pending, err := h.store.ListPending(context.Background(), approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	return exec, pending[0]
}

// Schema evolution (N/N-1) of the approval checkpoint, on every OSS execution store:
// the checkpoint this code writes decodes in the previous shape, and a checkpoint in
// the previous shape (no run_record) resumes through ResumeFromApproval on the real
// stores, with no record.
func TestRunRecord_ApprovalCheckpointSchemaEvolution(t *testing.T) {
	for name, open := range executionStoreProviders() {
		t.Run(name, func(t *testing.T) {
			h := newApprovalHarness(t)
			store := open(t)
			e := h.engine(WithExecutionStore(store))
			rec := manualRunRecord
			rec.OwnerTenant = ""
			exec, approval := suspendWithRecord(t, h, e, rec)

			stored, err := h.secrets.GetSecret(context.Background(), approval.CheckpointRef)
			require.NoError(t, err)
			assert.Contains(t, stored.Value, `"run_record"`)
			var previous previousApprovalCheckpoint
			require.NoError(t, json.Unmarshal([]byte(stored.Value), &previous), "the previous reader decodes the new checkpoint")
			assert.Equal(t, approvalCheckpointVersion, previous.Version)
			assert.Equal(t, "gated", previous.Workflow.Name)

			// Rewrite the checkpoint in the previous shape, as a node on N-1 wrote it.
			old, err := json.Marshal(previous)
			require.NoError(t, err)
			require.NotContains(t, string(old), "run_record")
			require.NoError(t, h.secrets.StoreSecret(context.Background(), &secretsif.SecretRequest{
				Key: approval.CheckpointRef, Value: string(old), CreatedBy: "workflow-engine",
				TenantID: approvalTestTenant, Description: "workflow approval checkpoint",
			}))
			e.Shutdown()

			resumer := h.engine(WithExecutionStore(store))
			h.decide(approval, business.ApprovalStatusApproved)
			_, err = resumer.ResumeFromApproval(context.Background(), approvalTestTenant, approval.ApprovalID)
			require.NoError(t, err)
			eventually(t, "resumed run completes", func() bool { return execStatus(resumer, exec.ID) == StatusCompleted })
			got, err := resumer.GetExecution(context.Background(), approvalTestTenant, exec.ID)
			require.NoError(t, err)
			assert.Nil(t, got.Record, "a previous-shape checkpoint resumes with no record")
		})
	}
}

// childWorkflow stores a one-step "child" workflow in tenantID; the step name says
// which tenant's copy ran.
func storeChild(t *testing.T, store *WorkflowStore, marker string) {
	t.Helper()
	require.NoError(t, store.StoreWorkflow(context.Background(), &VersionedWorkflow{
		Workflow:        Workflow{Name: "child", Steps: []Step{delayStep(marker, time.Millisecond)}},
		SemanticVersion: SemanticVersion{Major: 1},
	}))
}

// A nested workflow reference of a run whose definition another tenant owns resolves in
// the owner tenant's store, never in the run tenant's, and the nested run inherits the
// record without the version.
func TestRunRecord_NestedReferenceResolvesInOwnerTenant(t *testing.T) {
	cs := pkgtesting.SetupTestStorage(t).GetConfigStore()
	storeChild(t, NewWorkflowStore(cs, "msp-a"), "msp-copy")
	storeChild(t, NewWorkflowStore(cs, "client-1"), "client-copy")

	e := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db")))
	e.SetWorkflowResolver(NewStoreWorkflowResolver(cs))
	outer := Workflow{Name: "outer", Steps: []Step{{Name: "call", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: "child"}}}}

	exec := runToCompletion(t, e, runRecordCtx("client-1", manualRunRecord), outer)
	require.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())

	all, err := e.ListExecutions(context.Background(), "client-1")
	require.NoError(t, err)
	var nested *WorkflowExecution
	for _, ex := range all {
		if ex.WorkflowName == "child" {
			nested = ex
		}
	}
	require.NotNil(t, nested, "the nested run executes in the run tenant")
	assert.Equal(t, "client-1", nested.TenantID)
	assert.Equal(t, []string{"msp-copy"}, ranSteps(nested), "the owner tenant's child ran, not the run tenant's")
	require.NotNil(t, nested.Record)
	assert.Equal(t, RunRecord{StartedBy: manualRunRecord.StartedBy, Authority: RunAuthorityCaller, OwnerTenant: "msp-a"}, *nested.Record)

	// Without an owner tenant the reference keeps resolving in the run tenant.
	own := runToCompletion(t, e, execStoreCtx("client-1"), outer)
	require.Equal(t, StatusCompleted, own.GetStatus(), own.GetError())
	all, err = e.ListExecutions(context.Background(), "client-1")
	require.NoError(t, err)
	var ownChild []string
	for _, ex := range all {
		if ex.WorkflowName == "child" && ex.Record == nil {
			ownChild = ranSteps(ex)
		}
	}
	assert.Equal(t, []string{"client-copy"}, ownChild)
}

func ranSteps(ex *WorkflowExecution) []string {
	var names []string
	for _, st := range ex.ExecutionTrace {
		if st.Status == StatusCompleted {
			names = append(names, st.StepName)
		}
	}
	return names
}

// The record is checkpointed at an approval gate and restored by the node that resumes
// the run, so the resumed run's writes keep it.
func TestRunRecord_SurvivesApprovalResumeOnAnotherEngine(t *testing.T) {
	h := newApprovalHarness(t)
	path := filepath.Join(t.TempDir(), "cfgms.db")
	first := h.engine(WithExecutionStore(openSQLiteExecutionStore(t, path)))

	rec := manualRunRecord
	rec.OwnerTenant = ""
	exec, err := first.ExecuteWorkflow(WithRunRecord(tenantCtx(), rec), gatedWorkflow(time.Millisecond), nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), exec.GetError())
	pending, err := h.store.ListPending(context.Background(), approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	first.Shutdown()

	second := h.engine(WithExecutionStore(openSQLiteExecutionStore(t, path)))
	h.decide(pending[0], business.ApprovalStatusApproved)
	_, err = second.ResumeFromApproval(context.Background(), approvalTestTenant, pending[0].ApprovalID)
	require.NoError(t, err)
	eventually(t, "resumed run completes", func() bool { return execStatus(second, exec.ID) == StatusCompleted })

	reader := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	got, err := reader.GetExecution(context.Background(), approvalTestTenant, exec.ID)
	require.NoError(t, err)
	require.NotNil(t, got.Record, "the resumed run's terminal write keeps the record")
	assert.Equal(t, rec, *got.Record)
}

// publishIn signs vw's Publication for tenantID with the publisher's key.
func publishIn(t *testing.T, p *enginePublisher, vw *VersionedWorkflow, tenantID string) {
	t.Helper()
	expires := time.Now().Add(time.Hour).UTC()
	env, hash, err := PublicationEnvelope(tenantID, vw, nil, "nonce-owner", expires)
	require.NoError(t, err)
	challenge, err := operatorpayload.ChallengeHash(env)
	require.NoError(t, err)
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, challenge[:])
	require.NoError(t, err)
	vw.Publication = &Publication{
		ContentHash: hash, Nonce: "nonce-owner", ExpiresAt: expires,
		Signature: base64.RawURLEncoding.EncodeToString(sig), SignerAccountID: p.accountID, SignedAt: time.Now().UTC(),
	}
}

// A Publication binds the tenant that owns the version. A run in a client tenant of a
// version the MSP owns verifies in the MSP tenant when the caller names the owner, and
// does not verify when the owner is not named (it would be checked in the run tenant).
func TestPublication_VerifiedInOwnerTenant(t *testing.T) {
	scripts := &countingScriptExecutor{}
	publisher := newEnginePublisher(t)
	var asked []string
	verifier := func(ctx context.Context, vw *VersionedWorkflow) error {
		tenantID := PublicationTenant(ctx)
		asked = append(asked, tenantID)
		return VerifyPublication(ctx, tenantID, vw,
			func(_ context.Context, id string) (PublicationSigner, error) { return publisher, nil },
			func(_ context.Context, id, permission, _ string) bool { return permission == PublishPermission })
	}
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		WithScriptStepExecutor(scripts), WithPublicationVerifier(verifier))
	t.Cleanup(e.Shutdown)

	vw := versionOf(Workflow{Name: "msp-owned", Steps: []Step{scriptStep("s")}}, 1)
	publishIn(t, publisher, vw, "msp-a")
	clientCtx := context.WithValue(context.Background(), ctxkeys.TenantID, "client-1")

	exec, err := e.ExecuteWorkflow(WithRunRecord(WithExecutingVersionOwnedBy(clientCtx, vw, "msp-a"), manualRunRecord), vw.Workflow, nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	assert.True(t, exec.PublicationVerified)
	assert.Equal(t, "client-1", exec.TenantID, "the run stays in the run tenant")
	assert.Equal(t, int32(1), scripts.runs.Load())

	_, err = e.ExecuteWorkflow(WithExecutingVersion(clientCtx, vw), vw.Workflow, nil)
	require.ErrorIs(t, err, ErrScriptStepNotRestricted, "checked in the run tenant, the owner's Publication does not verify")
	assert.Equal(t, []string{"msp-a", "client-1"}, asked)
	assert.Equal(t, int32(1), scripts.runs.Load())

	// The owner is for the verifier call only: it never reaches the execution.
	assert.Equal(t, "client-1", PublicationTenant(exec.Context))
	assert.Equal(t, "msp-a", PublicationTenant(context.WithValue(clientCtx, publicationTenantKey{}, "msp-a")))
}

// The owner the caller names for the executing version and the run record's owner
// tenant are one value: a start that names a version owner without a matching record
// owner, or a record owner without a matching version owner, is refused before
// anything runs, and a matching pair (or an owner equal to the run tenant) starts.
func TestRunRecord_VersionOwnerMustMatchRecordOwner(t *testing.T) {
	e := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db")))
	vw := &VersionedWorkflow{Workflow: twoStepWorkflow("owned-wf"), SemanticVersion: SemanticVersion{Major: 1}}
	client := execStoreCtx("client-1")
	noOwner := manualRunRecord
	noOwner.OwnerTenant = ""

	refused := map[string]context.Context{
		"version owner, no record":       WithExecutingVersionOwnedBy(client, vw, "msp-a"),
		"version owner, record without":  WithRunRecord(WithExecutingVersionOwnedBy(client, vw, "msp-a"), noOwner),
		"record owner, no version owner": WithRunRecord(WithExecutingVersion(client, vw), manualRunRecord),
		"different owners":               WithRunRecord(WithExecutingVersionOwnedBy(client, vw, "msp-b"), manualRunRecord),
	}
	for name, ctx := range refused {
		exec, err := e.ExecuteWorkflow(ctx, vw.Workflow, nil)
		require.ErrorIs(t, err, ErrExecutingVersionOwnerMismatch, name)
		require.NotNil(t, exec, name)
		assert.Equal(t, StatusFailed, exec.GetStatus(), name)
		assert.Empty(t, exec.GetStepResults(), name)
	}

	started := map[string]context.Context{
		"matching owners":          WithRunRecord(WithExecutingVersionOwnedBy(client, vw, "msp-a"), manualRunRecord),
		"owner is the run tenant":  WithExecutingVersionOwnedBy(client, vw, "client-1"),
		"no owner anywhere":        WithRunRecord(WithExecutingVersion(client, vw), noOwner),
		"record owner, no version": WithRunRecord(client, manualRunRecord),
	}
	for name, ctx := range started {
		exec, err := e.ExecuteWorkflow(ctx, vw.Workflow, nil)
		require.NoError(t, err, name)
		waitForWorkflowCompletion(t, exec, 5*time.Second)
		assert.Equal(t, StatusCompleted, exec.GetStatus(), name)
	}
}

// previousRunRecord is RunRecord as it was before Shared (N-1).
type previousRunRecord struct {
	StartedBy   RunInitiator `json:"started_by"`
	Authority   RunAuthority `json:"authority"`
	Version     string       `json:"version,omitempty"`
	OwnerTenant string       `json:"owner_tenant,omitempty"`
}

// Schema evolution (N/N-1) of RunRecord.Shared, on every OSS execution store: a run of a
// shared version persists the marker and reads it back on a new engine; a record written
// without it reads as not shared; the record this code writes decodes in the previous
// shape.
func TestRunRecord_SharedMarkerSchemaEvolution(t *testing.T) {
	shared := manualRunRecord
	shared.Shared = true
	for name, open := range executionStoreProviders() {
		t.Run(name, func(t *testing.T) {
			store := open(t)
			exec := runToCompletion(t, newExecutionStoreEngine(t, store), runRecordCtx("client-1", shared), twoStepWorkflow("shared-wf"))
			reread, err := newExecutionStoreEngine(t, store).GetExecution(context.Background(), "client-1", exec.ID)
			require.NoError(t, err)
			require.NotNil(t, reread.Record)
			assert.Equal(t, shared, *reread.Record)
		})
	}

	raw, err := json.Marshal(shared)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"shared":true`)
	var previous previousRunRecord
	require.NoError(t, json.Unmarshal(raw, &previous), "the previous reader decodes the new record")
	assert.Equal(t, "msp-a", previous.OwnerTenant)

	old, err := json.Marshal(previousRunRecord{StartedBy: manualRunRecord.StartedBy, Authority: manualRunRecord.Authority, Version: "1.2.0", OwnerTenant: "msp-a"})
	require.NoError(t, err)
	var current RunRecord
	require.NoError(t, json.Unmarshal(old, &current))
	assert.Equal(t, manualRunRecord, current, "a record written without the marker is not shared")
	plain, err := json.Marshal(manualRunRecord)
	require.NoError(t, err)
	assert.NotContains(t, string(plain), "shared", "a run not started through a share writes no marker")
}

// fanOutCalling is a workflow whose fan-out worker template is step.
func fanOutCalling(step Step) Workflow {
	return Workflow{Name: "outer",
		Variables: map[string]interface{}{"items": []interface{}{"a"}},
		Steps: []Step{{Name: "fan", Type: StepTypeFanOut, FanOut: &FanOutConfig{
			DataSource: "items", WorkerTemplate: step,
		}}}}
}

// [REQUIRED TEST] A fan-out worker of a run whose definition the MSP owns resolves a
// nested reference in the MSP's store, for every step kind that starts another
// workflow: the MSP's child runs and is recorded as owned by the MSP, never the client's
// same-named child.
func TestDerivedExecutions_FanOutWorkerResolvesNestedInOwnerTenant(t *testing.T) {
	kinds := map[string]Step{
		"workflow":       {Name: "call", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: "child"}},
		"error_workflow": {Name: "handle", Type: StepTypeErrorWorkflow, ErrorWorkflow: &ErrorWorkflowConfig{WorkflowName: "child"}},
		"composite": {Name: "compose", Type: StepTypeComposite, Composite: &CompositeConfig{
			Strategy: CompositionStrategySequential, Components: []WorkflowComponent{{Name: "c1", WorkflowName: "child"}},
		}},
	}
	for kind, step := range kinds {
		t.Run(kind, func(t *testing.T) {
			cs := pkgtesting.SetupTestStorage(t).GetConfigStore()
			storeChild(t, NewWorkflowStore(cs, "msp-a"), "msp-copy")
			storeChild(t, NewWorkflowStore(cs, "client-1"), "client-copy")
			e := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db")))
			e.SetWorkflowResolver(NewStoreWorkflowResolver(cs))

			runToCompletion(t, e, runRecordCtx("client-1", manualRunRecord), fanOutCalling(step))
			var children []*WorkflowExecution
			require.Eventually(t, func() bool {
				all, err := e.ListExecutions(context.Background(), "client-1")
				require.NoError(t, err)
				children = children[:0]
				for _, ex := range all {
					if ex.WorkflowName == "child" && ex.GetStatus() == StatusCompleted {
						children = append(children, ex)
					}
				}
				return len(children) == 1
			}, 5*time.Second, 10*time.Millisecond, "the nested child ran once")
			assert.Equal(t, []string{"msp-copy"}, ranSteps(children[0]), "the owner's child ran")
			require.NotNil(t, children[0].Record)
			assert.Equal(t, "msp-a", children[0].Record.OwnerTenant)
		})
	}
}

// Every WorkflowExecution the engine builds names its Record: a literal without it
// would give a derived execution the run tenant as its definition owner. The guard
// walks every non-test file of the package; derivedExecution is the one place an
// execution is derived from a parent inside a run, and it copies the parent's record.
func TestDerivedExecutions_KeepTheRunRecord(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	literals := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		require.NoError(t, err, path)
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if ident, ok := lit.Type.(*ast.Ident); !ok || ident.Name != "WorkflowExecution" {
				return true
			}
			literals++
			hasRecord := false
			for _, el := range lit.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Record" {
						hasRecord = true
					}
				}
			}
			assert.True(t, hasRecord, "%s: a WorkflowExecution literal must set Record", fset.Position(lit.Pos()))
			return true
		})
	}
	assert.GreaterOrEqual(t, literals, 7, "the guard found the engine's execution literals")

	parent := &WorkflowExecution{TenantID: "client-1", Record: &manualRunRecord, Variables: map[string]interface{}{"v": 1}}
	child := parent.derivedExecution("child-id", "child", context.Background())
	assert.Equal(t, "msp-a", child.DefinitionTenant())
	assert.Equal(t, "client-1", child.TenantID)
	require.NotNil(t, child.Record)
	assert.NotSame(t, parent.Record, child.Record, "the child holds its own copy")
	assert.Equal(t, 1, child.Variables["v"])
}

// readFailingExecutionStore is a real execution store whose Get fails; every other
// call goes to the real store.
type readFailingExecutionStore struct {
	business.WorkflowExecutionStore
}

func (s readFailingExecutionStore) Get(context.Context, string, string) (*business.WorkflowExecutionRecord, error) {
	return nil, errors.New("execution store read unavailable")
}

// When an approval expires on a node that does not hold the run and the stored run
// record cannot be read, the run is not rewritten, so its record (owner tenant) is
// kept. When the read works the run is marked failed and keeps its record.
func TestRunRecord_ExpiredApprovalKeepsRecordWhenStoreReadFails(t *testing.T) {
	for name, failRead := range map[string]bool{"read fails": true, "read works": false} {
		t.Run(name, func(t *testing.T) {
			h := newApprovalHarness(t)
			store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
			first := h.engine(WithExecutionStore(store))
			wf := Workflow{Name: "gated", Steps: []Step{delayStep("before", time.Millisecond), gateStep("gate", 50*time.Millisecond)}}
			exec, err := first.ExecuteWorkflow(runRecordCtx(approvalTestTenant, manualRunRecord), wf, nil)
			require.NoError(t, err)
			waitForWorkflowCompletion(t, exec, 5*time.Second)
			require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), exec.GetError())
			first.Shutdown()
			time.Sleep(100 * time.Millisecond)

			recovering := store
			if failRead {
				recovering = readFailingExecutionStore{store}
			}
			second := h.engine(WithExecutionStore(recovering))
			require.NoError(t, second.RecoverApprovals(context.Background()))

			stored, err := store.Get(context.Background(), approvalTestTenant, exec.ID)
			require.NoError(t, err)
			got, err := executionFromRecord(stored)
			require.NoError(t, err)
			require.NotNil(t, got.Record, "the stored run record is never dropped")
			assert.Equal(t, manualRunRecord, *got.Record)
			if failRead {
				assert.Equal(t, StatusAwaitingApproval, got.Status, "the run was not rewritten")
			} else {
				assert.Equal(t, StatusFailed, got.Status)
			}
		})
	}
}
