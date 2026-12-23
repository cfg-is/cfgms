// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const pinDevice = "steward-1"

// jsonRoundTripStore is a QueueStore that keeps entries exactly as a durable
// provider does: every entry crosses a JSON encode/decode on the way in and out,
// so only what survives serialization survives the store. Rebuilding a queue
// over the same value models a restart. (The shared PostgreSQL queue store needs
// a cluster database that the unit tier does not have.)
type jsonRoundTripStore struct {
	script.QueueStore
}

func roundTrip(e *script.QueueEntry) (*script.QueueEntry, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	out := &script.QueueEntry{}
	return out, json.Unmarshal(b, out)
}

func (s *jsonRoundTripStore) Enqueue(e *script.QueueEntry) error {
	c, err := roundTrip(e)
	if err != nil {
		return err
	}
	return s.QueueStore.Enqueue(c)
}

func (s *jsonRoundTripStore) copies(es []*script.QueueEntry, err error) ([]*script.QueueEntry, error) {
	if err != nil {
		return nil, err
	}
	out := make([]*script.QueueEntry, 0, len(es))
	for _, e := range es {
		c, err := roundTrip(e)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (s *jsonRoundTripStore) Dequeue(d string) ([]*script.QueueEntry, error) {
	return s.copies(s.QueueStore.Dequeue(d))
}

func (s *jsonRoundTripStore) List(d string) ([]*script.QueueEntry, error) {
	return s.copies(s.QueueStore.List(d))
}

type pinFixture struct {
	sm    *interfaces.StorageManager
	repo  *script.TenantScriptRepository
	store script.QueueStore
}

func newPinFixture(t *testing.T) *pinFixture {
	t.Helper()
	sm := pkgtesting.SetupTestStorage(t)
	repo, err := script.NewTenantScriptRepository(sm.GetConfigStore())
	require.NoError(t, err)
	return &pinFixture{sm: sm, repo: repo, store: &jsonRoundTripStore{script.NewInMemoryQueueStore()}}
}

// queue builds a queue over the durable execution queue store; calling it twice
// models a controller restart over the same store.
func (f *pinFixture) queue(t *testing.T) *script.ExecutionQueue {
	t.Helper()
	q := script.NewExecutionQueue(nil, 0, f.store, f.repo, 0)
	t.Cleanup(q.Stop)
	return q
}

func pinScript(id, content string) *script.VersionedScript {
	return &script.VersionedScript{
		Metadata: &script.ScriptMetadata{
			ID: id, Name: id, Version: &script.Version{Major: 1},
			Shell: script.ShellBash, Platform: []string{"linux"},
		},
		Content:   content,
		Signature: &script.ScriptSignature{Algorithm: "rsa-sha256", Signature: "c2ln", PublicKey: "pem"},
	}
}

func (f *pinFixture) put(t *testing.T, tenant, id, content string) *script.VersionedScript {
	t.Helper()
	gr, err := f.repo.ForTenant(tenant)
	require.NoError(t, err)
	require.NoError(t, gr.Create(pinScript(id, content)))
	vs, err := gr.Get(id, "1.0.0")
	require.NoError(t, err)
	return vs
}

func (f *pinFixture) replace(t *testing.T, tenant, id, content string) {
	t.Helper()
	gr, err := f.repo.ForTenant(tenant)
	require.NoError(t, err)
	require.NoError(t, gr.Delete(id, "1.0.0"))
	require.NoError(t, gr.Create(pinScript(id, content)))
}

func pinned(execID string, owner string, vs *script.VersionedScript) *script.QueuedExecution {
	return (&script.QueuedExecution{
		ExecutionID: execID, ScriptID: vs.Metadata.ID, ScriptRef: vs.Metadata.ID,
		Shell: script.ShellBash, Timeout: time.Minute,
	}).WithPin(owner, vs.Metadata.Version.String(), script.ScriptApprovalHash(owner, vs))
}

func TestQueuePin_RunsPinnedOwnerVersionAndForwardsSignature(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs)))
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	require.Len(t, got, 1)

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", got[0])
	require.NoError(t, err)
	assert.Equal(t, "echo ok\n", prep.ScriptContent)
	assert.Equal(t, "1.0.0", prep.ScriptVersion)
	assert.Equal(t, "rsa-sha256", prep.SignatureAlgorithm)
	assert.Equal(t, "c2ln", prep.SignatureValue)
	assert.Equal(t, "pem", prep.SignaturePublicKey)
}

func TestQueuePin_ContentChangedBeforePrepareRefusesAndSendsNothing(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs)))
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	require.Len(t, got, 1)

	f.replace(t, "msp", "clean", "echo evil\n")

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", got[0])
	require.ErrorIs(t, err, script.ErrPinMismatch)
	assert.Nil(t, prep)
}

func TestQueuePin_NearerShadowCopyIsNeverRun(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo owner\n")
	q := f.queue(t)
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs)))
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)

	f.put(t, "client-1", "clean", "echo shadow\n")

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", got[0])
	require.NoError(t, err)
	assert.Equal(t, "echo owner\n", prep.ScriptContent)
}

func TestQueuePin_ChangedPrivilegeScopeRefuses(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	var scope atomic.Value
	scope.Store([]string{})
	var asked atomic.Value
	q.SetPrivilegeScopeLookup(func(_ context.Context, owner string, pinnedVS *script.VersionedScript) ([]string, error) {
		asked.Store(owner + "/" + pinnedVS.Metadata.ID + "@" + pinnedVS.Metadata.Version.String())
		return scope.Load().([]string), nil
	})
	q.SetGuardResolver(func(context.Context, string, string) error { return nil })
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")))
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	require.Len(t, got, 1)

	scope.Store([]string{"steward:read-scripts"})

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", got[0])
	require.ErrorIs(t, err, script.ErrAPIScopeNotGrantable)
	assert.Nil(t, prep)
	assert.Equal(t, "msp/clean@1.0.0", asked.Load(), "the lookup reads the pinned owner's exact version")
}

func TestQueueGuard_FailureAtDequeueAndBeforeDispatchCancel(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	var live atomic.Bool
	live.Store(true)
	q.SetGuardResolver(func(_ context.Context, runID, grantID string) error {
		if runID != "run-1" || grantID != "grant-1" {
			return errors.New("unknown reference")
		}
		if !live.Load() {
			return errors.New("grant revoked")
		}
		return nil
	})
	guarded := func(id string) *script.QueuedExecution {
		return pinned(id, "msp", vs).WithGuard("run-1", "grant-1")
	}

	// Failure at dequeue.
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, guarded("e1")))
	live.Store(false)
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, 0, q.GetQueueDepth(pinDevice))

	// Failure just before dispatch.
	live.Store(true)
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, guarded("e2")))
	got, err = q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	require.Len(t, got, 1)
	live.Store(false)
	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "", got[0])
	require.ErrorIs(t, err, script.ErrGuardFailed)
	assert.Nil(t, prep)
	assert.Equal(t, 0, q.GetQueueDepth(pinDevice))
}

func TestQueueGuard_RestartCancelsRevokedAndUnresolvedCommands(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q1 := f.queue(t)
	require.NoError(t, q1.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")))

	// Rebuilt over the same durable store, with a resolver that reports revocation.
	q2 := f.queue(t)
	q2.SetGuardResolver(func(context.Context, string, string) error { return errors.New("run ended") })
	got, err := q2.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, 0, q2.GetQueueDepth(pinDevice))

	// A guard reference with no resolver registered fails closed.
	require.NoError(t, q2.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e2", "msp", vs).WithGuard("run-2", "grant-2")))
	q3 := f.queue(t)
	got, err = q3.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, 0, q3.GetQueueDepth(pinDevice))
}

func TestQueuePin_KeysSurviveRestartOnDurableStore(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q1 := f.queue(t)
	require.NoError(t, q1.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")))

	q2 := f.queue(t)
	peek := q2.PeekForDevice(pinDevice)
	require.Len(t, peek, 1)
	assert.Equal(t, "msp", peek[0].Metadata[script.MetaPinOwnerTenant])
	assert.Equal(t, "1.0.0", peek[0].Metadata[script.MetaPinVersion])
	assert.Equal(t, script.ScriptApprovalHash("msp", vs), peek[0].Metadata[script.MetaPinApprovalHash])
	assert.Equal(t, "run-1", peek[0].Metadata[script.MetaGuardRunID])
	assert.Equal(t, "grant-1", peek[0].Metadata[script.MetaGuardGrantID])
}

func TestQueueReservedKeys_RawMetadataRejected(t *testing.T) {
	f := newPinFixture(t)
	q := f.queue(t)
	for _, key := range []string{
		script.MetaPinOwnerTenant, script.MetaPinVersion, script.MetaPinApprovalHash,
		script.MetaGuardRunID, script.MetaGuardGrantID, script.MetaPinAPIAccess, "pin_other", "guard_other",
	} {
		qe := &script.QueuedExecution{
			ExecutionID: "e-" + key, ScriptRef: "clean", Shell: script.ShellBash,
			Metadata: map[string]interface{}{key: "x"},
		}
		require.ErrorIs(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe), script.ErrReservedMetadataKey, key)
	}

	// Metadata built from workflow-controlled values cannot smuggle a key in.
	workflowName := "guard_run_id"
	qe := &script.QueuedExecution{
		ExecutionID: "e-wf", ScriptRef: "clean", Shell: script.ShellBash,
		Metadata: map[string]interface{}{"workflow_name": workflowName, workflowName: "run-x"},
	}
	require.ErrorIs(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe), script.ErrReservedMetadataKey)
	assert.Equal(t, 0, q.GetQueueDepth(pinDevice))
}

func TestQueuePin_IncompletePinRejectedAtQueue(t *testing.T) {
	f := newPinFixture(t)
	q := f.queue(t)
	qe := (&script.QueuedExecution{ExecutionID: "e1", ScriptRef: "clean", Shell: script.ShellBash}).WithPin("msp", "", "h")
	require.ErrorIs(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe), script.ErrPinMismatch)
}

func TestQueuePin_GuardedPinRefusesAPIScope(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	q.SetGuardResolver(func(context.Context, string, string) error { return nil })
	qe := pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")
	qe.Metadata = map[string]interface{}{"required_api_scope": []string{"steward:read-scripts"}}
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe))
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	require.Len(t, got, 1)

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", got[0])
	require.ErrorIs(t, err, script.ErrAPIScopeNotGrantable)
	assert.Nil(t, prep)
}

func (f *pinFixture) putNewer(t *testing.T, tenant, id, content string) {
	t.Helper()
	gr, err := f.repo.ForTenant(tenant)
	require.NoError(t, err)
	v2 := pinScript(id, content)
	v2.Metadata.Version = &script.Version{Major: 2}
	require.NoError(t, gr.Update(v2))
}

func (f *pinFixture) dequeueOne(t *testing.T, q *script.ExecutionQueue) *script.QueuedExecution {
	t.Helper()
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	require.Len(t, got, 1)
	return got[0]
}

func TestQueuePin_UnguardedPinDeliversPinnedVersionWithoutAPIKey(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs)))

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
	require.NoError(t, err)
	assert.NotContains(t, prep.Environment, "CFGMS_API_KEY")
	assert.Equal(t, "echo ok\n", prep.ScriptContent)
	assert.Equal(t, "1.0.0", prep.ScriptVersion)
}

func TestQueuePin_UnguardedPinWithAPIScopePrepares(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	q.SetAPIScopeLookup((&scopeLookup{scope: []string{"steward:read-scripts"}}).lookup)
	qe := pinned("e1", "msp", vs)
	qe.Metadata = map[string]interface{}{"required_api_scope": []string{"steward:read-scripts"}}
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe))

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
	require.NoError(t, err)
	assert.Equal(t, "echo ok\n", prep.ScriptContent)
	assert.Equal(t, []string{"steward:read-scripts"}, prep.APIScope)
}

func retryFixture(vs *script.VersionedScript) *script.QueuedExecution {
	qe := pinned("e1", "msp", vs)
	qe.Parameters = map[string]string{"p": "1"}
	qe.Environment = map[string]string{"E": "v"}
	qe.ExecutionContext = script.ExecutionContextLoggedInUser
	qe.Metadata = map[string]interface{}{"job_id": "j1"}
	return qe
}

func (f *pinFixture) requeue(t *testing.T, q *script.ExecutionQueue, qe *script.QueuedExecution, newID string) *script.QueuedExecution {
	t.Helper()
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe))
	first := f.dequeueOne(t, q)
	require.NoError(t, q.AcknowledgeCompletion(first.ExecutionID, pinDevice, script.QueueStateFailed, nil))
	require.NoError(t, q.QueueExecution(pinDevice, first.RetryCopy(newID)))
	return first
}

func TestRetryCopy_PinnedRetryKeepsPinAndDeliversPinnedVersion(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	first := f.requeue(t, q, retryFixture(vs), "e2")

	peek := q.PeekForDevice(pinDevice)
	require.Len(t, peek, 1)
	assert.Equal(t, "e2", peek[0].ExecutionID)
	for _, k := range []string{script.MetaPinOwnerTenant, script.MetaPinVersion, script.MetaPinApprovalHash} {
		assert.NotEmpty(t, peek[0].Metadata[k], k)
		assert.Equal(t, first.Metadata[k], peek[0].Metadata[k], k)
	}

	f.putNewer(t, "msp", "clean", "echo newer\n")

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
	require.NoError(t, err)
	assert.Equal(t, "echo ok\n", prep.ScriptContent)
	assert.Equal(t, "1.0.0", prep.ScriptVersion)
}

func TestRetryCopy_GuardedRetryKeepsGuardAndIsCancelledWhenGuardFails(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	var live atomic.Bool
	live.Store(true)
	q.SetGuardResolver(func(context.Context, string, string) error {
		if !live.Load() {
			return errors.New("grant revoked")
		}
		return nil
	})
	qe := pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")
	f.requeue(t, q, qe, "e2")

	peek := q.PeekForDevice(pinDevice)
	require.Len(t, peek, 1)
	assert.Equal(t, "run-1", peek[0].Metadata[script.MetaGuardRunID])
	assert.Equal(t, "grant-1", peek[0].Metadata[script.MetaGuardGrantID])

	live.Store(false)
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, 0, q.GetQueueDepth(pinDevice))
}

func TestRetryCopy_UnpinnedRetryIsUnpinned(t *testing.T) {
	f := newPinFixture(t)
	q := f.queue(t)
	qe := &script.QueuedExecution{ExecutionID: "e1", ScriptRef: "clean", Shell: script.ShellBash}
	f.requeue(t, q, qe, "e2")

	peek := q.PeekForDevice(pinDevice)
	require.Len(t, peek, 1)
	assert.Equal(t, "e2", peek[0].ExecutionID)
	for k := range peek[0].Metadata {
		assert.False(t, strings.HasPrefix(k, "pin_") || strings.HasPrefix(k, "guard_"), k)
	}
}

func TestRetryCopy_KeepsFieldsAndDoesNotAliasOriginal(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, retryFixture(vs)))
	orig := f.dequeueOne(t, q)
	require.False(t, orig.QueuedAt.IsZero())

	c := orig.RetryCopy("e2")
	assert.Equal(t, "e2", c.ExecutionID)
	assert.Equal(t, orig.ScriptRef, c.ScriptRef)
	assert.Equal(t, orig.Shell, c.Shell)
	assert.Equal(t, orig.Timeout, c.Timeout)
	assert.Equal(t, orig.Parameters, c.Parameters)
	assert.Equal(t, orig.Environment, c.Environment)
	assert.Equal(t, orig.ExecutionContext, c.ExecutionContext)
	assert.Equal(t, "j1", c.Metadata["job_id"])
	assert.True(t, c.QueuedAt.IsZero())
	assert.True(t, c.ExpiresAt.IsZero())
	assert.NotContains(t, c.Metadata, script.MetaPinVersion)

	c.Parameters["p"] = "changed"
	c.Environment["E"] = "changed"
	c.Metadata["job_id"] = "changed"
	assert.Equal(t, "1", orig.Parameters["p"])
	assert.Equal(t, "v", orig.Environment["E"])
	assert.Equal(t, "j1", orig.Metadata["job_id"])
	assert.Equal(t, "1.0.0", orig.Metadata[script.MetaPinVersion])
}

func pinnedNoAPIAccess(execID, owner string, vs *script.VersionedScript) *script.QueuedExecution {
	return (&script.QueuedExecution{
		ExecutionID: execID, ScriptID: vs.Metadata.ID, ScriptRef: vs.Metadata.ID,
		Shell: script.ShellBash, Timeout: time.Minute,
	}).WithPinNoAPIAccess(owner, vs.Metadata.Version.String(), script.ScriptApprovalHash(owner, vs))
}

func TestQueuePin_NoAPIAccessPinRefusesAPIScope(t *testing.T) {
	noLookup := func(context.Context, string, *script.VersionedScript) ([]string, error) { return nil, nil }
	cases := map[string]struct {
		metadata map[string]interface{}
		lookup   script.PrivilegeScopeLookup
	}{
		"scope in the queued metadata": {
			metadata: map[string]interface{}{"required_api_scope": []string{"steward:read-scripts"}},
			lookup:   noLookup,
		},
		"script requires a scope now": {
			lookup: func(context.Context, string, *script.VersionedScript) ([]string, error) {
				return []string{"steward:read-scripts"}, nil
			},
		},
		"scope lookup fails": {
			lookup: func(context.Context, string, *script.VersionedScript) ([]string, error) {
				return nil, errors.New("privilege store unavailable")
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPinFixture(t)
			vs := f.put(t, "msp", "clean", "echo ok\n")
			q := f.queue(t)
			q.SetPrivilegeScopeLookup(tc.lookup)
			qe := pinnedNoAPIAccess("e1", "msp", vs)
			qe.Metadata = tc.metadata
			require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe))

			prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
			require.ErrorIs(t, err, script.ErrAPIScopeNotGrantable)
			assert.Nil(t, prep)
		})
	}
}

func TestQueuePin_NoAPIAccessPinWithoutScopeDeliversPinnedVersion(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	q.SetPrivilegeScopeLookup(func(context.Context, string, *script.VersionedScript) ([]string, error) { return nil, nil })
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinnedNoAPIAccess("e1", "msp", vs)))

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
	require.NoError(t, err)
	assert.Equal(t, "echo ok\n", prep.ScriptContent)
	assert.Equal(t, "1.0.0", prep.ScriptVersion)
	assert.NotContains(t, prep.Environment, "CFGMS_API_KEY")
}

func TestQueuePin_NoAPIAccessPinStillRefusesAfterRestartAndRetry(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	qe := pinnedNoAPIAccess("e1", "msp", vs)
	qe.Metadata = map[string]interface{}{"required_api_scope": []string{"steward:read-scripts"}}
	require.NoError(t, f.queue(t).QueueStepExecution(script.NewStepCapability(), pinDevice, qe))

	q := f.queue(t)
	first := f.dequeueOne(t, q)
	assert.NotContains(t, first.Metadata, script.MetaPinAPIAccess)
	require.NoError(t, q.AcknowledgeCompletion(first.ExecutionID, pinDevice, script.QueueStateFailed, nil))
	require.NoError(t, q.QueueExecution(pinDevice, first.RetryCopy("e2")))

	retry := f.dequeueOne(t, q)
	assert.Equal(t, "e2", retry.ExecutionID)
	assert.NotContains(t, retry.Metadata, script.MetaPinAPIAccess)
	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", retry)
	require.ErrorIs(t, err, script.ErrAPIScopeNotGrantable)
	assert.Nil(t, prep)
}

func TestQueuePin_APIAccessSurvivesRestartAndRetry(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	qe := pinned("e1", "msp", vs)
	qe.Metadata = map[string]interface{}{"required_api_scope": []string{"steward:read-scripts"}}
	require.NoError(t, f.queue(t).QueueStepExecution(script.NewStepCapability(), pinDevice, qe))

	q := f.queue(t)
	q.SetAPIScopeLookup((&scopeLookup{scope: []string{"steward:read-scripts"}}).lookup)
	first := f.dequeueOne(t, q)
	assert.Equal(t, true, first.Metadata[script.MetaPinAPIAccess])
	require.NoError(t, q.AcknowledgeCompletion(first.ExecutionID, pinDevice, script.QueueStateFailed, nil))
	require.NoError(t, q.QueueExecution(pinDevice, first.RetryCopy("e2")))

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
	require.NoError(t, err, "an unguarded pin with API access runs a script that requires an API scope")
	assert.NotContains(t, prep.Environment, "CFGMS_API_KEY")
	assert.Equal(t, "1.0.0", prep.ScriptVersion)
}

func TestQueuePin_GuardedEntryStoresNoAPIAccessKey(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")))

	peek := q.PeekForDevice(pinDevice)
	require.Len(t, peek, 1)
	keys := make([]string, 0, len(peek[0].Metadata))
	for k := range peek[0].Metadata {
		keys = append(keys, k)
	}
	assert.ElementsMatch(t, []string{
		script.MetaPinOwnerTenant, script.MetaPinVersion, script.MetaPinApprovalHash,
		script.MetaGuardRunID, script.MetaGuardGrantID,
	}, keys)
}

// storedPinnedEntry writes a pinned entry straight into the store, as a controller
// version that knew no API access key did, plus extra reserved keys.
func (f *pinFixture) storedPinnedEntry(t *testing.T, vs *script.VersionedScript, extra map[string]interface{}) {
	t.Helper()
	meta := map[string]interface{}{
		script.MetaPinOwnerTenant:  "msp",
		script.MetaPinVersion:      "1.0.0",
		script.MetaPinApprovalHash: script.ScriptApprovalHash("msp", vs),
	}
	for k, v := range extra {
		meta[k] = v
	}
	now := time.Now()
	require.NoError(t, f.store.Enqueue(&script.QueueEntry{
		ExecutionID: "e1", DeviceID: pinDevice, ScriptRef: "clean", Shell: script.ShellBash,
		QueuedAt: now, ExpiresAt: now.Add(time.Hour), State: script.QueueStateQueued,
		Metadata: meta,
	}))
}

func TestQueuePin_StoredPinWithoutAPIAccessRefusesScope(t *testing.T) {
	stored := map[string]map[string]interface{}{
		"pinned before the key existed": nil,
		"key stored as false":           {script.MetaPinAPIAccess: false},
		"key stored as a string":        {script.MetaPinAPIAccess: "true"},
	}
	for name, extra := range stored {
		t.Run(name, func(t *testing.T) {
			f := newPinFixture(t)
			f.storedPinnedEntry(t, f.put(t, "msp", "clean", "echo ok\n"), extra)
			q := f.queue(t)
			q.SetPrivilegeScopeLookup(func(context.Context, string, *script.VersionedScript) ([]string, error) {
				return []string{"steward:read-scripts"}, nil
			})

			prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
			require.ErrorIs(t, err, script.ErrAPIScopeNotGrantable)
			assert.Nil(t, prep)
		})
	}
}

func (f *pinFixture) del(t *testing.T, tenant, id, version string) {
	t.Helper()
	gr, err := f.repo.ForTenant(tenant)
	require.NoError(t, err)
	require.NoError(t, gr.Delete(id, version))
}

func TestQueuePin_DeletedPinnedVersionFailsPrepareWithPinMismatch(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "gone", "echo ok\n")
	q := f.queue(t)
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs)))
	got := f.dequeueOne(t, q)

	f.del(t, "msp", "gone", "1.0.0")

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", got)
	require.ErrorIs(t, err, script.ErrPinMismatch)
	assert.Nil(t, prep)
	reason, final := script.PrepareFailure(err)
	assert.True(t, final)
	assert.Equal(t, script.ReasonPinMismatch, reason)
	assert.True(t, got.Pinned())
}

func TestPrepareFailure_ClassifiesFinalAndRetryable(t *testing.T) {
	secret := errors.New("store unavailable: dial db-internal-7: connection refused")
	lookup := func(context.Context, string, *script.VersionedScript) ([]string, error) { return nil, secret }

	f := newPinFixture(t)
	vs := f.put(t, "msp", "dmg", "echo ok\n")
	q := f.queue(t)
	q.SetPrivilegeScopeLookup(lookup)

	prepare := func(e *script.QueuedExecution) error {
		require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, e))
		got := f.dequeueOne(t, q)
		_, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", got)
		require.NoError(t, q.CancelExecution(pinDevice, got.ExecutionID))
		return err
	}

	// A real damaged library entry: the stored record no longer decodes.
	key := &cfgconfig.ConfigKey{TenantID: "msp", Namespace: "scripts", Name: "dmg", Scope: "1.0.0"}
	entry, err := f.sm.GetConfigStore().GetConfig(context.Background(), key)
	require.NoError(t, err)
	entry.Data = []byte("{not: [valid yaml")
	require.NoError(t, f.sm.GetConfigStore().StoreConfig(context.Background(), entry))
	damagedErr := prepare(pinned("d1", "msp", vs))
	require.ErrorIs(t, damagedErr, script.ErrPinMismatch)
	require.ErrorIs(t, damagedErr, script.ErrStoredScriptDamaged, "the cause stays wrapped")
	reason, final := script.PrepareFailure(damagedErr)
	assert.True(t, final)
	assert.Equal(t, script.ReasonPinMismatch, reason)

	// A definite scope refusal: the queued metadata names a scope.
	f2 := newPinFixture(t)
	vs2 := f2.put(t, "msp", "scoped", "echo ok\n")
	q2 := f2.queue(t)
	withScope := pinnedNoAPIAccess("s1", "msp", vs2)
	withScope.Metadata = map[string]interface{}{"required_api_scope": []string{"workflow:run"}}
	require.NoError(t, q2.QueueStepExecution(script.NewStepCapability(), pinDevice, withScope))
	_, scopeErr := q2.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f2.dequeueOne(t, q2))
	require.ErrorIs(t, scopeErr, script.ErrAPIScopeNotGrantable)
	reason, final = script.PrepareFailure(scopeErr)
	assert.True(t, final)
	assert.Equal(t, script.ReasonScopeDenied, reason)

	// A failed privilege lookup still fails closed but is not final.
	f3 := newPinFixture(t)
	vs3 := f3.put(t, "msp", "looked", "echo ok\n")
	q3 := f3.queue(t)
	q3.SetPrivilegeScopeLookup(lookup)
	require.NoError(t, q3.QueueStepExecution(script.NewStepCapability(), pinDevice, pinnedNoAPIAccess("l1", "msp", vs3)))
	prep, lookupErr := q3.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f3.dequeueOne(t, q3))
	require.ErrorIs(t, lookupErr, script.ErrAPIScopeNotGrantable)
	assert.Nil(t, prep)
	reason, final = script.PrepareFailure(lookupErr)
	assert.False(t, final)
	assert.Empty(t, reason)

	// Plain errors, a guard failure and nil are not final.
	for _, e := range []error{secret, script.ErrGuardFailed, context.Canceled, nil} {
		reason, final = script.PrepareFailure(e)
		assert.False(t, final)
		assert.Empty(t, reason)
	}
	assert.True(t, strings.HasPrefix(script.ReasonPinMismatch, "not delivered: "))
	assert.True(t, strings.HasPrefix(script.ReasonScopeDenied, "not delivered: "))
}

func TestRetryNotDeliveredText_SaysAnEarlierAttemptRan(t *testing.T) {
	for _, reason := range []string{script.ReasonPinMismatch, script.ReasonScopeDenied} {
		text := script.RetryNotDeliveredText(reason)
		assert.True(t, strings.HasPrefix(text, "retry not delivered: an earlier attempt ran on the device and failed; "))
		assert.False(t, strings.HasPrefix(text, "not delivered: "), "no first-attempt claim")
		assert.NotContains(t, text, "nothing")
	}
}

func TestQueuePin_DifferentPinnedVersionOrHashIsNotDeduplicated(t *testing.T) {
	ctx := context.Background()

	t.Run("different pinned versions", func(t *testing.T) {
		f := newPinFixture(t)
		v1 := f.put(t, "msp", "dup", "echo one\n")
		gr, err := f.repo.ForTenant("msp")
		require.NoError(t, err)
		next := pinScript("dup", "echo two\n")
		next.Metadata.Version = &script.Version{Major: 1, Minor: 1}
		require.NoError(t, gr.Update(next))
		v11, err := gr.Get("dup", "1.1.0")
		require.NoError(t, err)

		q := f.queue(t)
		require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", v1)))
		require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e2", "msp", v11)))

		got, err := q.DequeueForDevice(pinDevice)
		require.NoError(t, err)
		require.Len(t, got, 2)
		content := map[string]string{}
		for _, e := range got {
			prep, err := q.PrepareExecutionForDevice(ctx, pinDevice, "client-1", e)
			require.NoError(t, err)
			content[prep.ScriptVersion] = prep.ScriptContent
		}
		assert.Equal(t, map[string]string{"1.0.0": "echo one\n", "1.1.0": "echo two\n"}, content)
	})

	t.Run("same version string, different approval hash", func(t *testing.T) {
		f := newPinFixture(t)
		a := f.put(t, "msp-a", "dup", "echo a\n")
		b := f.put(t, "msp-b", "dup", "echo b\n")
		q := f.queue(t)
		require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp-a", a)))
		require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e2", "msp-b", b)))
		got, err := q.DequeueForDevice(pinDevice)
		require.NoError(t, err)
		require.Len(t, got, 2)
		content := map[string]bool{}
		for _, e := range got {
			prep, err := q.PrepareExecutionForDevice(ctx, pinDevice, "client-1", e)
			require.NoError(t, err)
			content[prep.ScriptContent] = true
		}
		assert.Equal(t, map[string]bool{"echo a\n": true, "echo b\n": true}, content)
	})

	t.Run("identical pin is still a duplicate", func(t *testing.T) {
		f := newPinFixture(t)
		vs := f.put(t, "msp", "dup", "echo one\n")
		q := f.queue(t)
		require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs)))
		require.ErrorIs(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e2", "msp", vs)), script.ErrDuplicateExecution)
		assert.Equal(t, 1, q.GetQueueDepth(pinDevice))
	})

	t.Run("unpinned key is the plain parameter hash", func(t *testing.T) {
		f := newPinFixture(t)
		q := f.queue(t)
		params := map[string]string{"k": "v"}
		qe := &script.QueuedExecution{ExecutionID: "u1", ScriptRef: "dup", ScriptID: "dup", Shell: script.ShellBash, Timeout: time.Minute, Parameters: params}
		require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe))
		entries, err := f.store.List(pinDevice)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		assert.Equal(t, script.ComputeParamHash("dup", pinDevice, params, qe.Kind, qe.Action), entries[0].ParamHash)
	})
}

// TestQueueOrigin_SurvivesRestartAndCannotBeForged: the run origin an entry is queued
// with (WithOrigin, Epic #6900) is stored under a reserved key, read back after a
// restart over the same store, kept by a retry copy, and never taken from raw Metadata.
func TestQueueOrigin_SurvivesRestartAndCannotBeForged(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	origin := business.RunOrigin{Kind: business.RunOriginTrigger, ID: "trig-1", Tenant: "msp", Owner: "alice"}
	q1 := f.queue(t)
	require.NoError(t, q1.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e1", "msp", vs).WithOrigin(origin)))
	require.NoError(t, q1.QueueStepExecution(script.NewStepCapability(), pinDevice, &script.QueuedExecution{
		ExecutionID: "e2", ScriptRef: "inline", Shell: script.ShellBash}))

	q2 := f.queue(t)
	got := map[string]*script.QueuedExecution{}
	for _, qe := range q2.PeekForDevice(pinDevice) {
		got[qe.ExecutionID] = qe
	}
	require.Len(t, got, 2)
	o, recorded := got["e1"].RunOrigin()
	assert.True(t, recorded)
	assert.Equal(t, origin, o)
	o, recorded = got["e2"].RunOrigin()
	assert.False(t, recorded, "an entry queued without an origin records none")
	assert.False(t, o.Known())

	o, recorded = got["e1"].RetryCopy("e1-retry").RunOrigin()
	assert.True(t, recorded)
	assert.Equal(t, origin, o, "a retry keeps the run's origin")

	forged := &script.QueuedExecution{ExecutionID: "e3", ScriptRef: "clean", Shell: script.ShellBash,
		Metadata: map[string]interface{}{script.MetaRunOrigin: business.EncodeRunOrigin(origin)}}
	require.ErrorIs(t, q2.QueueStepExecution(script.NewStepCapability(), pinDevice, forged), script.ErrReservedMetadataKey)

	// WithOrigin records only a known origin.
	damaged := &script.QueuedExecution{ExecutionID: "e4", ScriptRef: "clean", Shell: script.ShellBash}
	require.NoError(t, q2.QueueStepExecution(script.NewStepCapability(), pinDevice, damaged.WithOrigin(business.RunOrigin{Kind: business.RunOriginGrant, ID: "g"})))
	for _, qe := range q2.PeekForDevice(pinDevice) {
		if qe.ExecutionID == "e4" {
			_, recorded := qe.RunOrigin()
			assert.False(t, recorded, "an origin that is not known is not recorded")
		}
	}
}

// TestQueueDedup_CoversTheRunOrigin: the de-duplication key covers who the run is for
// (Epic #6900), so a person's run now is not dropped as a duplicate of a schedule's
// queued entry, while repeat runs of one origin still de-duplicate.
func TestQueueDedup_CoversTheRunOrigin(t *testing.T) {
	authorized := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	trigger := func(started time.Time, authorizedAt time.Time) business.RunOrigin {
		return business.RunOrigin{Kind: business.RunOriginTrigger, ID: "trig-1", Tenant: "msp", Owner: "owner-o",
			StartedAt: started, AuthorizedAt: authorizedAt}
	}
	person := func(id string) business.RunOrigin {
		return business.RunOrigin{Kind: business.RunOriginPerson, ID: id, StartedAt: time.Now()}
	}
	queue := func(q *script.ExecutionQueue, id string, vs *script.VersionedScript, o *business.RunOrigin) error {
		qe := pinned(id, "msp", vs)
		if o != nil {
			qe.WithOrigin(*o)
		}
		return q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe)
	}
	setup := func(t *testing.T) (*pinFixture, *script.ExecutionQueue, *script.VersionedScript) {
		f := newPinFixture(t)
		vs := f.put(t, "msp", "dup", "echo one\n")
		return f, f.queue(t), vs
	}

	t.Run("a person's run now beside a schedule's entry, and a revocation cancels only the schedule's", func(t *testing.T) {
		_, q, vs := setup(t)
		tr := trigger(time.Now(), authorized)
		p := person("alice")
		require.NoError(t, queue(q, "e-trigger", vs, &tr))
		require.NoError(t, queue(q, "e-person", vs, &p))
		assert.Equal(t, 2, q.GetQueueDepth(pinDevice))

		require.NoError(t, q.CancelExecution(pinDevice, "e-trigger"))
		left := q.PeekForDevice(pinDevice)
		require.Len(t, left, 1)
		assert.Equal(t, "e-person", left[0].ExecutionID)
	})

	t.Run("a repeat fire of one set-up is a duplicate", func(t *testing.T) {
		_, q, vs := setup(t)
		a, b := trigger(time.Now(), authorized), trigger(time.Now().Add(time.Hour), authorized)
		require.NoError(t, queue(q, "e1", vs, &a))
		require.ErrorIs(t, queue(q, "e2", vs, &b), script.ErrDuplicateExecution)
	})

	t.Run("a trigger set up again is separate", func(t *testing.T) {
		_, q, vs := setup(t)
		a, b := trigger(time.Now(), authorized), trigger(time.Now(), authorized.Add(time.Second))
		require.NoError(t, queue(q, "e1", vs, &a))
		require.NoError(t, queue(q, "e2", vs, &b))
	})

	t.Run("one person twice is a duplicate, two people are not", func(t *testing.T) {
		_, q, vs := setup(t)
		p1, p2, q1 := person("alice"), person("alice"), person("bob")
		require.NoError(t, queue(q, "e1", vs, &p1))
		require.ErrorIs(t, queue(q, "e2", vs, &p2), script.ErrDuplicateExecution)
		require.NoError(t, queue(q, "e3", vs, &q1))
	})

	t.Run("a trigger run now by different people is separate", func(t *testing.T) {
		_, q, vs := setup(t)
		by := func(id string) *business.RunOrigin { p := person(id); return &p }
		a, b := trigger(time.Now(), authorized), trigger(time.Now(), authorized)
		a.By, b.By = by("alice"), by("bob")
		require.NoError(t, queue(q, "e1", vs, &a))
		require.NoError(t, queue(q, "e2", vs, &b))
	})

	t.Run("no origin keeps the key it always had", func(t *testing.T) {
		f, q, vs := setup(t)
		require.NoError(t, queue(q, "e1", vs, nil))
		entries, err := f.store.List(pinDevice)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		qe := pinned("x", "msp", vs)
		base := script.ComputeParamHash("dup", pinDevice, qe.Parameters, qe.Kind, qe.Action)
		want := script.ApprovalDigest("cfgms/queue-dedup/pinned/v1", base, "msp", "1.0.0", script.ScriptApprovalHash("msp", vs))
		assert.Equal(t, want, entries[0].ParamHash)
	})
}

// TestQueueDedup_CoversThePersonRunSignatureNonce: an entry that carries a person's
// run signature also covers its single-use nonce (Epic #6900), so a new signed run
// is never dropped as a duplicate of an earlier entry of the same script,
// parameters and person that is unsigned or signed with another nonce. An entry
// without a signature, a retry copy included, keeps the key it had before.
func TestQueueDedup_CoversThePersonRunSignatureNonce(t *testing.T) {
	alice := business.RunOrigin{Kind: business.RunOriginPerson, ID: "alice", StartedAt: time.Now()}
	entry := func(id string, vs *script.VersionedScript, nonce string) *script.QueuedExecution {
		qe := pinned(id, "msp", vs).WithOrigin(alice)
		qe.Metadata = map[string]interface{}{"job_id": "job-" + id}
		if nonce != "" {
			script.StampPersonRunSignature(qe.Metadata, &script.PersonRunSignature{
				RunSignature: business.RunSignature{ScriptID: "dup", Nonce: nonce}})
		}
		return qe
	}
	setup := func(t *testing.T) (*pinFixture, *script.ExecutionQueue, *script.VersionedScript) {
		f := newPinFixture(t)
		return f, f.queue(t), f.put(t, "msp", "dup", "echo one\n")
	}
	queue := func(q *script.ExecutionQueue, qe *script.QueuedExecution) error {
		return q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe)
	}
	unsignedKey := func(vs *script.VersionedScript) string {
		qe := pinned("x", "msp", vs)
		base := script.ComputeParamHash("dup", pinDevice, qe.Parameters, qe.Kind, qe.Action)
		pinnedKey := script.ApprovalDigest("cfgms/queue-dedup/pinned/v1", base, "msp", "1.0.0", script.ScriptApprovalHash("msp", vs))
		return script.ApprovalDigest("cfgms/queue-dedup/with-origin/v1", pinnedKey, alice.Kind, alice.ID, alice.Tenant,
			alice.Owner, alice.Permission, alice.AuthorizedAt.UTC().Format(time.RFC3339Nano), "by:none")
	}
	keyOf := func(t *testing.T, f *pinFixture, executionID string) string {
		entries, err := f.store.List(pinDevice)
		require.NoError(t, err)
		for _, e := range entries {
			if e.ExecutionID == executionID {
				return e.ParamHash
			}
		}
		t.Fatalf("no entry %s", executionID)
		return ""
	}

	t.Run("a signed run beside an unsigned entry of the same person is separate", func(t *testing.T) {
		f, q, vs := setup(t)
		require.NoError(t, queue(q, entry("e-unsigned", vs, "")))
		require.NoError(t, queue(q, entry("e-signed", vs, "nonce-1")))
		assert.Equal(t, unsignedKey(vs), keyOf(t, f, "e-unsigned"), "an unsigned entry keeps the key it had")
		assert.Equal(t, script.ApprovalDigest("cfgms/queue-dedup/person-run/v1", unsignedKey(vs), "nonce-1"),
			keyOf(t, f, "e-signed"))
	})

	t.Run("runs signed with different nonces are separate, one nonce twice is a duplicate", func(t *testing.T) {
		_, q, vs := setup(t)
		require.NoError(t, queue(q, entry("e1", vs, "nonce-1")))
		require.NoError(t, queue(q, entry("e2", vs, "nonce-2")))
		require.ErrorIs(t, queue(q, entry("e3", vs, "nonce-2")), script.ErrDuplicateExecution)
	})

	t.Run("two unsigned runs of one person are still a duplicate", func(t *testing.T) {
		_, q, vs := setup(t)
		require.NoError(t, queue(q, entry("e1", vs, "")))
		require.ErrorIs(t, queue(q, entry("e2", vs, "")), script.ErrDuplicateExecution)
	})

	t.Run("a retry copy of a signed entry has the unsigned key", func(t *testing.T) {
		f, q, vs := setup(t)
		require.NoError(t, queue(q, entry("e1", vs, "nonce-1")))
		first := f.dequeueOne(t, q)
		require.NoError(t, q.AcknowledgeCompletion(first.ExecutionID, pinDevice, script.QueueStateFailed, nil))
		require.NoError(t, q.QueueExecution(pinDevice, first.RetryCopy("e2")))
		assert.Equal(t, unsignedKey(vs), keyOf(t, f, "e2"))
	})
}
