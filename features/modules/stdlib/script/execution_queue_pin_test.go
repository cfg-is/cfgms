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
	q := script.NewExecutionQueue(nil, nil, 0, "", f.store, f.repo, 0)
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

	require.NoError(t, q.QueueExecution(pinDevice, pinned("e1", "msp", vs)))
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
	require.NoError(t, q.QueueExecution(pinDevice, pinned("e1", "msp", vs)))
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
	require.NoError(t, q.QueueExecution(pinDevice, pinned("e1", "msp", vs)))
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
	q.SetPrivilegeScopeLookup(func(_ context.Context, _, _ string) ([]string, error) {
		return scope.Load().([]string), nil
	})
	q.SetGuardResolver(func(context.Context, string, string) error { return nil })
	require.NoError(t, q.QueueExecution(pinDevice, pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")))
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	require.Len(t, got, 1)

	scope.Store([]string{"steward:read-scripts"})

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", got[0])
	require.ErrorIs(t, err, script.ErrAPIScopeNotGrantable)
	assert.Nil(t, prep)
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
	require.NoError(t, q.QueueExecution(pinDevice, guarded("e1")))
	live.Store(false)
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, 0, q.GetQueueDepth(pinDevice))

	// Failure just before dispatch.
	live.Store(true)
	require.NoError(t, q.QueueExecution(pinDevice, guarded("e2")))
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
	require.NoError(t, q1.QueueExecution(pinDevice, pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")))

	// Rebuilt over the same durable store, with a resolver that reports revocation.
	q2 := f.queue(t)
	q2.SetGuardResolver(func(context.Context, string, string) error { return errors.New("run ended") })
	got, err := q2.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, 0, q2.GetQueueDepth(pinDevice))

	// A guard reference with no resolver registered fails closed.
	require.NoError(t, q2.QueueExecution(pinDevice, pinned("e2", "msp", vs).WithGuard("run-2", "grant-2")))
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
	require.NoError(t, q1.QueueExecution(pinDevice, pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")))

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
		require.ErrorIs(t, q.QueueExecution(pinDevice, qe), script.ErrReservedMetadataKey, key)
	}

	// Metadata built from workflow-controlled values cannot smuggle a key in.
	workflowName := "guard_run_id"
	qe := &script.QueuedExecution{
		ExecutionID: "e-wf", ScriptRef: "clean", Shell: script.ShellBash,
		Metadata: map[string]interface{}{"workflow_name": workflowName, workflowName: "run-x"},
	}
	require.ErrorIs(t, q.QueueExecution(pinDevice, qe), script.ErrReservedMetadataKey)
	assert.Equal(t, 0, q.GetQueueDepth(pinDevice))
}

func TestQueuePin_IncompletePinRejectedAtQueue(t *testing.T) {
	f := newPinFixture(t)
	q := f.queue(t)
	qe := (&script.QueuedExecution{ExecutionID: "e1", ScriptRef: "clean", Shell: script.ShellBash}).WithPin("msp", "", "h")
	require.ErrorIs(t, q.QueueExecution(pinDevice, qe), script.ErrPinMismatch)
}

func TestQueuePin_NeverMintsAnAPIKey(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	q.SetGuardResolver(func(context.Context, string, string) error { return nil })
	qe := pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")
	qe.GenerateAPIKey = true
	require.NoError(t, q.QueueExecution(pinDevice, qe))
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

func (f *pinFixture) keyedQueue(t *testing.T) *script.ExecutionQueue {
	t.Helper()
	km := script.NewEphemeralKeyManager()
	t.Cleanup(km.Stop)
	q := script.NewExecutionQueue(nil, km, 0, "", f.store, f.repo, 0)
	t.Cleanup(q.Stop)
	return q
}

func (f *pinFixture) dequeueOne(t *testing.T, q *script.ExecutionQueue) *script.QueuedExecution {
	t.Helper()
	got, err := q.DequeueForDevice(pinDevice)
	require.NoError(t, err)
	require.Len(t, got, 1)
	return got[0]
}

func TestQueuePin_UnguardedPinMintsAPIKey(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.keyedQueue(t)
	qe := pinned("e1", "msp", vs)
	qe.GenerateAPIKey = true
	require.NoError(t, q.QueueExecution(pinDevice, qe))

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
	require.NoError(t, err)
	assert.NotEmpty(t, prep.Environment["CFGMS_API_KEY"])
	assert.Equal(t, prep.EphemeralKey, prep.Environment["CFGMS_API_KEY"])
	assert.Equal(t, "echo ok\n", prep.ScriptContent)
	assert.Equal(t, "1.0.0", prep.ScriptVersion)
}

func TestQueuePin_UnguardedPinWithAPIScopePrepares(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	q.SetPrivilegeScopeLookup(func(context.Context, string, string) ([]string, error) {
		return []string{"steward:read-scripts"}, nil
	})
	qe := pinned("e1", "msp", vs)
	qe.Metadata = map[string]interface{}{"required_api_scope": []string{"steward:read-scripts"}}
	require.NoError(t, q.QueueExecution(pinDevice, qe))

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
	require.NoError(t, err)
	assert.Equal(t, "echo ok\n", prep.ScriptContent)
}

func retryFixture(vs *script.VersionedScript) *script.QueuedExecution {
	qe := pinned("e1", "msp", vs)
	qe.Parameters = map[string]string{"p": "1"}
	qe.Environment = map[string]string{"E": "v"}
	qe.GenerateAPIKey = true
	qe.APIKeyTTL = time.Minute
	qe.ExecutionContext = script.ExecutionContextLoggedInUser
	qe.Metadata = map[string]interface{}{"job_id": "j1"}
	return qe
}

func (f *pinFixture) requeue(t *testing.T, q *script.ExecutionQueue, qe *script.QueuedExecution, newID string) *script.QueuedExecution {
	t.Helper()
	require.NoError(t, q.QueueExecution(pinDevice, qe))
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
	require.NoError(t, q.QueueExecution(pinDevice, retryFixture(vs)))
	orig := f.dequeueOne(t, q)
	require.False(t, orig.QueuedAt.IsZero())

	c := orig.RetryCopy("e2")
	assert.Equal(t, "e2", c.ExecutionID)
	assert.Equal(t, orig.ScriptRef, c.ScriptRef)
	assert.Equal(t, orig.Shell, c.Shell)
	assert.Equal(t, orig.Timeout, c.Timeout)
	assert.Equal(t, orig.Parameters, c.Parameters)
	assert.Equal(t, orig.Environment, c.Environment)
	assert.True(t, c.GenerateAPIKey)
	assert.Equal(t, orig.APIKeyTTL, c.APIKeyTTL)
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

func TestQueuePin_NoAPIAccessPinRefusesAPIKey(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.keyedQueue(t)
	qe := pinnedNoAPIAccess("e1", "msp", vs)
	qe.GenerateAPIKey = true
	require.NoError(t, q.QueueExecution(pinDevice, qe))

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
	require.ErrorIs(t, err, script.ErrAPIScopeNotGrantable)
	assert.Nil(t, prep)
}

func TestQueuePin_NoAPIAccessPinRefusesAPIScope(t *testing.T) {
	noLookup := func(context.Context, string, string) ([]string, error) { return nil, nil }
	cases := map[string]struct {
		metadata map[string]interface{}
		lookup   script.PrivilegeScopeLookup
	}{
		"scope in the queued metadata": {
			metadata: map[string]interface{}{"required_api_scope": []string{"steward:read-scripts"}},
			lookup:   noLookup,
		},
		"script requires a scope now": {
			lookup: func(context.Context, string, string) ([]string, error) {
				return []string{"steward:read-scripts"}, nil
			},
		},
		"scope lookup fails": {
			lookup: func(context.Context, string, string) ([]string, error) {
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
			require.NoError(t, q.QueueExecution(pinDevice, qe))

			prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
			require.ErrorIs(t, err, script.ErrAPIScopeNotGrantable)
			assert.Nil(t, prep)
		})
	}
}

func TestQueuePin_NoAPIAccessPinWithoutKeyOrScopeDeliversPinnedVersion(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.keyedQueue(t)
	q.SetPrivilegeScopeLookup(func(context.Context, string, string) ([]string, error) { return nil, nil })
	require.NoError(t, q.QueueExecution(pinDevice, pinnedNoAPIAccess("e1", "msp", vs)))

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
	require.NoError(t, err)
	assert.Equal(t, "echo ok\n", prep.ScriptContent)
	assert.Equal(t, "1.0.0", prep.ScriptVersion)
	assert.Empty(t, prep.Environment["CFGMS_API_KEY"])
}

func TestQueuePin_NoAPIAccessPinStillRefusesAfterRestartAndRetry(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	qe := pinnedNoAPIAccess("e1", "msp", vs)
	qe.GenerateAPIKey = true
	require.NoError(t, f.keyedQueue(t).QueueExecution(pinDevice, qe))

	q := f.keyedQueue(t)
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
	qe.GenerateAPIKey = true
	require.NoError(t, f.keyedQueue(t).QueueExecution(pinDevice, qe))

	q := f.keyedQueue(t)
	first := f.dequeueOne(t, q)
	assert.Equal(t, true, first.Metadata[script.MetaPinAPIAccess])
	require.NoError(t, q.AcknowledgeCompletion(first.ExecutionID, pinDevice, script.QueueStateFailed, nil))
	require.NoError(t, q.QueueExecution(pinDevice, first.RetryCopy("e2")))

	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
	require.NoError(t, err)
	assert.NotEmpty(t, prep.Environment["CFGMS_API_KEY"])
	assert.Equal(t, "1.0.0", prep.ScriptVersion)
}

func TestQueuePin_GuardedEntryStoresNoAPIAccessKey(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "clean", "echo ok\n")
	q := f.queue(t)
	require.NoError(t, q.QueueExecution(pinDevice, pinned("e1", "msp", vs).WithGuard("run-1", "grant-1")))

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
func (f *pinFixture) storedPinnedEntry(t *testing.T, vs *script.VersionedScript, generateKey bool, extra map[string]interface{}) {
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
		GenerateAPIKey: generateKey, Metadata: meta,
	}))
}

func TestQueuePin_StoredPinWithoutAPIAccessRefusesKeyAndScope(t *testing.T) {
	stored := map[string]map[string]interface{}{
		"pinned before the key existed": nil,
		"key stored as false":           {script.MetaPinAPIAccess: false},
		"key stored as a string":        {script.MetaPinAPIAccess: "true"},
	}
	for name, extra := range stored {
		t.Run(name+"/api key", func(t *testing.T) {
			f := newPinFixture(t)
			f.storedPinnedEntry(t, f.put(t, "msp", "clean", "echo ok\n"), true, extra)
			q := f.keyedQueue(t)

			prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
			require.ErrorIs(t, err, script.ErrAPIScopeNotGrantable)
			assert.Nil(t, prep)
		})
		t.Run(name+"/api scope", func(t *testing.T) {
			f := newPinFixture(t)
			f.storedPinnedEntry(t, f.put(t, "msp", "clean", "echo ok\n"), false, extra)
			q := f.queue(t)
			q.SetPrivilegeScopeLookup(func(context.Context, string, string) ([]string, error) {
				return []string{"steward:read-scripts"}, nil
			})

			prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
			require.ErrorIs(t, err, script.ErrAPIScopeNotGrantable)
			assert.Nil(t, prep)
		})
	}
}
