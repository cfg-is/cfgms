// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// The API scope of a pinned execution is decided at every dispatch from the
// pinned content's permission lists (Epic #6900): prepare asks the registered
// APIScopeLookup and hands the answer to the dispatcher in PreparedExecution.

// scopeLookup is an APIScopeLookup over a list the test changes, recording every
// request it answers.
type scopeLookup struct {
	mu    sync.Mutex
	scope []string
	err   error
	reqs  []script.APIScopeRequest
}

func (l *scopeLookup) set(scope []string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.scope, l.err = scope, err
}

func (l *scopeLookup) lookup(_ context.Context, req script.APIScopeRequest) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, req)
	return append([]string(nil), l.scope...), l.err
}

func (l *scopeLookup) requests() []script.APIScopeRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]script.APIScopeRequest(nil), l.reqs...)
}

var scopeWorkflow = &script.ContentScopeWorkflow{OwnerTenant: "msp", ID: "wf-1", Version: "1.0.0", ContentHash: "abc123"}

func stepPinned(execID, owner string, vs *script.VersionedScript, wf *script.ContentScopeWorkflow) *script.QueuedExecution {
	return (&script.QueuedExecution{
		ExecutionID: execID, ScriptID: vs.Metadata.ID, ScriptRef: vs.Metadata.ID,
		Shell: script.ShellBash, Timeout: time.Minute,
	}).WithPinStepScope(owner, vs.Metadata.Version.String(), script.ScriptApprovalHash(owner, vs), wf)
}

func scriptPinned(execID, owner string, vs *script.VersionedScript) *script.QueuedExecution {
	return (&script.QueuedExecution{
		ExecutionID: execID, ScriptID: vs.Metadata.ID, ScriptRef: vs.Metadata.ID,
		Shell: script.ShellBash, Timeout: time.Minute,
	}).WithPinScriptScopeForTest(owner, vs.Metadata.Version.String(), script.ScriptApprovalHash(owner, vs))
}

func (f *pinFixture) prepareOne(t *testing.T, q *script.ExecutionQueue) (*script.PreparedExecution, error) {
	t.Helper()
	return q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", f.dequeueOne(t, q))
}

func TestQueueScope_StepPinAsksTheLookupAtEveryDispatch(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "scoped", "echo ok\n")
	l := &scopeLookup{scope: []string{"steward:list", "runs:read"}}
	q := f.queue(t)
	q.SetAPIScopeLookup(l.lookup)
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, stepPinned("e1", "msp", vs, scopeWorkflow)))

	// A restart over the same store: the pin and its workflow survive.
	q = f.queue(t)
	q.SetAPIScopeLookup(l.lookup)
	first := f.dequeueOne(t, q)
	prep, err := q.PrepareExecutionForDevice(context.Background(), pinDevice, "client-1", first)
	require.NoError(t, err)
	assert.True(t, prep.APIScopeDecided)
	assert.Equal(t, []string{"steward:list", "runs:read"}, prep.APIScope)
	reqs := l.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "msp", reqs[0].ScriptOwner)
	assert.True(t, reqs[0].Step)
	assert.Equal(t, scopeWorkflow, reqs[0].Workflow)
	require.NotNil(t, reqs[0].Script)
	assert.Equal(t, "1.0.0", reqs[0].Script.Metadata.Version.String())

	// The list is narrowed before the retry is dispatched: the retry holds the
	// narrowed scope, decided again.
	l.set([]string{"runs:read"}, nil)
	require.NoError(t, q.AcknowledgeCompletion(first.ExecutionID, pinDevice, script.QueueStateFailed, nil))
	require.NoError(t, q.QueueExecution(pinDevice, first.RetryCopy("e2")))
	prep, err = f.prepareOne(t, q)
	require.NoError(t, err)
	assert.Equal(t, []string{"runs:read"}, prep.APIScope)
	assert.Equal(t, scopeWorkflow, l.requests()[1].Workflow, "a retry keeps the pinned workflow version")
}

func TestQueueScope_StepPinWithoutWorkflowAndScriptPin(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "scoped", "echo ok\n")
	l := &scopeLookup{scope: []string{}}
	q := f.queue(t)
	q.SetAPIScopeLookup(l.lookup)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, stepPinned("e1", "msp", vs, nil)))
	prep, err := f.prepareOne(t, q)
	require.NoError(t, err)
	assert.NotNil(t, prep.APIScope, "a decided scope is never nil")
	assert.Empty(t, prep.APIScope)
	require.NoError(t, q.CancelExecution(pinDevice, "e1"))

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, scriptPinned("e2", "msp", vs)))
	_, err = f.prepareOne(t, q)
	require.NoError(t, err)

	reqs := l.requests()
	require.Len(t, reqs, 2)
	assert.True(t, reqs[0].Step, "a step whose workflow names no list is still a step")
	assert.Nil(t, reqs[0].Workflow)
	assert.False(t, reqs[1].Step, "a script run outside a workflow")
	assert.Nil(t, reqs[1].Workflow)
}

func TestQueueScope_GuardDoesNotTakeAContentScopeAway(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "scoped", "echo ok\n")
	l := &scopeLookup{scope: []string{"steward:list"}}
	q := f.queue(t)
	q.SetAPIScopeLookup(l.lookup)
	q.SetGuardResolver(func(context.Context, string, string) error { return nil })
	// The legacy no-API lookup would refuse the script; a content scope never asks it.
	q.SetPrivilegeScopeLookup(func(context.Context, string, *script.VersionedScript) ([]string, error) {
		return []string{"steward:list"}, nil
	})
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, scriptPinned("e1", "msp", vs).WithGuard("run-1", "grant-1")))

	peek := q.PeekForDevice(pinDevice)
	require.Len(t, peek, 1)
	assert.Equal(t, "script", peek[0].Metadata[script.MetaPinAPIScope])
	assert.NotContains(t, peek[0].Metadata, script.MetaPinAPIAccess)

	prep, err := f.prepareOne(t, q)
	require.NoError(t, err)
	assert.Equal(t, []string{"steward:list"}, prep.APIScope)
}

func TestQueueScope_UndecidableScopeStaysQueuedDamagedFailsForGood(t *testing.T) {
	secret := errors.New("store unavailable: dial db-internal-7: connection refused")
	cases := map[string]struct {
		register bool
		err      error
		wantIs   error
		final    bool
	}{
		"no lookup registered": {register: false, wantIs: script.ErrAPIScopeUnavailable},
		"lookup read fails":    {register: true, err: secret, wantIs: script.ErrAPIScopeUnavailable},
		"list record damaged": {register: true, err: fmt.Errorf("%w: decode", script.ErrAPIScopeRecordDamaged),
			wantIs: script.ErrAPIScopeRecordDamaged, final: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPinFixture(t)
			vs := f.put(t, "msp", "scoped", "echo ok\n")
			q := f.queue(t)
			if tc.register {
				q.SetAPIScopeLookup((&scopeLookup{err: tc.err}).lookup)
			}
			require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, stepPinned("e1", "msp", vs, scopeWorkflow)))
			prep, err := f.prepareOne(t, q)
			require.ErrorIs(t, err, tc.wantIs)
			assert.Nil(t, prep)
			reason, final := script.PrepareFailure(err)
			assert.Equal(t, tc.final, final)
			if tc.final {
				assert.Equal(t, script.ReasonScopeDamaged, reason)
				assert.NotContains(t, reason, "db-internal")
			} else {
				assert.Empty(t, reason)
			}
		})
	}
}

func TestQueueScope_DamagedStoredScopeKeysFailForGood(t *testing.T) {
	wf := map[string]interface{}{
		script.MetaPinWorkflowOwner: "msp", script.MetaPinWorkflowID: "wf-1",
		script.MetaPinWorkflowVersion: "1.0.0", script.MetaPinWorkflowContentHash: "abc",
	}
	with := func(base map[string]interface{}, more map[string]interface{}) map[string]interface{} {
		out := map[string]interface{}{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	cases := map[string]map[string]interface{}{
		"unknown scope value":            {script.MetaPinAPIScope: "everything"},
		"scope together with api access": {script.MetaPinAPIScope: "step", script.MetaPinAPIAccess: true},
		"workflow keys on a script pin":  with(wf, map[string]interface{}{script.MetaPinAPIScope: "script"}),
		"workflow keys without a scope":  wf,
		"incomplete workflow keys":       {script.MetaPinAPIScope: "step", script.MetaPinWorkflowOwner: "msp"},
		"empty workflow key":             with(wf, map[string]interface{}{script.MetaPinAPIScope: "step", script.MetaPinWorkflowContentHash: ""}),
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPinFixture(t)
			f.storedPinnedEntry(t, f.put(t, "msp", "clean", "echo ok\n"), extra)
			q := f.queue(t)
			q.SetAPIScopeLookup((&scopeLookup{scope: []string{"steward:list"}}).lookup)
			prep, err := f.prepareOne(t, q)
			require.ErrorIs(t, err, script.ErrAPIScopeRecordDamaged)
			assert.Nil(t, prep)
			reason, final := script.PrepareFailure(err)
			assert.True(t, final)
			assert.Equal(t, script.ReasonScopeDamaged, reason)
		})
	}

	t.Run("complete step keys prepare", func(t *testing.T) {
		f := newPinFixture(t)
		f.storedPinnedEntry(t, f.put(t, "msp", "clean", "echo ok\n"), with(wf, map[string]interface{}{script.MetaPinAPIScope: "step"}))
		q := f.queue(t)
		l := &scopeLookup{scope: []string{"steward:list"}}
		q.SetAPIScopeLookup(l.lookup)
		prep, err := f.prepareOne(t, q)
		require.NoError(t, err)
		assert.Equal(t, []string{"steward:list"}, prep.APIScope)
		assert.Equal(t, &script.ContentScopeWorkflow{OwnerTenant: "msp", ID: "wf-1", Version: "1.0.0", ContentHash: "abc"}, l.requests()[0].Workflow)
	})
}

func TestQueueScope_IncompleteWorkflowRejectedAtQueue(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "scoped", "echo ok\n")
	q := f.queue(t)
	err := q.QueueStepExecution(script.NewStepCapability(), pinDevice, stepPinned("e1", "msp", vs, &script.ContentScopeWorkflow{OwnerTenant: "msp", ID: "wf-1"}))
	require.ErrorIs(t, err, script.ErrPinMismatch)
	assert.Zero(t, q.GetQueueDepth(pinDevice))
}

// A WithPin execution keeps the scope it was queued with, narrowed at dispatch to
// what the script version's list allows now: never widened past either.
func TestQueueScope_QueuedScopeIsNarrowedAtDispatch(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "scoped", "echo ok\n")
	l := &scopeLookup{scope: []string{"runs:read", "steward:list", "workflow:read"}}
	q := f.queue(t)
	q.SetAPIScopeLookup(l.lookup)

	qe := pinned("e1", "msp", vs)
	qe.Metadata = map[string]interface{}{"required_api_scope": []string{"steward:list", "runs:read"}}
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, qe))
	l.set([]string{"runs:read", "workflow:read"}, nil)
	prep, err := f.prepareOne(t, q)
	require.NoError(t, err)
	assert.Equal(t, []string{"runs:read"}, prep.APIScope, "narrowed by the list, never widened past the queued scope")
	require.Len(t, l.requests(), 1)
	assert.False(t, l.requests()[0].Step)
	require.NoError(t, q.CancelExecution(pinDevice, "e1"))

	// A WithPin execution that names no scope never asks and holds none.
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, pinned("e2", "msp", vs)))
	prep, err = f.prepareOne(t, q)
	require.NoError(t, err)
	assert.True(t, prep.APIScopeDecided)
	assert.Empty(t, prep.APIScope)
	assert.Len(t, l.requests(), 1)
}

func TestQueueScope_DifferentWorkflowVersionsAreNotDeduplicated(t *testing.T) {
	f := newPinFixture(t)
	vs := f.put(t, "msp", "scoped", "echo ok\n")
	q := f.queue(t)
	other := *scopeWorkflow
	other.Version = "1.1.0"
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, stepPinned("e1", "msp", vs, scopeWorkflow)))
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, stepPinned("e2", "msp", vs, &other)))
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, stepPinned("e3", "msp", vs, nil)))
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, scriptPinned("e4", "msp", vs)))
	require.ErrorIs(t, q.QueueStepExecution(script.NewStepCapability(), pinDevice, stepPinned("e5", "msp", vs, scopeWorkflow)), script.ErrDuplicateExecution)
	assert.Equal(t, 4, q.GetQueueDepth(pinDevice))
}

func TestMetaStringSlice(t *testing.T) {
	m := map[string]interface{}{
		"strings": []string{"a", "b"},
		"json":    []interface{}{"a", 1, "", "b"},
		"other":   "a",
	}
	assert.Equal(t, []string{"a", "b"}, script.MetaStringSlice(m, "strings"))
	assert.Equal(t, []string{"a", "b"}, script.MetaStringSlice(m, "json"))
	assert.Nil(t, script.MetaStringSlice(m, "other"))
	assert.Nil(t, script.MetaStringSlice(m, "missing"))
	assert.Nil(t, script.MetaStringSlice(nil, "missing"))
}
