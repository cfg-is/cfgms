// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// sqliteSetupManager returns a started manager over a real sqlite trigger store, and
// the store, so a second manager can reload it (a controller restart).
func sqliteSetupManager(t *testing.T) (*TriggerManagerImpl, business.TriggerStore) {
	t.Helper()
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), filepath.Join(t.TempDir(), "triggers.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	ts := sm.GetTriggerStore()
	require.NotNil(t, ts)
	mgr := restartedManager(t, ts)
	return mgr, ts
}

func restartedManager(t *testing.T, ts business.TriggerStore) *TriggerManagerImpl {
	t.Helper()
	mgr := NewControllerTriggerManager(nil, NewTestWorkflowTrigger())
	mgr.SetPersistence(ts, newTestSecretStore(t))
	require.NoError(t, mgr.Start(context.Background()))
	t.Cleanup(func() { _ = mgr.Stop(context.Background()) })
	return mgr
}

func manualTrigger(id string) *Trigger {
	return &Trigger{ID: id, Name: id, Type: TriggerTypeManual, WorkflowName: "wf"}
}

// allowAllAuthorizer accepts every set-up: it stands in for the controller's
// authorizer so the stored fields themselves can be exercised.
type allowAllAuthorizer struct{}

func (allowAllAuthorizer) AuthorizeTriggerSetup(context.Context, SetupAction, *Trigger, *Trigger) error {
	return nil
}

// recordingAuditor keeps every event; fail makes it refuse to record, and so does an
// ended request context.
type recordingAuditor struct {
	events []SetupAuditEvent
	fail   bool
}

func (a *recordingAuditor) RecordTriggerSetup(ctx context.Context, ev SetupAuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err // as a real audit store refuses a request that has ended
	}
	if a.fail {
		return errors.New("audit store down")
	}
	a.events = append(a.events, ev)
	return nil
}

func TestSetup_OwnerAndAuthorizationAreServerSet(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := contextWithTenantAndPrincipal("tenant-s", "alice")
	body := manualTrigger("own-1")
	body.Owner, body.AuthorizedBy, body.AuthorizedAt = "mallory", "mallory", time.Unix(1, 0)
	body.Attention = []string{"forged"}
	require.NoError(t, mgr.CreateTrigger(ctx, body))

	got, err := mgr.GetTrigger(ctx, "own-1")
	require.NoError(t, err)
	assert.Equal(t, "alice", got.Owner, "the owner is the creating principal, never the body")
	assert.Equal(t, "alice", got.AuthorizedBy)
	assert.WithinDuration(t, time.Now(), got.AuthorizedAt, time.Minute)
	assert.Equal(t, []string{AttentionNotPinned}, got.Attention)
	assert.Equal(t, ScopeModeOwn, got.Scope.Mode)
	assert.Equal(t, AuthorityOwner, got.Authority.Kind)

	// An update keeps the owner whatever the body says.
	upd := manualTrigger("own-1")
	upd.Owner = "mallory"
	upd.WorkflowVersion = "1.2.3"
	require.NoError(t, mgr.UpdateTrigger(ctx, upd))
	got, err = mgr.GetTrigger(ctx, "own-1")
	require.NoError(t, err)
	assert.Equal(t, "alice", got.Owner)
	assert.Empty(t, got.Attention)
}

func TestSetup_StructuralValidation(t *testing.T) {
	many := make([]string, workflow.MaxRunFanoutTargets+1)
	for i := range many {
		many[i] = fmt.Sprintf("t-%d", i)
	}
	cases := map[string]func(*Trigger){
		"mode unknown":          func(tr *Trigger) { tr.Scope = &TriggerScope{Mode: "everything"} },
		"tenants empty":         func(tr *Trigger) { tr.Scope = &TriggerScope{Mode: ScopeModeTenants} },
		"tenants duplicate":     func(tr *Trigger) { tr.Scope = &TriggerScope{Mode: ScopeModeTenants, Tenants: []string{"a", "a"}} },
		"tenants 501":           func(tr *Trigger) { tr.Scope = &TriggerScope{Mode: ScopeModeTenants, Tenants: many} },
		"tenant id empty":       func(tr *Trigger) { tr.Scope = &TriggerScope{Mode: ScopeModeTenants, Tenants: []string{""}} },
		"tenant id traversal":   func(tr *Trigger) { tr.Scope = &TriggerScope{Mode: ScopeModeTenants, Tenants: []string{"a/../b"}} },
		"tenants with own":      func(tr *Trigger) { tr.Scope = &TriggerScope{Mode: ScopeModeOwn, Tenants: []string{"a"}} },
		"tenants with desc":     func(tr *Trigger) { tr.Scope = &TriggerScope{Mode: ScopeModeClients, Tenants: []string{"a"}} },
		"kind unknown":          func(tr *Trigger) { tr.Authority = &TriggerAuthority{Kind: "root"} },
		"grant without id":      func(tr *Trigger) { tr.Authority = &TriggerAuthority{Kind: AuthorityGrant} },
		"owner with grant id":   func(tr *Trigger) { tr.Authority = &TriggerAuthority{Kind: AuthorityOwner, GrantID: "g"} },
		"version not semver":    func(tr *Trigger) { tr.WorkflowVersion = "latest" },
		"version partial":       func(tr *Trigger) { tr.WorkflowVersion = "1.2" },
		"grant id path unsafe":  func(tr *Trigger) { tr.Authority = &TriggerAuthority{Kind: AuthorityGrant, GrantID: "../g"} },
		"tenant id with spaces": func(tr *Trigger) { tr.Scope = &TriggerScope{Mode: ScopeModeTenants, Tenants: []string{"a b"}} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			mgr, _ := sqliteSetupManager(t)
			mgr.SetSetupAuthorizer(allowAllAuthorizer{})
			tr := manualTrigger("v-1")
			mutate(tr)
			err := mgr.CreateTrigger(contextWithTenantAndPrincipal("tenant-v", "alice"), tr)
			require.Error(t, err)
			if strings.HasPrefix(name, "tenant id") {
				// A malformed tenant id answers like an unknown tenant.
				assert.Same(t, ErrScopeUnavailable, err)
			} else {
				assert.ErrorIs(t, err, ErrSetupInvalid)
			}
			_, getErr := mgr.GetTrigger(contextWithTenant("tenant-v"), "v-1")
			assert.Error(t, getErr, "a refused trigger is not stored")
		})
	}
}

func TestSetup_NoAuthorizerFailsClosedForScopeAndGrant(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	ctx := contextWithTenantAndPrincipal("tenant-n", "alice")

	scoped := manualTrigger("n-1")
	scoped.Scope = &TriggerScope{Mode: ScopeModeTenants, Tenants: []string{"tenant-n"}}
	assert.ErrorIs(t, mgr.CreateTrigger(ctx, scoped), ErrSetupForbidden)

	desc := manualTrigger("n-2")
	desc.Scope = &TriggerScope{Mode: ScopeModeClients}
	assert.ErrorIs(t, mgr.CreateTrigger(ctx, desc), ErrSetupForbidden)

	granted := manualTrigger("n-3")
	granted.Authority = &TriggerAuthority{Kind: AuthorityGrant, GrantID: "g1"}
	assert.ErrorIs(t, mgr.CreateTrigger(ctx, granted), ErrSetupForbidden)

	own := manualTrigger("n-4")
	own.Scope = &TriggerScope{Mode: ScopeModeOwn}
	own.Authority = &TriggerAuthority{Kind: AuthorityOwner}
	assert.NoError(t, mgr.CreateTrigger(ctx, own))

	_, err := mgr.ClaimTrigger(ctx, "n-4", &ClaimRequest{WorkflowVersion: "1.0.0", Scope: &TriggerScope{Mode: ScopeModeClients}})
	assert.ErrorIs(t, err, ErrSetupForbidden, "claim runs the same fail-closed check")
}

func TestSetup_VariablesNeverBecomeScope(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	ctx := contextWithTenantAndPrincipal("tenant-var", "alice")
	tr := manualTrigger("var-1")
	tr.Variables = map[string]interface{}{"tenant_id": "msp-b", "tenants": []interface{}{"msp-b", "client-2"}, "scope": "descendants"}
	require.NoError(t, mgr.CreateTrigger(ctx, tr))
	got, err := mgr.GetTrigger(ctx, "var-1")
	require.NoError(t, err)
	assert.Equal(t, ScopeModeOwn, got.Scope.Mode)
	assert.Empty(t, got.Scope.Tenants)
	assert.Equal(t, []string{"tenant-var"}, got.ScopeTenants())
}

// TestSetup_RestoreKeepsEveryNewField: every set-up field survives a restart on the
// real sqlite trigger store, and the computed fields are not persisted.
func TestSetup_RestoreKeepsEveryNewField(t *testing.T) {
	mgr, ts := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := contextWithTenantAndPrincipal("tenant-r", "alice")
	tr := manualTrigger("r-1")
	tr.Scope = &TriggerScope{Mode: ScopeModeTenants, Tenants: []string{"client-1", "client-2"}}
	tr.Authority = &TriggerAuthority{Kind: AuthorityGrant, GrantID: "grant-7"}
	tr.WorkflowVersion = "2.0.1"
	require.NoError(t, mgr.CreateTrigger(ctx, tr))
	before, err := mgr.GetTrigger(ctx, "r-1")
	require.NoError(t, err)

	rec, err := ts.GetTrigger(ctx, "r-1")
	require.NoError(t, err)
	var raw struct {
		Trigger map[string]interface{} `json:"trigger"`
	}
	require.NoError(t, json.Unmarshal(rec.ConfigPayload, &raw))
	assert.NotContains(t, raw.Trigger, "attention", "attention is computed, never stored")
	assert.NotContains(t, raw.Trigger, "ownerless")

	require.NoError(t, mgr.Stop(context.Background()))
	after, err := restartedManager(t, ts).GetTrigger(ctx, "r-1")
	require.NoError(t, err)
	assert.Equal(t, "alice", after.Owner)
	assert.Equal(t, before.Scope, after.Scope)
	assert.Equal(t, before.Authority, after.Authority)
	assert.Equal(t, "2.0.1", after.WorkflowVersion)
	assert.Equal(t, "alice", after.AuthorizedBy)
	assert.True(t, before.AuthorizedAt.Equal(after.AuthorizedAt))
	assert.Empty(t, after.Attention)
}

// TestSetup_PreviousVersionPayloadLoadsWithDefaults (N-1 -> N): a payload written by
// the previous version, with no set-up fields, loads with owner unknown (its creator is
// not taken as its owner), own scope, owner authority, not pinned, and shows attention.
func TestSetup_PreviousVersionPayloadLoadsWithDefaults(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	ctx := contextWithTenant("tenant-old")
	now := time.Now().UTC().Truncate(time.Second)
	for id, createdBy := range map[string]string{"old-owned": "carol", "old-ownerless": ""} {
		payload := fmt.Sprintf(`{"v":2,"trigger":{"id":%q,"name":"n","type":"manual","status":"active","tenant_id":"tenant-old","workflow_name":"wf","created_by":%q}}`, id, createdBy)
		require.NoError(t, ts.StoreTrigger(ctx, &business.TriggerRecord{
			ID: id, TenantID: "tenant-old", Name: "n", Type: string(TriggerTypeManual), Status: string(TriggerStatusActive),
			WorkflowName: "wf", CreatedAt: now, UpdatedAt: now, ConfigPayload: []byte(payload),
		}))
	}
	mgr := restartedManager(t, ts)

	created, err := mgr.GetTrigger(ctx, "old-owned")
	require.NoError(t, err)
	assert.Empty(t, created.Owner, "the creator is never copied into the owner")
	assert.Equal(t, "carol", created.CreatedBy)
	assert.True(t, created.Ownerless)
	assert.Equal(t, ScopeModeOwn, created.Scope.Mode)
	assert.Equal(t, AuthorityOwner, created.Authority.Kind)
	assert.Equal(t, []string{AttentionOwnerUnknown, AttentionNotPinned}, created.Attention)

	ownerless, err := mgr.GetTrigger(ctx, "old-ownerless")
	require.NoError(t, err)
	assert.Empty(t, ownerless.Owner)
	assert.True(t, ownerless.Ownerless)
	assert.Equal(t, []string{AttentionOwnerUnknown, AttentionNotPinned}, ownerless.Attention)

	list, err := mgr.ListTriggers(ctx, &TriggerFilter{Attention: AttentionOwnerUnknown})
	require.NoError(t, err)
	require.Len(t, list, 2)
	list, err = mgr.ListTriggers(ctx, &TriggerFilter{Attention: AttentionAny})
	require.NoError(t, err)
	assert.Len(t, list, 2)
	list, err = mgr.ListTriggers(ctx, &TriggerFilter{Attention: AttentionNotPinned})
	require.NoError(t, err)
	assert.Len(t, list, 2)
}

// previousVersionStored is the part of the payload the previous version's
// applyTriggerConfig copies back. It has none of the set-up fields.
type previousVersionStored struct {
	Description string                 `json:"description,omitempty"`
	Variables   map[string]interface{} `json:"variables,omitempty"`
	Schedule    *ScheduleConfig        `json:"schedule,omitempty"`
	Timeout     time.Duration          `json:"timeout,omitempty"`
	CreatedBy   string                 `json:"created_by,omitempty"`
	UpdatedBy   string                 `json:"updated_by,omitempty"`
}

// TestSetup_NewPayloadReadableByPreviousVersion (N -> N-1): the previous version
// decodes the new payload with the standard decoder, which ignores the new fields,
// so it keeps loading the trigger. An update it then writes carries none of them: the
// trigger falls back to own scope, owner authority and not pinned.
func TestSetup_NewPayloadReadableByPreviousVersion(t *testing.T) {
	mgr, ts := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := contextWithTenantAndPrincipal("tenant-n1", "alice")
	tr := &Trigger{ID: "n1", Name: "n1", Type: TriggerTypeSchedule, WorkflowName: "wf", Description: "d",
		Schedule: &ScheduleConfig{CronExpression: "0 2 * * *", Enabled: true},
		Scope:    &TriggerScope{Mode: ScopeModeClients}, WorkflowVersion: "1.0.0"}
	require.NoError(t, mgr.CreateTrigger(ctx, tr))
	rec, err := ts.GetTrigger(ctx, "n1")
	require.NoError(t, err)

	var envelope struct {
		Version int                    `json:"v"`
		Trigger *previousVersionStored `json:"trigger"`
	}
	require.NoError(t, json.Unmarshal(rec.ConfigPayload, &envelope))
	require.Equal(t, triggerConfigPayloadVersion, envelope.Version, "the envelope version is unchanged, so N-1 takes its v2 path")
	assert.Equal(t, "d", envelope.Trigger.Description)
	assert.Equal(t, "0 2 * * *", envelope.Trigger.Schedule.CronExpression)
	assert.Equal(t, "alice", envelope.Trigger.CreatedBy)
}

func TestSetup_ClaimOwnerlessAndTakeOver(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	ctx := contextWithTenant("tenant-c")
	now := time.Now().UTC()
	require.NoError(t, ts.StoreTrigger(ctx, &business.TriggerRecord{
		ID: "c-1", TenantID: "tenant-c", Name: "n", Type: string(TriggerTypeManual), Status: string(TriggerStatusActive),
		WorkflowName: "wf", CreatedAt: now, UpdatedAt: now,
		ConfigPayload: []byte(`{"v":2,"trigger":{"id":"c-1","name":"n","type":"manual","workflow_name":"wf"}}`),
	}))
	mgr := restartedManager(t, ts)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	auditor := &recordingAuditor{}
	mgr.SetSetupAuditor(auditor)

	got, err := mgr.ClaimTrigger(contextWithTenantAndPrincipal("tenant-c", "dave"), "c-1", &ClaimRequest{WorkflowVersion: "3.1.4"})
	require.NoError(t, err)
	assert.Equal(t, "dave", got.Owner)
	assert.Equal(t, "dave", got.AuthorizedBy)
	assert.Equal(t, "3.1.4", got.WorkflowVersion)
	assert.Empty(t, got.Attention)

	got, err = mgr.ClaimTrigger(contextWithTenantAndPrincipal("tenant-c", "erin"), "c-1", &ClaimRequest{WorkflowVersion: "3.2.0"})
	require.NoError(t, err)
	assert.Equal(t, "erin", got.Owner, "a claim takes over a trigger owned by someone else")
	assert.Equal(t, "3.2.0", got.WorkflowVersion)

	_, err = mgr.ClaimTrigger(contextWithTenantAndPrincipal("tenant-other", "erin"), "c-1", &ClaimRequest{WorkflowVersion: "3.2.0"})
	assert.Error(t, err, "a trigger of another tenant is not found")
	_, err = mgr.ClaimTrigger(contextWithTenant("tenant-c"), "c-1", &ClaimRequest{WorkflowVersion: "3.2.0"})
	assert.ErrorIs(t, err, ErrSetupForbidden, "a claim needs a principal")

	require.Len(t, auditor.events, 2)
	assert.Equal(t, "trigger.claim", auditor.events[0].Action)
	assert.Equal(t, SetupAuditSuccess, auditor.events[0].Result)
	assert.False(t, auditor.events[1].Settled, "a claim that cannot be recorded is undone")
	require.NotNil(t, auditor.events[1].Previous, "the event holds the trigger the claim replaced")
	assert.Equal(t, "dave", auditor.events[1].Previous.Owner)

	// Persisted: a restart keeps the claimant.
	require.NoError(t, mgr.Stop(context.Background()))
	reloaded, err := restartedManager(t, ts).GetTrigger(ctx, "c-1")
	require.NoError(t, err)
	assert.Equal(t, "erin", reloaded.Owner)
}

func TestSetup_AuditFailureRefusesTheChange(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	auditor := &recordingAuditor{fail: true}
	mgr.SetSetupAuditor(auditor)
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	err := mgr.CreateTrigger(ctx, manualTrigger("a-1"))
	assert.ErrorIs(t, err, ErrSetupAuditUnavailable)
	_, getErr := mgr.GetTrigger(ctx, "a-1")
	assert.Error(t, getErr, "an unaudited create stores nothing")

	auditor.fail = false
	require.NoError(t, mgr.CreateTrigger(ctx, manualTrigger("a-1")))
	require.NoError(t, mgr.DisableTrigger(ctx, "a-1"))
	require.NoError(t, mgr.EnableTrigger(ctx, "a-1"))
	require.NoError(t, mgr.DeleteTrigger(ctx, "a-1"))
	var actions []string
	for _, ev := range auditor.events {
		actions = append(actions, ev.Action)
		assert.Equal(t, ev.Action != "trigger.create", ev.Settled, "only the create can still be refused: %s", ev.Action)
	}
	assert.Equal(t, []string{"trigger.create", "trigger.disable", "trigger.enable", "trigger.delete"}, actions)

	bad := manualTrigger("a-2")
	bad.WorkflowVersion = "nope"
	require.Error(t, mgr.CreateTrigger(ctx, bad))
	last := auditor.events[len(auditor.events)-1]
	assert.Equal(t, SetupAuditDenied, last.Result)
	assert.Equal(t, "version_invalid", last.Reason)
}

// endingStore is a real trigger store that ends the request once a write applied, as a
// client that goes away does.
type endingStore struct {
	business.TriggerStore
	end context.CancelFunc
}

func (s *endingStore) DeleteTrigger(ctx context.Context, id string) error {
	err := s.TriggerStore.DeleteTrigger(ctx, id)
	s.end()
	return err
}

// TestSetup_ADoneActionIsRecordedAfterTheClientLeft: a delete whose request ends right after
// the store deleted the trigger is still recorded.
func TestSetup_ADoneActionIsRecordedAfterTheClientLeft(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	ctx, cancel := context.WithCancel(contextWithTenantAndPrincipal("tenant-a", "alice"))
	defer cancel()
	mgr := restartedManager(t, &endingStore{TriggerStore: ts, end: cancel})
	auditor := &recordingAuditor{}
	mgr.SetSetupAuditor(auditor)
	require.NoError(t, mgr.CreateTrigger(ctx, manualTrigger("gone")))
	require.NoError(t, mgr.DeleteTrigger(ctx, "gone"))
	require.Len(t, auditor.events, 2)
	assert.Equal(t, "trigger.delete", auditor.events[1].Action)
}
