// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// hookedStore is a real trigger store whose conditional full-record write runs hook
// first: the hook is what another node stores between a write's decision and the write
// itself. It counts the conditional writes. after, when set, runs once a write has
// applied; an error it returns is the write's answer (an acknowledgement lost after
// the commit).
type hookedStore struct {
	business.TriggerStore
	hook   func(call int)
	after  func(call int) error
	writes int
	// beforeState, when set, runs before each conditional write of a trigger's state.
	beforeState func()
}

func (h *hookedStore) UpdateTriggerState(ctx context.Context, id string, expected business.TriggerVersion, status string, payload []byte, next time.Time) (bool, error) {
	if h.beforeState != nil {
		h.beforeState()
	}
	return h.TriggerStore.(business.TriggerStateUpdater).UpdateTriggerState(ctx, id, expected, status, payload, next)
}

func (h *hookedStore) StoreTriggerIfUnchanged(ctx context.Context, rec *business.TriggerRecord, expected time.Time) (bool, error) {
	h.writes++
	if h.hook != nil {
		h.hook(h.writes)
	}
	written, err := h.TriggerStore.(business.TriggerConditionalStorer).StoreTriggerIfUnchanged(ctx, rec, expected)
	if err == nil && written && h.after != nil {
		if aerr := h.after(h.writes); aerr != nil {
			return false, aerr
		}
	}
	return written, err
}

// interleavedNodes is node a writing through a hooked store and node b revoking through
// the plain store, both over one real sqlite store, with alice's schedule trigger w-1.
func interleavedNodes(t *testing.T) (a, b *TriggerManagerImpl, hooked *hookedStore, ts business.TriggerStore) {
	t.Helper()
	_, ts = sqliteSetupManager(t)
	hooked = &hookedStore{TriggerStore: ts}
	a = restartedManager(t, hooked)
	b = restartedManager(t, ts)
	for _, m := range []*TriggerManagerImpl{a, b} {
		m.SetSetupAuthorizer(allowAllAuthorizer{})
	}
	require.NoError(t, a.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), scheduleTrigger("w-1")))
	return a, b, hooked, ts
}

// revokeOnFirstWrite makes node b revoke alice's set-up between node a's first decision
// and its write.
func revokeOnFirstWrite(t *testing.T, hooked *hookedStore, b *TriggerManagerImpl) {
	hooked.hook = func(call int) {
		if call == 1 {
			_, err := b.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
			require.NoError(t, err)
		}
	}
}

// TestConditionalWrite_RevocationSurvivesDisableUpdate: a revocation stored between
// the decision and the write of a disable or an update is not overwritten: the write
// loses its compare, is decided again on the revoked record and keeps the revocation.
func TestConditionalWrite_RevocationSurvivesDisableUpdate(t *testing.T) {
	alice := contextWithTenantAndPrincipal("tenant-a", "alice")
	for name, write := range map[string]func(a *TriggerManagerImpl) error{
		"disable": func(a *TriggerManagerImpl) error { return a.DisableTrigger(alice, "w-1") },
		"update": func(a *TriggerManagerImpl) error {
			u := scheduleTrigger("w-1")
			u.Status = TriggerStatusActive
			u.Description = "changed"
			return a.UpdateTrigger(alice, u)
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, b, hooked, ts := interleavedNodes(t)
			revokeOnFirstWrite(t, hooked, b)
			require.NoError(t, write(a))
			assert.Equal(t, 2, hooked.writes, "the first write lost its compare and was decided again")
			got := storedTrigger(t, ts, "w-1")
			assert.True(t, got.Revoked(), "the revocation survives")
			assert.Equal(t, "admin-1", got.Stopped.By)
			assert.Equal(t, TriggerStatusInactive, got.Status)
			assert.False(t, scheduledFor(t, a, "w-1"), "an inactive trigger is not registered")

			err := a.EnableTrigger(contextWithTenantAndPrincipal("tenant-a", "bob"), "w-1")
			require.ErrorIs(t, err, ErrTriggerRevoked, "enable is still refused")
		})
	}
}

// TestConditionalWrite_EnableOfStaleCopyRefused: an enable decided on a copy that is
// not yet revoked, with the revocation stored before its write, is refused
// TRIGGER_REVOKED.
func TestConditionalWrite_EnableOfStaleCopyRefused(t *testing.T) {
	a, b, hooked, ts := interleavedNodes(t)
	bob := contextWithTenantAndPrincipal("tenant-a", "bob")
	require.NoError(t, a.DisableTrigger(bob, "w-1"))
	hooked.writes = 0
	revokeOnFirstWrite(t, hooked, b)
	err := a.EnableTrigger(bob, "w-1")
	require.ErrorIs(t, err, ErrTriggerRevoked)
	got := storedTrigger(t, ts, "w-1")
	assert.True(t, got.Revoked())
	assert.Equal(t, TriggerStatusInactive, got.Status)
}

// TestConditionalWrite_ClaimDecidedBeforeRevocation: a claim decided on a read from
// before the revocation loses its compare and is decided again on the revoked record;
// only that second claim, which read the revocation, lifts it.
func TestConditionalWrite_ClaimDecidedBeforeRevocation(t *testing.T) {
	a, b, hooked, ts := interleavedNodes(t)
	revokeOnFirstWrite(t, hooked, b)
	_, err := a.ClaimTrigger(contextWithTenantAndPrincipal("tenant-a", "bob"), "w-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	assert.Equal(t, 2, hooked.writes, "the claim decided before the revocation lost its compare")
	got := storedTrigger(t, ts, "w-1")
	assert.Equal(t, "bob", got.Owner)
	assert.Nil(t, got.Stopped)
	assert.Equal(t, TriggerStatusActive, got.Status, "the trigger was active when revoked, so the claim resumes it")
}

// TestConditionalWrite_SecondLossIsTriggerChanged: a write that loses its compare
// twice is refused with ErrTriggerChanged (TRIGGER_CHANGED) and writes nothing.
func TestConditionalWrite_SecondLossIsTriggerChanged(t *testing.T) {
	a, _, hooked, ts := interleavedNodes(t)
	hooked.hook = func(int) {
		rec, err := ts.GetTrigger(context.Background(), "w-1")
		require.NoError(t, err)
		require.NoError(t, ts.StoreTrigger(context.Background(), rec))
	}
	err := a.DisableTrigger(contextWithTenantAndPrincipal("tenant-a", "bob"), "w-1")
	require.ErrorIs(t, err, ErrTriggerChanged)
	assert.Equal(t, ReasonTriggerChanged, setupReason(err))
	assert.Equal(t, 2, hooked.writes)
	assert.Equal(t, TriggerStatusActive, storedTrigger(t, ts, "w-1").Status)
}

// TestRevokeOwnedBy_AdminDisabledStaysDisabledAfterClaim: revoking a trigger an
// administrator had disabled records that it was not active; a claim lifts the
// revocation but leaves it disabled. A trigger revoked while active is resumed.
func TestRevokeOwnedBy_AdminDisabledStaysDisabledAfterClaim(t *testing.T) {
	mgr, ts, _ := revokeFixture(t)
	bob := contextWithTenantAndPrincipal("tenant-a", "bob")
	require.NoError(t, mgr.DisableTrigger(bob, "a-1"))
	_, err := mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
	require.NoError(t, err)
	assert.False(t, storedTrigger(t, ts, "a-1").Stopped.ResumeActive)

	_, err = mgr.ClaimTrigger(bob, "a-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	got := storedTrigger(t, ts, "a-1")
	assert.Equal(t, "bob", got.Owner)
	assert.Nil(t, got.Stopped)
	assert.Equal(t, TriggerStatusInactive, got.Status, "an admin-disabled trigger stays disabled after a claim")
	assert.False(t, scheduledFor(t, mgr, "a-1"))
}

// TestRevokeOwnedBy_FireStopKeepsRevocation: a fire's stop recorded after a revocation
// does not replace it.
func TestRevokeOwnedBy_FireStopKeepsRevocation(t *testing.T) {
	mgr, ts, _ := revokeFixture(t)
	_, err := mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
	require.NoError(t, err)
	now := time.Now().UTC()
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "a-1",
		FireRecord{At: now, Outcome: FireOutcomeRefused, Reason: "owner_deleted"},
		&StopRecord{Reason: "owner_deleted", At: now, DecidedOwner: "alice"}))
	got := storedTrigger(t, ts, "a-1")
	require.NotNil(t, got.Stopped)
	assert.Equal(t, StopReasonOwnerAccessRevoked, got.Stopped.Reason)
	assert.Equal(t, "admin-1", got.Stopped.By)
	require.NotNil(t, got.LastFire, "the fire itself is still recorded")
	assert.Equal(t, "owner_deleted", got.LastFire.Reason)
}

// TestUpdateTrigger_InactiveIsNotRegistered: an update of an inactive trigger leaves it
// unregistered from its handler; an update that keeps it active registers it.
func TestUpdateTrigger_InactiveIsNotRegistered(t *testing.T) {
	mgr, _, _ := revokeFixture(t)
	alice := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, mgr.DisableTrigger(alice, "a-1"))
	u := scheduleTrigger("a-1")
	u.Status = TriggerStatusInactive
	require.NoError(t, mgr.UpdateTrigger(alice, u))
	assert.False(t, scheduledFor(t, mgr, "a-1"))

	u = scheduleTrigger("b-1")
	u.Status = TriggerStatusActive
	require.NoError(t, mgr.UpdateTrigger(contextWithTenantAndPrincipal("tenant-a", "bob"), u))
	assert.True(t, scheduledFor(t, mgr, "b-1"))
}

// TestRevokeOwnedBy_UnreadableRecordIsReported: a stored record that cannot be decoded
// is reported unreadable, so the revocation is known to be incomplete.
func TestRevokeOwnedBy_UnreadableRecordIsReported(t *testing.T) {
	mgr, ts, _ := revokeFixture(t)
	require.NoError(t, ts.StoreTrigger(context.Background(), &business.TriggerRecord{
		ID: "broken", TenantID: "tenant-a", Name: "broken", Type: string(TriggerTypeManual),
		Status: string(TriggerStatusActive), ConfigPayload: []byte("{not json"),
	}))
	out, err := mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
	require.NoError(t, err)
	outcomes := map[string]string{}
	for _, r := range out {
		outcomes[r.TriggerID] = r.Outcome
	}
	assert.Equal(t, RevokeOutcomeUnreadable, outcomes["broken"])
	assert.Equal(t, RevokeOutcomeRevoked, outcomes["a-1"])
}

// TestCreateTrigger_NeverReplacesAStoredTrigger: the reviewer's two-node case. Node b
// has not loaded tenant-a's revoked trigger h-1; a create of h-1 in tenant-b through b is
// refused and the stored trigger keeps its tenant, owner and revocation.
func TestCreateTrigger_NeverReplacesAStoredTrigger(t *testing.T) {
	a, b, _, store, _ := twoNodesWithStores(t, time.Hour)
	a.SetSetupAuthorizer(allowAllAuthorizer{})
	b.SetSetupAuthorizer(allowAllAuthorizer{})
	require.NoError(t, a.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), scheduleTrigger("h-1")))
	_, err := a.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
	require.NoError(t, err)

	err = b.CreateTrigger(contextWithTenantAndPrincipal("tenant-b", "mallory"), scheduleTrigger("h-1"))
	require.ErrorIs(t, err, ErrTriggerExists)
	got := storedTrigger(t, store, "h-1")
	assert.Equal(t, "tenant-a", got.TenantID)
	assert.Equal(t, "alice", got.Owner)
	assert.True(t, got.Revoked())
	_, err = b.GetTrigger(contextWithTenantAndPrincipal("tenant-b", "mallory"), "h-1")
	assert.Error(t, err, "the refused create left nothing on node b")
}

// TestRevokeOwnedBy_DisableAfterRevokeStaysDisabledAfterClaim: a trigger revoked while
// active and then disabled by an administrator stays disabled after a claim, also when
// the disable met the revocation only at write time (carry-forward).
func TestRevokeOwnedBy_DisableAfterRevokeStaysDisabledAfterClaim(t *testing.T) {
	bob := contextWithTenantAndPrincipal("tenant-a", "bob")
	t.Run("disable of a revoked copy", func(t *testing.T) {
		mgr, ts, _ := revokeFixture(t)
		_, err := mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
		require.NoError(t, err)
		require.NoError(t, mgr.DisableTrigger(bob, "a-1"))
		assert.False(t, storedTrigger(t, ts, "a-1").Stopped.ResumeActive)
		_, err = mgr.ClaimTrigger(bob, "a-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
		require.NoError(t, err)
		assert.Equal(t, TriggerStatusInactive, storedTrigger(t, ts, "a-1").Status)
	})
	t.Run("disable meeting the revocation at write time", func(t *testing.T) {
		a, b, hooked, ts := interleavedNodes(t)
		revokeOnFirstWrite(t, hooked, b)
		require.NoError(t, a.DisableTrigger(bob, "w-1"))
		got := storedTrigger(t, ts, "w-1")
		require.True(t, got.Revoked())
		assert.False(t, got.Stopped.ResumeActive)
		_, err := a.ClaimTrigger(bob, "w-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
		require.NoError(t, err)
		assert.Equal(t, TriggerStatusInactive, storedTrigger(t, ts, "w-1").Status)
	})
}

// webhookTriggerWith is a manual-firing webhook trigger at /id, with a bearer credential
// when token is set.
func webhookTriggerWith(id, token string) *Trigger {
	tr := &Trigger{ID: id, Name: id, Type: TriggerTypeWebhook, WorkflowName: "wf", WorkflowVersion: "1.0.0",
		Webhook: &WebhookConfig{Path: "/" + id, Enabled: true}}
	if token != "" {
		tr.Webhook.Authentication = &WebhookAuth{Type: WebhookAuthBearer, BearerToken: token}
	}
	return tr
}

// TestConditionalWrite_ErroredCopyCanBeDisabledAndUpdated: node b, whose secret store
// lacks the webhook credential, holds an errored copy of the trigger (its reload
// failed). A disable and an update through b are decided on the stored record and
// succeed at once; the stored credential reference is unchanged.
func TestConditionalWrite_ErroredCopyCanBeDisabledAndUpdated(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	hooked := &hookedStore{TriggerStore: ts}
	a, b := restartedManager(t, ts), restartedManager(t, hooked)
	a.SetSetupAuthorizer(allowAllAuthorizer{})
	b.SetSetupAuthorizer(allowAllAuthorizer{})
	alice := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(alice, webhookTriggerWith("e-1", "")))
	_, err := b.GetTrigger(alice, "e-1")
	require.NoError(t, err, "node b knows the trigger")
	require.NoError(t, a.UpdateTrigger(alice, webhookTriggerWith("e-1", "tok")))
	ref := storedRecordOf(t, ts, "e-1").BearerTokenRef
	require.NotEmpty(t, ref)

	_, _ = b.GetTrigger(alice, "e-1") // reconcile: the credential is not in b's secret store
	b.mutex.RLock()
	errored := b.triggers["e-1"].Status == TriggerStatusError
	b.mutex.RUnlock()
	require.True(t, errored, "node b's copy is errored")

	hooked.writes = 0
	require.NoError(t, b.DisableTrigger(alice, "e-1"))
	assert.Equal(t, 1, hooked.writes, "the disable applied at its first write")
	rec := storedRecordOf(t, ts, "e-1")
	assert.Equal(t, string(TriggerStatusInactive), rec.Status)
	assert.Equal(t, ref, rec.BearerTokenRef, "the disable keeps the stored credential reference")

	hooked.writes = 0
	update := webhookTriggerWith("e-1", "tok")
	update.Status = TriggerStatusInactive
	update.Description = "changed"
	require.NoError(t, b.UpdateTrigger(alice, update))
	assert.Equal(t, 1, hooked.writes, "the update applied at its first write")
	rec = storedRecordOf(t, ts, "e-1")
	assert.NotEqual(t, ref, rec.BearerTokenRef, "the update stores its credential under a fresh reference")
	assert.Equal(t, "changed", storedTrigger(t, ts, "e-1").Description)
}

func storedRecordOf(t *testing.T, ts business.TriggerStore, id string) *business.TriggerRecord {
	t.Helper()
	rec, err := ts.GetTrigger(context.Background(), id)
	require.NoError(t, err)
	return rec
}

// TestConditionalWrite_LostClaimAuditsOneFailure: a claim (and an update) that loses
// its compare twice records exactly one failure event and no success event.
func TestConditionalWrite_LostClaimAuditsOneFailure(t *testing.T) {
	a, _, hooked, ts := interleavedNodes(t)
	auditor := &recordingAuditor{}
	a.SetSetupAuditor(auditor)
	hooked.hook = func(int) {
		rec, err := ts.GetTrigger(context.Background(), "w-1")
		require.NoError(t, err)
		require.NoError(t, ts.StoreTrigger(context.Background(), rec))
	}
	_, err := a.ClaimTrigger(contextWithTenantAndPrincipal("tenant-a", "bob"), "w-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.ErrorIs(t, err, ErrTriggerChanged)
	require.Len(t, auditor.events, 1, "one event for the request")
	assert.Equal(t, "trigger.claim", auditor.events[0].Action)
	assert.Equal(t, SetupAuditFailure, auditor.events[0].Result)
	assert.Equal(t, ReasonTriggerChanged, auditor.events[0].Reason)
	assert.Equal(t, "alice", storedTrigger(t, ts, "w-1").Owner)

	auditor.events = nil
	u := scheduleTrigger("w-1")
	u.Status = TriggerStatusActive
	err = a.UpdateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), u)
	require.ErrorIs(t, err, ErrTriggerChanged)
	require.Len(t, auditor.events, 1)
	assert.Equal(t, "trigger.update", auditor.events[0].Action)
	assert.Equal(t, SetupAuditFailure, auditor.events[0].Result)
}

// TestConditionalWrite_UnauditedClaimIsUndone: a claim whose success cannot be audited
// after its write is undone and refused (the set-up audit stays fail-closed).
func TestConditionalWrite_UnauditedClaimIsUndone(t *testing.T) {
	a, _, _, ts := interleavedNodes(t)
	a.SetSetupAuditor(&recordingAuditor{fail: true})
	_, err := a.ClaimTrigger(contextWithTenantAndPrincipal("tenant-a", "bob"), "w-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.ErrorIs(t, err, ErrSetupAuditUnavailable)
	got := storedTrigger(t, ts, "w-1")
	assert.Equal(t, "alice", got.Owner, "the unaudited claim is undone")
	assert.Equal(t, TriggerStatusActive, got.Status)
	assert.True(t, scheduledFor(t, a, "w-1"), "the restored trigger is registered again")
}
