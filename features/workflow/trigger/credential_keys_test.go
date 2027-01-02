// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// nodeOver starts a trigger manager over ts and secrets, accepting every set-up.
func nodeOver(t *testing.T, ts business.TriggerStore, secrets secretsif.SecretStore) *TriggerManagerImpl {
	t.Helper()
	mgr := NewControllerTriggerManager(nil, NewTestWorkflowTrigger())
	mgr.SetPersistence(ts, secrets)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	require.NoError(t, mgr.Start(context.Background()))
	t.Cleanup(func() { _ = mgr.Stop(context.Background()) })
	return mgr
}

// credentialKeysOf lists the credential keys stored in tenant-a for trigger id.
func credentialKeysOf(t *testing.T, secrets secretsif.SecretStore, id string) []string {
	t.Helper()
	listed, err := secrets.ListSecrets(context.Background(), &secretsif.SecretFilter{TenantID: "tenant-a", KeyPrefix: "trigger-" + id + "-"})
	require.NoError(t, err)
	keys := make([]string, 0, len(listed))
	for _, m := range listed {
		keys = append(keys, m.Key)
	}
	sort.Strings(keys)
	return keys
}

// bearerOf is the bearer credential stored in tenant-a under ref.
func bearerOf(t *testing.T, secrets secretsif.SecretStore, ref string) string {
	t.Helper()
	accessor, ok := secrets.(secretsif.TenantSecretAccessor)
	require.True(t, ok)
	got, err := accessor.GetTenantSecret(context.Background(), "tenant-a", ref)
	require.NoError(t, err)
	return got.Value
}

// TestCredentialKeys_RefusedCreateKeepsStoredCredential: a create naming the id of a
// trigger this node has not loaded is refused, and the stored trigger's credential is
// neither replaced nor joined by the refused create's credential.
func TestCredentialKeys_RefusedCreateKeepsStoredCredential(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	secrets := newTestSecretStore(t)
	a := nodeOver(t, ts, secrets)
	b := nodeOver(t, ts, secrets)
	require.NoError(t, a.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "bob"), webhookTriggerWith("h-2", "bob-token")))
	ref := storedRecordOf(t, ts, "h-2").BearerTokenRef

	err := b.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), webhookTriggerWith("h-2", "alice-token"))
	require.ErrorIs(t, err, ErrTriggerExists)
	assert.Equal(t, ref, storedRecordOf(t, ts, "h-2").BearerTokenRef)
	assert.Equal(t, "bob-token", bearerOf(t, secrets, ref), "the stored credential is unchanged")
	assert.Equal(t, []string{ref}, credentialKeysOf(t, secrets, "h-2"), "the refused create's credential is deleted")
}

// TestCredentialKeys_LostUpdateKeepsStoredCredential: an update that loses its compare
// (twice, so it is refused) leaves the stored credential in effect and deletes the
// credentials it wrote.
func TestCredentialKeys_LostUpdateKeepsStoredCredential(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	secrets := newTestSecretStore(t)
	hooked := &hookedStore{TriggerStore: ts}
	a := nodeOver(t, hooked, secrets)
	alice := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(alice, webhookTriggerWith("h-3", "old-token")))
	ref := storedRecordOf(t, ts, "h-3").BearerTokenRef
	hooked.hook = func(int) {
		require.NoError(t, ts.StoreTrigger(context.Background(), storedRecordOf(t, ts, "h-3")))
	}

	err := a.UpdateTrigger(alice, webhookTriggerWith("h-3", "new-token"))
	require.ErrorIs(t, err, ErrTriggerChanged)
	assert.Equal(t, ref, storedRecordOf(t, ts, "h-3").BearerTokenRef)
	assert.Equal(t, "old-token", bearerOf(t, secrets, ref))
	assert.Equal(t, []string{ref}, credentialKeysOf(t, secrets, "h-3"), "the lost writes' credentials are deleted")
}

// TestCredentialKeys_AppliedUpdateDropsReplacedCredential: an applied, audited update
// references its new credential and the one it replaced is deleted.
func TestCredentialKeys_AppliedUpdateDropsReplacedCredential(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	secrets := newTestSecretStore(t)
	a := nodeOver(t, ts, secrets)
	alice := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(alice, webhookTriggerWith("h-5", "old-token")))
	old := storedRecordOf(t, ts, "h-5").BearerTokenRef

	require.NoError(t, a.UpdateTrigger(alice, webhookTriggerWith("h-5", "new-token")))
	ref := storedRecordOf(t, ts, "h-5").BearerTokenRef
	assert.NotEqual(t, old, ref)
	assert.Equal(t, "new-token", bearerOf(t, secrets, ref))
	assert.Equal(t, []string{ref}, credentialKeysOf(t, secrets, "h-5"))
}

// TestCredentialKeys_UndoneUpdateFromStoreKeepsOldCredential: an update decided on a
// trigger rebuilt from the store (this node's copy is errored: its secret store lacks
// the credential) whose success cannot be audited is undone: the stored record
// references the old credential again and the update's credential is deleted.
func TestCredentialKeys_UndoneUpdateFromStoreKeepsOldCredential(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	secrets := newTestSecretStore(t)
	a := nodeOver(t, ts, secrets)
	bSecrets := newTestSecretStore(t)
	b := nodeOver(t, ts, bSecrets)
	alice := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(alice, webhookTriggerWith("h-4", "")))
	_, err := b.GetTrigger(alice, "h-4")
	require.NoError(t, err, "node b knows the trigger")
	require.NoError(t, a.UpdateTrigger(alice, webhookTriggerWith("h-4", "old-token")))
	ref := storedRecordOf(t, ts, "h-4").BearerTokenRef
	got, err := b.GetTrigger(alice, "h-4")
	require.NoError(t, err)
	require.Equal(t, TriggerStatusError, got.Status, "node b's copy is errored")

	b.SetSetupAuditor(&recordingAuditor{fail: true})
	err = b.UpdateTrigger(alice, webhookTriggerWith("h-4", "new-token"))
	require.ErrorIs(t, err, ErrSetupAuditUnavailable)
	assert.Equal(t, ref, storedRecordOf(t, ts, "h-4").BearerTokenRef, "the undo restores the old reference")
	assert.Equal(t, "old-token", bearerOf(t, secrets, ref))
	assert.Empty(t, credentialKeysOf(t, bSecrets, "h-4"), "the undone update's credential is deleted")
}

// TestUpdateFromStore_UnregistersStaleLocalCopy: node a keeps a stale active copy (its
// reconcile fails), node b disables the trigger, and an update through a, decided on
// the stored record, leaves the trigger inactive and nothing of it scheduled on a.
func TestUpdateFromStore_UnregistersStaleLocalCopy(t *testing.T) {
	_, ts := sqliteSetupManager(t)
	secrets := newTestSecretStore(t)
	listing := &listFailingStore{hookedStore: &hookedStore{TriggerStore: ts}}
	a := nodeOver(t, listing, secrets)
	b := nodeOver(t, ts, secrets)
	alice := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(alice, scheduleTrigger("s-1")))
	require.True(t, scheduledFor(t, a, "s-1"))

	listing.failList = true
	require.NoError(t, b.DisableTrigger(alice, "s-1"))
	u := scheduleTrigger("s-1")
	u.Status = TriggerStatusInactive
	u.Description = "changed"
	require.NoError(t, a.UpdateTrigger(alice, u))

	assert.Equal(t, TriggerStatusInactive, storedTrigger(t, ts, "s-1").Status)
	assert.False(t, scheduledFor(t, a, "s-1"), "the stale copy's schedule is unregistered")
}

// TestAuditUndoLost_WriteStaysAndIsReported: an update whose success cannot be audited
// and whose undo loses its compare stays written. A failure event says it was not
// undone, the answer does not claim the change was not made, and this node registers
// neither the old nor the new trigger until its next reconcile.
func TestAuditUndoLost_WriteStaysAndIsReported(t *testing.T) {
	a, _, hooked, ts := interleavedNodes(t)
	auditor := &successRefusingAuditor{}
	a.SetSetupAuditor(auditor)
	require.True(t, scheduledFor(t, a, "w-1"))
	hooked.hook = func(call int) {
		if call == 2 {
			require.NoError(t, ts.StoreTrigger(context.Background(), storedRecordOf(t, ts, "w-1")))
		}
	}

	u := scheduleTrigger("w-1")
	u.Status = TriggerStatusInactive
	u.Description = "changed"
	err := a.UpdateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), u)
	require.ErrorIs(t, err, ErrSetupAuditUnavailable)
	var se *SetupError
	require.True(t, errors.As(err, &se))
	assert.NotContains(t, se.Message, "not made")

	got := storedTrigger(t, ts, "w-1")
	assert.Equal(t, "changed", got.Description, "the write stays")
	assert.Equal(t, TriggerStatusInactive, got.Status)
	require.Len(t, auditor.events, 1)
	assert.Equal(t, SetupAuditFailure, auditor.events[0].Result)
	assert.Equal(t, "audit_failed_not_undone", auditor.events[0].Reason)
	assert.True(t, auditor.events[0].Settled, "the change stays")
	assert.False(t, auditor.events[0].NotMade, "the change stays")
	assert.NotNil(t, auditor.events[0].Previous)
	assert.False(t, scheduledFor(t, a, "w-1"), "the old trigger is not registered again")
	a.mutex.RLock()
	assert.Equal(t, TriggerStatusError, a.triggers["w-1"].Status, "the copy is left for the next reconcile")
	a.mutex.RUnlock()
}

// listFailingStore is a hookedStore whose listing fails while failList is set, so the
// node's reconcile cannot refresh its copies.
type listFailingStore struct {
	*hookedStore
	failList bool
}

func (l *listFailingStore) ListTriggers(ctx context.Context, filter business.TriggerStoreFilter) ([]*business.TriggerRecord, error) {
	if l.failList {
		return nil, errors.New("listing unavailable")
	}
	return l.hookedStore.ListTriggers(ctx, filter)
}

// successRefusingAuditor records every event but a success, which it refuses.
type successRefusingAuditor struct {
	events []SetupAuditEvent
}

func (a *successRefusingAuditor) RecordTriggerSetup(_ context.Context, ev SetupAuditEvent) error {
	if ev.Result == SetupAuditSuccess {
		return errors.New("audit store down")
	}
	a.events = append(a.events, ev)
	return nil
}

// errAckLost is a store answer lost after the write committed.
var errAckLost = errors.New("connection reset")

// ackLostInserter is a real trigger store whose insert commits and then answers an error.
type ackLostInserter struct {
	business.TriggerStore
}

func (s *ackLostInserter) InsertTrigger(ctx context.Context, rec *business.TriggerRecord) (bool, error) {
	if _, err := s.TriggerStore.(business.TriggerInserter).InsertTrigger(ctx, rec); err != nil {
		return false, err
	}
	return false, errAckLost
}

// TestCredentialKeys_ErrorAfterAppliedWriteKeepsReferencedKeys: a store error that
// follows an applied write (an insert, an update, an undo) never deletes a credential
// the stored record references.
func TestCredentialKeys_ErrorAfterAppliedWriteKeepsReferencedKeys(t *testing.T) {
	alice := contextWithTenantAndPrincipal("tenant-a", "alice")
	t.Run("insert", func(t *testing.T) {
		_, ts := sqliteSetupManager(t)
		secrets := newTestSecretStore(t)
		a := nodeOver(t, &ackLostInserter{TriggerStore: ts}, secrets)
		require.ErrorIs(t, a.CreateTrigger(alice, webhookTriggerWith("k-1", "tok")), errAckLost)
		assert.Equal(t, "tok", bearerOf(t, secrets, storedRecordOf(t, ts, "k-1").BearerTokenRef))
	})
	t.Run("update", func(t *testing.T) {
		_, ts := sqliteSetupManager(t)
		secrets := newTestSecretStore(t)
		hooked := &hookedStore{TriggerStore: ts}
		a := nodeOver(t, hooked, secrets)
		require.NoError(t, a.CreateTrigger(alice, webhookTriggerWith("k-2", "old-token")))
		hooked.after = func(int) error { return errAckLost }
		require.ErrorIs(t, a.UpdateTrigger(alice, webhookTriggerWith("k-2", "new-token")), errAckLost)
		assert.Equal(t, "new-token", bearerOf(t, secrets, storedRecordOf(t, ts, "k-2").BearerTokenRef))
	})
	t.Run("undo", func(t *testing.T) {
		_, ts := sqliteSetupManager(t)
		secrets := newTestSecretStore(t)
		hooked := &hookedStore{TriggerStore: ts}
		a := nodeOver(t, hooked, secrets)
		require.NoError(t, a.CreateTrigger(alice, webhookTriggerWith("k-3", "old-token")))
		ref := storedRecordOf(t, ts, "k-3").BearerTokenRef
		a.SetSetupAuditor(&recordingAuditor{fail: true})
		hooked.after = func(call int) error {
			if call == 2 {
				return errAckLost
			}
			return nil
		}
		require.Error(t, a.UpdateTrigger(alice, webhookTriggerWith("k-3", "new-token")))
		require.Equal(t, ref, storedRecordOf(t, ts, "k-3").BearerTokenRef, "the undo applied")
		assert.Equal(t, "old-token", bearerOf(t, secrets, ref))
		assert.Equal(t, []string{ref}, credentialKeysOf(t, secrets, "k-3"), "only the unreferenced credential is deleted")
	})
}

// refusingSIEM is a real SIEM integration that takes no registration.
type refusingSIEM struct {
	SIEMIntegration
}

func (*refusingSIEM) RegisterSIEMTrigger(context.Context, *Trigger) error {
	return errors.New("registration refused")
}

// TestRegisterUndoLost_WriteStaysAndIsReported: an update whose registration fails and
// whose undo loses its compare stays written, is reported as a failure that was not
// undone, and the answer does not claim the change was not made.
func TestRegisterUndoLost_WriteStaysAndIsReported(t *testing.T) {
	a, _, hooked, ts := interleavedNodes(t)
	auditor := &recordingAuditor{}
	a.SetSetupAuditor(auditor)
	hooked.hook = func(call int) {
		if call == 2 {
			require.NoError(t, ts.StoreTrigger(context.Background(), storedRecordOf(t, ts, "w-1")))
		}
	}

	a.siemIntegration = &refusingSIEM{SIEMIntegration: a.siemIntegration}
	u := &Trigger{ID: "w-1", Name: "w-1", Type: TriggerTypeSIEM, Status: TriggerStatusActive, WorkflowName: "wf",
		SIEM: &SIEMConfig{EventTypes: []string{"login"}, WindowSize: time.Hour, Enabled: true}}
	err := a.UpdateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), u)
	require.ErrorIs(t, err, ErrSetupAuditUnavailable)
	var se *SetupError
	require.True(t, errors.As(err, &se))
	assert.NotContains(t, se.Message, "not made")

	assert.Equal(t, TriggerTypeSIEM, storedTrigger(t, ts, "w-1").Type, "the write stays")
	last := auditor.events[len(auditor.events)-1]
	assert.Equal(t, SetupAuditFailure, last.Result)
	assert.Equal(t, "register_failed_not_undone", last.Reason)
	assert.True(t, last.Settled, "the change stays")
	assert.False(t, last.NotMade, "the change stays")
	assert.NotNil(t, last.Previous)
	for _, ev := range auditor.events {
		assert.NotEqual(t, SetupAuditSuccess, ev.Result, "the update is not audited as done")
	}
	assert.False(t, scheduledFor(t, a, "w-1"))
	a.mutex.RLock()
	assert.Equal(t, TriggerStatusError, a.triggers["w-1"].Status, "the copy is left for the next reconcile")
	a.mutex.RUnlock()
}

// deleteFailingStore is a real trigger store that deletes nothing while fail is set.
type deleteFailingStore struct {
	business.TriggerStore
	fail bool
}

func (s *deleteFailingStore) DeleteTrigger(ctx context.Context, id string) error {
	if s.fail {
		return errors.New("trigger store down")
	}
	return s.TriggerStore.DeleteTrigger(ctx, id)
}

// TestCreate_RegistrationFailedSaysWhetherTheTriggerStays: a create whose registration fails
// is recorded as not made when the stored trigger was deleted again, and as not undone when
// that delete failed too.
func TestCreate_RegistrationFailedSaysWhetherTheTriggerStays(t *testing.T) {
	for reason, stays := range map[string]bool{"register_failed": false, "register_failed_not_undone": true} {
		t.Run(reason, func(t *testing.T) {
			_, ts := sqliteSetupManager(t)
			a := restartedManager(t, &deleteFailingStore{TriggerStore: ts, fail: stays})
			auditor := &recordingAuditor{}
			a.SetSetupAuditor(auditor)
			a.siemIntegration = &refusingSIEM{SIEMIntegration: a.siemIntegration}
			require.Error(t, a.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), &Trigger{
				ID: "r-1", Name: "r-1", Type: TriggerTypeSIEM, Status: TriggerStatusActive, WorkflowName: "wf",
				SIEM: &SIEMConfig{EventTypes: []string{"login"}, WindowSize: time.Hour, Enabled: true},
			}))

			_, err := ts.GetTrigger(context.Background(), "r-1")
			if stays {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, business.ErrTriggerNotFound)
			}
			require.Len(t, auditor.events, 2)
			assert.Equal(t, SetupAuditSuccess, auditor.events[0].Result)
			last := auditor.events[1]
			assert.Equal(t, SetupAuditFailure, last.Result)
			assert.Equal(t, reason, last.Reason)
			assert.Equal(t, !stays, last.NotMade)
			assert.True(t, last.Settled)
		})
	}
}

// TestUpdate_RequestEndedAfterWriteIsStillAudited: a request that ends right after its
// write applied still has its success audited (the rest runs detached).
func TestUpdate_RequestEndedAfterWriteIsStillAudited(t *testing.T) {
	a, _, hooked, ts := interleavedNodes(t)
	auditor := &recordingAuditor{}
	a.SetSetupAuditor(auditor)
	ctx, cancel := context.WithCancel(contextWithTenantAndPrincipal("tenant-a", "alice"))
	defer cancel()
	hooked.after = func(int) error {
		cancel()
		return nil
	}

	u := scheduleTrigger("w-1")
	u.Status = TriggerStatusActive
	u.Description = "changed"
	require.NoError(t, a.UpdateTrigger(ctx, u))
	assert.Equal(t, "changed", storedTrigger(t, ts, "w-1").Description)
	require.NotEmpty(t, auditor.events)
	last := auditor.events[len(auditor.events)-1]
	assert.Equal(t, "trigger.update", last.Action)
	assert.Equal(t, SetupAuditSuccess, last.Result)
}
