// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// casRaceStore is the real flatfile config store offering compare-and-swap and
// conditional delete, as the database store does, so the content approval store takes
// its compare-and-swap path (cfgconfig.AtomicUpdate retries a lost swap). Each compare
// and its write run under one lock, so a call loses only to a write that came first.
// The first n swaps wait until all n have arrived, so n approvals at once all read the
// key before any of them writes, and every one but the first to write loses and retries.
type casRaceStore struct {
	cfgconfig.ConfigStore
	mu      sync.Mutex
	n       int64
	arrived atomic.Int64
	all     chan struct{}
	lost    atomic.Int64
}

func newCASRaceStore(base cfgconfig.ConfigStore, n int64) *casRaceStore {
	return &casRaceStore{ConfigStore: base, n: n, all: make(chan struct{})}
}

func (c *casRaceStore) currentVersion(ctx context.Context, key *cfgconfig.ConfigKey) (int64, error) {
	cur, err := c.GetConfig(ctx, key)
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return cur.Version, nil
}

func (c *casRaceStore) CompareAndSwapConfig(ctx context.Context, e *cfgconfig.ConfigEntry, expected int64) (int64, bool, error) {
	if k := c.arrived.Add(1); k <= c.n {
		if k == c.n {
			close(c.all)
		}
		<-c.all
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	version, err := c.currentVersion(ctx, e.Key)
	if err != nil {
		return 0, false, err
	}
	if version != expected {
		c.lost.Add(1)
		return 0, false, nil
	}
	if err := c.StoreConfig(ctx, e); err != nil {
		return 0, false, err
	}
	stored, err := c.currentVersion(ctx, e.Key)
	return stored, err == nil, err
}

func (c *casRaceStore) CompareAndDeleteConfig(ctx context.Context, key *cfgconfig.ConfigKey, expected int64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	version, err := c.currentVersion(ctx, key)
	if err != nil || version == 0 || version != expected {
		return false, err
	}
	return true, c.DeleteConfig(ctx, key)
}

// Approvals by several people at the same time over a compare-and-swap store: every
// request reads no approval and decides to write, so each writes its approve event
// first; one conditional write is stored and every other loses without deciding again,
// follows its event with approve_not_stored, and answers with the stored approval. One
// record, and no answer names an approver that was not stored.
func TestApproveScript_ConcurrentApprovalsOverCompareAndSwapAuditTruthfully(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	hash := srgRenewalVersion(t, f)
	const n = 5
	approvers := make([]*Principal, n)
	for i := range approvers {
		approvers[i] = approverAccount(t, f.srv, fmt.Sprintf("cas-approver-%d", i), publishTenant)
	}
	cas := newCASRaceStore(f.cs, n)
	st, err := NewContentApprovalStore(cas)
	require.NoError(t, err)
	f.srv.SetContentApprovalStore(st)

	start := make(chan struct{})
	var ready, done sync.WaitGroup
	answers := make([]*httptest.ResponseRecorder, n)
	for i, p := range approvers {
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			answers[i] = approveScriptAs(f.srv, p, "1.1.0", hash)
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()

	assert.EqualValues(t, n-1, cas.lost.Load(), "every write but one lost its compare-and-swap")
	list, err := st.ListApprovals(context.Background(), publishTenant, LibraryKindScript)
	require.NoError(t, err)
	require.Len(t, list, 1)
	stored := list[0]
	created := 0
	for _, rec := range answers {
		answer := scriptApproveAnswer(t, rec)
		require.NotNil(t, answer.Approval, rec.Body.String())
		assert.Equal(t, stored.ApprovedBy, answer.Approval.ApprovedBy, "every answer names the stored approver")
		if rec.Code == http.StatusCreated {
			created++
			continue
		}
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, approveOutcomeAlreadyApproved, answer.Outcome)
	}
	assert.Equal(t, 1, created)

	approved := approveEventsNow(t, f.srv, publishTenant)
	notStored := auditEventsNow(t, f.srv, publishTenant, auditActionContentApprovalNotStored)
	assert.Len(t, approved, n, "one approve event per request that decided to write")
	require.Len(t, notStored, n-1, "one approve_not_stored per request whose write lost")
	lost := map[string]bool{}
	for _, e := range notStored {
		assert.Equal(t, approveNotStoredChanged, e.Details["cause"])
		lost[fmt.Sprint(e.Details["actor"])] = true
	}
	assert.False(t, lost[stored.ApprovedBy], "the stored approval is not reported as not stored")
	assert.Len(t, lost, n-1)
}

// An approve whose audit event cannot be stored changes nothing: here a renewal, so the
// approval that no longer counts stays as it was.
func TestApproveScript_AuditFailureStoresNothing(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	hash := srgRenewalVersion(t, f)
	alice := approverAccount(t, f.srv, "audit-alice", publishTenant)
	require.Equal(t, http.StatusCreated, approveScriptAs(f.srv, alice, "1.1.0", hash).Code)
	recordRevocation(t, f.srv, alice.ID, "admin", time.Now())
	before, err := f.approvals.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
	require.NoError(t, err)

	useAppendFailingAuditManager(t, f.srv)
	rec := approveScriptAs(f.srv, f.person, "1.1.0", hash)
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec))
	assert.Contains(t, rec.Body.String(), "nothing was changed")

	after, err := f.approvals.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the stored approval is unchanged")
}

// approvalWriteFailStore is the real flatfile config store whose writes of approval
// records fail, as a store that went away after the approve was decided does.
type approvalWriteFailStore struct {
	cfgconfig.ConfigStore
}

func (s approvalWriteFailStore) StoreConfig(ctx context.Context, e *cfgconfig.ConfigEntry) error {
	if e.Key != nil && e.Key.Namespace == contentApprovalNamespace {
		return errors.New("storage error")
	}
	return s.ConfigStore.StoreConfig(ctx, e)
}

func (s approvalWriteFailStore) AtomicLockRoot() string {
	return s.ConfigStore.(cfgconfig.AtomicLockDirProvider).AtomicLockRoot()
}

// A conditional write that fails after the approve event was written is followed by an
// approve_not_stored event naming the approval and the cause, and the answer says the
// approval was not stored.
func TestApproveScript_WriteFailureAfterTheAuditIsRecordedAsNotStored(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	hash := srgRenewalVersion(t, f)
	st, err := NewContentApprovalStore(approvalWriteFailStore{f.cs})
	require.NoError(t, err)
	f.srv.SetContentApprovalStore(st)

	rec := approveScriptAs(f.srv, f.person, "1.1.0", hash)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "APPROVAL_STORE_UNAVAILABLE", codeOf(t, rec))
	assert.NotContains(t, rec.Body.String(), f.person.ID, "no approver is named")
	stored, err := st.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
	require.NoError(t, err)
	assert.Nil(t, stored)

	approved := approveEventsNow(t, f.srv, publishTenant)
	notStored := auditEventsNow(t, f.srv, publishTenant, auditActionContentApprovalNotStored)
	require.Len(t, approved, 1)
	require.Len(t, notStored, 1)
	assert.Equal(t, approveNotStoredFailed, notStored[0].Details["cause"])
	assert.Equal(t, f.person.ID, notStored[0].Details["actor"])
	assert.Equal(t, approved[0].Details["approved_at"], notStored[0].Details["approved_at"], "it names the approval of the approve event")
}

// approvalWriteAndReadFailStore is the real flatfile config store whose writes of approval
// records fail, and whose reads of them fail from the first failed write on: a store that
// went away while an approve was being written.
type approvalWriteAndReadFailStore struct {
	cfgconfig.ConfigStore
	down atomic.Bool
}

func (s *approvalWriteAndReadFailStore) StoreConfig(ctx context.Context, e *cfgconfig.ConfigEntry) error {
	if e.Key != nil && e.Key.Namespace == contentApprovalNamespace {
		s.down.Store(true)
		return errors.New("storage error")
	}
	return s.ConfigStore.StoreConfig(ctx, e)
}

func (s *approvalWriteAndReadFailStore) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	if s.down.Load() && key != nil && key.Namespace == contentApprovalNamespace {
		return nil, errors.New("storage error")
	}
	return s.ConfigStore.GetConfig(ctx, key)
}

func (s *approvalWriteAndReadFailStore) AtomicLockRoot() string {
	return s.ConfigStore.(cfgconfig.AtomicLockDirProvider).AtomicLockRoot()
}

// When the write fails and reading the approval back fails too, whether it was stored is
// unknown: the answer says it could not be confirmed, names no approver and does not say
// it was not stored, and no approve_not_stored event is written.
func TestApproveScript_UnconfirmedWriteIsNotReportedAsNotStored(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	hash := srgRenewalVersion(t, f)
	fail := &approvalWriteAndReadFailStore{ConfigStore: f.cs}
	st, err := NewContentApprovalStore(fail)
	require.NoError(t, err)
	f.srv.SetContentApprovalStore(st)

	rec := approveScriptAs(f.srv, f.person, "1.1.0", hash)
	require.True(t, fail.down.Load(), "the write was attempted")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "APPROVAL_STORE_UNAVAILABLE", codeOf(t, rec))
	assert.Contains(t, rec.Body.String(), "could not be confirmed as stored")
	assert.NotContains(t, rec.Body.String(), "not stored")
	assert.NotContains(t, rec.Body.String(), "not recorded")
	assert.NotContains(t, rec.Body.String(), f.person.ID, "no approver is named")
	assert.Len(t, approveEventsNow(t, f.srv, publishTenant), 1)
	assert.Empty(t, auditEventsNow(t, f.srv, publishTenant, auditActionContentApprovalNotStored),
		"an outcome that is not known is not recorded as not stored")
}

// approvalReadHookStore is the real flatfile config store running hook once, straight
// after the next read of an approval record: the read an approve decides on.
type approvalReadHookStore struct {
	cfgconfig.ConfigStore
	mu   sync.Mutex
	hook func()
}

func (s *approvalReadHookStore) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	entry, err := s.ConfigStore.GetConfig(ctx, key)
	if key != nil && key.Namespace == contentApprovalNamespace {
		s.mu.Lock()
		hook := s.hook
		s.hook = nil
		s.mu.Unlock()
		if hook != nil {
			hook()
		}
	}
	return entry, err
}

func (s *approvalReadHookStore) AtomicLockRoot() string {
	return s.ConfigStore.(cfgconfig.AtomicLockDirProvider).AtomicLockRoot()
}

// A withdrawal that lands after an approve decided to renew an approval and before its
// write: the approve's conditional write finds the record gone and stores nothing, so the
// withdrawn approval is not brought back by a renewal decided on it. The approve event is
// followed by approve_not_stored and the answer is 409 APPROVAL_CHANGED.
func TestApproveScript_RevokeBetweenDecisionAndWriteIsNotUndone(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	hash := srgRenewalVersion(t, f)
	alice := approverAccount(t, f.srv, "race-revoke-alice", publishTenant)
	require.Equal(t, http.StatusCreated, approveScriptAs(f.srv, alice, "1.1.0", hash).Code)
	recordRevocation(t, f.srv, alice.ID, "admin", time.Now())

	hooks := &approvalReadHookStore{ConfigStore: f.cs}
	st, err := NewContentApprovalStore(hooks)
	require.NoError(t, err)
	f.srv.SetContentApprovalStore(st)
	revoked := 0
	hooks.hook = func() {
		req := withVars(withPrincipal(httptest.NewRequest(http.MethodDelete,
			approvalsPath+"/"+rwScriptID+"/1.1.0/"+hash, nil), f.person),
			map[string]string{"id": rwScriptID, "version": "1.1.0", "approval_hash": hash})
		rec := httptest.NewRecorder()
		f.srv.handleRevokeScriptApproval(rec, req)
		revoked = rec.Code
	}

	rec := approveScriptAs(f.srv, f.person, "1.1.0", hash)
	require.Equal(t, http.StatusNoContent, revoked, "the withdrawal ran between the decision and the write")
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "APPROVAL_CHANGED", codeOf(t, rec))
	stored, err := st.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
	require.NoError(t, err)
	assert.Nil(t, stored, "the withdrawn version stays without an approval")
	notStored := auditEventsNow(t, f.srv, publishTenant, auditActionContentApprovalNotStored)
	require.Len(t, notStored, 1)
	assert.Equal(t, approveNotStoredChanged, notStored[0].Details["cause"])
}

// An approver whose own approval would not count is refused before anything is written
// or audited, whether or not an approval is stored: here what the approver set up was
// revoked moments ago, inside the clock allowance.
func TestApproveScript_ApprovalThatWouldNotCountIsRefused(t *testing.T) {
	t.Run("no approval stored", func(t *testing.T) {
		f := newSRGFixture(t)
		hash := srgRenewalVersion(t, f)
		bob := approverAccount(t, f.srv, "refused-bob", publishTenant)
		recordRevocation(t, f.srv, bob.ID, "admin", time.Now())

		rec := approveScriptAs(f.srv, bob, "1.1.0", hash)
		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		assert.Equal(t, "APPROVAL_WOULD_NOT_COUNT", codeOf(t, rec))
		stored, err := f.approvals.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
		require.NoError(t, err)
		assert.Nil(t, stored)
		assert.Zero(t, f.srvApproveEventCount(t))
	})
	t.Run("an approval that no longer counts is stored", func(t *testing.T) {
		f := newSRGFixture(t)
		hash := srgRenewalVersion(t, f)
		alice := approverAccount(t, f.srv, "refused-alice", publishTenant)
		bob := approverAccount(t, f.srv, "refused-bob", publishTenant)
		require.Equal(t, http.StatusCreated, approveScriptAs(f.srv, alice, "1.1.0", hash).Code)
		before, err := f.approvals.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
		require.NoError(t, err)
		recordRevocation(t, f.srv, alice.ID, "admin", time.Now())
		recordRevocation(t, f.srv, bob.ID, "admin", time.Now())

		rec := approveScriptAs(f.srv, bob, "1.1.0", hash)
		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		assert.Equal(t, "APPROVAL_WOULD_NOT_COUNT", codeOf(t, rec))
		after, err := f.approvals.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
		require.NoError(t, err)
		assert.Equal(t, before, after)
		approveEvents(t, f.srv, publishTenant, 1)
	})
}

// srvApproveEventCount is the number of approve events of publishTenant now.
func (f *srgFixture) srvApproveEventCount(t *testing.T) int {
	t.Helper()
	return len(approveEventsNow(t, f.srv, publishTenant))
}

// The approver of an approval that no longer counts cannot renew it themselves, even
// once their own new approval would count: another person renews it.
func TestApproveScript_SameApproverCannotRenewTheirOwnApproval(t *testing.T) {
	t.Parallel()
	f := newSRGFixture(t)
	hash := srgRenewalVersion(t, f)
	alice := approverAccount(t, f.srv, "self-alice", publishTenant)
	bob := approverAccount(t, f.srv, "self-bob", publishTenant)
	require.Equal(t, http.StatusCreated, approveScriptAs(f.srv, alice, "1.1.0", hash).Code)
	recordRevocation(t, f.srv, alice.ID, "admin", time.Now())
	// The store's clock past the revocation's allowance: alice's new approval would count.
	later := time.Now().UTC().Add(2 * workflow.PublicationRevocationSkew)
	f.approvals.now = func() time.Time { return later }

	rec := approveScriptAs(f.srv, alice, "1.1.0", hash)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "APPROVAL_SAME_APPROVER", codeOf(t, rec))
	stored, err := f.approvals.GetApproval(context.Background(), publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.True(t, stored.ApprovedAt.Before(later), "the earlier approval is still the one stored")

	renewed := approveScriptAs(f.srv, bob, "1.1.0", hash)
	require.Equal(t, http.StatusCreated, renewed.Code, renewed.Body.String())
	assert.Equal(t, approveOutcomeRenewed, scriptApproveAnswer(t, renewed).Outcome)
}

// approveEventsNow returns the content_approval.approve audit events of tenantID stored
// now. An approve stores its events before it answers.
func approveEventsNow(t *testing.T, srv *Server, tenantID string) []*business.AuditEntry {
	t.Helper()
	return auditEventsNow(t, srv, tenantID, auditActionContentApprovalApprove)
}

// auditEventsNow returns the audit events of tenantID with action stored now.
func auditEventsNow(t *testing.T, srv *Server, tenantID, action string) []*business.AuditEntry {
	t.Helper()
	entries, err := srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
	require.NoError(t, err)
	var out []*business.AuditEntry
	for _, e := range entries {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}
