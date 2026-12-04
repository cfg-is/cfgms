// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package business

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TenantStoreLifecycleContract verifies that the suspension provenance fields
// (DirectlySuspended, CascadeSuspendedFrom — ADR-027 Decision 2) survive a
// round-trip through the store: the values written by UpdateTenant must be
// readable back from GetTenant on a fresh call. Call from each TenantStore
// provider's tests:
//
//	func TestMyTenantStore_LifecycleContract(t *testing.T) {
//	    business.TenantStoreLifecycleContract(t, openStore(t))
//	}
//
// The store must be initialized and empty (no pre-existing tenants). Lifecycle
// (Initialize/Close) stays with the caller.
func TenantStoreLifecycleContract(t *testing.T, store TenantStore) {
	t.Helper()
	ctx := context.Background()

	const ancID = "lc-ancestor"
	const descID = "lc-descendant"
	now := time.Now().UTC().Truncate(time.Second)

	anc := &TenantData{
		ID:        ancID,
		Name:      "LifecycleAncestor",
		Status:    TenantStatusActive,
		CreatedAt: now,
		UpdatedAt: now,
	}
	desc := &TenantData{
		ID:        descID,
		Name:      "LifecycleDescendant",
		ParentID:  ancID,
		Status:    TenantStatusActive,
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, store.CreateTenant(ctx, anc))
	require.NoError(t, store.CreateTenant(ctx, desc))

	t.Run("DirectlySuspended persists after UpdateTenant", func(t *testing.T) {
		anc.DirectlySuspended = true
		anc.Status = TenantStatusSuspended
		anc.UpdatedAt = now
		require.NoError(t, store.UpdateTenant(ctx, anc))

		got, err := store.GetTenant(ctx, ancID)
		require.NoError(t, err)
		assert.True(t, got.DirectlySuspended, "DirectlySuspended must survive a store round-trip")
		assert.Equal(t, TenantStatusSuspended, got.Status)
	})

	t.Run("CascadeSuspendedFrom persists after UpdateTenant", func(t *testing.T) {
		from := ancID
		desc.CascadeSuspendedFrom = &from
		desc.Status = TenantStatusSuspended
		desc.UpdatedAt = now
		require.NoError(t, store.UpdateTenant(ctx, desc))

		got, err := store.GetTenant(ctx, descID)
		require.NoError(t, err)
		require.NotNil(t, got.CascadeSuspendedFrom, "CascadeSuspendedFrom must survive a store round-trip")
		assert.Equal(t, ancID, *got.CascadeSuspendedFrom)
	})

	t.Run("both provenance flags can be set simultaneously", func(t *testing.T) {
		from := ancID
		desc.DirectlySuspended = true
		desc.CascadeSuspendedFrom = &from
		desc.UpdatedAt = now
		require.NoError(t, store.UpdateTenant(ctx, desc))

		got, err := store.GetTenant(ctx, descID)
		require.NoError(t, err)
		assert.True(t, got.DirectlySuspended, "DirectlySuspended must be set")
		require.NotNil(t, got.CascadeSuspendedFrom, "CascadeSuspendedFrom must be set")
		assert.Equal(t, ancID, *got.CascadeSuspendedFrom)
	})

	t.Run("clearing CascadeSuspendedFrom to nil persists", func(t *testing.T) {
		desc.CascadeSuspendedFrom = nil
		desc.UpdatedAt = now
		require.NoError(t, store.UpdateTenant(ctx, desc))

		got, err := store.GetTenant(ctx, descID)
		require.NoError(t, err)
		assert.Nil(t, got.CascadeSuspendedFrom, "nil CascadeSuspendedFrom must round-trip as nil")
	})

	t.Run("clearing DirectlySuspended to false persists", func(t *testing.T) {
		desc.DirectlySuspended = false
		desc.Status = TenantStatusActive
		desc.UpdatedAt = now
		require.NoError(t, store.UpdateTenant(ctx, desc))

		got, err := store.GetTenant(ctx, descID)
		require.NoError(t, err)
		assert.False(t, got.DirectlySuspended, "cleared DirectlySuspended must round-trip as false")
		assert.Equal(t, TenantStatusActive, got.Status)
	})
}

// TenantStoreBillingLabelContract verifies the opaque billing label (ADR-025
// Amendment 6 A6.2): a label supplied at create round-trips through GetTenant,
// ListTenants and GetChildTenants, survives UpdateTenant (including an update
// that carries no label), and is unique across tenants. Call from each
// TenantStore provider's tests. The store must be initialized and empty.
func TenantStoreBillingLabelContract(t *testing.T, store TenantStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	parent := &TenantData{ID: "bl-parent", Name: "BLParent", Status: TenantStatusActive, BillingLabel: "bl-contractlabelaaaa1", CreatedAt: now, UpdatedAt: now}
	child := &TenantData{ID: "bl-child", Name: "BLChild", ParentID: "bl-parent", Status: TenantStatusActive, BillingLabel: "bl-contractlabelbbbb2", CreatedAt: now, UpdatedAt: now}
	require.NoError(t, store.CreateTenant(ctx, parent))
	require.NoError(t, store.CreateTenant(ctx, child))

	t.Run("label round-trips on get, list and child list", func(t *testing.T) {
		got, err := store.GetTenant(ctx, "bl-parent")
		require.NoError(t, err)
		assert.Equal(t, "bl-contractlabelaaaa1", got.BillingLabel)

		all, err := store.ListTenants(ctx, nil)
		require.NoError(t, err)
		byID := map[string]string{}
		for _, td := range all {
			byID[td.ID] = td.BillingLabel
		}
		assert.Equal(t, "bl-contractlabelaaaa1", byID["bl-parent"])
		assert.Equal(t, "bl-contractlabelbbbb2", byID["bl-child"])

		kids, err := store.GetChildTenants(ctx, "bl-parent")
		require.NoError(t, err)
		require.Len(t, kids, 1)
		assert.Equal(t, "bl-contractlabelbbbb2", kids[0].BillingLabel)
	})

	t.Run("label survives UpdateTenant", func(t *testing.T) {
		upd := &TenantData{ID: "bl-parent", Name: "BLParentRenamed", Status: TenantStatusSuspended, DirectlySuspended: true, BillingLabel: "bl-attemptedoverwrite", UpdatedAt: now}
		require.NoError(t, store.UpdateTenant(ctx, upd))
		got, err := store.GetTenant(ctx, "bl-parent")
		require.NoError(t, err)
		assert.Equal(t, "BLParentRenamed", got.Name)
		assert.Equal(t, "bl-contractlabelaaaa1", got.BillingLabel, "update must not overwrite the label")

		upd = &TenantData{ID: "bl-parent", Name: "BLParentRenamed", Status: TenantStatusActive, UpdatedAt: now}
		require.NoError(t, store.UpdateTenant(ctx, upd))
		got, err = store.GetTenant(ctx, "bl-parent")
		require.NoError(t, err)
		assert.Equal(t, "bl-contractlabelaaaa1", got.BillingLabel, "update with an empty label must not clear it")
	})

	t.Run("label is unique across tenants", func(t *testing.T) {
		dup := &TenantData{ID: "bl-dup", Name: "BLDup", Status: TenantStatusActive, BillingLabel: "bl-contractlabelaaaa1", CreatedAt: now, UpdatedAt: now}
		assert.Error(t, store.CreateTenant(ctx, dup), "a second tenant with the same label must be rejected")
		_, err := store.GetTenant(ctx, "bl-dup")
		assert.ErrorIs(t, err, ErrTenantDoesNotExist)
	})

	t.Run("unlabelled create is assigned a distinct label", func(t *testing.T) {
		a := &TenantData{ID: "bl-auto-a", Name: "Auto", Status: TenantStatusActive, CreatedAt: now, UpdatedAt: now}
		b := &TenantData{ID: "bl-auto-b", Name: "Auto", Status: TenantStatusActive, CreatedAt: now, UpdatedAt: now}
		require.NoError(t, store.CreateTenant(ctx, a))
		require.NoError(t, store.CreateTenant(ctx, b))
		ga, err := store.GetTenant(ctx, "bl-auto-a")
		require.NoError(t, err)
		gb, err := store.GetTenant(ctx, "bl-auto-b")
		require.NoError(t, err)
		assert.NotEmpty(t, ga.BillingLabel)
		assert.NotEmpty(t, gb.BillingLabel)
		assert.NotEqual(t, ga.BillingLabel, gb.BillingLabel)
	})
}

// TenantStoreTopLevelContract verifies CreateTopLevelTenant's atomic single
// parentless-tenant guarantee (Issue #4547): concurrent calls through separate
// handles over one backing database produce exactly one success, the rest
// returning ErrTopLevelTenantExists. newHandle must return a fresh handle onto
// the same database on every call. Parentless tenants already in the database
// are deleted first so the race starts from none.
func TenantStoreTopLevelContract(t *testing.T, newHandle func() TenantStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	setup := newHandle()
	existing, err := setup.ListTenants(ctx, nil)
	require.NoError(t, err)
	children := map[string][]string{}
	for _, tn := range existing {
		children[tn.ParentID] = append(children[tn.ParentID], tn.ID)
	}
	// Delete each parentless tenant's subtree children-first: the parent_id
	// foreign key refuses to remove a tenant that still has children.
	var deleteSubtree func(id string)
	deleteSubtree = func(id string) {
		for _, child := range children[id] {
			deleteSubtree(child)
		}
		require.NoError(t, setup.DeleteTenant(ctx, id))
	}
	for _, id := range children[""] {
		deleteSubtree(id)
	}

	// The backing database may be shared with other tests; leave nothing behind.
	t.Cleanup(func() {
		// Children first, for the same foreign-key reason as above.
		for _, id := range []string{"top-under", "top-late", "top-child"} {
			_ = setup.DeleteTenant(ctx, id)
		}
		for i := 0; i < 8; i++ {
			_ = setup.DeleteTenant(ctx, fmt.Sprintf("top-%d", i))
		}
	})

	const racers = 8
	handles := make([]TenantStore, racers)
	for i := range handles {
		handles[i] = newHandle()
	}

	t.Run("concurrent creates through independent handles yield one success", func(t *testing.T) {
		errs := make([]error, racers)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				errs[i] = handles[i].CreateTopLevelTenant(ctx, &TenantData{
					ID: fmt.Sprintf("top-%d", i), Name: "Top", Status: TenantStatusActive, CreatedAt: now, UpdatedAt: now})
			}(i)
		}
		close(start)
		wg.Wait()

		successes := 0
		for _, e := range errs {
			if e == nil {
				successes++
			} else {
				assert.ErrorIs(t, e, ErrTopLevelTenantExists)
				assert.NotErrorIs(t, e, ErrTenantAlreadyExists)
			}
		}
		assert.Equal(t, 1, successes, "exactly one concurrent top-level create succeeds")

		all, err := setup.ListTenants(ctx, nil)
		require.NoError(t, err)
		parentless := 0
		for _, tn := range all {
			if tn.ParentID == "" {
				parentless++
			}
		}
		assert.Equal(t, 1, parentless)
	})

	t.Run("a later top-level create is refused", func(t *testing.T) {
		err := setup.CreateTopLevelTenant(ctx, &TenantData{ID: "top-late", Name: "Late", Status: TenantStatusActive, CreatedAt: now, UpdatedAt: now})
		assert.ErrorIs(t, err, ErrTopLevelTenantExists)
	})

	t.Run("a non-empty ParentID is rejected", func(t *testing.T) {
		err := setup.CreateTopLevelTenant(ctx, &TenantData{ID: "top-child", Name: "Child", ParentID: "top-late", Status: TenantStatusActive, CreatedAt: now, UpdatedAt: now})
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrTopLevelTenantExists)
		_, getErr := setup.GetTenant(ctx, "top-child")
		assert.ErrorIs(t, getErr, ErrTenantDoesNotExist)
	})

	t.Run("plain CreateTenant still accepts a tenant with a parent", func(t *testing.T) {
		all, err := setup.ListTenants(ctx, nil)
		require.NoError(t, err)
		var rootID string
		for _, tn := range all {
			if tn.ParentID == "" {
				rootID = tn.ID
			}
		}
		require.NotEmpty(t, rootID)
		require.NoError(t, setup.CreateTenant(ctx, &TenantData{ID: "top-under", Name: "Under", ParentID: rootID, Status: TenantStatusActive, CreatedAt: now, UpdatedAt: now}))
	})
}

// TenantStoreMissingTenantContract asserts that store signals "this tenant has no
// row" with the ErrTenantDoesNotExist sentinel from every operation that addresses a
// tenant by ID. Call it from each TenantStore provider's tests:
//
//	func TestMyTenantStore_MissingTenantContract(t *testing.T) {
//	    business.TenantStoreMissingTenantContract(t, openStore(t))
//	}
//
// Providers are free to phrase the message however they like — callers must use
// errors.Is, and this contract is what makes that safe. It exists because message
// phrasing diverged between providers once before: an API handler classifying a
// missing tenant by substring returned 404 on one provider and 500 on another, while
// an out-of-scope tenant returned 404 on both, so the status code disclosed the
// existence of tenants outside the caller's subtree.
//
// The store must be initialized and must not contain a tenant named by the probe ID.
// Lifecycle (Initialize/Close) stays with the caller.
func TenantStoreMissingTenantContract(t *testing.T, store TenantStore) {
	t.Helper()
	ctx := context.Background()
	const missingID = "contract-probe-tenant-absent"

	t.Run("GetTenant reports the sentinel", func(t *testing.T) {
		got, err := store.GetTenant(ctx, missingID)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.ErrorIs(t, err, ErrTenantDoesNotExist,
			"GetTenant on an absent tenant must wrap ErrTenantDoesNotExist so callers need not match message text")
	})

	t.Run("UpdateTenant reports the sentinel", func(t *testing.T) {
		err := store.UpdateTenant(ctx, &TenantData{
			ID:        missingID,
			Name:      "absent",
			Status:    TenantStatusActive,
			CreatedAt: time.Now().UTC(),
			UpdatedAt: time.Now().UTC(),
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrTenantDoesNotExist,
			"UpdateTenant on an absent tenant must wrap ErrTenantDoesNotExist")
	})

	t.Run("DeleteTenant reports the sentinel", func(t *testing.T) {
		err := store.DeleteTenant(ctx, missingID)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrTenantDoesNotExist,
			"DeleteTenant on an absent tenant must wrap ErrTenantDoesNotExist")
	})
}

// TenantCrossingStoreContract exercises TenantCrossingStore's full lifecycle: create,
// get, list, active-lookup, expiry, revoke, and the not-found sentinel. Call it from
// each provider's tests:
//
//	func TestMyTenantCrossingStore_Contract(t *testing.T) {
//	    business.TenantCrossingStoreContract(t, openStore(t))
//	}
//
// The store must be initialized and must not already contain a crossing for the probe
// tenant/principal IDs used here. Lifecycle (Initialize/Close) stays with the caller.
func TenantCrossingStoreContract(t *testing.T, store TenantCrossingStore) {
	t.Helper()
	ctx := context.Background()
	const tenantID = "contract-probe-msp"
	const principalID = "contract-probe-root-operator"

	t.Run("GetTenantCrossing on an absent ID reports the sentinel", func(t *testing.T) {
		got, err := store.GetTenantCrossing(ctx, "contract-probe-crossing-absent")
		require.Error(t, err)
		assert.Nil(t, got)
		assert.ErrorIs(t, err, ErrTenantCrossingNotFound)
	})

	t.Run("HasActiveTenantCrossing is false before any crossing exists", func(t *testing.T) {
		active, err := store.HasActiveTenantCrossing(ctx, principalID, tenantID)
		require.NoError(t, err)
		assert.False(t, active)
	})

	now := time.Now().UTC()
	crossing := &TenantCrossing{
		ID:        "contract-probe-crossing-1",
		TenantID:  tenantID,
		Kind:      TenantCrossingKindGrant,
		GrantedBy: "contract-probe-msp-admin",
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}

	t.Run("a grant naming a principal and a break-glass without one are refused", func(t *testing.T) {
		err := store.CreateTenantCrossing(ctx, &TenantCrossing{
			ID: "contract-probe-bad-grant", TenantID: tenantID, PrincipalID: principalID,
			Kind: TenantCrossingKindGrant, GrantedBy: "x", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		})
		assert.ErrorIs(t, err, ErrGrantPrincipalNotAllowed)
		err = store.CreateTenantCrossing(ctx, &TenantCrossing{
			ID: "contract-probe-bad-bg", TenantID: tenantID,
			Kind: TenantCrossingKindBreakGlass, GrantedBy: "x", Justification: "j", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		})
		assert.ErrorIs(t, err, ErrTenantCrossingPrincipalRequired)
		_, err = store.GetTenantCrossing(ctx, "contract-probe-bad-grant")
		assert.ErrorIs(t, err, ErrTenantCrossingNotFound, "a refused create must persist nothing")
	})

	require.NoError(t, store.CreateTenantCrossing(ctx, crossing))

	t.Run("GetTenantCrossing round-trips the created record", func(t *testing.T) {
		got, err := store.GetTenantCrossing(ctx, crossing.ID)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, crossing.TenantID, got.TenantID)
		assert.Empty(t, got.PrincipalID)
		assert.Equal(t, crossing.Kind, got.Kind)
		assert.Equal(t, crossing.GrantedBy, got.GrantedBy)
		assert.Nil(t, got.RevokedAt)
		assert.Empty(t, got.ReasonCategory)
		assert.Equal(t, TenantCrossingApprovalApproved, got.ApprovalState, "an unset approval state is stored as approved")
		assert.Nil(t, got.ApprovedAt)
	})

	t.Run("an active grant admits any principal on its tenant only", func(t *testing.T) {
		for _, p := range []string{principalID, "someone-else"} {
			active, err := store.HasActiveTenantCrossing(ctx, p, tenantID)
			require.NoError(t, err)
			assert.True(t, active, "grant must admit %s", p)
		}
		active, err := store.HasActiveTenantCrossing(ctx, principalID, "some-other-tenant")
		require.NoError(t, err)
		assert.False(t, active)
	})

	t.Run("ListTenantCrossings returns the created record", func(t *testing.T) {
		list, err := store.ListTenantCrossings(ctx, tenantID)
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.Equal(t, crossing.ID, list[0].ID)
	})

	t.Run("expired crossings are not active", func(t *testing.T) {
		expired := &TenantCrossing{
			ID:            "contract-probe-crossing-expired",
			TenantID:      "contract-probe-expired-msp",
			PrincipalID:   "contract-probe-root-operator-expired",
			Kind:          TenantCrossingKindBreakGlass,
			GrantedBy:     "contract-probe-root-operator-expired",
			Justification: "contract probe",
			CreatedAt:     now.Add(-2 * time.Hour),
			ExpiresAt:     now.Add(-time.Hour),
		}
		require.NoError(t, store.CreateTenantCrossing(ctx, expired))
		active, err := store.HasActiveTenantCrossing(ctx, expired.PrincipalID, expired.TenantID)
		require.NoError(t, err)
		assert.False(t, active, "an expired crossing must not grant access")
	})

	t.Run("RevokeTenantCrossing ends an active crossing immediately", func(t *testing.T) {
		require.NoError(t, store.RevokeTenantCrossing(ctx, crossing.ID))
		active, err := store.HasActiveTenantCrossing(ctx, principalID, tenantID)
		require.NoError(t, err)
		assert.False(t, active, "a revoked crossing must not grant access even before its ExpiresAt")

		got, err := store.GetTenantCrossing(ctx, crossing.ID)
		require.NoError(t, err)
		require.NotNil(t, got.RevokedAt)
	})

	t.Run("RevokeTenantCrossing on an absent ID reports the sentinel", func(t *testing.T) {
		err := store.RevokeTenantCrossing(ctx, "contract-probe-crossing-absent")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrTenantCrossingNotFound)
	})

	// Approval-state, reason-category and active-listing cases use their own tenant so
	// they do not interact with the cases above.
	const bgTenant = "contract-probe-bg-msp"
	const bgPrincipal = "contract-probe-bg-operator"
	bg := func(id string, state TenantCrossingApprovalState, expires time.Time) *TenantCrossing {
		return &TenantCrossing{
			ID: id, TenantID: bgTenant, PrincipalID: bgPrincipal, Kind: TenantCrossingKindBreakGlass,
			GrantedBy: bgPrincipal, Justification: "contract probe",
			ReasonCategory: TenantCrossingReasonAccountRecovery, ApprovalState: state,
			CreatedAt: now, ExpiresAt: expires,
		}
	}

	t.Run("reason category round-trips and a pending crossing is not active", func(t *testing.T) {
		require.NoError(t, store.CreateTenantCrossing(ctx, bg("contract-probe-pending", TenantCrossingApprovalPending, now.Add(time.Hour))))
		got, err := store.GetTenantCrossing(ctx, "contract-probe-pending")
		require.NoError(t, err)
		assert.Equal(t, TenantCrossingReasonAccountRecovery, got.ReasonCategory)
		assert.Equal(t, TenantCrossingApprovalPending, got.ApprovalState)

		active, err := store.HasActiveTenantCrossing(ctx, bgPrincipal, bgTenant)
		require.NoError(t, err)
		assert.False(t, active, "a pending break-glass must never admit a request")

		list, err := store.ListActiveTenantCrossings(ctx, now)
		require.NoError(t, err)
		for _, c := range list {
			assert.NotEqual(t, "contract-probe-pending", c.ID)
		}
	})

	t.Run("ApproveTenantCrossing activates a pending crossing", func(t *testing.T) {
		approvedAt := now.Add(time.Minute)
		newExpiry := now.Add(3 * time.Hour)
		require.NoError(t, store.ApproveTenantCrossing(ctx, "contract-probe-pending", "contract-probe-approver", approvedAt, newExpiry))

		got, err := store.GetTenantCrossing(ctx, "contract-probe-pending")
		require.NoError(t, err)
		assert.Equal(t, TenantCrossingApprovalApproved, got.ApprovalState)
		assert.Equal(t, "contract-probe-approver", got.ApprovedBy)
		require.NotNil(t, got.ApprovedAt)
		assert.WithinDuration(t, approvedAt, *got.ApprovedAt, time.Second)
		assert.WithinDuration(t, newExpiry, got.ExpiresAt, time.Second)

		active, err := store.HasActiveTenantCrossing(ctx, bgPrincipal, bgTenant)
		require.NoError(t, err)
		assert.True(t, active)
		active, err = store.HasActiveTenantCrossing(ctx, "someone-else", bgTenant)
		require.NoError(t, err)
		assert.False(t, active, "a break-glass admits only its own principal")

		list, err := store.ListActiveTenantCrossings(ctx, now)
		require.NoError(t, err)
		var found bool
		for _, c := range list {
			found = found || c.ID == "contract-probe-pending"
		}
		assert.True(t, found, "approved crossing must be listed active")
	})

	t.Run("ApproveTenantCrossing refuses non-pending crossings and changes nothing", func(t *testing.T) {
		newExpiry := now.Add(9 * time.Hour)
		// already approved
		err := store.ApproveTenantCrossing(ctx, "contract-probe-pending", "second-approver", now, newExpiry)
		assert.ErrorIs(t, err, ErrTenantCrossingNotPending)
		got, err := store.GetTenantCrossing(ctx, "contract-probe-pending")
		require.NoError(t, err)
		assert.Equal(t, "contract-probe-approver", got.ApprovedBy)

		// expired pending
		require.NoError(t, store.CreateTenantCrossing(ctx, bg("contract-probe-pending-expired", TenantCrossingApprovalPending, now.Add(-time.Minute))))
		assert.ErrorIs(t, store.ApproveTenantCrossing(ctx, "contract-probe-pending-expired", "a", now, newExpiry), ErrTenantCrossingNotPending)

		// revoked pending
		require.NoError(t, store.CreateTenantCrossing(ctx, bg("contract-probe-pending-revoked", TenantCrossingApprovalPending, now.Add(time.Hour))))
		require.NoError(t, store.RevokeTenantCrossing(ctx, "contract-probe-pending-revoked"))
		assert.ErrorIs(t, store.ApproveTenantCrossing(ctx, "contract-probe-pending-revoked", "a", now, newExpiry), ErrTenantCrossingNotPending)
		for _, id := range []string{"contract-probe-pending-expired", "contract-probe-pending-revoked"} {
			c, err := store.GetTenantCrossing(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, TenantCrossingApprovalPending, c.ApprovalState)
			assert.Nil(t, c.ApprovedAt)
			assert.Empty(t, c.ApprovedBy)
			assert.True(t, c.ExpiresAt.Before(now.Add(2*time.Hour)), "expiry must be unchanged")
		}

		// absent
		assert.ErrorIs(t, store.ApproveTenantCrossing(ctx, "contract-probe-crossing-absent", "a", now, newExpiry), ErrTenantCrossingNotFound)
	})

	t.Run("ListActiveTenantCrossings excludes expired and revoked and includes both kinds", func(t *testing.T) {
		const listTenant = "contract-probe-list-msp"
		activeGrant := &TenantCrossing{ID: "contract-probe-list-grant", TenantID: listTenant, Kind: TenantCrossingKindGrant,
			GrantedBy: "admin", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		activeBG := &TenantCrossing{ID: "contract-probe-list-bg", TenantID: listTenant, PrincipalID: "op", Kind: TenantCrossingKindBreakGlass,
			GrantedBy: "op", Justification: "j", ReasonCategory: TenantCrossingReasonSecurityIncident, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		expiredGrant := &TenantCrossing{ID: "contract-probe-list-expired", TenantID: listTenant, Kind: TenantCrossingKindGrant,
			GrantedBy: "admin", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)}
		revokedGrant := &TenantCrossing{ID: "contract-probe-list-revoked", TenantID: listTenant, Kind: TenantCrossingKindGrant,
			GrantedBy: "admin", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		for _, c := range []*TenantCrossing{activeGrant, activeBG, expiredGrant, revokedGrant} {
			require.NoError(t, store.CreateTenantCrossing(ctx, c))
		}
		require.NoError(t, store.RevokeTenantCrossing(ctx, revokedGrant.ID))

		list, err := store.ListActiveTenantCrossings(ctx, now)
		require.NoError(t, err)
		ids := map[string]bool{}
		for _, c := range list {
			ids[c.ID] = true
		}
		assert.True(t, ids[activeGrant.ID])
		assert.True(t, ids[activeBG.ID])
		assert.False(t, ids[expiredGrant.ID])
		assert.False(t, ids[revokedGrant.ID])
	})

	t.Run("ListUnrecordedExpiredTenantCrossings lists expired crossings until they are marked", func(t *testing.T) {
		const expTenant = "contract-probe-expiry-msp"
		past := now.Add(-time.Hour)
		expGrant := &TenantCrossing{ID: "contract-probe-exp-grant", TenantID: expTenant, Kind: TenantCrossingKindGrant,
			GrantedBy: "admin", CreatedAt: past.Add(-time.Hour), ExpiresAt: past}
		expBG := &TenantCrossing{ID: "contract-probe-exp-bg", TenantID: expTenant, PrincipalID: "op", Kind: TenantCrossingKindBreakGlass,
			GrantedBy: "op", Justification: "j", ReasonCategory: TenantCrossingReasonSecurityIncident, CreatedAt: past.Add(-time.Hour), ExpiresAt: past}
		expPending := &TenantCrossing{ID: "contract-probe-exp-pending", TenantID: expTenant, PrincipalID: "op", Kind: TenantCrossingKindBreakGlass,
			GrantedBy: "op", Justification: "j", ReasonCategory: TenantCrossingReasonAccountRecovery, ApprovalState: TenantCrossingApprovalPending,
			CreatedAt: past.Add(-time.Hour), ExpiresAt: past}
		live := &TenantCrossing{ID: "contract-probe-exp-live", TenantID: expTenant, Kind: TenantCrossingKindGrant,
			GrantedBy: "admin", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		revoked := &TenantCrossing{ID: "contract-probe-exp-revoked", TenantID: expTenant, Kind: TenantCrossingKindGrant,
			GrantedBy: "admin", CreatedAt: past.Add(-time.Hour), ExpiresAt: past}
		for _, c := range []*TenantCrossing{expGrant, expBG, expPending, live, revoked} {
			require.NoError(t, store.CreateTenantCrossing(ctx, c))
		}
		require.NoError(t, store.RevokeTenantCrossing(ctx, revoked.ID))

		listIDs := func() map[string]bool {
			list, err := store.ListUnrecordedExpiredTenantCrossings(ctx, now)
			require.NoError(t, err)
			ids := map[string]bool{}
			for _, c := range list {
				assert.Nil(t, c.ExpiryRecordedAt)
				ids[c.ID] = true
			}
			return ids
		}
		ids := listIDs()
		assert.True(t, ids[expGrant.ID])
		assert.True(t, ids[expBG.ID])
		assert.True(t, ids[expPending.ID], "a pending break-glass that expired unapproved is listed")
		assert.False(t, ids[live.ID])
		assert.False(t, ids[revoked.ID])

		marked, err := store.MarkTenantCrossingExpiryRecorded(ctx, expGrant.ID, now)
		require.NoError(t, err)
		require.True(t, marked)
		ids = listIDs()
		assert.False(t, ids[expGrant.ID], "a marked crossing is not listed again")
		assert.True(t, ids[expBG.ID])

		got, err := store.GetTenantCrossing(ctx, expGrant.ID)
		require.NoError(t, err)
		require.NotNil(t, got.ExpiryRecordedAt)
		assert.Nil(t, got.RevokedAt, "marking does not revoke")
	})

	t.Run("MarkTenantCrossingExpiryRecorded succeeds for exactly one concurrent caller", func(t *testing.T) {
		past := now.Add(-time.Hour)
		c := &TenantCrossing{ID: "contract-probe-mark-race", TenantID: "contract-probe-mark-msp", Kind: TenantCrossingKindGrant,
			GrantedBy: "admin", CreatedAt: past.Add(-time.Hour), ExpiresAt: past}
		require.NoError(t, store.CreateTenantCrossing(ctx, c))

		var wins atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make(chan error, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok, err := store.MarkTenantCrossingExpiryRecorded(ctx, c.ID, now)
				if err != nil {
					errs <- err
					return
				}
				if ok {
					wins.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		assert.Equal(t, int32(1), wins.Load(), "exactly one concurrent caller claims the crossing")

		ok, err := store.MarkTenantCrossingExpiryRecorded(ctx, c.ID, now)
		require.NoError(t, err)
		assert.False(t, ok, "a third call finds it already marked")
	})

	t.Run("MarkTenantCrossingExpiryRecorded refuses unexpired, revoked and absent crossings", func(t *testing.T) {
		live := &TenantCrossing{ID: "contract-probe-mark-live", TenantID: "contract-probe-mark-msp", Kind: TenantCrossingKindGrant,
			GrantedBy: "admin", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		revoked := &TenantCrossing{ID: "contract-probe-mark-revoked", TenantID: "contract-probe-mark-msp", Kind: TenantCrossingKindGrant,
			GrantedBy: "admin", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)}
		require.NoError(t, store.CreateTenantCrossing(ctx, live))
		require.NoError(t, store.CreateTenantCrossing(ctx, revoked))
		require.NoError(t, store.RevokeTenantCrossing(ctx, revoked.ID))

		for _, c := range []*TenantCrossing{live, revoked} {
			ok, err := store.MarkTenantCrossingExpiryRecorded(ctx, c.ID, now)
			require.NoError(t, err)
			assert.False(t, ok)
			got, err := store.GetTenantCrossing(ctx, c.ID)
			require.NoError(t, err)
			assert.Nil(t, got.ExpiryRecordedAt, "a refused mark changes nothing")
		}

		ok, err := store.MarkTenantCrossingExpiryRecorded(ctx, "contract-probe-crossing-absent", now)
		assert.ErrorIs(t, err, ErrTenantCrossingNotFound)
		assert.False(t, ok)
	})
}

func newContractBatchJob(id, tenantID string) *BatchJob {
	now := time.Now().UTC()
	return &BatchJob{
		ID:       id,
		TenantID: tenantID,
		Selector: "tag:prod",
		Config: BatchJobConfig{
			BatchSize:         5,
			PreviousConfigRef: "cfg-v1",
		},
		Targets:     []string{"s-1", "s-2", "s-3"},
		Status:      BatchJobStatusPending,
		Steps:       []BatchStep{{Index: 0, StewardIDs: []string{"s-1"}, Status: BatchStepStatusPending}},
		CreatedAt:   now,
		UpdatedAt:   now,
		InitiatedBy: "operator@example.com",
	}
}

// BatchJobStoreContract runs the full BatchJobStore contract test suite against store.
// Call from provider-specific test files to validate a new BatchJobStore implementation:
//
//	func TestMySQLiteBatchJobStore_Contract(t *testing.T) {
//	    store := openStore(t)
//	    BatchJobStoreContract(t, store)
//	}
func BatchJobStoreContract(t *testing.T, store BatchJobStore) {
	t.Helper()
	ctx := context.Background()

	require.NoError(t, store.Initialize(ctx))
	require.NoError(t, store.HealthCheck(ctx))

	t.Run("create and get round-trip", func(t *testing.T) {
		job := newContractBatchJob("ctr-job-1", "tenant-1")
		require.NoError(t, store.CreateBatchJob(ctx, job))

		got, err := store.GetBatchJob(ctx, "ctr-job-1")
		require.NoError(t, err)
		assert.Equal(t, "ctr-job-1", got.ID)
		assert.Equal(t, "tenant-1", got.TenantID)
		assert.Equal(t, BatchJobStatusPending, got.Status)
		assert.Equal(t, "tag:prod", got.Selector)
		assert.Equal(t, 5, got.Config.BatchSize)
		assert.Equal(t, "cfg-v1", got.Config.PreviousConfigRef)
		assert.Equal(t, []string{"s-1", "s-2", "s-3"}, got.Targets)
		assert.Equal(t, "operator@example.com", got.InitiatedBy)
		assert.Len(t, got.Steps, 1)
	})

	t.Run("duplicate ID returns error", func(t *testing.T) {
		job := newContractBatchJob("ctr-job-dup", "tenant-1")
		require.NoError(t, store.CreateBatchJob(ctx, job))
		err := store.CreateBatchJob(ctx, job)
		require.Error(t, err)
	})

	t.Run("get not found returns ErrBatchJobNotFound", func(t *testing.T) {
		_, err := store.GetBatchJob(ctx, "ctr-no-such-id")
		assert.ErrorIs(t, err, ErrBatchJobNotFound)
	})

	for _, sub := range batchJobTransitionSubtests {
		t.Run(sub.name, func(t *testing.T) { sub.run(ctx, t, store) })
	}

	t.Run("UpdateBatchTargets reflects in Get", func(t *testing.T) {
		job := newContractBatchJob("ctr-job-targets", "tenant-1")
		require.NoError(t, store.CreateBatchJob(ctx, job))

		newTargets := []string{"s-10", "s-11", "s-12"}
		require.NoError(t, store.UpdateBatchTargets(ctx, "ctr-job-targets", newTargets))

		got, err := store.GetBatchJob(ctx, "ctr-job-targets")
		require.NoError(t, err)
		assert.Equal(t, newTargets, got.Targets)
	})

	t.Run("UpdateBatchTargets not found", func(t *testing.T) {
		err := store.UpdateBatchTargets(ctx, "ctr-ghost-targets", []string{"s-1"})
		assert.ErrorIs(t, err, ErrBatchJobNotFound)
	})

	t.Run("UpdateBatchStep round-trips step fields", func(t *testing.T) {
		job := newContractBatchJob("ctr-job-step", "tenant-1")
		require.NoError(t, store.CreateBatchJob(ctx, job))

		now := time.Now().UTC()
		step := BatchStep{
			Index:         0,
			StewardIDs:    []string{"s-1"},
			Status:        BatchStepStatusRunning,
			StartedAt:     &now,
			FailedIDs:     []string{"s-1"},
			RollbackJobID: "rj-001",
		}
		require.NoError(t, store.UpdateBatchStep(ctx, "ctr-job-step", step))

		got, err := store.GetBatchJob(ctx, "ctr-job-step")
		require.NoError(t, err)
		require.Len(t, got.Steps, 1)
		s := got.Steps[0]
		assert.Equal(t, 0, s.Index)
		assert.Equal(t, BatchStepStatusRunning, s.Status)
		assert.Equal(t, []string{"s-1"}, s.FailedIDs)
		assert.Equal(t, "rj-001", s.RollbackJobID)
		require.NotNil(t, s.StartedAt)
	})

	t.Run("UpdateBatchStep not found", func(t *testing.T) {
		step := BatchStep{Index: 0, Status: BatchStepStatusFailed}
		err := store.UpdateBatchStep(ctx, "ctr-ghost-step", step)
		assert.ErrorIs(t, err, ErrBatchJobNotFound)
	})

	t.Run("UpdateBatchStep appends step with new index", func(t *testing.T) {
		job := newContractBatchJob("ctr-job-step-append", "tenant-1")
		require.NoError(t, store.CreateBatchJob(ctx, job))

		newStep := BatchStep{
			Index:      1,
			StewardIDs: []string{"s-2"},
			Status:     BatchStepStatusPending,
		}
		require.NoError(t, store.UpdateBatchStep(ctx, "ctr-job-step-append", newStep))

		got, err := store.GetBatchJob(ctx, "ctr-job-step-append")
		require.NoError(t, err)
		assert.Len(t, got.Steps, 2, "new index must be appended, not replace existing")
	})

	t.Run("ListBatchJobsByTenant scopes by tenant", func(t *testing.T) {
		require.NoError(t, store.CreateBatchJob(ctx, newContractBatchJob("ctr-job-ta-1", "ctr-tenant-A")))
		require.NoError(t, store.CreateBatchJob(ctx, newContractBatchJob("ctr-job-ta-2", "ctr-tenant-A")))
		require.NoError(t, store.CreateBatchJob(ctx, newContractBatchJob("ctr-job-tb-1", "ctr-tenant-B")))

		listA, err := store.ListBatchJobsByTenant(ctx, "ctr-tenant-A")
		require.NoError(t, err)
		assert.Len(t, listA, 2)

		listB, err := store.ListBatchJobsByTenant(ctx, "ctr-tenant-B")
		require.NoError(t, err)
		assert.Len(t, listB, 1)
		assert.Equal(t, "ctr-job-tb-1", listB[0].ID)

		listNone, err := store.ListBatchJobsByTenant(ctx, "ctr-tenant-unknown")
		require.NoError(t, err)
		assert.Empty(t, listNone)
	})

	t.Run("ListBatchJobs scopes by tenant and paginates", func(t *testing.T) {
		require.NoError(t, store.CreateBatchJob(ctx, newContractBatchJob("ctr-list-ta-1", "ctr-list-tenant-A")))
		require.NoError(t, store.CreateBatchJob(ctx, newContractBatchJob("ctr-list-ta-2", "ctr-list-tenant-A")))
		require.NoError(t, store.CreateBatchJob(ctx, newContractBatchJob("ctr-list-tb-1", "ctr-list-tenant-B")))

		// Tenant-scoped: only tenant-A's jobs.
		listA, err := store.ListBatchJobs(ctx, "ctr-list-tenant-A", 50, 0)
		require.NoError(t, err)
		assert.Len(t, listA, 2)

		// Tenant-scoped with limit=1: pagination works.
		listA1, err := store.ListBatchJobs(ctx, "ctr-list-tenant-A", 1, 0)
		require.NoError(t, err)
		assert.Len(t, listA1, 1)

		// Global (empty tenant): returns all jobs including both tenants.
		listAll, err := store.ListBatchJobs(ctx, "", 500, 0)
		require.NoError(t, err)
		// At least the 3 we just inserted (other test cases may have inserted more).
		assert.GreaterOrEqual(t, len(listAll), 3)

		// Unknown tenant returns empty slice, not nil.
		listNone, err := store.ListBatchJobs(ctx, "ctr-list-tenant-unknown", 50, 0)
		require.NoError(t, err)
		assert.NotNil(t, listNone)
		assert.Empty(t, listNone)
	})

	require.NoError(t, store.Close())
}

// batchJobTransitionSubtests are the conditional-transition and step-start cases of BatchJobStoreContract.
// Each case is its own function so that none grows past the complexity gate's effort percentile.
var batchJobTransitionSubtests = []struct {
	name string
	run  func(ctx context.Context, t *testing.T, store BatchJobStore)
}{
	{"transition applies from the expected status", batchJobTransitionApplies},
	{"transition from another status is refused and changes nothing", batchJobTransitionRefusedFromOtherStatus},
	{"transition from another pause reason is refused and changes nothing", batchJobTransitionRefusedFromOtherPauseReason},
	{"transition of an unknown job returns ErrBatchJobNotFound", batchJobTransitionUnknownJob},
	{"invalid state changes are refused before the job is read", batchJobTransitionInvalidStates},
	{"invalid control actions are refused before the job is read", batchJobTransitionInvalidActions},
	{"a cancelled job stays cancelled under later executor writes", batchJobCancelledStays},
	{"control actions are returned by get and list, oldest first", batchJobControlActionsListed},
	{"an operator pause is told apart from a failure pause in get and list", batchJobPauseReasonListed},
	{"concurrent transitions of one job: one wins, the rest conflict", batchJobTransitionRace},
	{"a step is started only for a running job with the expected control actions", batchJobStartStepApplies},
	{"a step is not started for another status", batchJobStartStepRefusedByStatus},
	{"a step is not started when the control action count differs", batchJobStartStepRefusedByCount},
	{"starting a step of an unknown job or with a step that is not running is refused", batchJobStartStepNotFoundAndInvalid},
	{"no step starts after a cancel is recorded", batchJobStartStepRace},
}

func ctrAction(action BatchJobAction, actor string) *BatchJobControlAction {
	return &BatchJobControlAction{Action: action, Actor: actor, At: time.Now().UTC()}
}

func ctrExec(from, to BatchJobStatus) BatchJobTransition {
	return BatchJobTransition{From: from, To: to}
}

func ctrPause(from BatchJobStatus, actor string) BatchJobTransition {
	return BatchJobTransition{From: from, To: BatchJobStatusPaused, PauseReason: BatchJobPauseReasonOperator,
		Action: ctrAction(BatchJobActionPause, actor)}
}

func ctrResume(actor string) BatchJobTransition {
	return BatchJobTransition{From: BatchJobStatusPaused, FromPauseReason: BatchJobPauseReasonOperator,
		To: BatchJobStatusRunning, Action: ctrAction(BatchJobActionResume, actor)}
}

func ctrCancel(from BatchJobStatus, actor string) BatchJobTransition {
	return BatchJobTransition{From: from, To: BatchJobStatusCancelled, Action: ctrAction(BatchJobActionCancel, actor)}
}

func ctrFailurePause() BatchJobTransition {
	return BatchJobTransition{From: BatchJobStatusRunning, To: BatchJobStatusPaused, PauseReason: BatchJobPauseReasonStepFailed}
}

// ctrNewJob creates a pending job and applies trs to it in order.
func ctrNewJob(ctx context.Context, t *testing.T, store BatchJobStore, id string, trs ...BatchJobTransition) {
	t.Helper()
	require.NoError(t, store.CreateBatchJob(ctx, newContractBatchJob(id, "ctr-tenant-"+id)))
	for _, tr := range trs {
		require.NoError(t, store.TransitionBatchJobStatus(ctx, id, tr))
	}
}

// ctrRequireState asserts the stored status, pause reason and control action count of a job.
func ctrRequireState(ctx context.Context, t *testing.T, store BatchJobStore, id string,
	status BatchJobStatus, reason BatchJobPauseReason, actions int) *BatchJob {
	t.Helper()
	got, err := store.GetBatchJob(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, status, got.Status)
	assert.Equal(t, reason, got.PauseReason)
	assert.Len(t, got.ControlActions, actions)
	return got
}

func batchJobTransitionApplies(ctx context.Context, t *testing.T, store BatchJobStore) {
	const id = "ctr-job-status"
	ctrNewJob(ctx, t, store, id)
	before := ctrRequireState(ctx, t, store, id, BatchJobStatusPending, "", 0)

	require.NoError(t, store.TransitionBatchJobStatus(ctx, id, ctrExec(BatchJobStatusPending, BatchJobStatusRunning)))
	ctrRequireState(ctx, t, store, id, BatchJobStatusRunning, "", 0)

	require.NoError(t, store.TransitionBatchJobStatus(ctx, id, ctrPause(BatchJobStatusRunning, "user-1")))
	paused := ctrRequireState(ctx, t, store, id, BatchJobStatusPaused, BatchJobPauseReasonOperator, 1)
	assert.False(t, paused.UpdatedAt.Before(before.UpdatedAt))

	require.NoError(t, store.TransitionBatchJobStatus(ctx, id, ctrResume("user-1")))
	ctrRequireState(ctx, t, store, id, BatchJobStatusRunning, "", 2)

	require.NoError(t, store.TransitionBatchJobStatus(ctx, id, ctrFailurePause()))
	ctrRequireState(ctx, t, store, id, BatchJobStatusPaused, BatchJobPauseReasonStepFailed, 2)
}

func batchJobTransitionRefusedFromOtherStatus(ctx context.Context, t *testing.T, store BatchJobStore) {
	const id = "ctr-job-cas"
	ctrNewJob(ctx, t, store, id)
	err := store.TransitionBatchJobStatus(ctx, id, ctrPause(BatchJobStatusRunning, "user-1"))
	require.ErrorIs(t, err, ErrBatchJobStatusConflict)
	ctrRequireState(ctx, t, store, id, BatchJobStatusPending, "", 0)
}

func batchJobTransitionRefusedFromOtherPauseReason(ctx context.Context, t *testing.T, store BatchJobStore) {
	const failed, operator = "ctr-job-reason-failed", "ctr-job-reason-operator"
	ctrNewJob(ctx, t, store, failed, ctrExec(BatchJobStatusPending, BatchJobStatusRunning), ctrFailurePause())
	cancelFromOperator := ctrCancel(BatchJobStatusPaused, "user-1")
	cancelFromOperator.FromPauseReason = BatchJobPauseReasonOperator
	require.ErrorIs(t, store.TransitionBatchJobStatus(ctx, failed, cancelFromOperator), ErrBatchJobStatusConflict)
	ctrRequireState(ctx, t, store, failed, BatchJobStatusPaused, BatchJobPauseReasonStepFailed, 0)

	cancelFromFailed := ctrCancel(BatchJobStatusPaused, "user-1")
	cancelFromFailed.FromPauseReason = BatchJobPauseReasonStepFailed
	require.NoError(t, store.TransitionBatchJobStatus(ctx, failed, cancelFromFailed))
	ctrRequireState(ctx, t, store, failed, BatchJobStatusCancelled, "", 1)

	ctrNewJob(ctx, t, store, operator, ctrPause(BatchJobStatusPending, "user-1"))
	relabel := BatchJobTransition{From: BatchJobStatusPaused, FromPauseReason: BatchJobPauseReasonOperator,
		To: BatchJobStatusPaused, PauseReason: BatchJobPauseReasonStepFailed}
	require.NoError(t, store.TransitionBatchJobStatus(ctx, operator, relabel))
	require.ErrorIs(t, store.TransitionBatchJobStatus(ctx, operator, ctrResume("user-2")), ErrBatchJobStatusConflict)
	ctrRequireState(ctx, t, store, operator, BatchJobStatusPaused, BatchJobPauseReasonStepFailed, 1)
}

func batchJobTransitionUnknownJob(ctx context.Context, t *testing.T, store BatchJobStore) {
	err := store.TransitionBatchJobStatus(ctx, "ctr-ghost", ctrExec(BatchJobStatusPending, BatchJobStatusRunning))
	assert.ErrorIs(t, err, ErrBatchJobNotFound)
}

// ctrRequireInvalid applies every transition in cases to an existing and to an unknown job.
func ctrRequireInvalid(ctx context.Context, t *testing.T, store BatchJobStore, id string, cases map[string]BatchJobTransition) {
	t.Helper()
	ctrNewJob(ctx, t, store, id)
	for name, tr := range cases {
		assert.ErrorIs(t, store.TransitionBatchJobStatus(ctx, id, tr), ErrInvalidBatchJobTransition, name)
		assert.ErrorIs(t, store.TransitionBatchJobStatus(ctx, id+"-ghost", tr), ErrInvalidBatchJobTransition, name)
	}
	ctrRequireState(ctx, t, store, id, BatchJobStatusPending, "", 0)
}

func batchJobTransitionInvalidStates(ctx context.Context, t *testing.T, store BatchJobStore) {
	op, stepFailed := BatchJobPauseReasonOperator, BatchJobPauseReasonStepFailed
	paused, running, pending := BatchJobStatusPaused, BatchJobStatusRunning, BatchJobStatusPending
	resumeStepFailed := ctrResume("user-1")
	resumeStepFailed.FromPauseReason = stepFailed
	relabelFailure := BatchJobTransition{From: paused, FromPauseReason: stepFailed, To: paused, PauseReason: stepFailed}
	repauseFailure := ctrPause(paused, "user-1")
	repauseFailure.FromPauseReason = stepFailed
	cancelNoFromReason := ctrCancel(paused, "user-1")
	cancelNoFromReason.FromPauseReason = ""
	ctrRequireInvalid(ctx, t, store, "ctr-job-invalid-states", map[string]BatchJobTransition{
		"terminal from":                  ctrExec(BatchJobStatusCompleted, running),
		"unknown from":                   ctrExec("", running),
		"unknown to":                     ctrExec(pending, "done"),
		"any to pending":                 ctrExec(running, pending),
		"paused without reason":          ctrExec(pending, paused),
		"reason without paused":          {From: pending, To: running, PauseReason: op},
		"from reason while not paused":   {From: pending, FromPauseReason: op, To: running},
		"from reason missing for paused": cancelNoFromReason,
		"resume of a failure pause":      resumeStepFailed,
		"failure pause relabelled":       relabelFailure,
		"failure pause to operator":      repauseFailure,
		"pending to failure pause":       {From: pending, To: paused, PauseReason: stepFailed},
		"failure pause to failed":        {From: paused, FromPauseReason: stepFailed, To: BatchJobStatusFailed},
		"failure pause to rolled back":   {From: paused, FromPauseReason: stepFailed, To: BatchJobStatusRolledBack},
		"operator pause re-paused":       {From: paused, FromPauseReason: op, To: paused, PauseReason: op},
	})
}

func batchJobTransitionInvalidActions(ctx context.Context, t *testing.T, store BatchJobStore) {
	pending := BatchJobStatusPending
	badActor := func(actor string) BatchJobTransition { return ctrCancel(pending, actor) }
	noTime := ctrCancel(pending, "user-1")
	noTime.Action.At = time.Time{}
	pauseNoAction, resumeNoAction, cancelNoAction := ctrPause(pending, "u"), ctrResume("u"), ctrCancel(pending, "u")
	pauseNoAction.Action, resumeNoAction.Action, cancelNoAction.Action = nil, nil, nil
	executorWithAction := ctrExec(pending, BatchJobStatusRunning)
	executorWithAction.Action = ctrAction(BatchJobActionResume, "user-1")
	mismatch := ctrCancel(pending, "user-1")
	mismatch.Action.Action = BatchJobActionPause
	ctrRequireInvalid(ctx, t, store, "ctr-job-invalid-actions", map[string]BatchJobTransition{
		"pause without action":       pauseNoAction,
		"resume without action":      resumeNoAction,
		"cancel without action":      cancelNoAction,
		"executor write with action": executorWithAction,
		"action does not match":      mismatch,
		"actor empty":                badActor(""),
		"actor spaces":               badActor("   "),
		"actor 257 bytes":            badActor(strings.Repeat("a", maxBatchJobActorLen+1)),
		"actor invalid UTF-8":        badActor("a\xffb"),
		"actor NUL":                  badActor("a\x00b"),
		"actor newline":              badActor("a\nb"),
		"zero time":                  noTime,
	})
}

// ctrCancelledExecutorWrites returns every executor write from every non-terminal
// status and pause reason that Validate allows.
func ctrCancelledExecutorWrites() []BatchJobTransition {
	targets := []BatchJobTransition{
		{To: BatchJobStatusRunning},
		{To: BatchJobStatusCompleted},
		{To: BatchJobStatusPaused, PauseReason: BatchJobPauseReasonStepFailed},
		{To: BatchJobStatusFailed},
		{To: BatchJobStatusRolledBack},
	}
	var allowed []BatchJobTransition
	for _, target := range targets {
		for _, from := range []BatchJobStatus{BatchJobStatusPending, BatchJobStatusRunning, BatchJobStatusPaused} {
			reasons := []BatchJobPauseReason{""}
			if from == BatchJobStatusPaused {
				reasons = []BatchJobPauseReason{BatchJobPauseReasonOperator, BatchJobPauseReasonStepFailed}
			}
			for _, reason := range reasons {
				tr := target
				tr.From, tr.FromPauseReason = from, reason
				if tr.Validate() == nil {
					allowed = append(allowed, tr)
				}
			}
		}
	}
	return allowed
}

func batchJobCancelledStays(ctx context.Context, t *testing.T, store BatchJobStore) {
	const id = "ctr-job-cancelled"
	ctrNewJob(ctx, t, store, id, ctrExec(BatchJobStatusPending, BatchJobStatusRunning), ctrCancel(BatchJobStatusRunning, "user-1"))
	writes := ctrCancelledExecutorWrites()
	require.NotEmpty(t, writes)
	for _, write := range writes {
		assert.ErrorIs(t, store.TransitionBatchJobStatus(ctx, id, write), ErrBatchJobStatusConflict,
			"%s/%s -> %s", write.From, write.FromPauseReason, write.To)
		ctrRequireState(ctx, t, store, id, BatchJobStatusCancelled, "", 1)
	}
	for _, write := range writes {
		write.From, write.FromPauseReason = BatchJobStatusCancelled, ""
		assert.ErrorIs(t, store.TransitionBatchJobStatus(ctx, id, write), ErrInvalidBatchJobTransition, "cancelled -> %s", write.To)
	}
	ctrRequireState(ctx, t, store, id, BatchJobStatusCancelled, "", 1)
}

func batchJobControlActionsListed(ctx context.Context, t *testing.T, store BatchJobStore) {
	const id = "ctr-job-actions"
	const tenant = "ctr-tenant-" + id
	longActor := strings.Repeat("é", 100) + ` "q" \ 'x' 日本`
	steps := []BatchJobTransition{ctrPause(BatchJobStatusPending, "user-pause"), ctrResume("user-resume"),
		ctrCancel(BatchJobStatusRunning, longActor)}
	steps[0].Action.At = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	steps[1].Action.At = steps[0].Action.At.Add(90 * time.Second)
	steps[2].Action.At = steps[1].Action.At.Add(time.Hour)
	ctrNewJob(ctx, t, store, id, steps...)

	assertActions := func(t *testing.T, got *BatchJob) {
		t.Helper()
		require.Len(t, got.ControlActions, len(steps))
		for i, step := range steps {
			assert.Equal(t, step.Action.Action, got.ControlActions[i].Action)
			assert.Equal(t, step.Action.Actor, got.ControlActions[i].Actor)
			assert.True(t, step.Action.At.Equal(got.ControlActions[i].At), "action %d time", i)
		}
		assert.Equal(t, BatchJobStatusCancelled, got.Status)
	}
	got, err := store.GetBatchJob(ctx, id)
	require.NoError(t, err)
	assertActions(t, got)
	listed, err := store.ListBatchJobs(ctx, tenant, 10, 0)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assertActions(t, listed[0])
	byTenant, err := store.ListBatchJobsByTenant(ctx, tenant)
	require.NoError(t, err)
	require.Len(t, byTenant, 1)
	assertActions(t, byTenant[0])
}

func batchJobPauseReasonListed(ctx context.Context, t *testing.T, store BatchJobStore) {
	ctrNewJob(ctx, t, store, "ctr-job-pause-op", ctrPause(BatchJobStatusPending, "user-1"))
	ctrNewJob(ctx, t, store, "ctr-job-pause-fail", ctrExec(BatchJobStatusPending, BatchJobStatusRunning), ctrFailurePause())
	for id, want := range map[string]BatchJobPauseReason{
		"ctr-job-pause-op": BatchJobPauseReasonOperator, "ctr-job-pause-fail": BatchJobPauseReasonStepFailed,
	} {
		listed, err := store.ListBatchJobs(ctx, "ctr-tenant-"+id, 10, 0)
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, want, listed[0].PauseReason, id)
		got, err := store.GetBatchJob(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, want, got.PauseReason, id)
	}
}

// ctrWinner returns the index of the one nil error in errs and asserts every other is a status conflict.
func ctrWinner(t *testing.T, errs []error) int {
	t.Helper()
	winner := -1
	for i, err := range errs {
		if err == nil {
			require.Equal(t, -1, winner, "more than one transition succeeded")
			winner = i
			continue
		}
		assert.ErrorIs(t, err, ErrBatchJobStatusConflict, "racer %d", i)
	}
	require.NotEqual(t, -1, winner, "no transition succeeded")
	return winner
}

func batchJobTransitionRace(ctx context.Context, t *testing.T, store BatchJobStore) {
	const id, racers = "ctr-job-race", 16
	ctrNewJob(ctx, t, store, id)

	errs := make([]error, racers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = store.TransitionBatchJobStatus(ctx, id, ctrCancel(BatchJobStatusPending, fmt.Sprintf("racer-%02d", i)))
		}(i)
	}
	close(start)
	wg.Wait()

	winner := ctrWinner(t, errs)
	got := ctrRequireState(ctx, t, store, id, BatchJobStatusCancelled, "", 1)
	assert.Equal(t, fmt.Sprintf("racer-%02d", winner), got.ControlActions[0].Actor)
}

func ctrRunningStep(index int, ids ...string) BatchStep {
	started := time.Now().UTC().Truncate(time.Millisecond)
	return BatchStep{Index: index, StewardIDs: ids, Status: BatchStepStatusRunning, StartedAt: &started}
}

func ctrStepByIndex(job *BatchJob, index int) *BatchStep {
	for i := range job.Steps {
		if job.Steps[i].Index == index {
			return &job.Steps[i]
		}
	}
	return nil
}

func batchJobStartStepApplies(ctx context.Context, t *testing.T, store BatchJobStore) {
	const id = "ctr-job-start"
	ctrNewJob(ctx, t, store, id, ctrExec(BatchJobStatusPending, BatchJobStatusRunning))
	first := ctrRunningStep(0, "s-1", "s-2")
	require.NoError(t, store.StartBatchStep(ctx, id, first, 0))
	got := ctrRequireState(ctx, t, store, id, BatchJobStatusRunning, "", 0)
	stored := ctrStepByIndex(got, 0)
	require.NotNil(t, stored)
	assert.Equal(t, first.StewardIDs, stored.StewardIDs)
	assert.Equal(t, BatchStepStatusRunning, stored.Status)
	require.NotNil(t, stored.StartedAt)
	assert.True(t, first.StartedAt.Equal(*stored.StartedAt))
	assert.Len(t, got.Steps, 1, "a step with the same index is replaced")

	require.NoError(t, store.TransitionBatchJobStatus(ctx, id, ctrPause(BatchJobStatusRunning, "user-1")))
	require.NoError(t, store.TransitionBatchJobStatus(ctx, id, ctrResume("user-1")))
	require.NoError(t, store.StartBatchStep(ctx, id, ctrRunningStep(1, "s-3"), 2))
	got = ctrRequireState(ctx, t, store, id, BatchJobStatusRunning, "", 2)
	require.Len(t, got.Steps, 2)
	assert.Equal(t, []string{"s-3"}, ctrStepByIndex(got, 1).StewardIDs)
}

func batchJobStartStepRefusedByStatus(ctx context.Context, t *testing.T, store BatchJobStore) {
	pending, running := BatchJobStatusPending, BatchJobStatusRunning
	for name, trs := range map[string][]BatchJobTransition{
		"pending":   nil,
		"paused":    {ctrPause(pending, "user-1")},
		"cancelled": {ctrCancel(pending, "user-1")},
		"completed": {ctrExec(pending, running), ctrExec(running, BatchJobStatusCompleted)},
	} {
		id := "ctr-job-start-" + name
		ctrNewJob(ctx, t, store, id, trs...)
		before, err := store.GetBatchJob(ctx, id)
		require.NoError(t, err)
		err = store.StartBatchStep(ctx, id, ctrRunningStep(7, "s-9"), len(before.ControlActions))
		assert.ErrorIs(t, err, ErrBatchJobStatusConflict, name)
		after := ctrRequireState(ctx, t, store, id, before.Status, before.PauseReason, len(before.ControlActions))
		assert.Equal(t, before.Steps, after.Steps, "%s: nothing is stored", name)
	}
}

func batchJobStartStepRefusedByCount(ctx context.Context, t *testing.T, store BatchJobStore) {
	const id = "ctr-job-start-count"
	ctrNewJob(ctx, t, store, id, ctrExec(BatchJobStatusPending, BatchJobStatusRunning),
		ctrPause(BatchJobStatusRunning, "user-1"), ctrResume("user-1"))
	before := ctrRequireState(ctx, t, store, id, BatchJobStatusRunning, "", 2)
	for _, count := range []int{0, 1, 3} {
		assert.ErrorIs(t, store.StartBatchStep(ctx, id, ctrRunningStep(7, "s-9"), count), ErrBatchJobStatusConflict, "count %d", count)
	}
	after := ctrRequireState(ctx, t, store, id, BatchJobStatusRunning, "", 2)
	assert.Equal(t, before.Steps, after.Steps)
}

func batchJobStartStepNotFoundAndInvalid(ctx context.Context, t *testing.T, store BatchJobStore) {
	const id = "ctr-job-start-invalid"
	assert.ErrorIs(t, store.StartBatchStep(ctx, "ctr-ghost-start", ctrRunningStep(0, "s-1"), 0), ErrBatchJobNotFound)

	ctrNewJob(ctx, t, store, id, ctrExec(BatchJobStatusPending, BatchJobStatusRunning))
	before := ctrRequireState(ctx, t, store, id, BatchJobStatusRunning, "", 0)
	notRunning := ctrRunningStep(7, "s-9")
	notRunning.Status = BatchStepStatusPending
	assert.ErrorIs(t, store.StartBatchStep(ctx, id, notRunning, 0), ErrInvalidBatchJobTransition)
	assert.ErrorIs(t, store.StartBatchStep(ctx, "ctr-ghost-start", notRunning, 0), ErrInvalidBatchJobTransition)
	after := ctrRequireState(ctx, t, store, id, BatchJobStatusRunning, "", 0)
	assert.Equal(t, before.Steps, after.Steps)
}

func batchJobStartStepRace(ctx context.Context, t *testing.T, store BatchJobStore) {
	const id, starters = "ctr-job-start-race", 8
	ctrNewJob(ctx, t, store, id, ctrExec(BatchJobStatusPending, BatchJobStatusRunning))

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < starters; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			// A refused start is the expected outcome once the cancel has won.
			_ = store.StartBatchStep(ctx, id, ctrRunningStep(10+i, "s-1"), 0)
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		assert.NoError(t, store.TransitionBatchJobStatus(ctx, id, ctrCancel(BatchJobStatusRunning, "user-1")))
	}()
	close(start)
	wg.Wait()

	before := ctrRequireState(ctx, t, store, id, BatchJobStatusCancelled, "", 1)
	for _, count := range []int{0, 1} {
		assert.ErrorIs(t, store.StartBatchStep(ctx, id, ctrRunningStep(99, "s-1"), count), ErrBatchJobStatusConflict, "count %d", count)
	}
	after := ctrRequireState(ctx, t, store, id, BatchJobStatusCancelled, "", 1)
	assert.Equal(t, before.Steps, after.Steps, "no step is added after the cancel")
}
