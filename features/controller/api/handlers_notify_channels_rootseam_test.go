// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// rootTenantNonRootAccount is a non-root account created in the root tenant: it is not
// GlobalScope, so authorizeTenantAccess would treat it as an ordinary tenant-scoped
// caller whose subtree is the whole deployment.
func rootTenantNonRootAccount(id string) *Principal {
	p := notifyAdmin(id, testRootTenantID)
	p.AccountBound = true
	return p
}

// rootTenantAPIKey is an API key a root operator minted with no tenant of its own.
func rootTenantAPIKey(id string) *Principal {
	p := notifyAdmin(id, testRootTenantID)
	p.Channel, p.Assurance = AuthChannelAPIKey, session.AssuranceMachine
	return p
}

func newRootSeamFixture(t *testing.T) *notifyChannelRoutesFixture {
	t.Helper()
	f := newNotifyChannelRoutesFixture(t)
	f.srv.SetTenantCrossingStore(pkgtesting.SetupTestStorage(t).GetTenantCrossingStore())
	require.Equal(t, testRootTenantID, f.srv.rootTenantID(t.Context()), "the fixture tree has the root tenant the principals live in")
	return f
}

// Nothing in the existing code closes this for such principals: requirePermission's
// boundary gate and tenantAccessForScope judge only a principal subject to the crossing
// boundary, and a tenant-scoped principal passes IsTenantAncestor(root, X) for every X.
func TestNotifyChannels_RootTenantCallerNeedsCrossingForOtherTenants(t *testing.T) {
	for name, caller := range map[string]func(string) *Principal{
		"non-root account in the root tenant": rootTenantNonRootAccount,
	} {
		t.Run(name+"/create", func(t *testing.T) {
			f := newRootSeamFixture(t)
			p := caller("root-tenant-op")
			for _, target := range []string{runMSP, runClient1, runSiteA} {
				rec := f.create(p, notifyChannelCreateRequest{Name: "ops", URL: channelURL, TenantID: target})
				assertCrossingChallenge(t, rec, f.srv.crossingCoveringTenant(t.Context(), target))
			}
			assert.Empty(t, f.stored(runMSP, runClient1, runSiteA), "nothing was stored")
			assert.Empty(t, f.auditEntries(t, runMSP, notifyChannelAuditCreate))

			rec := f.create(p, notifyChannelCreateRequest{Name: "ops", URL: channelURL, TenantID: "no-such-tenant"})
			assert.Equal(t, http.StatusNotFound, rec.Code, "a tenant outside the root subtree is a 404")

			// The root tenant itself needs no crossing, and is the default target.
			assert.Equal(t, http.StatusCreated, f.create(p, notifyChannelCreateRequest{Name: "own", URL: channelOtherURL}).Code)
			assert.Len(t, f.stored(testRootTenantID), 1)
		})
		t.Run(name+"/create with an active crossing", func(t *testing.T) {
			f := newRootSeamFixture(t)
			p := caller("root-tenant-op")
			grantCrossing(t, f.srv, p.ID, runMSP)
			rec := f.create(p, notifyChannelCreateRequest{Name: "ops", URL: channelURL, TenantID: runClient1})
			assert.Equal(t, http.StatusCreated, rec.Code, "a crossing into the MSP covers its client tenants: "+rec.Body.String())
			assert.Len(t, f.stored(runClient1), 1)
			assert.Equal(t, http.StatusCreated, f.create(p, notifyChannelCreateRequest{Name: "msp", URL: channelOtherURL, TenantID: runMSP}).Code)
			rec = f.create(p, notifyChannelCreateRequest{Name: "other", URL: channelURL, TenantID: runOther})
			assertCrossingChallenge(t, rec, runOther)
		})
		t.Run(name+"/list and delete", func(t *testing.T) {
			f := newRootSeamFixture(t)
			p := caller("root-tenant-op")
			msp := f.createOK(notifyAdmin("msp-admin", runMSP), runMSP, "msp", channelURL)
			client := f.createOK(notifyAdmin("msp-admin", runMSP), runClient1, "client", channelOtherURL)
			own := f.createOK(p, testRootTenantID, "own", "https://hooks.example.org/own")

			// The default list is the root tenant's own channels, never the deployment's.
			rec, listed := f.list(p, "")
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, []string{own.ID}, channelIDs(listed))
			for _, target := range []string{runMSP, runClient1} {
				rec, listed = f.list(p, "?tenant="+target)
				assertCrossingChallenge(t, rec, f.srv.crossingCoveringTenant(t.Context(), target))
				assert.Empty(t, listed)
			}
			rec, _ = f.list(p, "?tenant=no-such-tenant")
			assert.Equal(t, http.StatusNotFound, rec.Code)

			// Delete: a client tenant's channel needs the crossing, and stays.
			rec = f.remove(p, client.ID)
			assertCrossingChallenge(t, rec, f.srv.crossingCoveringTenant(t.Context(), runClient1))
			assert.Equal(t, http.StatusUnauthorized, f.remove(p, msp.ID).Code)
			assert.Len(t, f.stored(runMSP, runClient1), 2)

			grantCrossing(t, f.srv, p.ID, runMSP)
			rec, listed = f.list(p, "?tenant="+runClient1)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, []string{client.ID}, channelIDs(listed))
			assert.Equal(t, http.StatusOK, f.remove(p, client.ID).Code)
			assert.Equal(t, http.StatusOK, f.remove(p, own.ID).Code, "its own tenant's channel needs no crossing")
		})
	}

	t.Run("API key on list", func(t *testing.T) {
		f := newRootSeamFixture(t)
		key := rootTenantAPIKey("root-key")
		msp := f.createOK(notifyAdmin("msp-admin", runMSP), runMSP, "msp", channelURL)
		own := f.createOK(notifyAdmin("root-admin", testRootTenantID), testRootTenantID, "own", channelOtherURL)

		rec, listed := f.list(key, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []string{own.ID}, channelIDs(listed), "only the root tenant's channels, never the deployment's")
		for _, target := range []string{runMSP, runClient1} {
			rec, listed = f.list(key, "?tenant="+target)
			assertCrossingChallenge(t, rec, f.srv.crossingCoveringTenant(t.Context(), target))
			assert.Empty(t, listed)
		}
		grantCrossing(t, f.srv, key.ID, runMSP)
		rec, listed = f.list(key, "?tenant="+runMSP)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []string{msp.ID}, channelIDs(listed))

		// An API key is still refused on create and delete.
		assert.Equal(t, http.StatusForbidden, f.call(http.MethodPost, notifyChannelsPath, notifyChannelCreateRequest{Name: "x", URL: channelURL}, key, "").Code)
		assert.Equal(t, http.StatusForbidden, f.remove(key, msp.ID).Code)
	})

	t.Run("an MSP-scoped caller is unchanged", func(t *testing.T) {
		f := newRootSeamFixture(t)
		admin := notifyAdmin("msp-admin", runMSP)
		client := f.createOK(admin, runClient1, "client", channelURL)
		rec, listed := f.list(admin, "")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, []string{client.ID}, channelIDs(listed), "its whole subtree, as before")
		assert.Equal(t, http.StatusOK, f.remove(admin, client.ID).Code)
		assert.Equal(t, http.StatusNotFound, f.create(admin, notifyChannelCreateRequest{Name: "x", URL: channelURL, TenantID: testRootTenantID}).Code, "outside its subtree is still a 404, not a challenge")
	})
}

// notifyCountingStore passes every call to a real config store and counts them.
type notifyCountingStore struct {
	cfgconfig.ConfigStore
	calls atomic.Int32
}

func (s *notifyCountingStore) GetConfig(ctx context.Context, k *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	s.calls.Add(1)
	return s.ConfigStore.GetConfig(ctx, k)
}

func (s *notifyCountingStore) StoreConfig(ctx context.Context, e *cfgconfig.ConfigEntry) error {
	s.calls.Add(1)
	return s.ConfigStore.StoreConfig(ctx, e)
}

func (s *notifyCountingStore) DeleteConfig(ctx context.Context, k *cfgconfig.ConfigKey) error {
	s.calls.Add(1)
	return s.ConfigStore.DeleteConfig(ctx, k)
}

func (s *notifyCountingStore) ListConfigs(ctx context.Context, f *cfgconfig.ConfigFilter) ([]*cfgconfig.ConfigEntry, error) {
	s.calls.Add(1)
	return s.ConfigStore.ListConfigs(ctx, f)
}

// Seam used: a server with no tenant manager wired, for which rootTenantID is "" exactly
// as it is when Manager.RootTenantID hits a store error (it returns "" and does not
// cache). The three routes must answer 503 and touch no store for a caller that is not
// GlobalScope; they must not fall through to the ordinary path.
func TestNotifyChannels_RootTenantUnresolvedFailsClosed(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	counting := &notifyCountingStore{ConfigStore: f.store.configs}
	store, err := NewNotifyChannelStore(counting)
	require.NoError(t, err)
	f.srv.SetNotifyChannelStore(store)
	f.store = store
	existing := f.createOK(notifyAdmin("msp-admin", runMSP), runClient1, "client", channelURL)
	counting.calls.Store(0)

	f.srv.tenantManager = nil

	callers := map[string]*Principal{
		"root-tenant account": rootTenantNonRootAccount("root-tenant-op"),
		"msp admin":           notifyAdmin("msp-admin", runMSP),
		"api key":             rootTenantAPIKey("root-key"),
	}
	for name, p := range callers {
		rec := f.call(http.MethodPost, notifyChannelsPath, notifyChannelCreateRequest{Name: "x", URL: channelOtherURL, TenantID: runClient1}, p, "notify-channel:create")
		if p.Channel == AuthChannelAPIKey {
			assert.Equal(t, http.StatusForbidden, rec.Code, name+": an API key is refused on create before the handler")
		} else {
			assert.Equal(t, http.StatusServiceUnavailable, rec.Code, name+": "+rec.Body.String())
			assert.Equal(t, "SERVICE_UNAVAILABLE", codeOf(t, rec), name)
		}
		rec, _ = f.list(p, "")
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, name+" list: "+rec.Body.String())
		rec = f.remove(p, existing.ID)
		if p.Channel == AuthChannelAPIKey {
			assert.Equal(t, http.StatusForbidden, rec.Code, name)
		} else {
			assert.Equal(t, http.StatusServiceUnavailable, rec.Code, name+" delete: "+rec.Body.String())
		}
	}
	assert.Zero(t, counting.calls.Load(), "no store read or write happened")
	f.srv.tenantManager = nil
	ok, err := f.store.IsTenantChannel(context.Background(), runClient1, channelURL)
	require.NoError(t, err)
	assert.True(t, ok, "the channel was not removed")
}
