// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const (
	channelURL      = "https://hooks.example.com/services/T000/B000/secrettoken"
	channelDisplay  = "https://hooks.example.com"
	channelOtherURL = "https://chat.example.net/hook/abc123"
)

func newNotifyChannelStoreT(t *testing.T) (*NotifyChannelStore, cfgconfig.ConfigStore) {
	t.Helper()
	cs := pkgtesting.SetupTestStorage(t).GetConfigStore()
	store, err := NewNotifyChannelStore(cs)
	require.NoError(t, err)
	return store, cs
}

func TestNotifyChannelStore_RequiresConfigStore(t *testing.T) {
	_, err := NewNotifyChannelStore(nil)
	require.Error(t, err)
}

func TestNotifyChannelStore_CreateListDelete(t *testing.T) {
	store, _ := newNotifyChannelStoreT(t)
	ctx := context.Background()

	ch, err := store.Create(ctx, "msp-a", "ops", channelURL, "admin-1")
	require.NoError(t, err)
	assert.NotEmpty(t, ch.ID)
	assert.Equal(t, "msp-a", ch.TenantID)
	assert.Equal(t, "ops", ch.Name)
	assert.Equal(t, channelDisplay, ch.Display)
	assert.Equal(t, hashNotifyURL(channelURL), ch.URLHash)
	assert.Equal(t, "admin-1", ch.CreatedBy)
	assert.False(t, ch.CreatedAt.IsZero())

	other, err := store.Create(ctx, "client-1", "ops", channelOtherURL, "admin-1")
	require.NoError(t, err, "the same name in another tenant is fine")

	listed, err := store.List(ctx, []string{"msp-a"})
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, ch.ID, listed[0].ID)
	listed, err = store.List(ctx, []string{"msp-a", "client-1"})
	require.NoError(t, err)
	assert.Len(t, listed, 2)
	none, err := store.List(ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, none)

	found, err := store.findByID(ctx, other.ID)
	require.NoError(t, err)
	assert.Equal(t, "client-1", found.TenantID)
	_, err = store.findByID(ctx, "0000")
	assert.ErrorIs(t, err, ErrNotifyChannelNotFound)

	require.NoError(t, store.Delete(ctx, "msp-a", ch.ID))
	listed, err = store.List(ctx, []string{"msp-a"})
	require.NoError(t, err)
	assert.Empty(t, listed)
}

func TestNotifyChannelStore_Uniqueness(t *testing.T) {
	store, _ := newNotifyChannelStoreT(t)
	ctx := context.Background()
	_, err := store.Create(ctx, "msp-a", "ops", channelURL, "admin-1")
	require.NoError(t, err)

	_, err = store.Create(ctx, "msp-a", "other-name", channelURL, "admin-1")
	assert.ErrorIs(t, err, ErrNotifyChannelConflict, "the same URL twice in one tenant")
	_, err = store.Create(ctx, "msp-a", "ops", channelOtherURL, "admin-1")
	assert.ErrorIs(t, err, ErrNotifyChannelConflict, "the same name twice in one tenant")
	_, err = store.Create(ctx, "client-1", "ops", channelURL, "admin-1")
	assert.NoError(t, err, "the same URL in another tenant")
}

func TestNotifyChannelStore_PerTenantCap(t *testing.T) {
	store, _ := newNotifyChannelStoreT(t)
	ctx := context.Background()
	for i := 0; i < notifyChannelMaxPerTenant; i++ {
		_, err := store.Create(ctx, "msp-a", fmt.Sprintf("c%d", i), fmt.Sprintf("https://hooks.example.com/%d", i), "admin-1")
		require.NoError(t, err)
	}
	_, err := store.Create(ctx, "msp-a", "one-too-many", "https://hooks.example.com/extra", "admin-1")
	assert.ErrorIs(t, err, ErrNotifyChannelLimit)
	_, err = store.Create(ctx, "client-1", "first", "https://hooks.example.com/extra", "admin-1")
	assert.NoError(t, err, "the cap is per tenant")
}

func TestNotifyChannelStore_Validation(t *testing.T) {
	store, _ := newNotifyChannelStoreT(t)
	ctx := context.Background()
	cases := []struct {
		name, channel, url string
	}{
		{"empty name", "", channelURL},
		{"blank name", "   ", channelURL},
		{"long name", strings.Repeat("n", notifyChannelMaxNameLen+1), channelURL},
		{"empty url", "ops", ""},
		{"http scheme", "ops", "http://hooks.example.com/x"},
		{"no scheme", "ops", "hooks.example.com/x"},
		{"other scheme", "ops", "ftp://hooks.example.com/x"},
		{"no host", "ops", "https:///x"},
		{"userinfo", "ops", "https://user:pw@hooks.example.com/x"},
		{"userinfo name only", "ops", "https://user@hooks.example.com/x"},
		{"template", "ops", "https://hooks.example.com/{{ .x }}"},
		{"long url", "ops", "https://hooks.example.com/" + strings.Repeat("a", notifyChannelMaxURLLen)},
		{"leading space", "ops", " " + channelURL},
		{"trailing space", "ops", channelURL + " "},
		{"unparseable", "ops", "https://hooks.example.com/%zz"},
		{"double quote", "ops", `https://hooks.example.com/x"y`},
		{"backslash", "ops", `https://hooks.example.com/x\y`},
		{"inner space", "ops", "https://hooks.example.com/x y"},
		{"tab", "ops", "https://hooks.example.com/x\ty"},
		{"newline", "ops", "https://hooks.example.com/x\ny"},
		{"nul", "ops", "https://hooks.example.com/x\x00y"},
		{"delete", "ops", "https://hooks.example.com/x\x7fy"},
		{"non-ascii path", "ops", "https://hooks.example.com/caf\u00e9"},
		{"non-ascii host", "ops", "https://h\u00f6oks.example.com/x"},
		{"quote in query", "ops", `https://hooks.example.com/x?t=a"b`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := store.Create(ctx, "msp-a", tc.channel, tc.url, "admin-1")
			require.ErrorIs(t, err, ErrInvalidNotifyChannel)
			if tc.url != "" {
				assert.NotContains(t, err.Error(), "secrettoken")
				assert.NotContains(t, err.Error(), tc.url, "the error never repeats the URL")
			}
		})
	}
	_, err := store.Create(ctx, "", "ops", channelURL, "admin-1")
	assert.ErrorIs(t, err, ErrInvalidNotifyChannel, "a tenant is required")
	listed, err := store.List(ctx, []string{"msp-a"})
	require.NoError(t, err)
	assert.Empty(t, listed, "nothing was stored")

	_, err = store.Create(ctx, "msp-a", strings.Repeat("n", notifyChannelMaxNameLen), "https://hooks.example.com:8443/x", "admin-1")
	assert.NoError(t, err, "limits are inclusive and a port is allowed")
	_, err = store.Create(ctx, "msp-a", "encoded", "https://hooks.example.com/caf%C3%A9%20x%22y", "admin-1")
	assert.NoError(t, err, "a percent-encoded URL is accepted")
}

func TestNotifyChannelStore_RestartDurability(t *testing.T) {
	store, cs := newNotifyChannelStoreT(t)
	ctx := context.Background()
	ch, err := store.Create(ctx, "msp-a", "ops", channelURL, "admin-1")
	require.NoError(t, err)

	restarted, err := NewNotifyChannelStore(cs)
	require.NoError(t, err)
	listed, err := restarted.List(ctx, []string{"msp-a"})
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, ch.ID, listed[0].ID)
	ok, err := restarted.IsTenantChannel(ctx, "msp-a", channelURL)
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestNotifyChannelStore_NoURLInStoredBytes(t *testing.T) {
	store, cs := newNotifyChannelStoreT(t)
	ctx := context.Background()
	_, err := store.Create(ctx, "msp-a", "ops", channelURL, "admin-1")
	require.NoError(t, err)

	entries, err := cs.ListConfigs(ctx, &cfgconfig.ConfigFilter{Namespace: notifyChannelConfigNamespace})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	raw := string(entries[0].Data)
	assert.NotContains(t, raw, "secrettoken")
	assert.NotContains(t, raw, "/services/")
	assert.NotContains(t, raw, channelURL)
	assert.Contains(t, raw, hashNotifyURL(channelURL))
	assert.Contains(t, raw, channelDisplay)
}

func TestNotifyChannelStore_IsTenantChannelIsStrictAndExact(t *testing.T) {
	store, _ := newNotifyChannelStoreT(t)
	ctx := context.Background()
	_, err := store.Create(ctx, "client-1", "ops", channelURL, "admin-1")
	require.NoError(t, err)

	cases := []struct {
		name, tenant, url string
		want              bool
	}{
		{"registered tenant, exact url", "client-1", channelURL, true},
		{"parent tenant gets no inheritance", "msp-a", channelURL, false},
		{"child tenant gets no inheritance", "site-a", channelURL, false},
		{"sibling tenant", "client-2", channelURL, false},
		{"different url", "client-1", channelOtherURL, false},
		{"trailing slash", "client-1", channelURL + "/", false},
		{"case changed host", "client-1", strings.Replace(channelURL, "hooks", "HOOKS", 1), false},
		{"prefix of the url", "client-1", channelDisplay, false},
		{"query added", "client-1", channelURL + "?a=b", false},
		{"empty url", "client-1", "", false},
		{"empty tenant", "", channelURL, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.IsTenantChannel(ctx, tc.tenant, tc.url)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestNotifyChannelStore_IsTenantChannelFailsClosed(t *testing.T) {
	var nilStore *NotifyChannelStore
	ok, err := nilStore.IsTenantChannel(context.Background(), "client-1", channelURL)
	assert.False(t, ok)
	assert.Error(t, err)

	// A server with no store wired refuses through the resolver the engine holds.
	srv := setupTestServer(t)
	res := srv.NotifyChannelResolver()
	ok, err = res.IsTenantChannel(context.Background(), "client-1", channelURL)
	assert.False(t, ok)
	assert.Error(t, err)

	store, _ := newNotifyChannelStoreT(t)
	srv.SetNotifyChannelStore(store)
	_, err = store.Create(context.Background(), "client-1", "ops", channelURL, "admin-1")
	require.NoError(t, err)
	ok, err = res.IsTenantChannel(context.Background(), "client-1", channelURL)
	require.NoError(t, err)
	assert.True(t, ok, "the resolver built earlier sees the store wired later")
}

func TestNotifyChannelStore_UndecodableRecordIsIgnoredAndFailsClosedForItsChannel(t *testing.T) {
	store, cs := newNotifyChannelStoreT(t)
	ctx := context.Background()
	require.NoError(t, cs.StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key:  &cfgconfig.ConfigKey{TenantID: "client-1", Namespace: notifyChannelConfigNamespace, Name: "bad"},
		Data: []byte("not json"), Format: cfgconfig.ConfigFormatJSON, CreatedBy: "x", UpdatedBy: "x",
	}))
	ok, err := store.IsTenantChannel(ctx, "client-1", channelURL)
	require.NoError(t, err, "a bad record does not fail the lookup")
	assert.False(t, ok, "nothing is registered, so the destination is refused")

	_, err = store.Create(ctx, "client-1", "ops", channelURL, "admin-1")
	require.NoError(t, err)
	ok, err = store.IsTenantChannel(ctx, "client-1", channelURL)
	require.NoError(t, err)
	assert.True(t, ok)
}
