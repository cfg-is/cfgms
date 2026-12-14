// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// auditTrail lists the results and codes of owner's permission list events
// in the order they were stored.
func (f *permsFixture) auditTrail(t *testing.T, owner string) []string {
	t.Helper()
	entries, err := f.srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: owner})
	require.NoError(t, err)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Timestamp.Before(entries[j].Timestamp) })
	var out []string
	for _, e := range entries {
		if e.Action != auditActionContentPermsSet {
			continue
		}
		code, _ := e.Details["code"].(string)
		out = append(out, strings.TrimSuffix(string(e.Result)+" "+code, " "))
	}
	return out
}

// A write that fails after the accepted event was stored is followed by a failure
// event, and nothing is stored: the trail never shows a lone success for a list
// that was not stored.
func TestScriptVersionPermissions_StoreFailureAfterAcceptedEventIsRecorded(t *testing.T) {
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	f.srv.SetPrivilegeStore(writeFailStore{ConfigStore: f.cs, name: "s1", scope: "1.0.0"})

	rec := f.put(t, person("admin-m", permsMSP, permRead), "s1", "1.0.0",
		permsBody(t, script.ScriptApprovalHash(permsMSP, vs), 0, permRead))
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, permsAuditStoreFailed, codeOf(t, rec))
	assert.Nil(t, f.stored(t, permsMSP, "s1", "1.0.0"))
	assert.Equal(t, []string{"success", "error " + permsAuditStoreFailed}, f.auditTrail(t, permsMSP))
}

// permsRaceStore is fault injection over the real flat-file config store: it makes
// the store compare-and-swap, and on the first swap another person's write lands
// first (plant), so this request loses the race. It is the only deterministic way
// to reach a lost race and does not imitate any store behaviour.
type permsRaceStore struct {
	cfgconfig.ConfigStore
	plant   *cfgconfig.ConfigEntry
	planted *atomic.Bool
}

func (c permsRaceStore) CompareAndSwapConfig(ctx context.Context, e *cfgconfig.ConfigEntry, expected int64) (int64, bool, error) {
	if !c.planted.Swap(true) {
		return 0, false, c.StoreConfig(ctx, c.plant)
	}
	var have int64
	cur, err := c.GetConfig(ctx, e.Key)
	switch {
	case err == nil:
		have = cur.Version
	case !configMissing(err):
		return 0, false, err
	}
	if have != expected {
		return 0, false, nil
	}
	if err := c.StoreConfig(ctx, e); err != nil {
		return 0, false, err
	}
	return have + 1, true, nil
}

// A step re-run after a lost compare-and-swap stores no second accepted event, and
// the refusal follows the first one.
func TestScriptVersionPermissions_LostRaceAfterAcceptedEventIsRecorded(t *testing.T) {
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	hash := script.ScriptApprovalHash(permsMSP, vs)
	other, err := json.Marshal(ContentPermissionList{Kind: contentPermsKindScript, ContentID: "s1", Version: "1.0.0",
		ApprovalHash: hash, Items: []string{permDNA}, SetBy: "other-m", SetAt: time.Now().UTC(), Revision: 1})
	require.NoError(t, err)
	f.srv.SetPrivilegeStore(permsRaceStore{ConfigStore: f.cs, planted: &atomic.Bool{}, plant: &cfgconfig.ConfigEntry{
		Key:  contentPermsKey(contentPermsKindScript, permsMSP, "s1", "1.0.0"),
		Data: other, Format: cfgconfig.ConfigFormatJSON, Source: contentPermsSource,
	}})

	rec := f.put(t, person("admin-m", permsMSP, permRead), "s1", "1.0.0", permsBody(t, hash, 0, permRead))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "PERMISSIONS_CHANGED", codeOf(t, rec))
	assert.Equal(t, []string{permDNA}, f.stored(t, permsMSP, "s1", "1.0.0").Items, "the other person's write stands")
	assert.Equal(t, []string{"success", "denied PERMISSIONS_CHANGED"}, f.auditTrail(t, permsMSP))
}

// Concurrent edits from the same revision: one wins, the other is refused, and an
// editor who adds an item it does not hold never wins whichever runs first.
func TestScriptVersionPermissions_ConcurrentEdits(t *testing.T) {
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	hash := script.ScriptApprovalHash(permsMSP, vs)

	run := func(reqs ...*http.Request) []int {
		codes := make([]int, len(reqs))
		var wg sync.WaitGroup
		for i, req := range reqs {
			wg.Add(1)
			go func(i int, req *http.Request) {
				defer wg.Done()
				codes[i] = f.serve(req).Code
			}(i, req)
		}
		wg.Wait()
		return codes
	}

	codes := run(
		f.putRequest(t, person("a-m", permsMSP, permRead), "s1", "1.0.0", permsBody(t, hash, 0, permRead)),
		f.putRequest(t, person("b-m", permsMSP, permDNA), "s1", "1.0.0", permsBody(t, hash, 0, permDNA)))
	assert.ElementsMatch(t, []int{http.StatusOK, http.StatusConflict}, codes)
	stored := f.stored(t, permsMSP, "s1", "1.0.0")
	require.NotNil(t, stored)
	assert.Equal(t, int64(1), stored.Revision)
	assert.Len(t, stored.Items, 1)

	// From revision 1: the holder narrows to none, the other adds an item it lacks.
	codes = run(
		f.putRequest(t, person("full-m", permsMSP, permRead, permDNA), "s1", "1.0.0", permsBody(t, hash, 1)),
		f.putRequest(t, person("lacks-m", permsMSP), "s1", "1.0.0", permsBody(t, hash, 1, permRead, permDNA)))
	assert.Equal(t, http.StatusOK, codes[0], "the holder's edit is accepted")
	assert.Contains(t, []int{http.StatusForbidden, http.StatusConflict}, codes[1])
	stored = f.stored(t, permsMSP, "s1", "1.0.0")
	assert.Equal(t, []string{}, stored.Items)
	assert.Equal(t, int64(2), stored.Revision)
	assert.Equal(t, 2, f.audits(t, permsMSP)[business.AuditResultSuccess])
	assert.Equal(t, 2, f.audits(t, permsMSP)[business.AuditResultDenied])
}

// plantPermsEntry stores an entry in the permission list namespace directly, as a
// library sync or another writer could.
func (f *permsFixture) plantPermsEntry(t *testing.T, key *cfgconfig.ConfigKey, source string, data []byte) {
	t.Helper()
	require.NoError(t, f.cs.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key: key, Data: data, Format: cfgconfig.ConfigFormatJSON, Source: source,
	}))
}

// An entry the person route did not write is not a person-set list, even when its
// record is valid and bound to the version's current approval hash (computable
// from public data): another Source, or a key that is not exactly the version's
// (a flat-file name "s1@1.0.0" lands on the same file as name s1, scope 1.0.0).
func TestScriptVersionPermissions_ForeignEntryIsNotAList(t *testing.T) {
	for name, c := range map[string]struct {
		key    *cfgconfig.ConfigKey
		source string
	}{
		"git sync source":          {contentPermsKey(contentPermsKindScript, permsMSP, "s1", "1.0.0"), "git-sync:https://origin.invalid@abc"},
		"no source":                {contentPermsKey(contentPermsKindScript, permsMSP, "s1", "1.0.0"), ""},
		"name carries the version": {&cfgconfig.ConfigKey{TenantID: permsMSP, Namespace: "content-permissions-script", Name: "s1@1.0.0"}, contentPermsSource},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPermsFixture(t)
			vs := f.publish(t, permsMSP, "s1", "1.0.0")
			hash := script.ScriptApprovalHash(permsMSP, vs)
			forged, err := json.Marshal(ContentPermissionList{Kind: contentPermsKindScript, ContentID: "s1", Version: "1.0.0",
				ApprovalHash: hash, Items: []string{permDNA}, SetBy: "forger", Revision: 7})
			require.NoError(t, err)
			f.plantPermsEntry(t, c.key, c.source, forged)

			v := permsView(t, f.get(t, person("admin-m", permsMSP), "s1", "1.0.0"))
			assert.Equal(t, permsStateReceived, v.State)
			assert.Equal(t, []string{}, v.Effective)
			assert.Zero(t, v.Revision)

			st, err := scriptVersionPerms(context.Background(), f.cs, permsMSP, vs)
			require.NoError(t, err)
			assert.Empty(t, st.beyondBasic(), "automation and direct runs see the basic set only")

			// A person's edit replaces the foreign entry.
			v = permsView(t, f.put(t, person("admin-m", permsMSP, permRead), "s1", "1.0.0", permsBody(t, hash, 0, permRead)))
			assert.Equal(t, []string{permRead}, v.Items)
		})
	}
}

// A record the route wrote that does not decode fails closed: the read is an
// error, GET answers 500, a run refuses, a dispatch fails for good, and a PUT
// stores nothing.
func TestScriptVersionPermissions_DamagedRecordFailsClosed(t *testing.T) {
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	hash := script.ScriptApprovalHash(permsMSP, vs)
	key := contentPermsKey(contentPermsKindScript, permsMSP, "s1", "1.0.0")
	f.plantPermsEntry(t, key, contentPermsSource, []byte(`{"kind":"script","content_id":"other","version":"1.0.0"}`))

	_, err := scriptVersionPerms(context.Background(), f.cs, permsMSP, vs)
	require.ErrorIs(t, err, errPermsRecordDamaged, "a record naming another version")

	f.plantPermsEntry(t, key, contentPermsSource, []byte(`"not a record"`))
	_, err = scriptVersionPerms(context.Background(), f.cs, permsMSP, vs)
	require.ErrorIs(t, err, errPermsRecordDamaged)

	rec := f.get(t, person("admin-m", permsMSP), "s1", "1.0.0")
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())

	_, err = f.srv.automationScopeLookup(context.Background(), permsMSP, vs)
	require.Error(t, err)

	// A dispatch fails the run for good: the damaged list never clears.
	for _, req := range []script.APIScopeRequest{
		{ScriptOwner: permsMSP, Script: vs},
		{ScriptOwner: permsMSP, Script: vs, Step: true},
	} {
		_, err = contentAPIScope(context.Background(), f.cs, req)
		require.ErrorIs(t, err, script.ErrAPIScopeRecordDamaged)
		reason, final := script.PrepareFailure(err)
		assert.True(t, final)
		assert.Equal(t, script.ReasonScopeDamaged, reason)
	}

	rr := httptest.NewRecorder()
	req := withPrincipal(httptest.NewRequest(http.MethodPost, "/api/v1/runs/script", nil), runPrincipal("op", nil, permsMSP))
	_, ok := f.srv.runScriptPermissions(rr, req, permsMSP, vs)
	assert.False(t, ok)
	assert.Equal(t, http.StatusServiceUnavailable, rr.Code)

	rec = f.put(t, person("admin-m", permsMSP, permRead), "s1", "1.0.0", permsBody(t, hash, 0, permRead))
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	entry, err := f.cs.GetConfig(context.Background(), key)
	require.NoError(t, err)
	assert.Equal(t, `"not a record"`, string(entry.Data), "nothing is stored over a damaged record")
}

func TestAuditPermsItemsIsBounded(t *testing.T) {
	items := make([]string, 100)
	for i := range items {
		items[i] = "steward:read-scripts"
	}
	got := auditPermsItems(items)
	assert.Equal(t, maxPermsAuditItems, strings.Count(got, "steward:read-scripts"))
	assert.True(t, strings.HasSuffix(got, ",...(+36 more)"), got)
	assert.Equal(t, "a,b", auditPermsItems([]string{"a", "b"}))
}
