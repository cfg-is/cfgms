// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// Answer-completeness tests for POST /api/v1/query (Epic #6439): every matched device
// has an entry with an outcome, and the summary counts them.

// routedOsqueryDispatcher is a real dispatcher that routes each steward ID to a
// fixed behaviour: offline stewards go to the real controller OsqueryHandler
// (which has no open streams and so returns the real ErrStewardNotConnected),
// failing stewards return their configured error, partial stewards answer with
// rows and a reason, every other steward answers with all rows. It holds no
// mutable state, so concurrent fan-out calls are safe.
type routedOsqueryDispatcher struct {
	offline map[string]bool
	failing map[string]error
	partial map[string]string // the reason by steward ID
	real    *stewardosquery.OsqueryHandler
	rows    []map[string]string
}

func newRoutedOsqueryDispatcher(offline []string, failing map[string]error) *routedOsqueryDispatcher {
	off := make(map[string]bool, len(offline))
	for _, id := range offline {
		off[id] = true
	}
	return &routedOsqueryDispatcher{
		offline: off,
		failing: failing,
		real:    stewardosquery.NewOsqueryHandler(nil),
		rows:    []map[string]string{{"days": "1"}},
	}
}

func (d *routedOsqueryDispatcher) QuerySteward(ctx context.Context, stewardID string, query *osquerymodule.CheckedQuery, openings *stewardosquery.Openings, budget *stewardosquery.Budget) (*stewardosquery.Answer, error) {
	if d.offline[stewardID] {
		return d.real.QuerySteward(ctx, stewardID, query, openings, budget)
	}
	if reason, ok := d.partial[stewardID]; ok {
		answer := answerWith(d.rows)
		answer.Partial, answer.Reason = true, reason
		return answer, nil
	}
	if err, ok := d.failing[stewardID]; ok {
		return nil, err
	}
	return answerWith(d.rows), nil
}

func onlineSteward(id string, lastHeartbeat time.Time) fleet.StewardData {
	return fleet.StewardData{ID: id, TenantID: asMSPA, Status: "online", LastHeartbeat: lastHeartbeat, DNAAttributes: linuxDNA}
}

func offlineSteward(id string, lastHeartbeat time.Time) fleet.StewardData {
	return fleet.StewardData{ID: id, TenantID: asMSPA, Status: "offline", LastHeartbeat: lastHeartbeat, DNAAttributes: linuxDNA}
}

// askUptime asks the uptime of the stewards through disp.
func askUptime(t *testing.T, disp stewardOsqueryDispatcher, stewards ...fleet.StewardData) (fqAnswer, map[string]fqDeviceAnswer, string) {
	t.Helper()
	server, person := fqServer(t, stewards...)
	server.SetOsqueryDispatcher(disp)
	rec := postFleetQuery(t, server, person, uptimeOfAll())
	got := answered(t, rec)
	devices := map[string]fqDeviceAnswer{}
	for _, device := range got.Devices {
		devices[device.DeviceID] = device
	}
	return got, devices, rec.Body.String()
}

// The sentinel is matched by identity, wrapped or not, never by its text.
func TestFleetQuery_NotReachedIsMatchedByIdentityNotText(t *testing.T) {
	hb := time.Date(2026, 11, 20, 8, 30, 0, 0, time.UTC)
	disp := newRoutedOsqueryDispatcher(nil, map[string]error{
		"s-wrapped": fmt.Errorf("node x: %w", stewardosquery.ErrStewardNotConnected),
		"s-text":    errors.New(stewardosquery.ErrStewardNotConnected.Error()),
	})

	_, devices, _ := askUptime(t, disp, onlineSteward("s-wrapped", hb), onlineSteward("s-text", hb))

	assert.Equal(t, stewardosquery.DeviceNotReached, devices["s-wrapped"].Outcome)
	assert.Equal(t, stewardosquery.DeviceFailed, devices["s-text"].Outcome)
	assert.Equal(t, stewardosquery.ErrStewardNotConnected.Error(), devices["s-text"].Reason)
}

// A device that was never heard from has no last_seen. Times are UTC on the wire
// whatever zone the fleet record carries.
func TestFleetQuery_LastSeenAndAskedAt(t *testing.T) {
	east := time.FixedZone("east", 2*60*60)
	before := time.Now()
	got, devices, body := askUptime(t, newRoutedOsqueryDispatcher([]string{"s-new", "s-off"}, nil),
		offlineSteward("s-new", time.Time{}), offlineSteward("s-off", time.Date(2026, 11, 20, 10, 30, 0, 0, east)))

	assert.Nil(t, devices["s-new"].LastSeen)
	assert.Contains(t, body, `"last_seen":"2026-11-20T08:30:00Z"`)
	assert.Equal(t, time.UTC, got.AskedAt.Location())
	assert.False(t, got.AskedAt.Before(before.Truncate(time.Microsecond)))
	assert.False(t, got.AskedAt.After(time.Now()))
	assert.Equal(t, 2, got.Summary.NotReached)
}

func TestFleetQuery_NoLiveDeviceMatched(t *testing.T) {
	server, person := fqServer(t)
	rec := postFleetQuery(t, server, person, uptimeOfAll())
	got := answered(t, rec)

	assert.Zero(t, got.Summary.Devices)
	assert.False(t, got.AskedAt.IsZero())
	var body struct {
		Data map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, []any{}, body.Data["devices"], "an array, not null")
	assert.Zero(t, server.osqueryQuestions.Load())
}

// A steward the lockdown gate refuses has failed even when it is also offline: the gate
// answers before the stream lookup. The dispatcher is the real controller handler with
// the real lockdown predicate over a real steward store.
func TestFleetQuery_LockedDownOfflineStewardHasFailed(t *testing.T) {
	store := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NotNil(t, store)
	for id, status := range map[string]business.StewardStatus{
		"s-tampered": business.StewardStatusTampered,
		"s-plain":    business.StewardStatusActive,
	} {
		require.NoError(t, store.RegisterSteward(context.Background(), &business.StewardRecord{
			ID: id, TenantID: asMSPA, Hostname: id, Platform: "linux", Status: status,
			RegisteredAt: time.Now(), LastSeen: time.Now(),
		}))
	}
	disp := stewardosquery.NewOsqueryHandler(logging.NewNoopLogger()).
		WithLockdown(fleet.NewLockdown(store, logging.NewNoopLogger()))
	hb := time.Date(2026, 11, 20, 8, 30, 0, 0, time.UTC)

	_, devices, _ := askUptime(t, disp, offlineSteward("s-tampered", hb), offlineSteward("s-plain", hb))

	assert.Equal(t, stewardosquery.DeviceFailed, devices["s-tampered"].Outcome, "refused, not not_reached")
	assert.NotEmpty(t, devices["s-tampered"].Reason)
	assert.Equal(t, stewardosquery.DeviceNotReached, devices["s-plain"].Outcome)
}

// A request refused because a matched device is outside what the caller may act on
// returns no entry and asks nothing.
func TestFleetQuery_RefusedTargetGetsNoCompletenessData(t *testing.T) {
	server, _ := fqServer(t, onlineSteward("s-ok", time.Time{}),
		fleet.StewardData{ID: "s-no-tenant", Status: "offline", DNAAttributes: linuxDNA})
	wireCrossingStore(t, server)
	askingKinds(t, server, testRootTenantID, "fq-root", 60, "uptime")
	root := fqPerson(t, server, "fq-root-person", testRootTenantID, "fq-root")
	root.RootScoped, root.GlobalScope, root.TenantID = true, true, ""

	grantCrossing(t, server, root.ID, asMSPA)

	rec := postFleetQuery(t, server, root, uptimeOfAll())

	refusedWith(t, rec, http.StatusNotFound, "STEWARD_NOT_FOUND")
	for _, leaked := range []string{"summary", "outcome", "last_seen", "s-ok", "s-no-tenant"} {
		assert.NotContains(t, rec.Body.String(), leaked)
	}
	assert.Empty(t, auditEntriesByAction(t, server, fleetQuestionAction))
}

// A device that is out of reach stays in the answer: only deregistered and revoked
// stewards leave the selection (Issue #7322).
func TestFleetQuery_DevicesOutOfReachAreNotReached(t *testing.T) {
	server, person := fqServer(t)
	useServerFleetQuery(server)
	server.SetOsqueryDispatcher(stewardosquery.NewOsqueryHandler(nil))
	seedTenantTree(t, server)
	st := wireSharedStewardStore(t, server)
	var want []string
	for _, status := range []business.StewardStatus{
		business.StewardStatusLost, business.StewardStatusDormant, business.StewardStatusArchived,
	} {
		want = append(want, seedStewardInStatus(t, server, st, asMSPA, status))
	}

	got := answered(t, postFleetQuery(t, server, person, uptimeOfAll()))

	assert.ElementsMatch(t, want, got.ids())
	assert.Equal(t, 3, got.Summary.NotReached)
	for _, device := range got.Devices {
		assert.NotNil(t, device.LastSeen, device.DeviceID)
	}
}
