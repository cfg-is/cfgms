// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
)

func TestEncodeUndecidedStewards_CountsAllAndListsFiftySorted(t *testing.T) {
	ids := make([]string, 60)
	for i := range ids {
		ids[i] = fmt.Sprintf("s-%02d", len(ids)-1-i)
	}
	value, err := encodeUndecidedStewards(undecidedDNAUnreadable, ids)
	require.NoError(t, err)

	var report undecidedStewardsReport
	require.NoError(t, json.Unmarshal([]byte(value), &report))
	assert.Equal(t, 60, report.Count)
	assert.Equal(t, "dna_unreadable", report.Reason)
	require.Len(t, report.StewardIDs, maxUndecidedStewardIDs)
	assert.Equal(t, "s-00", report.StewardIDs[0])
	assert.Equal(t, "s-49", report.StewardIDs[49])
	assert.Equal(t, "s-59", ids[0], "the given slice is not changed")
}

func TestEncodeUndecidedStewards_IsPrintableASCII(t *testing.T) {
	id := "a\r\nSet-Cookie: x\x00\x7f\u00e9\u2028\U0001F600\"\\"
	value, err := encodeUndecidedStewards(undecidedDNAUnreadable, []string{id})
	require.NoError(t, err)

	for _, b := range []byte(value) {
		require.True(t, b >= 0x20 && b < 0x7f, "byte %#x in %q", b, value)
	}
	var report undecidedStewardsReport
	require.NoError(t, json.Unmarshal([]byte(value), &report))
	assert.Equal(t, []string{id}, report.StewardIDs)
}

// An action does not name a steward it could never target; a read does.
func TestSearchFleet_RetiredStewardsAreNamedByReadsOnly(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: []fleet.StewardData{
		{ID: "live", TenantID: "client-1", Status: "active", DNAUnread: true},
		{ID: "retired", TenantID: "client-1", Status: "deregistered", DNAUnread: true},
	}})
	req := withAdminPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/stewards", nil))
	filter := fleet.Filter{OS: "linux"}

	read := httptest.NewRecorder()
	matched, err := server.searchFleet(read, req, filter, "GET /api/v1/stewards")
	require.NoError(t, err)
	assert.Empty(t, matched)
	assert.JSONEq(t, `{"count":2,"reason":"dna_unreadable","steward_ids":["live","retired"]}`,
		read.Header().Get(stewardsUndecidedHeader))

	action := httptest.NewRecorder()
	_, err = server.searchFleetForAction(action, req, filter, "POST /api/v1/jobs")
	require.NoError(t, err)
	assert.JSONEq(t, `{"count":1,"reason":"dna_unreadable","steward_ids":["live"]}`,
		action.Header().Get(stewardsUndecidedHeader))
}

// The stewards left out for unread DNA and for unread tags are in a header each.
func TestSearchFleet_EachReasonHasItsHeader(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: []fleet.StewardData{
		{ID: "no-dna", TenantID: "client-1", Status: "active", DNAUnread: true},
		{ID: "no-tags", TenantID: "client-1", Status: "active", TagsUnread: true},
		{ID: "no-tags-retired", TenantID: "client-1", Status: "revoked", TagsUnread: true},
	}})
	req := withAdminPrincipal(httptest.NewRequest(http.MethodPost, "/api/v1/jobs", nil))

	rec := httptest.NewRecorder()
	matched, err := server.searchFleetForAction(rec, req, fleet.Filter{Tags: []string{"env-prod"}}, "POST /api/v1/jobs")

	require.NoError(t, err)
	assert.Empty(t, matched)
	assert.JSONEq(t, `{"count":1,"reason":"dna_unreadable","steward_ids":["no-dna"]}`, rec.Header().Get(stewardsUndecidedHeader))
	assert.JSONEq(t, `{"count":1,"reason":"tags_unreadable","steward_ids":["no-tags"]}`, rec.Header().Get(stewardsUndecidedByTagsHeader))
}
