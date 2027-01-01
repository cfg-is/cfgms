// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// The fact kind firewall_state (Issue #6542): Windows devices are answered from the
// stored DNA, macOS devices are asked over real query streams.
package api

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
)

func TestFleetQuery_FirewallStateOfWindowsIsStored(t *testing.T) {
	t.Parallel()
	fragment := func(domain, private, public string) *common.Fragment {
		built, err := pkgdna.NewFragment(pkgdna.FirewallFragmentKind, "gatherer",
			pkgdna.NewFirewallProfiles(domain, private, public).State())
		require.NoError(t, err)
		return built
	}
	streams := newOsqueryStreams(t)
	server, person := fqFragmentServer(t, "firewall", []string{"firewall_state"}, map[string]*common.Fragment{
		"w-on": fragment("on", "on", "on"), "w-off": fragment("on", "off", "on"), "w-unread": fragment("on", "on", "unknown"),
	}, fqDevice("w-on", asMSPA, "windows"), fqDevice("w-off", asMSPA, "windows"), fqDevice("w-unread", asMSPA, "windows"),
		fqDevice("w-none", asMSPA, "windows"), fqDevice("m-1", asMSPA, "darwin"), fqDevice("x-1", asMSPA, "linux"))
	server.SetOsqueryDispatcher(streams.handler)
	streams.connectFunc(t, "m-1", func(*transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse {
		return &transportpb.OsqueryQueryResponse{
			Outcome:   transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE,
			TableJson: []byte(`{"columns":["cfgms_cannot_tell","name","state"],"rows":[["","application_firewall","off"]]}`),
		}
	})

	got := answered(t, postFleetQuery(t, server, person, fleetQueryRequest{Kind: "firewall_state", Selector: "all"}))
	assert.Equal(t, "mixed", got.Source)
	assert.Equal(t, map[string]string{"w-on": "answered", "w-off": "answered", "w-unread": "partial", "w-none": "no_data",
		"m-1": "answered", "x-1": "not_available"}, got.outcomes())
	assert.Equal(t, map[string]string{"w-on": "stored", "w-off": "stored", "w-unread": "stored", "w-none": "stored",
		"m-1": "live", "x-1": "live"}, got.sources())
	for _, d := range got.Devices {
		switch d.DeviceID {
		case "w-off":
			require.NotNil(t, d.ObservedAt)
			assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), *d.ObservedAt)
			assert.Equal(t, []map[string]string{{"name": "domain", "state": "on"}, {"name": "private", "state": "off"},
				{"name": "public", "state": "on"}}, d.Rows)
		case "w-unread":
			assert.Equal(t, "the device could not read the state of these firewall profiles: public", d.Reason)
			assert.Contains(t, d.Rows, map[string]string{"name": "public", "state": "unknown"})
		case "m-1":
			assert.Equal(t, []map[string]string{{"name": "application_firewall", "state": "off"}}, d.Rows)
		}
	}
	assert.Empty(t, got.Notes)

	// Only Windows devices: no place for a live question is needed.
	server.osqueryDispatcher = nil
	server.osqueryQuestions.Store(maxLiveOsqueryQuestions)
	got = answered(t, postFleetQuery(t, server, person, byIDs("firewall_state", []string{"w-on"})))
	assert.Equal(t, "stored", got.Source)
	assert.Equal(t, map[string]string{"w-on": "answered"}, got.outcomes())
}
