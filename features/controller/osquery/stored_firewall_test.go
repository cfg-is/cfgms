// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/osquery"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
)

// firewallDNA is DNA that holds the host:firewall fragment a steward builds.
func firewallDNA(t *testing.T, domain, private, public string) *common.DNA {
	t.Helper()
	fragment, err := pkgdna.NewFragment(pkgdna.FirewallFragmentKind, "gatherer",
		pkgdna.NewFirewallProfiles(domain, private, public).State())
	require.NoError(t, err)
	return &common.DNA{Fragments: []*common.Fragment{fragment}, LastUpdated: timestamppb.New(firewallReadAt)}
}

var firewallReadAt = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func askStoredFirewall(t *testing.T, dna *common.DNA, filters ...osquery.Filter) osquery.DeviceAnswer {
	t.Helper()
	question, err := osquery.NewQuestion("firewall_state", filters)
	require.NoError(t, err)
	var entry osquery.DeviceAnswer
	entry.SetStored(question, &osquery.StoredSource{DNA: dna}, osquery.NewBudget())
	return entry
}

func TestStoredFirewall_OneRowForEachProfile(t *testing.T) {
	entry := askStoredFirewall(t, firewallDNA(t, "on", "off", "on"))
	assert.Equal(t, osquery.DeviceAnswered, entry.Outcome)
	assert.Empty(t, entry.Reason)
	require.NotNil(t, entry.ObservedAt)
	assert.Equal(t, firewallReadAt, *entry.ObservedAt)
	assert.Equal(t, []string{"name", "state"}, entry.Rows.Columns)
	assert.Equal(t, [][]string{{"domain", "on"}, {"private", "off"}, {"public", "on"}}, entry.Rows.Rows)
}

func TestStoredFirewall_AProfileThatWasNotReadIsNotOff(t *testing.T) {
	off := osquery.Filter{Column: "state", Op: osquery.OpEquals, Value: "off"}

	entry := askStoredFirewall(t, firewallDNA(t, "unknown", "off", "on"))
	assert.Equal(t, osquery.DevicePartial, entry.Outcome)
	assert.Equal(t, "the device could not read the state of these firewall profiles: domain", entry.Reason)
	assert.Equal(t, [][]string{{"domain", "unknown"}, {"private", "off"}, {"public", "on"}}, entry.Rows.Rows)

	entry = askStoredFirewall(t, firewallDNA(t, "unknown", "unknown", "unknown"), off)
	assert.Equal(t, osquery.DevicePartial, entry.Outcome, "a filter without a row does not say that no profile is off")
	assert.Equal(t, "the device could not read the state of these firewall profiles: domain, private, public", entry.Reason)
	assert.Empty(t, entry.Rows.Rows)

	entry = askStoredFirewall(t, firewallDNA(t, "on", "on", "on"), off)
	assert.Equal(t, osquery.DeviceAnswered, entry.Outcome)
	assert.Empty(t, entry.Rows.Rows)
}

func TestStoredFirewall_MissingAndMalformed(t *testing.T) {
	entry := askStoredFirewall(t, gathered(t, map[string]string{"os": "windows"}))
	assert.Equal(t, osquery.DeviceNoData, entry.Outcome)

	broken := firewallDNA(t, "on", "on", "on")
	broken.Fragments[0].CanonicalBytes = broken.Fragments[0].CanonicalBytes[1:]
	entry = askStoredFirewall(t, broken)
	assert.Equal(t, osquery.DeviceFailed, entry.Outcome)
	assert.Equal(t, osquery.ErrStoredUnreadable.Error(), entry.Reason)
	assert.Empty(t, entry.Rows.Rows)

	entry = askStoredFirewall(t, firewallDNA(t, "on", "disabled", "on"))
	assert.Equal(t, osquery.DeviceFailed, entry.Outcome, "a state that no steward sends is not shown")
	assert.Empty(t, entry.Rows.Rows)
}
