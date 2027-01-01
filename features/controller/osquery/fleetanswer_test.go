// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/osquery"
)

func TestSetStoredCutsAtTheBudget(t *testing.T) {
	question, err := osquery.NewQuestion("custom_properties", nil)
	require.NoError(t, err)
	// The limit of one device is a quarter of the 32 MiB of a question.
	big := strings.Repeat("x", 3<<20)
	budget := osquery.NewBudget()
	var cut osquery.DeviceAnswer
	cut.SetStored(question, &osquery.StoredSource{Tags: []string{big, big, big}}, budget)
	assert.Equal(t, osquery.DevicePartial, cut.Outcome)
	assert.Len(t, cut.Rows.Rows, 2)
	assert.Contains(t, cut.Reason, "for one device")

	var absent osquery.DeviceAnswer
	absent.SetStored(question, nil, budget)
	assert.Equal(t, osquery.DeviceNoData, absent.Outcome)
}

func TestSummarizeAndTable(t *testing.T) {
	devices := []osquery.DeviceAnswer{
		{DeviceID: "b", Hostname: "x", Outcome: osquery.DeviceAnswered,
			Rows: osquery.Table{Columns: []string{"name"}, Rows: [][]string{{"<a>"}}}},
		{DeviceID: "a", Hostname: "x", Outcome: "something new"},
	}
	osquery.SortDevices(devices)
	assert.Equal(t, "a", devices[0].DeviceID)
	assert.Equal(t, osquery.FleetSummary{Devices: 2, WithRows: 1, Answered: 1, Failed: 1, UnknownIDs: 3},
		osquery.Summarize(devices, 3))
	encoded, err := json.Marshal(devices[1])
	require.NoError(t, err)
	var decoded struct {
		Rows []map[string]string `json:"rows"`
	}
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	assert.Equal(t, []map[string]string{{"name": "<a>"}}, decoded.Rows)
}
