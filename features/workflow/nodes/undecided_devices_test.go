// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package nodes

import (
	"context"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unreadSteward is a steward of tenant-owner whose stored DNA cannot be read.
func unreadSteward(id string) fleet.StewardData {
	return fleet.StewardData{ID: id, TenantID: "tenant-owner", Status: "online", LastHeartbeat: time.Now(), DNAUnread: true}
}

// TestScriptNode_Execute_ReportsUndecidedDevices: a step whose filter cannot decide a
// device lists it in its output and runs on the matched devices only.
func TestScriptNode_Execute_ReportsUndecidedDevices(t *testing.T) {
	monitor := script.NewExecutionMonitor()
	q := script.NewExecutionQueue(monitor, 0, script.NewInMemoryQueueStore(), nil, 0)
	defer q.Stop()

	linux := unreadSteward("linux-device")
	linux.DNAUnread = false
	linux.DNAAttributes = map[string]string{"os": "linux"}

	node := NewScriptNode("id", "name", &ScriptStepConfig{
		ScriptID:     "my-script",
		Shell:        script.ShellBash,
		DeviceFilter: &fleet.Filter{OS: "linux"},
	}, queuedLibrary(t, "tenant-owner", "my-script"), monitor)
	node.SetFleetQuery(fleet.NewMemoryQuery(&testStewardProvider{stewards: []fleet.StewardData{
		linux, unreadSteward("unread-b"), unreadSteward("unread-a"),
	}}))
	node.SetTenantID("tenant-owner")
	node.SetExecutionQueue(q)

	output, err := node.Execute(context.Background(), workflow.NodeInput{})
	require.NoError(t, err)
	assert.True(t, output.Success)
	assert.Equal(t, 1, output.Data["queued"])
	assert.Equal(t, []string{"unread-a", "unread-b"}, output.Data[outputUndecidedDevices])
	assert.Equal(t, 1, q.GetQueueDepth("linux-device"))
	assert.Zero(t, q.GetQueueDepth("unread-a"))
}

// TestScriptNode_Execute_ReportsUndecidedDevicesWhenNoneMatch: the warning of a filter
// that matched nothing keeps its text and the output lists the undecided devices; a
// deregistered one is never a target and is not listed.
func TestScriptNode_Execute_ReportsUndecidedDevicesWhenNoneMatch(t *testing.T) {
	retired := unreadSteward("retired")
	retired.Status = "deregistered"

	node := NewScriptNode("id", "name", &ScriptStepConfig{
		InlineScript: "echo x",
		Shell:        script.ShellBash,
		DeviceFilter: &fleet.Filter{OS: "linux"},
	}, nil, nil)
	node.SetFleetQuery(fleet.NewMemoryQuery(&testStewardProvider{stewards: []fleet.StewardData{
		unreadSteward("unread-a"), retired,
	}}))
	node.SetTenantID("tenant-owner")

	output, err := node.Execute(context.Background(), workflow.NodeInput{})
	require.NoError(t, err)
	assert.Equal(t, "fleet filter matched no devices", output.Data["warning"])
	assert.Equal(t, []string{"unread-a"}, output.Data[outputUndecidedDevices])
}

// TestScriptNode_Execute_ReportsDevicesWithUnreadTags: a filter on tags does not select a
// device whose tags cannot be read, and the output lists the device.
func TestScriptNode_Execute_ReportsDevicesWithUnreadTags(t *testing.T) {
	device := unreadSteward("unread-tags")
	device.DNAUnread, device.TagsUnread = false, true

	node := NewScriptNode("id", "name", &ScriptStepConfig{
		InlineScript: "echo x",
		Shell:        script.ShellBash,
		DeviceFilter: &fleet.Filter{Tags: []string{"env-prod"}},
	}, nil, nil)
	node.SetFleetQuery(fleet.NewMemoryQuery(&testStewardProvider{stewards: []fleet.StewardData{device}}))
	node.SetTenantID("tenant-owner")

	output, err := node.Execute(context.Background(), workflow.NodeInput{})
	require.NoError(t, err)
	assert.Equal(t, "fleet filter matched no devices", output.Data["warning"])
	assert.Equal(t, []string{"unread-tags"}, output.Data[outputUndecidedDevices])
}
