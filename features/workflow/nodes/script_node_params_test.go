// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package nodes

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
)

// Declared parameters of a library script step are resolved per device from the
// device's DNA, the way a direct run resolves them (script.ResolveParams). These
// tests use the real execution queue, tenant library and fleet query.

const (
	paramDeviceA = "dev-a"
	paramDeviceB = "dev-b"
	paramDNAKey  = "network.site_code"
	paramBoundTo = "network.admin_site_code"
)

// dnaFleet is a real in-memory fleet query holding the run tenant's devices with
// their DNA attributes.
func dnaFleet(attrs map[string]map[string]string) fleet.FleetQuery {
	var stewards []fleet.StewardData
	for id, a := range attrs {
		stewards = append(stewards, fleet.StewardData{ID: id, TenantID: rsRunTenant, Status: "online", LastHeartbeat: time.Now(), DNAAttributes: a})
	}
	return fleet.NewMemoryQuery(&testStewardProvider{stewards: stewards})
}

func siteParam(required bool) script.ScriptParameter {
	return script.ScriptParameter{Name: "site", Type: "string", DNAPath: paramDNAKey, Required: required}
}

// publishedParamNode is a node for a published step naming the "inventory" script,
// which declares params, over devices with the given DNA.
func publishedParamNode(t *testing.T, f *restrictedFixture, lookup ParamBindingLookup, literals map[string]string, dna map[string]map[string]string, params ...script.ScriptParameter) *ScriptNode {
	t.Helper()
	f.put(t, rsRunTenant, "inventory", "echo ok\n", params...)
	cfg := &ScriptStepConfig{
		ScriptID: "inventory", ScriptVersion: "1.0.0", Parameters: literals,
		DeviceFilter: &fleet.Filter{Status: "online"},
	}
	bindings, err := workflow.ResolveScriptBindings(rsRunTenant, &workflow.VersionedWorkflow{Workflow: workflow.Workflow{
		Name: "p", Steps: []workflow.Step{{Name: "collect", Type: workflow.StepTypeScript, Config: map[string]interface{}{
			"script_id": "inventory", "script_version": "1.0.0",
		}}},
	}}, f.repo)
	require.NoError(t, err)
	n := NewScriptNode("collect", "collect", cfg, f.repo, f.monitor)
	n.SetExecutionQueue(f.queue)
	n.SetFleetQuery(dnaFleet(dna))
	n.SetTenantID(rsRunTenant)
	n.SetPublishedFrom("", bindings)
	n.SetParamBindingLookup(lookup)
	return n
}

func queuedParams(f *restrictedFixture, device string) map[string]string {
	peek := f.queue.PeekForDevice(device)
	if len(peek) != 1 {
		return nil
	}
	return peek[0].Parameters
}

func twoSiteDevices() map[string]map[string]string {
	return map[string]map[string]string{
		paramDeviceA: {paramDNAKey: "site-a", paramBoundTo: "admin-a"},
		paramDeviceB: {paramDNAKey: "site-b", paramBoundTo: "admin-b"},
	}
}

func TestScriptNode_PublishedStepResolvesDNAParameterPerDevice(t *testing.T) {
	f := newRestrictedFixture(t)
	n := publishedParamNode(t, f, nil, nil, twoSiteDevices(), siteParam(true))

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	require.NoError(t, err)
	require.True(t, out.Success, out.Error)
	assert.Equal(t, map[string]string{"site": "site-a"}, queuedParams(f, paramDeviceA))
	assert.Equal(t, map[string]string{"site": "site-b"}, queuedParams(f, paramDeviceB))
}

func TestScriptNode_PublishedStepAdminBindingWinsOverDNAPath(t *testing.T) {
	f := newRestrictedFixture(t)
	var gotTenant, gotScript string
	lookup := func(_ context.Context, tenantID, scriptID string) (map[string]string, error) {
		gotTenant, gotScript = tenantID, scriptID
		return map[string]string{"site": paramBoundTo}, nil
	}
	n := publishedParamNode(t, f, lookup, nil, twoSiteDevices(), siteParam(true))

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	require.NoError(t, err)
	require.True(t, out.Success, out.Error)
	assert.Equal(t, rsRunTenant, gotTenant, "bindings are read in the run tenant, as a direct run reads them")
	assert.Equal(t, "inventory", gotScript)
	assert.Equal(t, "admin-a", queuedParams(f, paramDeviceA)["site"])
	assert.Equal(t, "admin-b", queuedParams(f, paramDeviceB)["site"])
}

func TestScriptNode_PublishedStepLiteralWinsOverBindingAndDNA(t *testing.T) {
	f := newRestrictedFixture(t)
	lookup := func(context.Context, string, string) (map[string]string, error) {
		return map[string]string{"site": paramBoundTo}, nil
	}
	n := publishedParamNode(t, f, lookup, map[string]string{"site": "literal"}, twoSiteDevices(), siteParam(true))

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	require.NoError(t, err)
	require.True(t, out.Success, out.Error)
	assert.Equal(t, "literal", queuedParams(f, paramDeviceA)["site"])
	assert.Equal(t, "literal", queuedParams(f, paramDeviceB)["site"])
}

func TestScriptNode_PublishedStepRequiredParameterWithoutValueQueuesNothing(t *testing.T) {
	f := newRestrictedFixture(t)
	dna := twoSiteDevices()
	delete(dna[paramDeviceB], paramDNAKey) // device B has no value, so the whole step refuses
	n := publishedParamNode(t, f, nil, nil, dna, siteParam(true))

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	require.Error(t, err)
	assert.False(t, out.Success)
	assert.Contains(t, out.Error, `required parameter "site"`)
	assert.Zero(t, f.queued(), "a refused step leaves nothing queued")
	assert.Empty(t, f.monitor.ListExecutions(""), "a refused step starts no execution")
}

func TestScriptNode_PublishedStepBindingLookupErrorQueuesNothing(t *testing.T) {
	f := newRestrictedFixture(t)
	lookup := func(context.Context, string, string) (map[string]string, error) {
		return nil, errors.New("store unavailable")
	}
	n := publishedParamNode(t, f, lookup, nil, twoSiteDevices(), siteParam(false))

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	require.Error(t, err)
	assert.False(t, out.Success)
	assert.Zero(t, f.queued())
	assert.Empty(t, f.monitor.ListExecutions(""))
}

func TestScriptNode_RestrictedStepResolvesDNAParameterPerDevice(t *testing.T) {
	f := newRestrictedFixture(t)
	f.put(t, rsOwnerTenant, "inventory", "echo ok\n", siteParam(true))
	cfg := &ScriptStepConfig{ScriptID: "inventory", ScriptVersion: "1.0.0", DeviceFilter: &fleet.Filter{Status: "online"}}
	n := f.node(cfg, dnaFleet(twoSiteDevices()))
	n.SetResultWaitTimeout(time.Second)

	// The step waits for results no steward sends; the queued commands are read
	// while it waits, and it then times out and cancels what it queued.
	done := runNodeAsync(n)
	assert.Equal(t, "site-a", f.waitQueued(t, paramDeviceA).Parameters["site"])
	assert.Equal(t, "site-b", f.waitQueued(t, paramDeviceB).Parameters["site"])
	res := receive(t, done)
	require.Error(t, res.err, "no steward answered, so the step times out and cancels what it queued")
}

func TestScriptNode_QueuedStepResolvesDNAParameterPerDevice(t *testing.T) {
	f := newRestrictedFixture(t)
	f.put(t, rsRunTenant, "inventory", "echo ok\n", siteParam(true))
	cfg := &ScriptStepConfig{ScriptID: "inventory", ScriptVersion: "1.0.0", DeviceFilter: &fleet.Filter{Status: "online"}}
	n := NewScriptNode("collect", "collect", cfg, f.repo, f.monitor)
	n.SetExecutionQueue(f.queue)
	n.SetFleetQuery(dnaFleet(twoSiteDevices()))
	n.SetTenantID(rsRunTenant)

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	require.NoError(t, err)
	require.True(t, out.Success, out.Error)
	assert.Equal(t, "site-a", queuedParams(f, paramDeviceA)["site"])
	assert.Equal(t, "site-b", queuedParams(f, paramDeviceB)["site"])
}

func TestScriptNode_QueuedStepRequiredParameterWithoutValueQueuesNothing(t *testing.T) {
	f := newRestrictedFixture(t)
	f.put(t, rsRunTenant, "inventory", "echo ok\n", siteParam(true))
	cfg := &ScriptStepConfig{ScriptID: "inventory", ScriptVersion: "1.0.0", DeviceFilter: &fleet.Filter{Status: "online"}}
	n := NewScriptNode("collect", "collect", cfg, f.repo, f.monitor)
	n.SetExecutionQueue(f.queue)
	n.SetFleetQuery(dnaFleet(map[string]map[string]string{paramDeviceA: {paramDNAKey: "site-a"}, paramDeviceB: {}}))
	n.SetTenantID(rsRunTenant)

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	require.Error(t, err)
	assert.False(t, out.Success)
	assert.Zero(t, f.queued())
	assert.Empty(t, f.monitor.ListExecutions(""))
}

// queuedParamNode is a node for a plain queued step (neither restricted nor
// published) naming the "inventory" script in the run tenant's library.
func queuedParamNode(t *testing.T, f *restrictedFixture, lookup ParamBindingLookup, dna map[string]map[string]string, params ...script.ScriptParameter) *ScriptNode {
	t.Helper()
	f.put(t, rsRunTenant, "inventory", "echo ok\n", params...)
	cfg := &ScriptStepConfig{ScriptID: "inventory", ScriptVersion: "1.0.0", DeviceFilter: &fleet.Filter{Status: "online"}}
	n := NewScriptNode("collect", "collect", cfg, f.repo, f.monitor)
	n.SetExecutionQueue(f.queue)
	n.SetFleetQuery(dnaFleet(dna))
	n.SetTenantID(rsRunTenant)
	n.SetParamBindingLookup(lookup)
	return n
}

// allowedSiteParam is siteParam restricted to the given allowed values.
func allowedSiteParam(allowed ...string) script.ScriptParameter {
	p := siteParam(true)
	p.AllowedValues = allowed
	return p
}

// assertRefusedNothingQueued checks a step refused with nothing queued and no
// execution started, and that the refusal names the parameter but not the value.
func assertRefusedNothingQueued(t *testing.T, f *restrictedFixture, out workflow.NodeOutput, err error, param, value string) {
	t.Helper()
	require.Error(t, err)
	assert.False(t, out.Success)
	assert.Contains(t, out.Error, `parameter "`+param+`" is not one of its allowed values`)
	assert.NotContains(t, out.Error, value, "the refusal must never carry the value")
	assert.Zero(t, f.queued(), "a refused step leaves nothing queued")
	assert.Empty(t, f.monitor.ListExecutions(""), "a refused step starts no execution")
}

func TestScriptNode_RestrictedStepDNAValueOutsideAllowedValuesQueuesNothing(t *testing.T) {
	f := newRestrictedFixture(t)
	// Device A's value is allowed; device B's is not, so the whole step refuses.
	f.put(t, rsOwnerTenant, "inventory", "echo ok\n", allowedSiteParam("site-a"))
	cfg := &ScriptStepConfig{ScriptID: "inventory", ScriptVersion: "1.0.0", DeviceFilter: &fleet.Filter{Status: "online"}}
	n := f.node(cfg, dnaFleet(twoSiteDevices()))

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	assertRefusedNothingQueued(t, f, out, err, "site", "site-b")
}

// The library stores a parameter whose default lies outside its allowed values:
// neither Create nor the publish path checks a default against them, so the
// resolver is what refuses it.
func TestScriptNode_PublishedStepDefaultOutsideAllowedValuesQueuesNothing(t *testing.T) {
	f := newRestrictedFixture(t)
	mode := script.ScriptParameter{Name: "mode", Type: "string", Default: "unsafe-default-7d2", AllowedValues: []string{"safe", "full"}}
	n := publishedParamNode(t, f, nil, nil, twoSiteDevices(), mode)

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	assertRefusedNothingQueued(t, f, out, err, "mode", "unsafe-default-7d2")
}

func TestScriptNode_QueuedStepAdminBindingWinsOverDNAPath(t *testing.T) {
	f := newRestrictedFixture(t)
	var gotTenant, gotScript string
	lookup := func(_ context.Context, tenantID, scriptID string) (map[string]string, error) {
		gotTenant, gotScript = tenantID, scriptID
		return map[string]string{"site": paramBoundTo}, nil
	}
	n := queuedParamNode(t, f, lookup, twoSiteDevices(), siteParam(true))

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	require.NoError(t, err)
	require.True(t, out.Success, out.Error)
	assert.Equal(t, rsRunTenant, gotTenant)
	assert.Equal(t, "inventory", gotScript)
	assert.Equal(t, map[string]string{"site": "admin-a"}, queuedParams(f, paramDeviceA))
	assert.Equal(t, map[string]string{"site": "admin-b"}, queuedParams(f, paramDeviceB))
}

func TestScriptNode_QueuedStepBindingLookupErrorQueuesNothing(t *testing.T) {
	f := newRestrictedFixture(t)
	lookup := func(context.Context, string, string) (map[string]string, error) {
		return nil, errors.New("store unavailable")
	}
	n := queuedParamNode(t, f, lookup, twoSiteDevices(), siteParam(false))

	out, err := n.Execute(context.Background(), workflow.NodeInput{})

	require.Error(t, err)
	assert.False(t, out.Success)
	assert.Contains(t, out.Error, "could not be read; nothing was queued")
	assert.Zero(t, f.queued(), "a refused step leaves nothing queued")
	assert.Empty(t, f.monitor.ListExecutions(""), "a refused step starts no execution")
}

// Issue #7477: a parameter whose DNA source cannot be read for one device, its stored DNA or
// its tags, refuses the step, although the parameter has a default.
func TestScriptNode_ParameterFromUnreadDNAOrTagsQueuesNothing(t *testing.T) {
	tagsBinding := func(context.Context, string, string) (map[string]string, error) {
		return map[string]string{"site": "tags"}, nil
	}
	for name, tc := range map[string]struct {
		dnaPath  string
		bindings ParamBindingLookup
		device   fleet.StewardData
		source   string
	}{
		"stored DNA":                {paramDNAKey, nil, fleet.StewardData{DNAUnread: true}, "DNA"},
		"tags by dna_path":          {"tags", nil, fleet.StewardData{TagsUnread: true, DNAAttributes: map[string]string{"tags": "from-dna"}}, "tags"},
		"tags by admin DNA binding": {"", tagsBinding, fleet.StewardData{TagsUnread: true}, "tags"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRestrictedFixture(t)
			param := script.ScriptParameter{Name: "site", Type: "string", DNAPath: tc.dnaPath, Default: "default-site"}
			n := queuedParamNode(t, f, tc.bindings, nil, param)
			tc.device.ID, tc.device.TenantID, tc.device.Status, tc.device.LastHeartbeat = paramDeviceB, rsRunTenant, "online", time.Now()
			n.SetFleetQuery(fleet.NewMemoryQuery(&testStewardProvider{stewards: []fleet.StewardData{
				{ID: paramDeviceA, TenantID: rsRunTenant, Status: "online", LastHeartbeat: time.Now(),
					DNAAttributes: map[string]string{paramDNAKey: "site-a", "tags": "site-a"}},
				tc.device,
			}}))

			out, err := n.Execute(context.Background(), workflow.NodeInput{})

			require.Error(t, err)
			assert.False(t, out.Success)
			assert.Contains(t, out.Error, tc.source+" of the device, which cannot be read")
			assert.Zero(t, f.queued(), "a refused step leaves nothing queued")
			assert.Empty(t, f.monitor.ListExecutions(""), "a refused step starts no execution")
		})
	}
}
