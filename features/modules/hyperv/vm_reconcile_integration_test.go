// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package hyperv

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules"
)

// These tests drive the REAL executor path: module.Set(ctx, "vm:<name>", cfg)
// with a MAP-backed ConfigState (the shape the steward executor hands the module
// via config.AsMap) AND a transport whose getVM output controls the simulated
// HOST state. They are the regression coverage for the live-found bugs that the
// *VMConfig-based unit tests missed:
//
//   - Part 1: host object names are the EXACT config names (no cfgms- prefix).
//   - Part 2: setVM reconciles against HOST TRUTH (getVM), never the stale cache,
//     so SET (multi-NIC connect) and delete cannot be computed as no-ops.
//
// Each case sets the host state via the transport's getVM JSON (call 0) and then
// asserts the intended host mutation calls.

// scriptIndex returns the indices of recorded calls whose scriptBlock contains
// the given substring, in call order.
func callsContaining(calls []recordedPSCall, substr string) []recordedPSCall {
	var out []recordedPSCall
	for _, c := range calls {
		if strings.Contains(c.scriptBlock, substr) {
			out = append(out, c)
		}
	}
	return out
}

func argsContain(call recordedPSCall, want string) bool {
	for _, a := range call.args {
		if s, ok := a.(string); ok && s == want {
			return true
		}
	}
	return false
}

// TestReconcile_CreateWhenHostMissing_ConnectsEachSwitchByExactName drives a
// create through the map path: getVM reports not-found, so Set issues New-VM with
// the exact name and connects each additional desired switch by its exact name.
func TestReconcile_CreateWhenHostMissing_ConnectsEachSwitchByExactName(t *testing.T) {
	// Call 0: getVM → not found. Subsequent calls succeed.
	transport := &testPSTransport{
		perCallOutputs: []string{`{"found":false}`},
	}
	m := vmModuleWithTransport(transport, "ops")

	cfg := rawConfigState{m: map[string]interface{}{
		"name":        "web-01",
		"memory_mb":   4096,
		"cpu_count":   2,
		"vhd_path":    `C:\VMs\web-01.vhdx`,
		"generation":  2,
		"state":       "stopped",
		"switch_name": []interface{}{"sw-a", "sw-b"}, // LIST via the map
	}}

	require.NoError(t, m.Set(context.Background(), "vm:web-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	newVM := callsContaining(calls, "New-VM")
	require.Len(t, newVM, 1, "exactly one New-VM expected")
	// New-VM connects the FIRST switch (sw-a) by exact name and uses the exact VM name.
	assert.True(t, argsContain(newVM[0], "web-01"), "New-VM must use the exact VM name")
	assert.True(t, argsContain(newVM[0], "sw-a"), "New-VM must connect the first switch by exact name")

	adds := callsContaining(calls, "Add-VMNetworkAdapter")
	require.Len(t, adds, 1, "one Add-VMNetworkAdapter expected for the second switch")
	assert.True(t, argsContain(adds[0], "sw-b"), "second switch must connect by exact name")
	assert.NotContains(t, adds[0].scriptBlock, "sw-b", "switch name must travel via args, not the script")
}

// TestReconcile_CreateWithMissingMemoryMB_RejectedBeforeDispatch is the
// [REQUIRED TEST] for Issue #3876: hyperv.vm validates memory_mb before
// dispatching New-VM and fails with a clear module-level error rather than
// passing 0 to Hyper-V. This is the exact fixture shape observed live: a
// desired config that omitted memory_mb entirely (an int64 field silently
// resolving to 0), which previously reached New-VM as
// -MemoryStartupBytes 0 and failed inside PowerShell on every monitor-driven
// retry instead of being rejected up front, in-process, before any dispatch.
func TestReconcile_CreateWithMissingMemoryMB_RejectedBeforeDispatch(t *testing.T) {
	transport := &testPSTransport{
		perCallOutputs: []string{`{"found":false}`},
	}
	m := vmModuleWithTransport(transport, "ops")

	cfg := rawConfigState{m: map[string]interface{}{
		"name": "web-01",
		// memory_mb deliberately omitted.
		"cpu_count":   2,
		"vhd_path":    `C:\VMs\web-01.vhdx`,
		"generation":  2,
		"state":       "stopped",
		"switch_name": "sw-a",
	}}

	err := m.Set(context.Background(), "vm:web-01", cfg)
	require.ErrorIs(t, err, ErrInvalidMemoryMB)

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()
	assert.Empty(t, callsContaining(calls, "New-VM"), "New-VM must never be dispatched once memory_mb fails validation")
}

// TestReconcile_CreateWithBelowMinimumMemoryMB_RejectedBeforeDispatch covers the
// non-zero-but-still-invalid case: a memory_mb explicitly set but still below
// Hyper-V's own floor.
func TestReconcile_CreateWithBelowMinimumMemoryMB_RejectedBeforeDispatch(t *testing.T) {
	transport := &testPSTransport{
		perCallOutputs: []string{`{"found":false}`},
	}
	m := vmModuleWithTransport(transport, "ops")

	cfg := rawConfigState{m: map[string]interface{}{
		"name":        "web-01",
		"memory_mb":   16,
		"cpu_count":   2,
		"vhd_path":    `C:\VMs\web-01.vhdx`,
		"generation":  2,
		"state":       "stopped",
		"switch_name": "sw-a",
	}}

	err := m.Set(context.Background(), "vm:web-01", cfg)
	require.ErrorIs(t, err, ErrInvalidMemoryMB)

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()
	assert.Empty(t, callsContaining(calls, "New-VM"), "New-VM must never be dispatched once memory_mb fails validation")
}

// TestReconcile_MultiNICSet_AddsAdapterFromHostTruth drives the multi-NIC SET via
// the map path: host VM is on [sw-a], desired is ["sw-a","sw-b"] → one
// Add-VMNetworkAdapter for sw-b, no New-VM. Proves the reconcile reads the host
// adapters (Part 2), not a cache that might say otherwise.
func TestReconcile_MultiNICSet_AddsAdapterFromHostTruth(t *testing.T) {
	// Call 0: getVM reports the host on [sw-a].
	transport := &testPSTransport{
		perCallOutputs: []string{`{"found":true,"Name":"web-01","MemoryStartupBytes":4294967296,"ProcessorCount":2,"Generation":2,"Path":"C:\\VMs\\web-01.vhdx","SwitchName":"sw-a","SwitchNames":["sw-a"],"State":"Off"}`},
	}
	m := vmModuleWithTransport(transport, "ops")

	// Seed the cache with a DIVERGENT (stale) view that already shows both
	// adapters — if reconcile used the cache it would (wrongly) skip the add.
	m.vmsMu.Lock()
	m.vms["web-01"] = VMConfig{
		Name: "web-01", State: "stopped", CPUCount: 2, MemoryMB: 4096,
		SwitchName: "sw-a", SwitchNames: stringOrStringList{"sw-a", "sw-b"},
	}
	m.vmsMu.Unlock()

	cfg := rawConfigState{m: map[string]interface{}{
		"name":        "web-01",
		"memory_mb":   4096,
		"cpu_count":   2,
		"state":       "stopped",
		"switch_name": []interface{}{"sw-a", "sw-b"},
	}}

	require.NoError(t, m.Set(context.Background(), "vm:web-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.Empty(t, callsContaining(calls, "New-VM"), "must not create an existing VM")
	adds := callsContaining(calls, "Add-VMNetworkAdapter")
	require.Len(t, adds, 1, "host truth ([sw-a]) vs desired ([sw-a,sw-b]) must add sw-b despite the stale cache")
	assert.True(t, argsContain(adds[0], "sw-b"), "must connect sw-b by exact name")
}

// TestReconcile_MultiNICUnSet_RemovesAdapterFromHostTruth drives the multi-NIC
// UN-SET via the map path: host VM is on [sw-a,sw-b], desired is "sw-a" (a scalar)
// → one Remove-VMNetworkAdapter for sw-b.
func TestReconcile_MultiNICUnSet_RemovesAdapterFromHostTruth(t *testing.T) {
	// Call 0: getVM reports the host on [sw-a, sw-b].
	transport := &testPSTransport{
		perCallOutputs: []string{`{"found":true,"Name":"web-01","MemoryStartupBytes":4294967296,"ProcessorCount":2,"Generation":2,"Path":"C:\\VMs\\web-01.vhdx","SwitchName":"sw-a","SwitchNames":["sw-a","sw-b"],"State":"Off"}`},
	}
	m := vmModuleWithTransport(transport, "ops")

	cfg := rawConfigState{m: map[string]interface{}{
		"name":        "web-01",
		"memory_mb":   4096,
		"cpu_count":   2,
		"state":       "stopped",
		"switch_name": "sw-a", // scalar — desired set is just {sw-a}
	}}

	require.NoError(t, m.Set(context.Background(), "vm:web-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.Empty(t, callsContaining(calls, "New-VM"), "must not create an existing VM")
	removes := callsContaining(calls, "Remove-VMNetworkAdapter")
	require.Len(t, removes, 1, "host truth ([sw-a,sw-b]) vs desired ([sw-a]) must remove sw-b")
	assert.True(t, argsContain(removes[0], "sw-b"), "must disconnect sw-b by exact name")
}

// TestReconcile_Idempotent_NoHostMutationWhenConverged drives a fully-converged
// apply: host == desired → only the getVM read runs, zero mutations.
func TestReconcile_Idempotent_NoHostMutationWhenConverged(t *testing.T) {
	transport := &testPSTransport{
		perCallOutputs: []string{`{"found":true,"Name":"web-01","MemoryStartupBytes":4294967296,"ProcessorCount":2,"Generation":2,"Path":"C:\\VMs\\web-01.vhdx","SwitchName":"sw-a","SwitchNames":["sw-a","sw-b"],"State":"Off"}`},
	}
	m := vmModuleWithTransport(transport, "ops")

	cfg := rawConfigState{m: map[string]interface{}{
		"name":        "web-01",
		"memory_mb":   4096,
		"cpu_count":   2,
		"state":       "stopped",
		"switch_name": []interface{}{"sw-a", "sw-b"},
	}}

	require.NoError(t, m.Set(context.Background(), "vm:web-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	require.Len(t, calls, 1, "converged apply must issue only the getVM host-truth read")
	for _, c := range calls {
		assert.NotContains(t, c.scriptBlock, "Add-VMNetworkAdapter")
		assert.NotContains(t, c.scriptBlock, "Remove-VMNetworkAdapter")
		assert.NotContains(t, c.scriptBlock, "Stop-VM")
		assert.NotContains(t, c.scriptBlock, "Start-VM")
		assert.NotContains(t, c.scriptBlock, "New-VM")
	}
}

// TestReconcile_Delete_RemovesVMByExactName drives state:absent via the map path
// on an existing VM → Remove-VM with the exact name. This is the delete path that
// the cache short-circuit previously let skip when the cache disagreed with host.
func TestReconcile_Delete_RemovesVMByExactName(t *testing.T) {
	transport := &testPSTransport{}
	m := vmModuleWithTransport(transport, "ops")

	cfg := rawConfigState{m: map[string]interface{}{
		"name":  "web-01",
		"state": "absent",
	}}

	require.NoError(t, m.Set(context.Background(), "vm:web-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	removes := callsContaining(calls, "Remove-VM")
	require.Len(t, removes, 1, "state:absent must issue Remove-VM")
	assert.True(t, argsContain(removes[0], "web-01"), "Remove-VM must target the exact VM name")
	assert.NotContains(t, removes[0].scriptBlock, "web-01", "name must travel via args, not the script")
	// Hyper-V refuses to remove a non-Off VM (and the connected switch stays "in
	// use"), so the delete script hard-powers-off a running VM before removing it.
	assert.Contains(t, removes[0].scriptBlock, "Stop-VM", "delete must stop a running VM before Remove-VM")
	assert.Contains(t, removes[0].scriptBlock, "-TurnOff", "delete uses a hard power-off")
}

// TestReconcile_PowerIdempotent_NoStartWhenAlreadyRunning drives desired:running
// against a host already running (via getVM) → no Start-VM. Proves the power
// decision is made off host truth (Part 2).
func TestReconcile_PowerIdempotent_NoStartWhenAlreadyRunning(t *testing.T) {
	transport := &testPSTransport{
		perCallOutputs: []string{`{"found":true,"Name":"web-01","MemoryStartupBytes":4294967296,"ProcessorCount":2,"Generation":2,"Path":"C:\\VMs\\web-01.vhdx","SwitchName":"sw-a","SwitchNames":["sw-a"],"State":"Running"}`},
	}
	m := vmModuleWithTransport(transport, "ops")

	cfg := rawConfigState{m: map[string]interface{}{
		"name":        "web-01",
		"memory_mb":   4096,
		"cpu_count":   2,
		"state":       "running",
		"switch_name": "sw-a",
	}}

	require.NoError(t, m.Set(context.Background(), "vm:web-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.Empty(t, callsContaining(calls, "Start-VM"),
		"already-running host must not be issued a redundant Start-VM")
	assert.Empty(t, callsContaining(calls, "Stop-VM"))
	require.Len(t, calls, 1, "fully converged running VM: only the getVM read runs")
}

// ── Existence-gating safety invariant (ADR-009 §2, Story #2048) ─────────────
//
// These tests prove the non-negotiable safety invariant: source provisioning is
// existence-gated, never health-gated. An existing VM is NEVER auto-destroyed or
// recreated by default; a broken existing VM is surfaced as degraded, not torn
// down; only an explicit on_existing: recreate permits destruction; an own
// in-progress attempt surfaces-and-waits rather than auto-retrying.

// existingSourceVMJSON builds a getVM-shaped JSON for a VM that already exists on
// the host, in the given raw Hyper-V State string (e.g. "Running", "Off",
// "Critical"). Used to drive the existence-gating decision tree against a VM the
// host reports as present.
func existingSourceVMJSON(name, hvState string) string {
	return `{"found":true,"Name":"` + name + `","MemoryStartupBytes":4294967296,` +
		`"ProcessorCount":2,"Generation":2,"Path":"C:\\ClusterStorage\\CSV01\\` + name + `.vhdx",` +
		`"SwitchName":"HVSwitch_1G","SwitchNames":["HVSwitch_1G"],"State":"` + hvState + `"}`
}

// TestExistenceGating_ExistingVMNotRecreatedByDefault is the headline [REQUIRED
// TEST]: when a VM already exists on the host and the desired config carries a
// source block with on_existing: never (the default), the module must issue
// ZERO New-VM and ZERO Remove-VM calls — the existing VM is never auto-destroyed
// or recreated. This is the core ADR-009 §2 safety invariant.
func TestExistenceGating_ExistingVMNotRecreatedByDefault(t *testing.T) {
	// getVM (call 0) reports the VM already present and running.
	transport := &testPSTransport{
		output: existingSourceVMJSON("stw-01", "Running"),
	}
	m := provisionModuleWithTransport(t, transport)

	cfg := rawConfigState{m: sourceVMConfigMap(2, "linux")} // on_existing: never

	require.NoError(t, m.Set(context.Background(), "vm:stw-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.Empty(t, callsContaining(calls, "New-VM"),
		"existing VM must NEVER be (re)created when on_existing is never")
	assert.Empty(t, callsContaining(calls, "Remove-VM"),
		"existing VM must NEVER be destroyed when on_existing is never")
	// Source orchestration must not have run any of its create-path verbs either.
	assert.Empty(t, callsContaining(calls, psNewSeedVHD),
		"no seed VHDX may be built for an existing VM under the default")
	assert.Empty(t, callsContaining(calls, psAttachDVD),
		"no install ISO may be attached to an existing VM under the default")
}

// TestExistenceGating_ExistingStoppedVMNotRecreatedByDefault proves the invariant
// holds for an existing STOPPED VM too — existence, not power state, gates source.
// A stopped VM with desired state running is started, but never recreated.
func TestExistenceGating_ExistingStoppedVMNotRecreatedByDefault(t *testing.T) {
	transport := &testPSTransport{
		output: existingSourceVMJSON("stw-01", "Off"),
	}
	m := provisionModuleWithTransport(t, transport)

	cfg := rawConfigState{m: sourceVMConfigMap(2, "linux")} // desired running, on_existing: never

	require.NoError(t, m.Set(context.Background(), "vm:stw-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.Empty(t, callsContaining(calls, "New-VM"), "existing stopped VM must not be recreated")
	assert.Empty(t, callsContaining(calls, "Remove-VM"), "existing stopped VM must not be destroyed")
	// Plain lifecycle still converges power state: desired running → Start-VM.
	require.Len(t, callsContaining(calls, "Start-VM"), 1,
		"an existing healthy VM still converges to its declared power state")
}

// TestExistenceGating_BrokenVMSurfacesAsDegraded is the second [REQUIRED TEST]:
// a VM that exists in an unexpected/broken Hyper-V state ("Critical") under the
// default on_existing must be surfaced as a degraded provisioning record with
// LastError describing the observed state — and NEVER torn down.
func TestExistenceGating_BrokenVMSurfacesAsDegraded(t *testing.T) {
	transport := &testPSTransport{
		output: existingSourceVMJSON("stw-01", "Critical"),
	}
	m := provisionModuleWithTransport(t, transport)

	cfg := rawConfigState{m: sourceVMConfigMap(2, "linux")} // on_existing: never

	require.NoError(t, m.Set(context.Background(), "vm:stw-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.Empty(t, callsContaining(calls, "Remove-VM"),
		"a broken existing VM must NEVER be torn down — degraded is observed, not remediated")
	assert.Empty(t, callsContaining(calls, "New-VM"),
		"a broken existing VM must NEVER be recreated")

	rec, err := m.provisionStore.GetProvision(context.Background(), "stw-01")
	require.NoError(t, err, "a degraded provisioning record must be written")
	assert.Equal(t, ProvisionStateDegraded, rec.State,
		"a broken existing VM surfaces as a degraded provisioning record")
	assert.Contains(t, strings.ToLower(rec.LastError), "critical",
		"LastError must describe the observed broken VM state")
}

// TestExistenceGating_RecreateOnlyWhenExplicit proves the ONLY destructive path:
// when on_existing is recreate and the VM exists, the module issues Remove-VM
// THEN New-VM (in that order) — the explicit opt-in reprovision.
func TestExistenceGating_RecreateOnlyWhenExplicit(t *testing.T) {
	transport := &testPSTransport{
		output: existingSourceVMJSON("stw-01", "Running"),
	}
	m := provisionModuleWithTransport(t, transport)

	configMap := sourceVMConfigMap(2, "linux")
	src := configMap["source"].(map[string]interface{})
	src["on_existing"] = "recreate"

	cfg := rawConfigState{m: configMap}
	require.NoError(t, m.Set(context.Background(), "vm:stw-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	removes := callsContaining(calls, "Remove-VM")
	news := callsContaining(calls, "New-VM")
	require.Len(t, removes, 1, "on_existing: recreate must destroy the existing VM exactly once")
	require.Len(t, news, 1, "on_existing: recreate must recreate the VM exactly once")

	// Remove must precede New (tear down, then rebuild) — assert by call ordering.
	var removeIdx, newIdx int
	for i, c := range calls {
		if strings.Contains(c.scriptBlock, "Remove-VM") && !strings.Contains(c.scriptBlock, "Remove-VMNetworkAdapter") {
			removeIdx = i
		}
		if strings.Contains(c.scriptBlock, "New-VM") {
			newIdx = i
		}
	}
	assert.Less(t, removeIdx, newIdx, "Remove-VM must precede New-VM on the recreate path")
}

// TestApplySourceGated_RecreateCleansUpSeedMedia proves the seed-media idempotency
// fix (Issue #2466) on the on_existing: recreate path: the seed disk and the answer
// ISO of the old VM are removed after the teardown (Remove-VM) and before the seed
// is rebuilt (New-VHD), which stops at an existing file. When vhd_path changes at
// the same time, the files beside the OLD disk go: no later sweep looks there.
func TestApplySourceGated_RecreateCleansUpSeedMedia(t *testing.T) {
	c := diskCases()[0]
	for name, newPath := range map[string]string{"same vhd_path": diskPath, "vhd_path changed": `D:\New\web-01.vhdx`} {
		t.Run(name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			require.NoError(t, setDiskVM(m, c.config(nil)))
			iso := answerISOPath(diskVM, diskPath, "")
			host.put(iso, "answer file")
			require.NotEmpty(t, host.content(diskSeed))

			var atRemove, atNewSeed []string
			left := func() []string {
				var files []string
				for _, path := range []string{diskSeed, iso} {
					if host.files[strings.ToLower(path)] != nil {
						files = append(files, path)
					}
				}
				return files
			}
			host.before[psRemoveVM] = func() { atRemove = left() }
			host.before[psNewSeedVHD] = func() { atNewSeed = left() }
			require.NoError(t, setDiskVM(m, c.config(map[string]interface{}{"on_existing": "recreate", "vhd_path": newPath})))
			assert.Equal(t, []string{diskSeed, iso}, atRemove, "nothing goes before the VM does")
			assert.Empty(t, atNewSeed, "the old seed media are gone before the new seed is made")
			assert.Equal(t, 2, host.count(psNewSeedVHD))
			assert.NotEmpty(t, host.content(seedVHDPath(diskVM, newPath, "")))
		})
	}
}

// TestSet_VMAbsent_CleansUpSeedMedia proves the VM-deletion (state: absent) half
// of the seed-media idempotency fix (Issue #2466). Deleting a VM that has staged
// seed media must reclaim it synchronously: DeleteProvision removes the record, so
// sweepStaleSeedMedia's TTL sweep can no longer see the VM, making this delete the
// only collector. The delete uses the observed VHD path from the pre-delete getVM
// (cur.VHDPath), so a VM being torn down with no desired source config still gets
// its media cleaned. This is the call site TestApplySourceGated_RecreateCleansUpSeedMedia
// does NOT cover.
func TestSet_VMAbsent_CleansUpSeedMedia(t *testing.T) {
	// getVM (call 0) reports the VM present with a VHD at C:\ClusterStorage\CSV01\stw-01.vhdx.
	transport := &testPSTransport{
		output: existingSourceVMJSON("stw-01", "Running"),
	}
	m := provisionModuleWithTransport(t, transport)

	require.NoError(t, m.Set(context.Background(), "vm:stw-01",
		mapConfigState{"name": "stw-01", "state": "absent"}))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	// seed_dir is unset, so the media derives next to the observed VHD (Issue #2044).
	const vhdPath = `C:\ClusterStorage\CSV01\stw-01.vhdx`
	seedDeleteIdx := deleteSeedMediaCallIndex(calls, seedVHDPath("stw-01", vhdPath, ""))
	isoDeleteIdx := deleteSeedMediaCallIndex(calls, answerISOPath("stw-01", vhdPath, ""))
	require.NotEqual(t, -1, seedDeleteIdx, "deleting a VM must reclaim its seed VHDX")
	require.NotEqual(t, -1, isoDeleteIdx, "deleting a VM must reclaim its answer ISO")

	// Cleanup must run after the VM teardown (Remove-VM).
	removeVMIdx := -1
	for i, c := range calls {
		if strings.Contains(c.scriptBlock, "Remove-VM") && !strings.Contains(c.scriptBlock, "Remove-VMNetworkAdapter") {
			removeVMIdx = i
		}
	}
	require.NotEqual(t, -1, removeVMIdx, "absent path must tear down the VM (Remove-VM)")
	assert.Less(t, removeVMIdx, seedDeleteIdx, "seed-media cleanup must run after the VM teardown")
}

// deleteSeedMediaCallIndex returns the index of the first psDeleteSeedMedia call
// whose Path argument equals wantPath, or -1 if none. The path travels via psArgs
// (recorded in recordedPSCall.args), never the scriptBlock text (S3).
func deleteSeedMediaCallIndex(calls []recordedPSCall, wantPath string) int {
	for i, c := range calls {
		if c.scriptBlock != psDeleteSeedMedia {
			continue
		}
		for _, a := range c.args {
			if s, ok := a.(string); ok && s == wantPath {
				return i
			}
		}
	}
	return -1
}

// TestExistenceGating_OwnIncompleteAttemptDoesNotAutoRetry proves surface-and-
// wait: when an own provisioning record exists at installing but the VM is
// absent from the host (mid-install / transiently not yet visible), the module
// must NOT re-issue New-VM — auto-retry is off by default (ADR-009 §2).
func TestExistenceGating_OwnIncompleteAttemptDoesNotAutoRetry(t *testing.T) {
	transport := &testPSTransport{
		output: `{"found":false}`, // host reports the VM absent
	}
	m := provisionModuleWithTransport(t, transport)
	require.NoError(t, m.provisionStore.SetProvision(context.Background(), &ProvisionRecord{
		VMName:        "stw-01",
		State:         ProvisionStateInstalling,
		CorrelationID: "stw-01",
		StartedAt:     time.Now(),
	}))

	cfg := rawConfigState{m: sourceVMConfigMap(2, "linux")}
	require.NoError(t, m.Set(context.Background(), "vm:stw-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.Empty(t, callsContaining(calls, "New-VM"),
		"an own in-progress provisioning attempt must surface-and-wait, not auto-retry New-VM")
	assert.Empty(t, callsContaining(calls, psNewSeedVHD),
		"no seed rebuild for an in-progress own attempt")

	// The record must remain at installing — surface-and-wait leaves it untouched.
	rec, err := m.provisionStore.GetProvision(context.Background(), "stw-01")
	require.NoError(t, err)
	assert.Equal(t, ProvisionStateInstalling, rec.State,
		"surface-and-wait must leave the in-progress record at installing")
}

// TestApplySourceGated_FailedSeedPhaseDoesNotStartVM is the [REQUIRED TEST] for
// the #2467/#3802 seed-phase gate's terminal state: an existing, powered-OFF VM
// whose own provisioning record failed during the host-side seed/create phase
// (Failed, FailedFrom=creating) AND has exhausted its bounded auto-retry budget
// (RetryCount == defaultSeedPhaseRetryMax) must be surfaced-and-waited-on: the
// module leaves the VM OFF, issues no Start-VM and no seed rebuild, rather than
// powering on a guest that has no working seed or retrying past its budget.
// applySourceGated (via Set) must return a *modules.RetryExhaustedError (Issue
// #3803) — a distinct, queryable sentinel for this known-gated stall — not nil
// and not a generic error. This is the exact terminal state (RetryCount == 3 on
// a Failed/seed-phase record) the visibility sibling story's fixture checks.
func TestApplySourceGated_FailedSeedPhaseDoesNotStartVM(t *testing.T) {
	// getVM (call 0) reports the VM present but OFF; desired state is running
	// (sourceVMConfigMap sets state: running), so absent the gate the VM would be
	// started. Off is a healthy state (isHealthyVMState), so only the new gate —
	// not the degraded branch — can keep it off.
	transport := &testPSTransport{
		output: existingSourceVMJSON("stw-01", "Off"),
	}
	m := provisionModuleWithTransport(t, transport)

	// Seed the VM's own record as a seed-phase failure that has already used up
	// its bounded auto-retry budget: Failed, having failed from creating, at
	// RetryCount == defaultSeedPhaseRetryMax (3) — the original attempt plus 2
	// automatic repair retries, all failed.
	require.NoError(t, m.provisionStore.SetProvision(context.Background(), &ProvisionRecord{
		VMName:        "stw-01",
		State:         ProvisionStateFailed,
		FailedFrom:    ProvisionStateCreating,
		CorrelationID: "stw-01",
		StartedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		LastError:     `hyperv: create seed VHDX for VM "stw-01": exit status 1`,
		RetryCount:    defaultSeedPhaseRetryMax,
	}))

	cfg := rawConfigState{m: sourceVMConfigMap(2, "linux")} // state: running, on_existing: never
	err := m.Set(context.Background(), "vm:stw-01", cfg)

	var retryExhaustedErr *modules.RetryExhaustedError
	require.True(t, errors.As(err, &retryExhaustedErr),
		"a retry-exhausted seed-phase-failed VM must surface-and-wait via a *modules.RetryExhaustedError, not nil or a generic error")
	assert.Equal(t, string(ProvisionStateCreating), retryExhaustedErr.FailedFrom,
		"the sentinel must carry the record's FailedFrom phase")
	assert.Contains(t, retryExhaustedErr.LastError, "create seed VHDX",
		"the sentinel must carry the record's LastError detail")

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.Empty(t, callsContaining(calls, "Start-VM"),
		"a VM whose seed phase failed must NOT be powered on (surface-and-wait)")
	assert.Empty(t, callsContaining(calls, "New-VM"),
		"surface-and-wait must not create or recreate the VM")
	assert.Empty(t, callsContaining(calls, "Remove-VM"),
		"surface-and-wait must never destroy the existing VM")
	assert.Empty(t, callsContaining(calls, psNewSeedVHD),
		"a retry-exhausted record must NOT trigger another seed-build attempt")

	// Surface-and-wait does not mutate the record — it is left at failed for an
	// operator (per the visibility sibling story) to retry from a clean seed.
	rec, err := m.provisionStore.GetProvision(context.Background(), "stw-01")
	require.NoError(t, err)
	assert.Equal(t, ProvisionStateFailed, rec.State)
	assert.Equal(t, ProvisionStateCreating, rec.FailedFrom)
	assert.Equal(t, defaultSeedPhaseRetryMax, rec.RetryCount,
		"retry-exhausted must not be incremented further")
}

// TestApplySourceGated_FailedSeedPhaseRetriesWithinBudget is the [REQUIRED
// TEST] for the #3802 bounded auto-retry itself: an existing, powered-OFF VM
// whose own provisioning record failed during the create/seed phase, with
// RetryCount below the budget, must have provisionVM RE-INVOKED on the next
// applySourceGated call — not just logged and left alone. This asserts the
// real seed-build PS calls happen again (New-VHD, Mount/Format, seed attach,
// install-ISO attach, Start-VM) and that RetryCount increments, proving a
// genuine re-invocation rather than a no-op return.
func TestApplySourceGated_FailedSeedPhaseRetriesWithinBudget(t *testing.T) {
	transport := &testPSTransport{
		output: existingSourceVMJSON("stw-01", "Off"),
	}
	m := provisionModuleWithTransport(t, transport)

	require.NoError(t, m.provisionStore.SetProvision(context.Background(), &ProvisionRecord{
		VMName:        "stw-01",
		State:         ProvisionStateFailed,
		FailedFrom:    ProvisionStateCreating,
		CorrelationID: "stw-01",
		StartedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		LastError:     `hyperv: create seed VHDX for VM "stw-01": exit status 1`,
		RetryCount:    1, // one prior failed attempt; still well within the default budget of 3
	}))

	cfg := rawConfigState{m: sourceVMConfigMap(2, "linux")} // state: running, on_existing: never
	require.NoError(t, m.Set(context.Background(), "vm:stw-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.NotEmpty(t, callsContaining(calls, psNewSeedVHD),
		"a retry within budget must rebuild the seed VHDX — a real re-invocation of provisionVM, not a no-op")
	assert.NotEmpty(t, callsContaining(calls, psAttachSeedDisk),
		"a retry within budget must re-attach the rebuilt seed disk")
	assert.NotEmpty(t, callsContaining(calls, "Start-VM"),
		"a successful repair completes the create/seed phase and powers the VM on, same as a fresh attempt")
	assert.Empty(t, callsContaining(calls, "New-VM"),
		"the VM already exists on the host — retry must never call createVM")
	assert.Empty(t, callsContaining(calls, "Remove-VM"),
		"retry must never destroy the existing VM")

	rec, err := m.provisionStore.GetProvision(context.Background(), "stw-01")
	require.NoError(t, err)
	assert.Equal(t, 2, rec.RetryCount, "RetryCount must increment on the retry re-entry into creating")
	assert.Equal(t, ProvisionStateInstalling, rec.State,
		"a successful repair advances the record to installing, exactly like a fresh create-from-source attempt")
}

// TestApplySourceGated_DegradedVMNeverAutoRetried is the [REQUIRED TEST]
// guarding against #3802 accidentally widening scope: a VM surfaced as
// degraded (broken-but-not-seed-phase — isHealthyVMState false, no seed-phase
// failure record) must NEVER be auto-retried or auto-remediated. Only
// FailedFrom: creating/absent seed-phase failures are eligible for the bounded
// auto-retry added by this story; ADR-009 §2's degraded-class invariant
// (observed, never remediated) is untouched.
func TestApplySourceGated_DegradedVMNeverAutoRetried(t *testing.T) {
	transport := &testPSTransport{
		output: existingSourceVMJSON("stw-01", "Critical"),
	}
	m := provisionModuleWithTransport(t, transport)

	// The VM already carries a DEGRADED record from a prior convergence cycle
	// (not Failed, so failedDuringSeedPhase is false and the new retry gate
	// never even evaluates it).
	require.NoError(t, m.provisionStore.SetProvision(context.Background(), &ProvisionRecord{
		VMName:        "stw-01",
		State:         ProvisionStateDegraded,
		CorrelationID: "stw-01",
		StartedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		LastError:     "hyperv: VM in broken state: Critical",
	}))

	cfg := rawConfigState{m: sourceVMConfigMap(2, "linux")}
	require.NoError(t, m.Set(context.Background(), "vm:stw-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.Empty(t, callsContaining(calls, psNewSeedVHD),
		"a degraded (broken, non-seed-phase) VM must never trigger the seed-build auto-retry path")
	assert.Empty(t, callsContaining(calls, "Start-VM"),
		"a degraded VM must never be auto-started via the retry path")
	assert.Empty(t, callsContaining(calls, "Remove-VM"),
		"a degraded VM must never be torn down")
	assert.Empty(t, callsContaining(calls, "New-VM"),
		"a degraded VM must never be recreated")

	rec, err := m.provisionStore.GetProvision(context.Background(), "stw-01")
	require.NoError(t, err)
	assert.Equal(t, ProvisionStateDegraded, rec.State, "degraded stays degraded — never auto-remediated")
	assert.Equal(t, 0, rec.RetryCount, "RetryCount must not be touched by the degraded path")
}

// TestApplySourceGated_FailedAfterInstallingStillConverges is the companion
// [REQUIRED TEST] to the seed-phase gate: a Failed record that already passed
// through installing (FailedFrom=installing — a post-power-on failure class such
// as a controller-side completion timeout, completion/reconciler.go) must NOT
// hit the new gate. The existing, healthy-but-off VM keeps converging to its
// desired running state exactly as before (#2467 AC2 — no regression).
func TestApplySourceGated_FailedAfterInstallingStillConverges(t *testing.T) {
	transport := &testPSTransport{
		output: existingSourceVMJSON("stw-01", "Off"),
	}
	m := provisionModuleWithTransport(t, transport)

	require.NoError(t, m.provisionStore.SetProvision(context.Background(), &ProvisionRecord{
		VMName:        "stw-01",
		State:         ProvisionStateFailed,
		FailedFrom:    ProvisionStateInstalling, // failed AFTER the guest began installing
		CorrelationID: "stw-01",
		StartedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		LastError:     "completion.timeout elapsed",
	}))

	cfg := rawConfigState{m: sourceVMConfigMap(2, "linux")} // state: running
	require.NoError(t, m.Set(context.Background(), "vm:stw-01", cfg))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	assert.NotEmpty(t, callsContaining(calls, "Start-VM"),
		"a post-installing failure must keep converging: the off VM is started to its desired running state")
	assert.Empty(t, callsContaining(calls, "Remove-VM"),
		"convergence must still never destroy the existing VM")
}

// TestReconcile_DeleteRemovesSeedMedia guards the seed-media half of the #3168
// cleanup story. Hyper-V's Remove-VM deletes the VM object but NEVER its backing
// disks, so the module must delete the seed VHDX itself on state: absent —
// otherwise every provisioned-then-deleted VM leaves a seed file behind.
//
// This matters beyond disk usage: the live incident left seed VHDXs on all three
// lab hosts, and one of them was still ATTACHED to the host days after its VM was
// gone — which is what then failed the next VM's Add-VMHardDiskDrive. The
// try/finally fix removes the cause of the stuck mount; this test pins the
// deletion that stops the files accumulating in the first place.
func TestReconcile_DeleteRemovesSeedMedia(t *testing.T) {
	transport := &testPSTransport{
		perCallOutputs: []string{existingSourceVMJSON("stw-01", "Off")},
	}
	m := provisionModuleWithTransport(t, transport)

	cfgMap := cloudInitVMConfigMap(2)
	cfgMap["vhd_path"] = `C:\ClusterStorage\CSV01\stw-01.vhdx`
	cfgMap["state"] = "absent"
	require.NoError(t, m.Set(context.Background(), "vm:stw-01", rawConfigState{m: cfgMap}))

	transport.mu.Lock()
	calls := transport.calls
	transport.mu.Unlock()

	require.NotEmpty(t, callsContaining(calls, "Remove-VM"),
		"state: absent must remove the VM object")
	assert.NotEmpty(t, callsContaining(calls, psDeleteSeedMedia),
		"deleting a VM must also delete its seed media — Remove-VM never deletes "+
			"backing disks, so the seed VHDX would otherwise be orphaned on the host")
}

// ── A virtual disk file that is already there (Issue #7756) ──────────────────
//
// Most of these tests run Set against diskHost (disk_host_test.go), a host
// boundary that keeps files and VMs, and then look at what is left of each file.

// TestExistingDisk_CreateIsRefused: a file at a path that the create needs stops
// it before anything is made, and the file is not touched.
func TestExistingDisk_CreateIsRefused(t *testing.T) {
	for _, c := range diskCases() {
		paths := []string{diskPath}
		if c.create == psPrepCloudBootDisk {
			paths = append(paths, diskTemp)
		}
		if c.isSeed {
			paths = append(paths, diskSeed)
		}
		for _, path := range paths {
			t.Run(c.name+" "+windowsFileName(path), func(t *testing.T) {
				host := newDiskHost()
				m := diskModule(t, host)
				host.put(path, "kept data")

				for range 2 { // a later converge cycle is refused in the same way
					requireRefused(t, setDiskVM(m, c.config(nil)), path)
				}
				assert.Equal(t, "kept data", host.content(path))
				requireNothingMade(t, host)
				_, err := m.provisionStore.GetProvision(context.Background(), diskVM)
				assert.ErrorIs(t, err, ErrProvisionNotFound, "a refused create claims no file")

				host.removeFile(path)
				require.NoError(t, setDiskVM(m, c.config(nil)), "the advice in the error must work")
				assert.Equal(t, "guest data", host.content(diskPath))
			})
		}
	}
}

// TestExistingDisk_AllPathsInOneError: the operator learns about every file at
// once.
func TestExistingDisk_AllPathsInOneError(t *testing.T) {
	host := newDiskHost()
	m := diskModule(t, host)
	for _, path := range []string{diskPath, diskTemp, diskSeed} {
		host.put(path, "kept data")
	}
	err := setDiskVM(m, diskCases()[0].config(nil))
	for _, path := range []string{diskPath, diskTemp, diskSeed} {
		requireRefused(t, err, path)
	}
}

// TestExistingDisk_TempFileOnlyMattersWhenMade: an image that needs no
// conversion through a temporary file leaves a file at that path alone.
func TestExistingDisk_TempFileOnlyMattersWhenMade(t *testing.T) {
	c := diskCase{source: map[string]interface{}{"image": `C:\images\debian.VHDX`, "os_family": "linux"}}
	host := newDiskHost()
	m := diskModule(t, host)
	host.put(diskTemp, "kept data")
	require.NoError(t, setDiskVM(m, c.config(nil)))
	assert.Equal(t, "kept data", host.content(diskTemp))
}

// TestExistingDisk_RefusedClusterVM: a refused create of an ha_role VM registers
// no cluster role.
func TestExistingDisk_RefusedClusterVM(t *testing.T) {
	m, transport, _ := haCSVSourceModule(t, NewMemProvisionStore())
	transport.perCallOutputs = append(transport.perCallOutputs, `{"exists":true,"created":"1","content":"1/9"}`)

	requireRefused(t, m.Set(context.Background(), "vm:ha-vm", haCSVSourceVM()), csvVHDPath)
	for _, verb := range []string{psAddClusterVMRole, psPrepCloudBootDisk, psCreateVMFromDisk, psNewSeedVHD} {
		assert.Zero(t, countCmd(transport, verb), verb)
	}
}

// TestExistingDisk_AbsentThenDeclaredAgain: state: absent keeps the disk, and a
// new declaration at the same path does not replace it.
func TestExistingDisk_AbsentThenDeclaredAgain(t *testing.T) {
	for _, c := range diskCases() {
		t.Run(c.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			require.NoError(t, setDiskVM(m, c.config(nil)))
			require.NoError(t, setDiskVM(m, rawConfigState{m: map[string]interface{}{"name": diskVM, "state": "absent"}}))
			require.Empty(t, host.vms)
			host.forgetCalls()

			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			assert.Equal(t, "guest data", host.content(diskPath))
			requireNothingMade(t, host)
		})
	}
}

// TestExistingDisk_VMGoneFromHost: the VM was started and then removed outside
// CFGMS. Whatever state the record is in, its disk is kept.
func TestExistingDisk_VMGoneFromHost(t *testing.T) {
	states := []struct {
		state, from ProvisionState
	}{
		{ProvisionStateInstalling, ""},
		{ProvisionStateFinalizing, ""},
		{ProvisionStateReady, ""},
		{ProvisionStateDegraded, ""},
		{ProvisionStateFailed, ProvisionStateInstalling},
		{ProvisionStateFailed, ProvisionStateFinalizing},
		{ProvisionStateFailed, ""},
		{"a-later-state", ""},
	}
	for _, c := range diskCases() {
		for _, s := range states {
			t.Run(c.name+" "+string(s.state)+" "+string(s.from), func(t *testing.T) {
				host := newDiskHost()
				m := diskModule(t, host)
				require.NoError(t, setDiskVM(m, c.config(nil)))
				rec := diskRecord(t, m, diskVM)
				require.Equal(t, diskPath, rec.Disk, "the record names the disk")
				require.False(t, claims(rec, diskPath), "a started disk is not claimed")
				// The state alone must protect it too.
				rec.State, rec.FailedFrom = s.state, s.from
				rec.Made = append(rec.Made, claimOn(host, diskPath))
				require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
				delete(host.vms, diskVM)
				host.forgetCalls()

				requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
				assert.Equal(t, "guest data", host.content(diskPath))
				requireNothingMade(t, host)

				another := `C:\VMs\web-01-new.vhdx`
				require.NoError(t, setDiskVM(m, c.config(map[string]interface{}{"vhd_path": another})), "the advice in the error must work")
				assert.Equal(t, "guest data", host.content(diskPath))
				assert.Equal(t, "guest data", host.content(another))
			})
		}
	}
}

// claimOn returns a claim that fits the file at path.
func claimOn(h *diskHost, path string) DiskFile {
	return DiskFile{Path: path, Stamp: fmt.Sprint(h.files[strings.ToLower(path)].created)}
}

// TestHalfMadeDisk_NewTryReplacesIt: when a step of the create fails, before or
// after it has made its file, the next converge cycle gets past the files that the
// failed one left.
func TestHalfMadeDisk_NewTryReplacesIt(t *testing.T) {
	for _, c := range diskCases() {
		steps := []string{c.create}
		if c.create == psPrepCloudBootDisk {
			steps = append(steps, psPrepRawImage, psCreateVMFromDisk)
		}
		if c.isSeed {
			steps = append(steps, psNewSeedVHD, psMountSeedVHD, psAttachSeedDisk)
		}
		for _, step := range append(steps, psSetVMHome, psSetVMFirmware) {
			for _, early := range []bool{false, true} {
				for _, vmGone := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s %s early=%v vmGone=%v", c.name, step, early, vmGone), func(t *testing.T) {
						host := newDiskHost()
						host.reuseTimes = true
						m := diskModule(t, host)
						fail := host.fail
						if early {
							fail = host.failEarly
						}
						fail[step] = errors.New("step failed")
						require.ErrorContains(t, setDiskVM(m, c.config(nil)), "step failed")
						requireFailedRecord(t, m, host)

						if vmGone {
							delete(host.vms, diskVM)
						}
						if step != psSetVMHome || vmGone { // the VM's home is only set when the VM is made
							require.ErrorContains(t, setDiskVM(m, c.config(nil)), "step failed", "the second try gets as far as the first")
							requireFailedRecord(t, m, host)
						}
						delete(fail, step)
						if vmGone {
							delete(host.vms, diskVM)
						}
						require.NoError(t, setDiskVM(m, c.config(nil)))
						assert.Equal(t, "guest data", host.content(diskPath))
						assert.Empty(t, host.content(diskTemp))
						rec := diskRecord(t, m, diskVM)
						assert.Equal(t, ProvisionStateInstalling, rec.State)
						assert.Equal(t, diskPath, rec.Disk)
						assert.False(t, claims(rec, diskPath), "the disk of a started VM is not half-made")
						assert.False(t, claims(rec, diskTemp))
					})
				}
			}
		}
	}
}

// TestHalfMadeDisk_RemovedAndNotMadeAgain: a try that removes the disk of the last
// one and then fails before it makes a new one leaves a record without a disk.
func TestHalfMadeDisk_RemovedAndNotMadeAgain(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	for _, step := range []string{psCreateVMFromDisk, psPrepRawImage} {
		host.failEarly = map[string]error{step: errors.New("step failed")}
		require.ErrorContains(t, setDiskVM(m, c.config(nil)), "step failed")
		requireFailedRecord(t, m, host)
	}
	assert.Empty(t, host.content(diskPath))
}

// requireFailedRecord asserts that the record of a create that failed before the
// VM was started claims its disk exactly when the disk is there.
func requireFailedRecord(t *testing.T, m *hypervModule, host *diskHost) {
	t.Helper()
	rec := diskRecord(t, m, diskVM)
	assert.Equal(t, ProvisionStateFailed, rec.State)
	assert.True(t, failedDuringSeedPhase(rec))
	assert.Equal(t, host.content(diskPath) != "", claims(rec, diskPath), "a claim needs a file")
	assert.Equal(t, claims(rec, diskPath), rec.Disk != "")
}

// TestHalfMadeDisk_AfterAFileRemovedByHand: Windows gives the new disk the creation
// time of the file that somebody has just removed there, and the record does not
// know that time. The disk is this create's own all the same.
func TestHalfMadeDisk_AfterAFileRemovedByHand(t *testing.T) {
	for _, c := range diskCases() {
		t.Run(c.name, func(t *testing.T) {
			host := newDiskHost()
			host.reuseTimes = true
			m := diskModule(t, host)
			host.put(diskPath, "kept data")
			host.files[strings.ToLower(diskPath)].created -= 24 * 3600 * 10000000
			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			host.removeFile(diskPath)
			host.fail[psSetVMHome] = errors.New("step failed")
			require.ErrorContains(t, setDiskVM(m, c.config(nil)), "step failed")
			delete(host.fail, psSetVMHome)
			delete(host.vms, diskVM)
			require.NoError(t, setDiskVM(m, c.config(nil)))
		})
	}
}

// TestTempFile_ReplacedDuringTheConversion: another file at the path of the
// temporary file is not removed after the disk is made.
func TestTempFile_ReplacedDuringTheConversion(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	host.before[psPrepCloudBootDisk] = func() { host.put(diskTemp, "kept data") }
	require.NoError(t, setDiskVM(m, c.config(nil)))
	assert.Equal(t, "kept data", host.content(diskTemp))
}

// TestHalfMadeDisk_StewardStoppedMidCreate: the claim is on disk before the file
// is made, so a new steward process knows the file as its own. Windows can give a
// new file the creation time of the one that was just removed from its path.
func TestHalfMadeDisk_StewardStoppedMidCreate(t *testing.T) {
	for _, c := range diskCases() {
		for _, second := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s second try=%v", c.name, second), func(t *testing.T) {
				host := newDiskHost()
				root := t.TempDir()
				open := func() *hypervModule {
					m := diskModule(t, host)
					store, err := NewFlatFileProvisionStore(root)
					require.NoError(t, err)
					m.provisionStore = store
					return m
				}
				m := open()
				if second {
					host.fail[c.create] = errors.New("step failed")
					require.Error(t, setDiskVM(m, c.config(nil)))
					delete(host.fail, c.create)
					// The first try was yesterday.
					old := host.files[strings.ToLower(diskPath)]
					old.created -= 24 * 3600 * 10000000
					rec := diskRecord(t, m, diskVM)
					for i := range rec.Made {
						if rec.Made[i].Path == diskPath {
							rec.Made[i] = claimOn(host, diskPath)
						}
					}
					require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
				}
				removed := host.files[strings.ToLower(diskPath)]

				var atMake *ProvisionRecord
				host.before[c.create] = func() { atMake = diskRecord(t, m, diskVM) }
				require.NoError(t, setDiskVM(m, c.config(nil)))
				require.NotNil(t, atMake)
				require.True(t, claims(atMake, diskPath))

				// The process ended there: the record is as it was at that moment.
				delete(host.before, c.create)
				host.vms = map[string]*hostVM{}
				host.files = map[string]*hostFile{}
				host.put(diskPath, "half-made")
				if second {
					host.files[strings.ToLower(diskPath)].created = removed.created
				}
				m = open()
				require.NoError(t, m.provisionStore.SetProvision(context.Background(), atMake))
				require.NoError(t, setDiskVM(m, c.config(nil)))
				assert.Equal(t, "guest data", host.content(diskPath))
			})
		}
	}
}

// TestHalfMadeDisk_CutOffClaimEnds: a claim without a stamp is for the file that
// the attempt made, not for one that somebody puts there long after it.
func TestHalfMadeDisk_CutOffClaimEnds(t *testing.T) {
	for _, c := range diskCases() {
		t.Run(c.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.put(diskPath, "kept data")
			for _, since := range []time.Duration{-time.Hour, time.Hour} {
				require.NoError(t, m.provisionStore.SetProvision(context.Background(), &ProvisionRecord{
					VMName: diskVM, State: ProvisionStateAbsent, Disk: diskPath,
					Made: []DiskFile{{Path: diskPath, Since: time.Now().Add(since)}},
				}))
				requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			}
			// The file was made in time, and written to long after that.
			f := host.files[strings.ToLower(diskPath)]
			f.created -= 3600 * 10000000
			require.NoError(t, m.provisionStore.SetProvision(context.Background(), &ProvisionRecord{
				VMName: diskVM, State: ProvisionStateAbsent, Disk: diskPath,
				Made: []DiskFile{{Path: diskPath, Since: time.Now().Add(-time.Hour)}},
			}))
			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			assert.Equal(t, "kept data", host.content(diskPath))
		})
	}
}

// TestHalfMadeDisk_CancelledCall: a call that ran into its deadline still records
// its failure. The next one may replace the file, also when it grew shortly after.
func TestHalfMadeDisk_CancelledCall(t *testing.T) {
	c := diskCases()[0]
	for _, step := range []string{psPrepRawImage, psPrepCloudBootDisk} {
		t.Run(step, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			ctx, cancel := context.WithCancel(context.Background())
			host.before[step] = cancel
			host.fail[step] = errors.New("killed")
			require.Error(t, m.Set(ctx, "vm:"+diskVM, c.config(nil)))
			rec := diskRecord(t, m, diskVM)
			require.Equal(t, ProvisionStateFailed, rec.State)
			assert.Empty(t, rec.Made[len(rec.Made)-1].Stamp, "Hyper-V can still be at work")

			host.before, host.fail = map[string]func(){}, map[string]error{}
			file := map[string]string{psPrepRawImage: diskTemp, psPrepCloudBootDisk: diskPath}[step]
			host.files[strings.ToLower(file)].written++
			require.NoError(t, setDiskVM(m, c.config(nil)))
		})
	}
}

// TestHalfMadeDisk_HyperVFinishesLater: a killed call can have started work that
// makes the file after the module has looked.
func TestHalfMadeDisk_HyperVFinishesLater(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	ctx, cancel := context.WithCancel(context.Background())
	host.before[psPrepCloudBootDisk] = cancel
	host.failEarly[psPrepCloudBootDisk] = errors.New("killed")
	require.Error(t, m.Set(ctx, "vm:"+diskVM, c.config(nil)))
	host.put(diskPath, "half-made")
	host.before, host.failEarly = map[string]func(){}, map[string]error{}
	require.NoError(t, setDiskVM(m, c.config(nil)))
}

// TestHalfMadeDisk_ChangedSince: a finished disk that was written to after the
// attempt, for example by a VM that somebody made and started by hand, is not
// half-made.
func TestHalfMadeDisk_ChangedSince(t *testing.T) {
	c := diskCases()[0]
	for _, step := range []string{psCreateVMFromDisk, psSetVMHome} {
		t.Run(step, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.fail[step] = errors.New("step failed")
			require.Error(t, setDiskVM(m, c.config(nil)))
			for _, f := range diskRecord(t, m, diskVM).Made {
				assert.Equal(t, step == psSetVMHome, f.Attached)
			}
			delete(host.fail, step)
			delete(host.vms, diskVM)
			host.files[strings.ToLower(diskPath)].written = host.now()
			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
		})
	}
}

// TestHalfMadeDisk_FileMovedInDuringTheMake: a file that is older than the attempt
// was moved to the path, not made there.
func TestHalfMadeDisk_FileMovedInDuringTheMake(t *testing.T) {
	for _, c := range diskCases() {
		t.Run(c.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.before[c.create] = func() {
				host.put(diskPath, "kept data")
				host.files[strings.ToLower(diskPath)].created -= 3600 * 10000000
			}
			host.failEarly[c.create] = errors.New("step failed")
			require.Error(t, setDiskVM(m, c.config(nil)))
			host.before, host.failEarly = map[string]func(){}, map[string]error{}
			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			assert.Equal(t, "kept data", host.content(diskPath))
		})
	}
}

// TestClaims_EndWithTheFileAndTheStart: a claim ends when its file is seen to be
// gone, and a new attempt takes over no claim on a disk that was in use.
func TestClaims_EndWithTheFileAndTheStart(t *testing.T) {
	ctx := context.Background()
	host := newDiskHost()
	m := diskModule(t, host)
	cfg := &VMConfig{Name: diskVM, VHDPath: diskPath, Source: &SourceConfig{ISO: `C:\iso\server.iso`, OSFamily: "windows"}}
	require.NoError(t, m.provisionStore.SetProvision(ctx, &ProvisionRecord{
		VMName: diskVM, State: ProvisionStateAbsent, Made: []DiskFile{{Path: diskPath, Since: time.Now()}},
	}))
	plan, err := m.planDiskFiles(ctx, cfg, diskVM, nil)
	require.NoError(t, err)
	assert.Empty(t, plan.record.Made)

	old := &ProvisionRecord{VMName: diskVM, State: ProvisionStateReady, Disk: diskPath, Made: []DiskFile{{Path: diskPath, Stamp: "1"}}}
	attempt, err := m.beginAttempt(ctx, cfg, diskVM, &diskPlan{record: old})
	require.NoError(t, err)
	assert.Empty(t, attempt.Made)

	rec := diskRecord(t, m, diskVM)
	rec.Made = []DiskFile{{Path: diskPath}}
	require.NoError(t, m.provisionStore.SetProvision(ctx, rec))
	rec.Made[0].Path = diskTemp
	assert.True(t, claims(diskRecord(t, m, diskVM), diskPath), "the store keeps its own copy")
}

// TestHalfMadeDisk_FileAppearsDuringTheImageCopy: the copy of a raw image takes
// minutes. A file that somebody puts at vhd_path meanwhile is not the module's,
// however the copy ends.
func TestHalfMadeDisk_FileAppearsDuringTheImageCopy(t *testing.T) {
	c := diskCases()[0]
	for _, ending := range []string{"done", "next step killed", "failed", "killed"} {
		t.Run(ending, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			host.before[psPrepRawImage] = func() {
				host.put(diskPath, "kept data")
				if ending == "killed" {
					cancel()
				}
			}
			switch ending {
			case "next step killed":
				host.before[psPrepCloudBootDisk] = cancel
				host.failEarly[psPrepCloudBootDisk] = errors.New("step failed")
			case "failed", "killed":
				host.fail[psPrepRawImage] = errors.New("step failed")
			}
			require.Error(t, m.Set(ctx, "vm:"+diskVM, c.config(nil)))

			host.before, host.fail, host.failEarly = map[string]func(){}, map[string]error{}, map[string]error{}
			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			assert.Equal(t, "kept data", host.content(diskPath))
		})
	}
}

// TestHalfMadeDisk_ClaimSurvivesAnotherConfig: the half-made file stays claimed
// when a declaration in between names another vhd_path, or has no source block and
// makes no VM.
func TestHalfMadeDisk_ClaimSurvivesAnotherConfig(t *testing.T) {
	for _, c := range diskCases() {
		between := map[string]rawConfigState{
			"another path": c.config(map[string]interface{}{"vhd_path": `D:\Other\web-01.vhdx`}),
			"no source":    c.config(nil),
		}
		delete(between["no source"].m, "source")
		for name, cfg := range between {
			t.Run(c.name+" "+name, func(t *testing.T) {
				host := newDiskHost()
				m := diskModule(t, host)
				step := c.create
				if step == psPrepCloudBootDisk {
					step = psCreateVMFromDisk
				}
				host.fail[step] = errors.New("step failed")
				require.Error(t, setDiskVM(m, c.config(nil)))
				require.NotEmpty(t, host.content(diskPath))
				require.Error(t, setDiskVM(m, cfg))
				delete(host.fail, step)
				require.NoError(t, setDiskVM(m, c.config(nil)))
				assert.Equal(t, "guest data", host.content(diskPath))
			})
		}
	}
}

// TestHalfMadeDisk_OnAnotherHost: an ha_role VM on a CSV shares its record. A host
// does not replace the disk of a VM that another host has made, or is making.
func TestHalfMadeDisk_OnAnotherHost(t *testing.T) {
	ctx := context.Background()
	const localSeed = `C:\cfgms\seed\cfgms-seed-ha-vm.vhdx`
	cases := []struct {
		name     string
		state    ProvisionState
		attached bool
		allowed  bool
	}{
		{"failed before the VM was there", ProvisionStateFailed, false, true},
		{"failed with the VM there", ProvisionStateFailed, true, false},
		{"still at work", ProvisionStateAbsent, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			m.nodeHostname, m.seedDir = "node-b", `C:\cfgms\seed`
			m.csvProvisionStore = NewMemProvisionStore()
			cfg := haCSVSourceVM()
			host.put(csvVHDPath, "half-made")
			disk := claimOn(host, csvVHDPath)
			disk.Node, disk.Attached = "node-a", tc.attached
			seed := DiskFile{Path: localSeed, Node: "node-a", Stamp: "1"}
			require.NoError(t, m.storeFor(cfg).SetProvision(ctx, &ProvisionRecord{
				VMName: "ha-vm", State: tc.state, FailedFrom: ProvisionStateAbsent, Disk: csvVHDPath, Made: []DiskFile{disk, seed},
			}))
			plan, err := m.planDiskFiles(ctx, cfg, "ha-vm", nil)
			if !tc.allowed {
				requireRefused(t, err, csvVHDPath)
				return
			}
			require.NoError(t, err)
			assert.Len(t, plan.remove, 1)
			assert.Equal(t, []DiskFile{disk, seed}, plan.record.Made, "the local file of the other host stays claimed")
		})
	}
}

// TestHalfMadeDisk_AnotherFileAtItsPath: after a failed attempt, somebody puts a
// file of their own at the path. The record does not claim that file.
func TestHalfMadeDisk_AnotherFileAtItsPath(t *testing.T) {
	for _, c := range diskCases() {
		t.Run(c.name+" replaced by hand", func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.fail[c.create] = errors.New("step failed")
			require.Error(t, setDiskVM(m, c.config(nil)))
			host.put(diskPath, "kept data")
			delete(host.fail, c.create)

			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			assert.Equal(t, "kept data", host.content(diskPath))
		})
		t.Run(c.name+" nothing was made", func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.fail[c.create] = errors.New("step failed")
			// The step fails before its file is there when the file is gone by the
			// time the module looks.
			host.before[psStatDiskFile] = func() { host.removeFile(diskPath) }
			require.Error(t, setDiskVM(m, c.config(nil)))
			rec := diskRecord(t, m, diskVM)
			assert.Empty(t, rec.Disk)
			assert.False(t, claims(rec, diskPath), "no claim on a file that is not there")
			delete(host.before, psStatDiskFile)
			delete(host.fail, c.create)
			host.put(diskPath, "kept data")

			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			assert.Equal(t, "kept data", host.content(diskPath))
		})
		t.Run(c.name+" appears inside the make", func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.fail[c.create] = errors.New("The file exists. (0x80070050)")
			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			delete(host.fail, c.create)
			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
		})
		t.Run(c.name+" appears before the make", func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.before[c.create] = func() { host.put(diskPath, "kept data") }
			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			delete(host.before, c.create)
			requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
			assert.Equal(t, "kept data", host.content(diskPath))
		})
	}
}

// TestHalfMadeSeed_AnotherFileAtItsPath is the same for the seed disk of a VM
// that exists and waits for its bounded retry. The refusal does not use up the
// retry budget.
func TestHalfMadeSeed_AnotherFileAtItsPath(t *testing.T) {
	for _, c := range diskCases()[:2] {
		t.Run(c.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.fail[psMountSeedVHD] = errors.New("step failed")
			require.Error(t, setDiskVM(m, c.config(nil)))
			delete(host.fail, psMountSeedVHD)
			host.put(diskSeed, "kept data")

			failedAt := diskRecord(t, m, diskVM).UpdatedAt

			for range defaultSeedPhaseRetryMax + 1 {
				err := setDiskVM(m, c.config(nil))
				require.ErrorIs(t, err, ErrDiskFileExists)
				assert.Contains(t, err.Error(), fmt.Sprintf("%q", diskSeed))
				assert.NotContains(t, err.Error(), "use another vhd_path", "that does not help with seed_dir")
			}
			assert.Equal(t, failedAt, diskRecord(t, m, diskVM).UpdatedAt, "the 24-hour sweep must still reach this record")
			assert.Equal(t, "kept data", host.content(diskSeed))
			host.removeFile(diskSeed)
			require.NoError(t, setDiskVM(m, c.config(nil)))
			assert.Equal(t, "Running", host.vms[diskVM].state)
		})
	}
}

// TestSeed_AppearsBeforeTheMake: a seed file that appears after the create has
// looked is not replaced, by this try or a later one.
func TestSeed_AppearsBeforeTheMake(t *testing.T) {
	for _, verb := range []string{psNewSeedVHD, psSetVMFirmware} {
		t.Run(verb, func(t *testing.T) {
			c := diskCases()[0]
			host := newDiskHost()
			m := diskModule(t, host)
			host.before[verb] = func() { host.put(diskSeed, "kept data") }
			requireRefused(t, setDiskVM(m, c.config(nil)), diskSeed)
			delete(host.before, verb)
			requireRefused(t, setDiskVM(m, c.config(nil)), diskSeed)
			assert.Equal(t, "kept data", host.content(diskSeed))
		})
	}
}

// TestStartedDisk_IsNeverHalfMade: the record can still say creating or failed
// after the VM was started. The disk is not claimed any more.
func TestStartedDisk_IsNeverHalfMade(t *testing.T) {
	for _, c := range diskCases() {
		for _, state := range []string{"Running", "Starting"} {
			t.Run(c.name+" start reported as failed, VM is "+state, func(t *testing.T) {
				host := newDiskHost()
				m := diskModule(t, host)
				host.before[psStartVM] = func() {
					host.startVM(diskVM)
					host.vms[diskVM].state = state
				}
				host.fail[psStartVM] = errors.New("step failed")
				require.Error(t, setDiskVM(m, c.config(nil)))
				rec := diskRecord(t, m, diskVM)
				require.True(t, failedDuringSeedPhase(rec))
				require.False(t, claims(rec, diskPath))
				vm := host.vms[diskVM]
				delete(host.vms, diskVM)

				requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
				assert.Equal(t, "guest data", host.content(diskPath))

				// With the VM there, its bounded retry still gets past its own seed.
				vm.state = "Off"
				host.vms[diskVM] = vm
				host.before, host.fail = map[string]func(){}, map[string]error{}
				require.NoError(t, setDiskVM(m, c.config(nil)))
			})
		}
		t.Run(c.name+" seen running", func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.fail[psSetVMFirmware] = errors.New("step failed")
			require.Error(t, setDiskVM(m, c.config(nil)))
			host.startVM(diskVM) // by hand
			require.Error(t, setDiskVM(m, c.config(nil)))
			assert.False(t, claims(diskRecord(t, m, diskVM), diskPath))
		})
	}
}

// TestFailedStart_VMOffIsRetried: when Start-VM fails and the VM is off, the
// bounded retry rebuilds the seed media and starts the VM, with each drive connected
// once. The disk is still half-made until then.
func TestFailedStart_VMOffIsRetried(t *testing.T) {
	media := map[string]struct{ disks, dvds []string }{
		"cloud image": {[]string{diskPath, diskSeed}, nil},
		"linux iso":   {[]string{diskPath, diskSeed}, []string{`C:\iso\debian.iso`}},
		"windows iso": {[]string{diskPath}, []string{`C:\VMs\cfgms-answer-web-01.iso`, `C:\iso\server.iso`}},
	}
	for _, c := range diskCases() {
		t.Run(c.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.fail[psStartVM] = errors.New("not enough memory")
			for range 2 {
				require.ErrorContains(t, setDiskVM(m, c.config(nil)), "not enough memory")
				assert.Contains(t, diskRecord(t, m, diskVM).LastError, "not enough memory")
				assert.True(t, claims(diskRecord(t, m, diskVM), diskPath))
			}
			delete(host.fail, psStartVM)
			require.NoError(t, setDiskVM(m, c.config(nil)))
			vm := host.vms[diskVM]
			assert.Equal(t, "Running", vm.state)
			assert.Equal(t, media[c.name].disks, vm.disks)
			assert.Equal(t, media[c.name].dvds, vm.dvds)
		})
	}
}

// TestFailedStart_TriesUsedUp: the operator sees why the VM did not start.
func TestFailedStart_TriesUsedUp(t *testing.T) {
	for _, c := range diskCases() {
		t.Run(c.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.fail[psStartVM] = errors.New("not enough memory")
			for range defaultSeedPhaseRetryMax {
				require.ErrorContains(t, setDiskVM(m, c.config(nil)), "not enough memory")
			}
			host.forgetCalls()
			var exhausted *modules.RetryExhaustedError
			require.ErrorAs(t, setDiskVM(m, c.config(nil)), &exhausted)
			assert.Contains(t, exhausted.Error(), "not enough memory")
			assert.Zero(t, host.count(psStartVM))
		})
	}
}

// TestExistingDisk_CheckpointOfTheHalfMadeDisk: a VM that somebody made from the
// half-made disk can run on a checkpoint. The disk file does not change then, but the
// checkpoint needs it.
func TestExistingDisk_CheckpointOfTheHalfMadeDisk(t *testing.T) {
	for _, tc := range diskCases() {
		t.Run(tc.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.fail[tc.create] = errors.New("step failed")
			require.ErrorContains(t, setDiskVM(m, tc.config(nil)), "step failed")
			delete(host.fail, tc.create)
			made := host.content(diskPath)
			require.NotEmpty(t, made)

			host.put(checkpointOf(diskPath), "guest data")
			for range 2 { // the refusal does not change the record
				host.forgetCalls()
				requireRefused(t, setDiskVM(m, tc.config(nil)), diskPath)
				requireNothingMade(t, host)
			}
			assert.Equal(t, made, host.content(diskPath))
			assert.Equal(t, "guest data", host.content(checkpointOf(diskPath)))

			host.removeFile(checkpointOf(diskPath))
			require.NoError(t, setDiskVM(m, tc.config(nil)))
			assert.Equal(t, "Running", host.vms[diskVM].state)
		})
	}
}

// TestExistingDisk_OldCheckpointFile: a checkpoint disk that is older than the
// half-made disk belongs to an earlier disk with that name.
func TestExistingDisk_OldCheckpointFile(t *testing.T) {
	host := newDiskHost()
	m := diskModule(t, host)
	cfg := diskCases()[0].config(nil)
	host.put(checkpointOf(diskPath), "old data")
	host.fail[psPrepCloudBootDisk] = errors.New("step failed")
	require.ErrorContains(t, setDiskVM(m, cfg), "step failed")
	delete(host.fail, psPrepCloudBootDisk)
	require.NoError(t, setDiskVM(m, cfg))
	assert.Equal(t, "old data", host.content(checkpointOf(diskPath)))
}

// TestExistingDisk_AnotherVMUsesTheHalfMadeDisk: a VM on the host has the file as its
// disk, or has a child disk of it with a name and folder of its own.
func TestExistingDisk_AnotherVMUsesTheHalfMadeDisk(t *testing.T) {
	const child, grandchild = `D:\disks\mine.vhdx`, `D:\disks\mine-2.vhdx`
	for _, tc := range diskCases() {
		for name, disk := range map[string]string{"itself": diskPath, "a child": child, "a child of a child": grandchild} {
			t.Run(tc.name+", "+name, func(t *testing.T) {
				host := newDiskHost()
				m := diskModule(t, host)
				host.fail[tc.create] = errors.New("step failed")
				require.ErrorContains(t, setDiskVM(m, tc.config(nil)), "step failed")
				delete(host.fail, tc.create)
				made := host.content(diskPath)
				require.NotEmpty(t, made)

				host.put(child, "guest data")
				host.files[strings.ToLower(child)].parent = diskPath
				host.put(grandchild, "guest data")
				host.files[strings.ToLower(grandchild)].parent = child
				host.vms["by-hand"] = &hostVM{disks: []string{`D:\disks\gone.vhdx`, disk}, state: "Off"}
				for range 2 { // the refusal does not change the record
					host.forgetCalls()
					requireRefused(t, setDiskVM(m, tc.config(nil)), diskPath)
					requireNothingMade(t, host)
				}
				assert.Equal(t, made, host.content(diskPath))

				host.vms["by-hand"].disks = []string{`D:\disks\gone.vhdx`}
				require.NoError(t, setDiskVM(m, tc.config(nil)))
				assert.Equal(t, "Running", host.vms[diskVM].state)
			})
		}
	}
}

// TestExistingDisk_AnotherVMUsesTheTempFile: the temporary file is claimed in the same
// way.
func TestExistingDisk_AnotherVMUsesTheTempFile(t *testing.T) {
	host := newDiskHost()
	m := diskModule(t, host)
	cfg := diskCases()[0].config(nil)
	host.fail[psPrepRawImage] = errors.New("step failed")
	require.ErrorContains(t, setDiskVM(m, cfg), "step failed")
	delete(host.fail, psPrepRawImage)
	host.vms["by-hand"] = &hostVM{disks: []string{diskTemp}, state: "Off"}
	host.forgetCalls()
	requireRefused(t, setDiskVM(m, cfg), diskTemp)
	requireNothingMade(t, host)
}

// TestExistingDisk_DiskUserNotKnown: without an answer about the VMs of the host the
// half-made disk stays, and the next try asks again.
func TestExistingDisk_DiskUserNotKnown(t *testing.T) {
	for name, answer := range map[string]string{"error": "", "empty": "", "no name": "{}", "not JSON": "VM"} {
		t.Run(name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			cfg := diskCases()[0].config(nil)
			host.fail[psPrepCloudBootDisk] = errors.New("step failed")
			require.ErrorContains(t, setDiskVM(m, cfg), "step failed")
			delete(host.fail, psPrepCloudBootDisk)
			host.forgetCalls()
			if name == "error" {
				host.failEarly[psFindDiskUser] = errors.New("the disks of VM old-01 cannot be read")
				require.ErrorContains(t, setDiskVM(m, cfg), "old-01")
			} else {
				host.answer = map[string]string{psFindDiskUser: answer}
				require.ErrorContains(t, setDiskVM(m, cfg), "the host gave no answer")
			}
			requireNothingMade(t, host)
			assert.Equal(t, "cloud image", host.content(diskPath))
			host.failEarly, host.answer = map[string]error{}, nil
			require.NoError(t, setDiskVM(m, cfg))
		})
	}
}

// TestFailedStart_SeedWithACheckpoint: a checkpoint of the VM whose first start failed
// does not stop the next try, which makes a new seed disk.
func TestFailedStart_SeedWithACheckpoint(t *testing.T) {
	host := newDiskHost()
	m := diskModule(t, host)
	cfg := diskCases()[0].config(nil)
	host.fail[psStartVM] = errors.New("not enough memory")
	require.ErrorContains(t, setDiskVM(m, cfg), "not enough memory")
	delete(host.fail, psStartVM)
	host.put(checkpointOf(diskPath), "checkpoint")
	host.put(checkpointOf(diskSeed), "checkpoint")
	require.NoError(t, setDiskVM(m, cfg))
	assert.Equal(t, "Running", host.vms[diskVM].state)
	assert.Equal(t, 2, host.count(psNewSeedVHD))
}

// TestRecreate_DiskWithACheckpoint: recreate still replaces the disk of its VM.
func TestRecreate_DiskWithACheckpoint(t *testing.T) {
	for _, tc := range diskCases() {
		t.Run(tc.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			require.NoError(t, setDiskVM(m, tc.config(nil)))
			host.put(checkpointOf(diskPath), "guest data")
			host.forgetCalls()
			require.NoError(t, setDiskVM(m, tc.config(map[string]interface{}{"on_existing": "recreate"})))
			assert.Equal(t, 1, host.count(psRemoveVM))
			assert.Equal(t, 1, host.count(tc.create))
		})
	}
}

// TestExistingDisk_VHDPathOfTheSeedDisk: the disk cannot have the file name of the seed
// disk, in the same folder or in another one. The VM that a recreate would replace is kept.
func TestExistingDisk_VHDPathOfTheSeedDisk(t *testing.T) {
	for _, c := range diskCases() {
		t.Run(c.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			atSeed := map[string]interface{}{"vhd_path": strings.ToUpper(diskSeed[:1]) + strings.ToLower(diskSeed[1:])}
			for _, seedDir := range []string{`C:\cfgms\seed`, ""} {
				m.seedDir = seedDir
				require.ErrorContains(t, setDiskVM(m, c.config(atSeed)), "use another vhd_path")
				requireNothingMade(t, host)
			}

			require.NoError(t, setDiskVM(m, c.config(nil)))
			atSeed["on_existing"] = "recreate"
			require.ErrorContains(t, setDiskVM(m, c.config(atSeed)), "use another vhd_path")
			assert.Equal(t, "Running", host.vms[diskVM].state)
		})
	}
}

// TestSeed_ConnectedToAnotherVM: the drive of another VM is not touched. When the host
// refuses the seed disk because of it, the operator sees that error.
func TestSeed_ConnectedToAnotherVM(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	host.vms["other"] = &hostVM{disks: []string{diskSeed}, state: "Off"}
	require.ErrorContains(t, setDiskVM(m, c.config(nil)), `already connected to the virtual machine "other"`)
	assert.Equal(t, []string{diskSeed}, host.vms["other"].disks)
	assert.Equal(t, []string{diskPath}, host.vms[diskVM].disks)
	assert.Zero(t, host.count(psStartVM))
}

// writeFailStore is a provision store that cannot write the records that match.
type writeFailStore struct {
	ProvisionStore
	match func(*ProvisionRecord) bool
}

func (s writeFailStore) SetProvision(ctx context.Context, record *ProvisionRecord) error {
	if s.match(record) {
		return errors.New("disk full")
	}
	return s.ProvisionStore.SetProvision(ctx, record)
}

// TestRecordNotWritten_StepDoesNotRun: a file is not made and a VM is not started
// or removed when the record of it cannot be stored.
func TestRecordNotWritten_StepDoesNotRun(t *testing.T) {
	c := diskCases()[0]
	unstampedClaim := func(path string) func(*ProvisionRecord) bool {
		return func(rec *ProvisionRecord) bool {
			return rec.State != ProvisionStateFailed && slices.ContainsFunc(rec.Made, func(f DiskFile) bool { return f.Path == path && f.Stamp == "" })
		}
	}
	cases := []struct {
		verb  string
		match func(*ProvisionRecord) bool
	}{
		{psPrepRawImage, func(rec *ProvisionRecord) bool { return rec.State == ProvisionStateAbsent && len(rec.Made) == 0 }},
		{psPrepRawImage, unstampedClaim(diskTemp)},
		{psPrepCloudBootDisk, unstampedClaim(diskPath)},
		{psNewSeedVHD, unstampedClaim(diskSeed)},
		{psStartVM, func(rec *ProvisionRecord) bool {
			return rec.State == ProvisionStateCreating && claims(rec, diskSeed) && !claims(rec, diskPath)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.verb, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			store := m.provisionStore
			m.provisionStore = writeFailStore{store, tc.match}
			require.ErrorContains(t, setDiskVM(m, c.config(nil)), "disk full")
			assert.Zero(t, host.count(tc.verb))
			if tc.verb == psStartVM {
				assert.True(t, claims(diskRecord(t, m, diskVM), diskPath), "no VM was started")
			}

			m.provisionStore = store
			require.NoError(t, setDiskVM(m, c.config(nil)), "the next cycle gets past what is there")
			assert.Equal(t, "guest data", host.content(diskPath))
		})
	}
	t.Run(psRemoveVM, func(t *testing.T) {
		host := newDiskHost()
		m := diskModule(t, host)
		require.NoError(t, setDiskVM(m, c.config(nil)))
		m.provisionStore = writeFailStore{m.provisionStore, func(rec *ProvisionRecord) bool { return rec.Rebuild != "" }}
		require.ErrorContains(t, setDiskVM(m, c.config(map[string]interface{}{"on_existing": "recreate"})), "disk full")
		assert.Contains(t, host.vms, diskVM)
	})
}

// TestPlainVM_EndsAnEarlierClaim: once the VM is managed without a source block,
// the file at the path is its disk and no longer the half-made one.
func TestPlainVM_EndsAnEarlierClaim(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	require.NoError(t, m.provisionStore.SetProvision(context.Background(), &ProvisionRecord{
		VMName: diskVM, State: ProvisionStateAbsent, Disk: diskPath,
		Made: []DiskFile{{Path: diskPath, Since: time.Now().Add(-time.Second)}},
	}))
	plain := c.config(nil)
	delete(plain.m, "source")
	require.NoError(t, setDiskVM(m, plain))
	delete(host.vms, diskVM)

	requireRefused(t, setDiskVM(m, plain), diskPath)
	requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
	assert.Equal(t, "guest data", host.content(diskPath))
}

// TestPlainVM_ExistingVMEndsAnEarlierClaim is the same for a VM that is already
// there, made by hand with the half-made disk.
func TestPlainVM_ExistingVMEndsAnEarlierClaim(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	host.fail[psCreateVMFromDisk] = errors.New("step failed")
	require.Error(t, setDiskVM(m, c.config(nil)))
	require.True(t, claims(diskRecord(t, m, diskVM), diskPath))
	host.vms[diskVM] = &hostVM{disks: []string{diskPath}, state: "Off"}
	plain := c.config(nil)
	delete(plain.m, "source")
	require.NoError(t, setDiskVM(m, plain))
	assert.False(t, claims(diskRecord(t, m, diskVM), diskPath))
}

// TestRecreate_FileInTheWayKeepsTheVM: the check comes before Remove-VM.
func TestRecreate_FileInTheWayKeepsTheVM(t *testing.T) {
	const otherPath = `C:\VMs\other.vhdx`
	cases := []struct {
		name    string
		arrange func(h *diskHost, rec *ProvisionRecord)
		changes map[string]interface{}
		path    string
		cloud   bool
	}{
		{name: "record of an earlier build", path: diskPath, arrange: func(_ *diskHost, rec *ProvisionRecord) { rec.Disk = "" }},
		{name: "another vhd_path", path: otherPath, changes: map[string]interface{}{"vhd_path": otherPath},
			arrange: func(h *diskHost, _ *ProvisionRecord) { h.put(otherPath, "kept data") }},
		{name: "VM is on another disk", path: diskPath, arrange: func(h *diskHost, _ *ProvisionRecord) { h.vms[diskVM].disks[0] = otherPath }},
		{name: "VM has no disk any more", path: diskPath, arrange: func(h *diskHost, _ *ProvisionRecord) { h.vms[diskVM].disks = nil }},
		{name: "temporary file", path: diskTemp, cloud: true, arrange: func(h *diskHost, _ *ProvisionRecord) { h.put(diskTemp, "kept data") }},
		{name: "seed", path: diskSeed, cloud: true, arrange: func(h *diskHost, _ *ProvisionRecord) { h.put(diskSeed, "kept data") }},
		{name: "seed next to the old disk", path: diskSeed, cloud: true, changes: map[string]interface{}{"vhd_path": `C:\New\web-01.vhdx`},
			arrange: func(h *diskHost, _ *ProvisionRecord) { h.put(diskSeed, "kept data") }},
	}
	for _, c := range diskCases() {
		for _, tc := range cases {
			if tc.cloud && c.create != psPrepCloudBootDisk {
				continue
			}
			t.Run(c.name+" "+tc.name, func(t *testing.T) {
				host := newDiskHost()
				m := diskModule(t, host)
				require.NoError(t, setDiskVM(m, c.config(nil)))
				rec := diskRecord(t, m, diskVM)
				tc.arrange(host, rec)
				require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
				before := host.content(tc.path)
				host.forgetCalls()

				changes := map[string]interface{}{"on_existing": "recreate"}
				for k, v := range tc.changes {
					changes[k] = v
				}
				requireRefused(t, setDiskVM(m, c.config(changes)), tc.path)
				assert.Contains(t, host.vms, diskVM, "the VM is still there")
				assert.Equal(t, before, host.content(tc.path))
				requireNothingMade(t, host)
			})
		}
	}
}

// TestRecreate_ReplacesTheDiskItsRecordNames, also when the rebuild fails after
// the VM is removed and is taken up by a later converge cycle.
func TestRecreate_ReplacesTheDiskItsRecordNames(t *testing.T) {
	recreate := map[string]interface{}{"on_existing": "recreate"}
	for _, c := range diskCases() {
		t.Run(c.name, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			require.NoError(t, setDiskVM(m, c.config(nil)))
			for _, host.reuseTimes = range []bool{false, true, true} { // one rebuild right after the other
				made := host.files[strings.ToLower(diskPath)]
				require.NoError(t, setDiskVM(m, c.config(recreate)))
				assert.NotSame(t, made, host.files[strings.ToLower(diskPath)], "the disk is a new one")
				assert.Equal(t, ProvisionStateInstalling, diskRecord(t, m, diskVM).State)
			}
		})
		t.Run(c.name+" first try fails", func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			require.NoError(t, setDiskVM(m, c.config(nil)))
			host.fail[c.create] = errors.New("step failed")
			require.ErrorContains(t, setDiskVM(m, c.config(recreate)), "step failed")
			require.Empty(t, host.vms)
			delete(host.fail, c.create)
			require.NoError(t, setDiskVM(m, c.config(recreate)))
			assert.Equal(t, "Running", host.vms[diskVM].state)
		})
	}
}

// TestRecreate_StopsHalfway: when a recreate stops after the VM is removed, the next
// cycle goes on with it, unless another file is at the path now. Without on_existing: recreate the old disk, which
// holds data, is then a file like any other.
func TestRecreate_StopsHalfway(t *testing.T) {
	recreate := map[string]interface{}{"on_existing": "recreate"}
	t.Run("VM of a create that was cut off", func(t *testing.T) {
		c := diskCases()[0]
		host := newDiskHost()
		m := diskModule(t, host)
		host.fail[psAttachSeedDisk] = errors.New("step failed")
		require.Error(t, setDiskVM(m, c.config(nil)))
		delete(host.fail, psAttachSeedDisk)
		rec := diskRecord(t, m, diskVM)
		rec.State, rec.FailedFrom = ProvisionStateCreating, "" // the steward stopped there
		require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
		host.files[strings.ToLower(diskPath)].locked = true
		require.ErrorContains(t, setDiskVM(m, c.config(recreate)), "in use")
		require.Empty(t, host.vms)
		host.files[strings.ToLower(diskPath)].locked = false
		require.NoError(t, setDiskVM(m, c.config(recreate)))
		assert.Equal(t, "Running", host.vms[diskVM].state, "the next cycle does not wait for the removed VM")
	})
	for _, c := range diskCases() {
		for _, goesOn := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s disk in use, still recreate=%v", c.name, goesOn), func(t *testing.T) {
				host := newDiskHost()
				m := diskModule(t, host)
				require.NoError(t, setDiskVM(m, c.config(nil)))
				host.files[strings.ToLower(diskPath)].locked = true
				require.ErrorContains(t, setDiskVM(m, c.config(recreate)), "in use")
				require.Empty(t, host.vms)
				host.files[strings.ToLower(diskPath)].locked = false

				if goesOn {
					require.NoError(t, setDiskVM(m, c.config(recreate)))
					assert.Equal(t, "Running", host.vms[diskVM].state)
					assert.Empty(t, diskRecord(t, m, diskVM).Rebuild)
					return
				}
				requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
				assert.Equal(t, "guest data", host.content(diskPath))
			})
		}
		t.Run(c.name+" checkpoints are merged into the disk", func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			require.NoError(t, setDiskVM(m, c.config(nil)))
			f := host.files[strings.ToLower(diskPath)]
			f.locked = true
			require.ErrorContains(t, setDiskVM(m, c.config(recreate)), "in use")
			f.content, f.written, f.locked = "merged guest data", host.now(), false
			require.NoError(t, setDiskVM(m, c.config(recreate)))
		})
		t.Run(c.name+" another file took its place", func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			require.NoError(t, setDiskVM(m, c.config(nil)))
			host.files[strings.ToLower(diskPath)].locked = true
			require.Error(t, setDiskVM(m, c.config(recreate)))
			host.put(diskPath, "kept data")
			requireRefused(t, setDiskVM(m, c.config(recreate)), diskPath)
			assert.Equal(t, "kept data", host.content(diskPath))
		})
	}
}

// TestRecreate_KeepsTheVMWhenItCannotGoOn: memory_mb and the time that is left are
// checked before Remove-VM, and a Remove-VM that fails leaves no rebuild mark while the VM is there.
func TestRecreate_KeepsTheVMWhenItCannotGoOn(t *testing.T) {
	c := diskCases()[0]
	recreate := map[string]interface{}{"on_existing": "recreate"}
	start := func(t *testing.T) (*diskHost, *hypervModule) {
		host := newDiskHost()
		m := diskModule(t, host)
		require.NoError(t, setDiskVM(m, c.config(nil)))
		return host, m
	}
	t.Run("no memory_mb", func(t *testing.T) {
		host, m := start(t)
		err := setDiskVM(m, c.config(map[string]interface{}{"on_existing": "recreate", "memory_mb": 0}))
		require.ErrorIs(t, err, ErrInvalidMemoryMB)
		assert.Contains(t, host.vms, diskVM)
	})
	t.Run("no time left", func(t *testing.T) {
		host, m := start(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		require.ErrorIs(t, m.Set(ctx, "vm:"+diskVM, c.config(recreate)), context.Canceled)
		assert.Contains(t, host.vms, diskVM)
	})
	t.Run("time runs out after the check", func(t *testing.T) {
		host, m := start(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		paths := 3 // disk, temporary file, seed disk
		host.before[psStatDiskFile] = func() {
			if paths--; paths == 0 {
				cancel()
			}
		}
		require.ErrorIs(t, m.Set(ctx, "vm:"+diskVM, c.config(recreate)), context.Canceled)
		require.Zero(t, paths)
		assert.Contains(t, host.vms, diskVM)
	})
	t.Run("Remove-VM fails", func(t *testing.T) {
		host, m := start(t)
		host.failEarly[psRemoveVM] = errors.New("step failed")
		require.ErrorContains(t, setDiskVM(m, c.config(recreate)), "step failed")
		assert.Contains(t, host.vms, diskVM)
		assert.Empty(t, diskRecord(t, m, diskVM).Rebuild)
	})
	t.Run("Remove-VM fails and the host gives no answer", func(t *testing.T) {
		host, m := start(t)
		host.failEarly[psRemoveVM] = errors.New("step failed")
		host.before[psRemoveVM] = func() { host.failEarly[psGetVM] = errors.New("no answer") }
		require.ErrorContains(t, setDiskVM(m, c.config(recreate)), "step failed")
		assert.Equal(t, rebuildBegun, diskRecord(t, m, diskVM).Rebuild, "the VM can still be there")
	})
	t.Run("Remove-VM fails and has removed it", func(t *testing.T) {
		host, m := start(t)
		host.fail[psRemoveVM] = errors.New("step failed")
		require.ErrorContains(t, setDiskVM(m, c.config(recreate)), "step failed")
		require.Empty(t, host.vms)
		delete(host.fail, psRemoveVM)
		require.NoError(t, setDiskVM(m, c.config(recreate)), "the next cycle goes on")
	})
	t.Run("the volume is not there", func(t *testing.T) {
		host, m := start(t)
		host.offline = `C:\VMs`
		require.ErrorContains(t, setDiskVM(m, c.config(recreate)), "not available")
		assert.Contains(t, host.vms, diskVM)
		host.offline = ""
		require.NoError(t, setDiskVM(m, c.config(recreate)))
	})
	t.Run("steward stopped before Remove-VM, VM renamed by hand", func(t *testing.T) {
		host, m := start(t)
		rec := diskRecord(t, m, diskVM)
		rec.Rebuild = rebuildBegun
		require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
		delete(host.vms, diskVM)
		requireRefused(t, setDiskVM(m, c.config(recreate)), diskPath)
		assert.Equal(t, "guest data", host.content(diskPath))
	})
	t.Run("steward stopped before Remove-VM, then never", func(t *testing.T) {
		host, m := start(t)
		rec := diskRecord(t, m, diskVM)
		rec.Rebuild = rebuildBegun
		require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
		require.NoError(t, setDiskVM(m, c.config(nil)))
		assert.Empty(t, diskRecord(t, m, diskVM).Rebuild)
		delete(host.vms, diskVM)
		requireRefused(t, setDiskVM(m, c.config(recreate)), diskPath)
	})
}

// TestRecreate_RemovesItsOwnLeftovers: a seed disk or temporary file that could not
// be removed when it was done with stays claimed.
func TestRecreate_RemovesItsOwnLeftovers(t *testing.T) {
	c := diskCases()[0]
	recreate := c.config(map[string]interface{}{"on_existing": "recreate"})
	t.Run("seed in use at finalize", func(t *testing.T) {
		host := newDiskHost()
		m := diskModule(t, host)
		require.NoError(t, setDiskVM(m, c.config(nil)))
		host.files[strings.ToLower(diskSeed)].locked = true
		rec := diskRecord(t, m, diskVM)
		rec.StartedAt = time.Now().Add(-time.Hour)
		require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
		require.NoError(t, setDiskVM(m, c.config(nil)))
		require.Equal(t, ProvisionStateFinalizing, diskRecord(t, m, diskVM).State)
		require.NotEmpty(t, host.content(diskSeed))
		host.files[strings.ToLower(diskSeed)].locked = false
		require.NoError(t, setDiskVM(m, recreate))
	})
	t.Run("temporary file in use", func(t *testing.T) {
		host := newDiskHost()
		m := diskModule(t, host)
		host.failEarly[psRemoveDiskFile] = errors.New("the file is in use")
		require.NoError(t, setDiskVM(m, c.config(nil)), "the VM is made all the same")
		require.NotEmpty(t, host.content(diskTemp))
		delete(host.failEarly, psRemoveDiskFile)
		require.NoError(t, setDiskVM(m, recreate))
		assert.Empty(t, host.content(diskTemp))
	})
}

// TestDiskFile_Fits: a claim without a stamp is only for a file that was created and
// last written while the make can have run. The clock of the file system can be a
// little behind.
func TestDiskFile_Fits(t *testing.T) {
	since := time.Now()
	ticks := func(d time.Duration) int { return 621355968000000000 + int(since.Add(d).UnixNano()/100) }
	file := func(created, written time.Duration) diskFileState {
		return diskFileState{exists: true, created: fmt.Sprint(ticks(created)), content: fmt.Sprintf("%d/5", ticks(written))}
	}
	const day = 24 * time.Hour
	claim := DiskFile{Path: diskPath, Since: since, Freed: file(-day, 0).created}
	for _, tc := range []struct {
		name             string
		created, written time.Duration
		want             bool
	}{
		{"made by the attempt", time.Second, time.Minute, true},
		{"clock behind", -5 * time.Second, -5 * time.Second, true},
		{"from before the make", -time.Minute, time.Second, false},
		{"not written since", -day, -day, false},
		{"creation time of the removed file", -day, time.Second, true},
		{"conversion went on after the call", time.Second, 5 * time.Minute, true},
		{"written long after", time.Second, time.Hour, false},
		{"created after the call", 5 * time.Minute, 5 * time.Minute, false},
		{"created long after", time.Hour, time.Hour, false},
		{"moved in, last write in time", time.Hour, time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, claim.fits(file(tc.created, tc.written)))
		})
	}
	assert.False(t, claim.fits(diskFileState{exists: true, created: "?", content: "?"}))

	stamped := claim
	stamped.Stamp = file(0, 0).stamp()
	assert.True(t, stamped.fits(file(0, 0)))
	assert.False(t, stamped.fits(file(0, time.Second)), "the stamp of a disk holds its last write")
}

// TestHalfMadeDisk_FailedStepMadeTheVM: New-VM can report a failure and have made
// the VM. Then a VM on this host can have the disk, and another host keeps off it.
func TestHalfMadeDisk_FailedStepMadeTheVM(t *testing.T) {
	c := diskCases()[0]
	for _, made := range []bool{true, false} {
		t.Run(fmt.Sprintf("VM made=%v", made), func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			host.fail[psCreateVMFromDisk] = errors.New("step failed")
			if made {
				host.before[psCreateVMFromDisk] = func() { host.vms[diskVM] = &hostVM{disks: []string{diskPath}, state: "Off"} }
			}
			require.ErrorContains(t, setDiskVM(m, c.config(nil)), "step failed")
			rec := diskRecord(t, m, diskVM)
			require.Len(t, rec.Made, 1)
			assert.Equal(t, made, rec.Made[0].Attached)
		})
	}
}

// TestSeed_OfAnEarlierBuild: a record of an earlier build claims no seed disk. Its
// old seed stops the retry until it has the age at which the sweep removes it.
func TestSeed_OfAnEarlierBuild(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	host.fail[psAttachSeedDisk] = errors.New("step failed")
	require.Error(t, setDiskVM(m, c.config(nil)))
	delete(host.fail, psAttachSeedDisk)
	rec := diskRecord(t, m, diskVM)
	rec.Disk, rec.Node, rec.Made = "", "", nil
	require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
	requireRefused(t, setDiskVM(m, c.config(nil)), diskSeed)

	rec.UpdatedAt = time.Now().Add(-seedMediaTTL - time.Minute)
	require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
	require.NoError(t, setDiskVM(m, c.config(nil)))
	assert.Equal(t, "Running", host.vms[diskVM].state)
}

// TestSeed_SweptAfterACutOffCreate: no VM is known, so the record tells the sweep
// where the seed disk is.
func TestSeed_SweptAfterACutOffCreate(t *testing.T) {
	host := newDiskHost()
	m := diskModule(t, host)
	host.put(diskSeed, "seed")
	rec := &ProvisionRecord{
		VMName: diskVM, State: ProvisionStateAbsent, Disk: diskPath,
		Made: []DiskFile{claimOn(host, diskSeed)}, UpdatedAt: time.Now().Add(-seedMediaTTL - time.Minute),
	}
	require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
	m.sweepStaleSeedMedia(context.Background())
	assert.Empty(t, host.content(diskSeed))
}

// TestRecreate_StoppedOnAnotherHost: the host that removed the VM goes on with the
// rebuild. Another one that runs the cluster role then leaves the disk alone.
func TestRecreate_StoppedOnAnotherHost(t *testing.T) {
	ctx := context.Background()
	for node, allowed := range map[string]bool{"node-a": true, "node-b": false} {
		t.Run(node, func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			m.nodeHostname, m.seedDir = node, `C:\cfgms\seed`
			m.csvProvisionStore = NewMemProvisionStore()
			cfg := haCSVSourceVM()
			cfg.Source.OnExisting = "recreate"
			host.put(csvVHDPath, "guest data")
			require.NoError(t, m.storeFor(cfg).SetProvision(ctx, &ProvisionRecord{
				VMName: "ha-vm", State: ProvisionStateReady, Disk: csvVHDPath, Node: "node-a", Rebuild: claimOn(host, csvVHDPath).Stamp,
			}))
			plan, err := m.planDiskFiles(ctx, cfg, "ha-vm", nil)
			if !allowed {
				requireRefused(t, err, csvVHDPath)
				return
			}
			require.NoError(t, err)
			assert.Len(t, plan.remove, 1)
		})
	}
}

// TestDiskNode_FollowsTheVM: a VM that came from another host is this host's now,
// so its disk is protected here when the VM is gone.
func TestDiskNode_FollowsTheVM(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	m.nodeHostname = "node-b"
	require.NoError(t, setDiskVM(m, c.config(nil)))
	rec := diskRecord(t, m, diskVM)
	rec.Node = "node-a"
	require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
	require.NoError(t, setDiskVM(m, c.config(nil)))
	assert.Equal(t, "node-b", diskRecord(t, m, diskVM).Node)
	delete(host.vms, diskVM)
	requireRefused(t, setDiskVM(m, c.config(nil)), diskPath)
}

// TestDiskName_FollowsRenameAndMove: after old_name and after a storage move the
// record names the files where they are, so a later recreate still replaces them.
func TestDiskName_FollowsRenameAndMove(t *testing.T) {
	const moved, movedSeed = `D:\VMs\web-01.vhdx`, `D:\VMs\cfgms-seed-web-01.vhdx`
	for _, c := range diskCases() {
		t.Run(c.name+" rename", func(t *testing.T) {
			host := newDiskHost()
			m := diskModule(t, host)
			require.NoError(t, setDiskVM(m, c.config(nil)))
			renamed := c.config(map[string]interface{}{"name": "web-02", "old_name": diskVM})
			require.NoError(t, m.Set(context.Background(), "vm:web-02", renamed))
			assert.Equal(t, diskPath, diskRecord(t, m, "web-02").Disk)

			recreate := c.config(map[string]interface{}{"name": "web-02", "on_existing": "recreate"})
			require.NoError(t, m.Set(context.Background(), "vm:web-02", recreate))
		})
		for _, seenByConverge := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s move seen=%v", c.name, seenByConverge), func(t *testing.T) {
				host := newDiskHost()
				m := diskModule(t, host)
				require.NoError(t, setDiskVM(m, c.config(nil)))
				to := map[string]interface{}{"vhd_path": moved}
				require.NoError(t, setDiskVM(m, c.config(to)))
				require.Equal(t, "guest data", host.content(moved))
				if seenByConverge {
					require.NoError(t, setDiskVM(m, c.config(to)))
					rec := diskRecord(t, m, diskVM)
					assert.Equal(t, moved, rec.Disk)
					assert.Equal(t, c.isSeed, claims(rec, movedSeed))
				}
				// Somebody uses the old place for another file.
				host.put(diskPath, "kept data")
				to["on_existing"] = "recreate"
				require.NoError(t, setDiskVM(m, c.config(to)))
				assert.Equal(t, moved, diskRecord(t, m, diskVM).Disk)
				assert.Equal(t, "kept data", host.content(diskPath))
			})
		}
	}
}

// TestFollowStorageMove_SeedOfSomebodyElse: a file at the destination that is older
// than the move, or that is there beside the claimed file, is not the moved seed. A
// host that does not answer stops the update, so the next cycle does it.
func TestFollowStorageMove_SeedOfSomebodyElse(t *testing.T) {
	const movedSeed = `D:\VMs\cfgms-seed-web-01.vhdx`
	host := newDiskHost()
	m := diskModule(t, host)
	host.put(movedSeed, "kept data")
	claim := DiskFile{Path: diskSeed, Stamp: "1"}
	move := &MoveRecord{VMName: diskVM, DestDir: `D:\VMs`, StartedAt: time.Now().Add(time.Hour)}
	got, err := m.movedClaims(context.Background(), []DiskFile{claim}, move)
	require.NoError(t, err)
	assert.Equal(t, []DiskFile{claim}, got)

	// A move inside one volume can keep the creation time.
	kept := claimOn(host, movedSeed)
	kept.Path = diskSeed
	got, err = m.movedClaims(context.Background(), []DiskFile{kept}, move)
	require.NoError(t, err)
	assert.Equal(t, []DiskFile{{Path: movedSeed, Stamp: kept.Stamp}}, got)

	move.StartedAt = time.Now()
	host.put(diskSeed, "seed")
	got, err = m.movedClaims(context.Background(), []DiskFile{claim}, move)
	require.NoError(t, err)
	assert.Equal(t, []DiskFile{claim}, got)

	host.failEarly[psStatDiskFile] = errors.New("no answer")
	_, err = m.movedClaims(context.Background(), []DiskFile{claim}, move)
	require.ErrorContains(t, err, "no answer")
}

// TestFollowStorageMove_EndsTheClaimOnTheDisk: while the record of an ha_role VM was
// at the old place, a converge cycle could start the VM without ending the claim.
func TestFollowStorageMove_EndsTheClaimOnTheDisk(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	host.fail[psAttachSeedDisk] = errors.New("step failed")
	require.Error(t, setDiskVM(m, c.config(nil)))
	require.True(t, claims(diskRecord(t, m, diskVM), diskPath))
	host.moveVM(diskVM, `D:\VMs`)
	moved := c.config(map[string]interface{}{"vhd_path": `D:\VMs\web-01.vhdx`, "state": "stopped"})
	require.NoError(t, m.moveStore().SetMove(context.Background(), &MoveRecord{
		VMName: diskVM, State: MoveStateMoving, DestDir: `D:\VMs`, StartedAt: time.Now(), SourceDisk: diskPath,
	}))
	desired := &VMConfig{Name: diskVM, VHDPath: `D:\VMs\web-01.vhdx`}
	require.NoError(t, m.followPendingStorageMove(context.Background(), diskVM, desired, desired))
	rec := diskRecord(t, m, diskVM)
	assert.Equal(t, desired.VHDPath, rec.Disk)
	assert.False(t, claims(rec, desired.VHDPath))
	assert.False(t, claims(rec, diskPath))

	delete(host.vms, diskVM)
	requireRefused(t, setDiskVM(m, moved), desired.VHDPath)
}

// TestFollowStorageMove_RecordBesideTheDisk: an ha_role VM on a CSV keeps its
// record next to the disk, so after a move the record is at the new place only.
func TestFollowStorageMove_RecordBesideTheDisk(t *testing.T) {
	ctx := context.Background()
	m := diskModule(t, newDiskHost())
	old, desired := haCSVSourceVM(), haCSVSourceVM()
	desired.VHDPath = `C:\VMs\` + windowsFileName(csvVHDPath) // off the CSV: the host-local store
	m.csvProvisionStore = NewMemProvisionStore()
	require.NoError(t, m.storeFor(old).SetProvision(ctx, &ProvisionRecord{
		VMName: "ha-vm", State: ProvisionStateReady, Disk: old.VHDPath,
	}))

	require.NoError(t, m.followStorageMove(ctx, "ha-vm", desired, desired,
		&MoveRecord{VMName: "ha-vm", DestDir: `C:\VMs`, SourceDisk: old.VHDPath}))

	assert.Equal(t, desired.VHDPath, diskRecord(t, m, "ha-vm").Disk)
	_, err := m.csvProvisionStore.GetProvision(ctx, "ha-vm")
	assert.ErrorIs(t, err, ErrProvisionNotFound)

	assert.True(t, sameProvisionStore(newCSVProvisionStore(`C:\ClusterStorage\A`), newCSVProvisionStore(`c:\clusterstorage\a`)))
	assert.False(t, sameProvisionStore(newCSVProvisionStore(`C:\ClusterStorage\A`), newCSVProvisionStore(`C:\ClusterStorage\B`)))
}

// TestRename_RecordBesideTheDisk: the record of an ha_role VM is looked up next to
// the disk as it is, also when the same declaration names another vhd_path.
func TestRename_RecordBesideTheDisk(t *testing.T) {
	ctx := context.Background()
	host := newDiskHost()
	m := diskModule(t, host)
	m.csvProvisionStore = NewMemProvisionStore()
	old, desired := haCSVSourceVM(), haCSVSourceVM()
	host.vms["ha-vm"] = &hostVM{disks: []string{old.VHDPath}, state: "Off"}
	require.NoError(t, m.storeFor(old).SetProvision(ctx, &ProvisionRecord{
		VMName: "ha-vm", State: ProvisionStateReady, Disk: old.VHDPath,
	}))
	desired.Name, desired.OldName, desired.VHDPath = "ha-vm-2", "ha-vm", diskPath

	renamed, err := m.renameFromOldName(ctx, desired, "ha-vm-2")
	require.NoError(t, err)
	require.True(t, renamed)
	rec, err := m.csvProvisionStore.GetProvision(ctx, "ha-vm-2")
	require.NoError(t, err)
	assert.Equal(t, old.VHDPath, rec.Disk)
}

// clusterDiskModule is a module on a host of a cluster, and the declaration of a VM
// whose disk is on a CSV.
func clusterDiskModule(t *testing.T, host *diskHost) (*hypervModule, func(haRole bool, changes map[string]interface{}) rawConfigState) {
	t.Helper()
	m := diskModule(t, host)
	m.nodeHostname, m.clusterName, m.seedDir = hostNode, "lab-hv", `C:\cfgms\seed`
	m.csvProvisionStore = NewMemProvisionStore()
	return m, func(haRole bool, changes map[string]interface{}) rawConfigState {
		all := map[string]interface{}{"vhd_path": csvVHDPath}
		if haRole {
			all["ha_role"] = map[string]interface{}{"cluster_name": "lab-hv"}
		}
		maps.Copy(all, changes)
		return diskCases()[0].config(all)
	}
}

// requireRecordOnlyOn asserts that the CSV (or else the host-local store) has the
// record of the VM and the other place has none.
func requireRecordOnlyOn(t *testing.T, m *hypervModule, name string, csv bool) *ProvisionRecord {
	t.Helper()
	used, other := m.csvProvisionStore, m.provisionStore
	if !csv {
		used, other = other, used
	}
	_, err := other.GetProvision(context.Background(), name)
	require.ErrorIs(t, err, ErrProvisionNotFound)
	rec, err := used.GetProvision(context.Background(), name)
	require.NoError(t, err)
	return rec
}

// TestHARoleAdded_RecordGoesToTheCSV: the record of a VM on a CSV is found after
// ha_role was added, so a recreate still replaces the disk that it names.
func TestHARoleAdded_RecordGoesToTheCSV(t *testing.T) {
	for _, atOnce := range []bool{true, false} {
		t.Run(fmt.Sprintf("recreate at once=%v", atOnce), func(t *testing.T) {
			host := newDiskHost()
			m, config := clusterDiskModule(t, host)
			require.NoError(t, setDiskVM(m, config(false, nil)))
			requireRecordOnlyOn(t, m, diskVM, false)
			if !atOnce {
				require.NoError(t, setDiskVM(m, config(true, nil)))
				assert.Equal(t, csvVHDPath, requireRecordOnlyOn(t, m, diskVM, true).Disk)
				assert.Equal(t, hostNode, host.roles[diskVM])
			}
			made := host.files[strings.ToLower(csvVHDPath)]
			require.NoError(t, setDiskVM(m, config(true, map[string]interface{}{"on_existing": "recreate"})))
			assert.NotSame(t, made, host.files[strings.ToLower(csvVHDPath)], "the disk is a new one")
			assert.Equal(t, ProvisionStateInstalling, requireRecordOnlyOn(t, m, diskVM, true).State)
		})
	}
}

// TestHARoleAdded_WithRename: ha_role and another name come in the same change.
func TestHARoleAdded_WithRename(t *testing.T) {
	ctx := context.Background()
	host := newDiskHost()
	m, config := clusterDiskModule(t, host)
	require.NoError(t, setDiskVM(m, config(false, nil)))
	renamed := config(true, map[string]interface{}{"name": "web-02", "old_name": diskVM})

	local := m.provisionStore
	m.provisionStore = brokenStore{ProvisionStore: local, get: errors.New("store failed")}
	require.ErrorContains(t, m.Set(ctx, "vm:web-02", renamed), "store failed")
	require.Contains(t, host.vms, diskVM, "the VM keeps the name that its record has")

	m.provisionStore = local
	require.NoError(t, m.Set(ctx, "vm:web-02", renamed))
	assert.Equal(t, csvVHDPath, requireRecordOnlyOn(t, m, "web-02", true).Disk)
	for _, store := range []ProvisionStore{m.provisionStore, m.csvProvisionStore} {
		_, err := store.GetProvision(ctx, diskVM)
		assert.ErrorIs(t, err, ErrProvisionNotFound)
	}
}

// TestHARoleAdded_WithMoveToTheCSV: ha_role comes together with a place on the CSV.
// The record goes along with the storage move, which names the disk at its new place.
func TestHARoleAdded_WithMoveToTheCSV(t *testing.T) {
	host := newDiskHost()
	m, config := clusterDiskModule(t, host)
	from := `C:\VMs\` + windowsFileName(csvVHDPath)
	require.NoError(t, setDiskVM(m, config(false, map[string]interface{}{"vhd_path": from})))
	require.NoError(t, setDiskVM(m, config(true, nil))) // starts the move
	require.Equal(t, from, requireRecordOnlyOn(t, m, diskVM, false).Disk)
	require.NoError(t, setDiskVM(m, config(true, map[string]interface{}{"on_existing": "recreate"})))
	assert.Equal(t, csvVHDPath, requireRecordOnlyOn(t, m, diskVM, true).Disk)
}

// TestHARoleAdded_DuringAMove: the disk of a VM without ha_role goes from one CSV to
// another, and ha_role is added before a converge cycle has seen the move complete.
func TestHARoleAdded_DuringAMove(t *testing.T) {
	const moved = `C:\ClusterStorage\CSV02\vol\ha-vm.vhdx`
	host := newDiskHost()
	m, config := clusterDiskModule(t, host)
	require.NoError(t, setDiskVM(m, config(false, nil)))
	to := map[string]interface{}{"vhd_path": moved}
	require.NoError(t, setDiskVM(m, config(false, to))) // starts the move
	require.NoError(t, setDiskVM(m, config(true, to)))
	assert.Equal(t, moved, requireRecordOnlyOn(t, m, diskVM, true).Disk)
	to["on_existing"] = "recreate"
	require.NoError(t, setDiskVM(m, config(true, to)))
}

// TestHARoleRemoved_RecordStaysOnTheCSV: the other nodes still need the record, so
// a recreate without ha_role finds none and keeps the VM and its disk.
func TestHARoleRemoved_RecordStaysOnTheCSV(t *testing.T) {
	host := newDiskHost()
	m, config := clusterDiskModule(t, host)
	require.NoError(t, setDiskVM(m, config(true, nil)))
	host.forgetCalls()
	requireRefused(t, setDiskVM(m, config(false, map[string]interface{}{"on_existing": "recreate"})), csvVHDPath)
	requireNothingMade(t, host)
	assert.Equal(t, "guest data", host.content(csvVHDPath))
	requireRecordOnlyOn(t, m, diskVM, true)
	require.NoError(t, setDiskVM(m, config(true, map[string]interface{}{"on_existing": "recreate"})))
}

// TestHARoleChanged_AfterAFailedCreate: a create with ha_role looks for the record on
// the CSV, one without it in the host-local store. So the new try does not find the
// record, keeps each file of the failed create and names it, until somebody has
// removed them.
func TestHARoleChanged_AfterAFailedCreate(t *testing.T) {
	tempPath := tempDiskPath(&VMConfig{VHDPath: csvVHDPath, Source: &SourceConfig{OSFamily: "linux", Image: "image.raw"}})
	cases := map[string]struct {
		step string
		left []string
	}{
		"temporary file": {psPrepRawImage, []string{tempPath}},
		"disk":           {psCreateVMFromDisk, []string{csvVHDPath}},
		"disk and seed":  {psStartVM, []string{csvVHDPath, seedVHDPath(diskVM, csvVHDPath, `C:\cfgms\seed`)}},
	}
	for name, tc := range cases {
		changed := func(t *testing.T, haRole bool) {
			host := newDiskHost()
			m, config := clusterDiskModule(t, host)
			host.fail[tc.step] = errors.New("step failed")
			require.ErrorContains(t, setDiskVM(m, config(haRole, nil)), "step failed")
			delete(host.fail, tc.step)
			delete(host.vms, diskVM) // by hand, where there is one
			files := maps.Clone(host.files)
			require.Len(t, files, len(tc.left))

			host.forgetCalls()
			err := setDiskVM(m, config(!haRole, nil))
			for _, path := range tc.left {
				requireRefused(t, err, path)
			}
			requireNothingMade(t, host)
			assert.Equal(t, files, host.files)
			assert.Empty(t, host.roles)

			for _, path := range tc.left {
				host.removeFile(path)
			}
			require.NoError(t, setDiskVM(m, config(!haRole, nil)))
			assert.Equal(t, "Running", host.vms[diskVM].state)
		}
		t.Run(name+", ha_role added", func(t *testing.T) { changed(t, false) })
		t.Run(name+", ha_role removed", func(t *testing.T) { changed(t, true) })
	}
}

// TestHARoleAdded_TwoRecords: when both places have a record, the one on the CSV
// gives way only when this host wrote it and only the host-local one names the disk.
func TestHARoleAdded_TwoRecords(t *testing.T) {
	ctx := context.Background()
	const other = `C:\ClusterStorage\CSV01\vol\other.vhdx`
	cases := []struct {
		name, local, csv string // the disk that each record names
		node             string // of the record on the CSV
		want             string
		localStays       bool
	}{
		{"both name the disk", csvVHDPath, csvVHDPath, "node-b", "csv", false},
		{"the one on the CSV names another disk", csvVHDPath, other, hostNode, "local", false},
		{"the one on the CSV names no disk", csvVHDPath, "", hostNode, "local", false},
		{"the one on the CSV is from another node", csvVHDPath, other, "node-b", "csv", true},
		{"another node is at the start of a create", csvVHDPath, "", "node-b", "csv", true},
		{"the host-local one names no disk", "", other, hostNode, "csv", true},
		{"the host-local one names another disk", other, csvVHDPath, hostNode, "csv", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := clusterDiskModule(t, newDiskHost())
			require.NoError(t, m.provisionStore.SetProvision(ctx, &ProvisionRecord{VMName: "ha-vm", CorrelationID: "local", Disk: tc.local}))
			require.NoError(t, m.csvProvisionStore.SetProvision(ctx, &ProvisionRecord{VMName: "ha-vm", CorrelationID: "csv", Disk: tc.csv, Node: tc.node}))
			if tc.want == "csv" { // it is not written again either
				m.csvProvisionStore = brokenStore{ProvisionStore: m.csvProvisionStore, set: errors.New("store failed")}
			}
			current := haCSVSourceVM()
			current.HARole = nil
			require.NoError(t, m.followHARole(ctx, "ha-vm", haCSVSourceVM(), current))
			rec, err := m.csvProvisionStore.GetProvision(ctx, "ha-vm")
			require.NoError(t, err)
			assert.Equal(t, tc.want, rec.CorrelationID)
			_, err = m.provisionStore.GetProvision(ctx, "ha-vm")
			assert.Equal(t, tc.localStays, err == nil)
		})
	}
}

// TestHARoleAdded_OldRecordOfAClusteredVM: a host-local record that is found when the
// VM has its role already can tell of a failure that is long over. It does not stop
// the VM.
func TestHARoleAdded_OldRecordOfAClusteredVM(t *testing.T) {
	host := newDiskHost()
	m, config := clusterDiskModule(t, host)
	require.NoError(t, setDiskVM(m, config(false, nil)))
	rec := requireRecordOnlyOn(t, m, diskVM, false)
	rec.State, rec.FailedFrom, rec.RetryCount = ProvisionStateFailed, ProvisionStateCreating, 99
	require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
	host.roles[diskVM] = hostNode
	host.vms[diskVM].state = "Off"
	host.fail[psGetClusterOwnerNode] = errors.New("step failed") // not asked: the role is known
	require.NoError(t, setDiskVM(m, config(true, nil)))
	assert.Equal(t, "Running", host.vms[diskVM].state)
	delete(host.fail, psGetClusterOwnerNode)

	host.vms[diskVM].state = "Off"
	failFirstLook := func() { // only the next look for the role fails
		looks := 0
		host.before[psGetClusterResourceOwner] = func() {
			if looks++; looks == 1 {
				host.fail[psGetClusterResourceOwner] = errors.New("step failed")
				return
			}
			delete(host.fail, psGetClusterResourceOwner)
		}
	}
	failFirstLook()
	require.NoError(t, setDiskVM(m, config(true, nil)))
	assert.Equal(t, "Running", host.vms[diskVM].state)

	for volume, prep := range map[string]func(){
		"CSV02": func() { host.fail[psGetClusterOwnerNode] = errors.New("step failed") },
		"CSV03": failFirstLook,
	} {
		moved := map[string]interface{}{"vhd_path": `C:\ClusterStorage\` + volume + `\vol\ha-vm.vhdx`}
		require.NoError(t, setDiskVM(m, config(true, moved))) // starts the move
		prep()
		require.NoError(t, setDiskVM(m, config(true, moved)))
		delete(host.fail, psGetClusterOwnerNode)
		_, err := m.moveStore().GetMove(context.Background(), diskVM)
		require.ErrorIs(t, err, ErrMoveNotFound, "the move was seen complete")
		requireRecordOnlyOn(t, m, diskVM, false)
	}
}

// brokenStore is a store whose medium fails for some operations.
type brokenStore struct {
	ProvisionStore
	get, set, del error
}

func (s brokenStore) GetProvision(ctx context.Context, name string) (*ProvisionRecord, error) {
	if s.get != nil {
		return nil, s.get
	}
	return s.ProvisionStore.GetProvision(ctx, name)
}

func (s brokenStore) SetProvision(ctx context.Context, record *ProvisionRecord) error {
	if s.set != nil {
		return s.set
	}
	return s.ProvisionStore.SetProvision(ctx, record)
}

func (s brokenStore) DeleteProvision(ctx context.Context, name string) error {
	if s.del != nil {
		return s.del
	}
	return s.ProvisionStore.DeleteProvision(ctx, name)
}

// TestHARoleAdded_ClusterNotReadable: a cluster that does not answer does not pass for
// one without the role. The old host-local record of a clustered VM stays where it is,
// and the next cycle starts the VM.
func TestHARoleAdded_ClusterNotReadable(t *testing.T) {
	const moved = `C:\ClusterStorage\CSV02\vol\ha-vm.vhdx`
	unreadable := map[string]func(host *diskHost){
		"the read fails":                     func(h *diskHost) { h.fail[psGetClusterResourceOwner] = errors.New("step failed") },
		"Get-ClusterGroup hides its failure": func(h *diskHost) { h.clusterDown = true },
	}
	for name, breakCluster := range unreadable {
		for step, changes := range map[string]map[string]interface{}{
			"converge": nil,
			"rename":   {"name": "web-02", "old_name": diskVM},
			"move":     {"vhd_path": moved},
		} {
			t.Run(name+", "+step, func(t *testing.T) {
				host := newDiskHost()
				m, config := clusterDiskModule(t, host)
				require.NoError(t, setDiskVM(m, config(false, nil)))
				rec := requireRecordOnlyOn(t, m, diskVM, false)
				rec.State, rec.FailedFrom, rec.RetryCount = ProvisionStateFailed, ProvisionStateCreating, 99
				require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
				host.roles[diskVM] = hostNode
				host.vms[diskVM].state = "Off"
				if step == "move" {
					require.NoError(t, setDiskVM(m, config(true, changes))) // starts the move
					host.vms[diskVM].state = "Off"
				}
				target := diskVM
				if step == "rename" {
					target = "web-02"
				}
				breakCluster(host)
				broken := config(true, changes)
				if step == "move" { // a recreate looks at the move before anything else
					broken.m["source"].(map[string]interface{})["on_existing"] = "recreate"
				}
				require.ErrorContains(t, m.Set(context.Background(), "vm:"+target, broken), "look for the cluster role")
				requireRecordOnlyOn(t, m, diskVM, false)
				require.Contains(t, host.vms, diskVM)

				host.clusterDown = false
				delete(host.fail, psGetClusterResourceOwner)
				require.NoError(t, m.Set(context.Background(), "vm:"+target, config(true, changes)))
				assert.Equal(t, "Running", host.vms[target].state)
				requireRecordOnlyOn(t, m, diskVM, false)
			})
		}
	}
}

// TestHARoleAdded_StoreFails: when a store fails, the VM does not get its cluster
// role and no record is lost. The next cycle goes on.
func TestHARoleAdded_StoreFails(t *testing.T) {
	broken := errors.New("store failed")
	for name, fail := range map[string]func(m *hypervModule){
		"host-local read":   func(m *hypervModule) { m.provisionStore = brokenStore{ProvisionStore: m.provisionStore, get: broken} },
		"host-local delete": func(m *hypervModule) { m.provisionStore = brokenStore{ProvisionStore: m.provisionStore, del: broken} },
		"CSV read": func(m *hypervModule) {
			m.csvProvisionStore = brokenStore{ProvisionStore: m.csvProvisionStore, get: broken}
		},
		"CSV write": func(m *hypervModule) {
			m.csvProvisionStore = brokenStore{ProvisionStore: m.csvProvisionStore, set: broken}
		},
	} {
		t.Run(name, func(t *testing.T) {
			host := newDiskHost()
			m, config := clusterDiskModule(t, host)
			require.NoError(t, setDiskVM(m, config(false, nil)))
			local, csv := m.provisionStore, m.csvProvisionStore
			fail(m)
			require.ErrorIs(t, setDiskVM(m, config(true, nil)), broken)
			assert.Empty(t, host.roles)
			m.provisionStore, m.csvProvisionStore = local, csv
			diskRecord(t, m, diskVM)
			require.NoError(t, setDiskVM(m, config(true, nil)))
			assert.Equal(t, csvVHDPath, requireRecordOnlyOn(t, m, diskVM, true).Disk)
		})
	}
}

// TestAbsent_ClearsTheHostLocalRecordToo: a VM that got its cluster role outside
// CFGMS still has its record in the host-local store.
func TestAbsent_ClearsTheHostLocalRecordToo(t *testing.T) {
	ctx := context.Background()
	host := newDiskHost()
	m, config := clusterDiskModule(t, host)
	require.NoError(t, setDiskVM(m, config(false, nil)))
	host.roles[diskVM] = hostNode
	require.NoError(t, m.csvProvisionStore.SetProvision(ctx, requireRecordOnlyOn(t, m, diskVM, false)))
	require.NoError(t, setDiskVM(m, rawConfigState{m: map[string]interface{}{"name": diskVM, "state": "absent"}}))
	for _, store := range []ProvisionStore{m.provisionStore, m.csvProvisionStore} {
		_, err := store.GetProvision(ctx, diskVM)
		assert.ErrorIs(t, err, ErrProvisionNotFound)
	}
}

// TestSeed_OfAStartedVM: the seed disk holds no data of the guest, so a later
// create may replace it as long as it is the file that the record claims.
func TestSeed_OfAStartedVM(t *testing.T) {
	c := diskCases()[0]
	started := func(t *testing.T) (*diskHost, *hypervModule) {
		host := newDiskHost()
		m := diskModule(t, host)
		require.NoError(t, setDiskVM(m, c.config(nil)))
		require.Equal(t, "seed", host.content(diskSeed))
		return host, m
	}
	t.Run("create after the VM is gone", func(t *testing.T) {
		host, m := started(t)
		rec := diskRecord(t, m, diskVM)
		rec.State = ProvisionStateReady
		require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
		delete(host.vms, diskVM)
		host.removeFile(diskPath)
		require.NoError(t, setDiskVM(m, c.config(nil)))
	})
	t.Run("another file after finalize", func(t *testing.T) {
		host, m := started(t)
		rec := diskRecord(t, m, diskVM)
		rec.StartedAt = time.Now().Add(-time.Hour)
		require.NoError(t, m.provisionStore.SetProvision(context.Background(), rec))
		require.NoError(t, setDiskVM(m, c.config(nil)))
		require.Equal(t, ProvisionStateFinalizing, diskRecord(t, m, diskVM).State)
		require.Empty(t, host.content(diskSeed))
		host.put(diskSeed, "kept data")
		err := setDiskVM(m, c.config(map[string]interface{}{"on_existing": "recreate"}))
		require.ErrorIs(t, err, ErrDiskFileExists)
		assert.Equal(t, "kept data", host.content(diskSeed))
		assert.Contains(t, host.vms, diskVM)
	})
}

// TestSeedMediaExpired: a create that was cut off can have left a seed disk with a
// join token.
func TestSeedMediaExpired(t *testing.T) {
	old, seed := time.Now().Add(-seedMediaTTL), []DiskFile{{Path: diskSeed}}
	assert.True(t, seedMediaExpired(&ProvisionRecord{State: ProvisionStateAbsent, UpdatedAt: old, Made: seed}))
	assert.True(t, seedMediaExpired(&ProvisionRecord{State: ProvisionStateFailed, UpdatedAt: old}))
	assert.False(t, seedMediaExpired(&ProvisionRecord{State: ProvisionStateAbsent, UpdatedAt: old}))
	assert.False(t, seedMediaExpired(&ProvisionRecord{State: ProvisionStateAbsent, UpdatedAt: time.Now(), Made: seed}))
}

// TestStartedDisk_ConvergeStartsAnUnfinishedVM: a steward stop during the seed
// phase leaves a record at creating, and the next cycle starts the VM.
func TestStartedDisk_ConvergeStartsAnUnfinishedVM(t *testing.T) {
	c := diskCases()[1]
	host := newDiskHost()
	m := diskModule(t, host)
	host.vms[diskVM] = &hostVM{disks: []string{diskPath}, state: "Off"}
	require.NoError(t, m.provisionStore.SetProvision(context.Background(), &ProvisionRecord{
		VMName: diskVM, State: ProvisionStateCreating, Disk: diskPath, Made: []DiskFile{{Path: diskPath}},
	}))
	require.NoError(t, setDiskVM(m, c.config(nil)))
	require.Equal(t, "Running", host.vms[diskVM].state)
	assert.False(t, claims(diskRecord(t, m, diskVM), diskPath))
}

// TestHalfMadeDisk_KeepsTheRetryCount: a VM that is gone after a failed seed step
// is created again, and the attempts before still count.
func TestHalfMadeDisk_KeepsTheRetryCount(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	host.fail[psMountSeedVHD] = errors.New("step failed")
	require.Error(t, setDiskVM(m, c.config(nil)))
	delete(host.vms, diskVM)
	require.Error(t, setDiskVM(m, c.config(nil)))
	assert.Equal(t, 2, diskRecord(t, m, diskVM).RetryCount)

	delete(host.fail, psMountSeedVHD)
	require.NoError(t, setDiskVM(m, c.config(map[string]interface{}{"on_existing": "recreate"})))
	host.fail[psMountSeedVHD] = errors.New("step failed")
	require.Error(t, setDiskVM(m, c.config(map[string]interface{}{"on_existing": "recreate"})))
	assert.Equal(t, 1, diskRecord(t, m, diskVM).RetryCount, "a VM that was started ends the series of tries")
}

// TestSetVM_SameVMRunsOneAtATime: the monitor and the convergence loop can set one
// VM at the same time. The second Set must not take the running create for one that
// has failed.
func TestSetVM_SameVMRunsOneAtATime(t *testing.T) {
	c := diskCases()[0]
	host := newDiskHost()
	m := diskModule(t, host)
	errs := make(chan error, 1)
	host.before[psPrepCloudBootDisk] = func() {
		delete(host.before, psPrepCloudBootDisk)
		go func() { errs <- setDiskVM(m, c.config(nil)) }()
		require.Eventually(t, func() bool {
			m.setVMLocks.mu.Lock()
			defer m.setVMLocks.mu.Unlock()
			return m.setVMLocks.locks[diskVM].refs == 2
		}, 30*time.Second, time.Millisecond, "the second Set waits for the first")
	}
	require.NoError(t, setDiskVM(m, c.config(nil)))
	require.NoError(t, <-errs)
	assert.Equal(t, 1, host.count(psPrepCloudBootDisk))
}

// TestExistingDisk_HostGivesNoAnswer: a check that cannot be read never passes
// for "no file".
func TestExistingDisk_HostGivesNoAnswer(t *testing.T) {
	for _, answer := range []string{"", "{}", "not json"} {
		transport := &testPSTransport{perCallOutputs: []string{`{"found":false}`, answer}}
		m := provisionModuleWithTransport(t, transport)
		require.Error(t, m.Set(context.Background(), "vm:stw-01", rawConfigState{m: cloudInitVMConfigMap(2)}))
		assert.Len(t, transport.calls, 2, "nothing runs after the check")
	}
}
