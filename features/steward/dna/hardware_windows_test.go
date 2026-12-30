//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"context"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	entitygraphtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// TestWindowsHyperVCollector runs the real Windows motherboard collector and
// asserts the shape of the Hyper-V host-capability and guest-detection
// attributes added by #1950. Values are host-dependent, so only their shape is
// asserted. Crucially it verifies that NO VM inventory / running-VM count / VM
// name attribute is emitted (those belong to the module Get()/Monitor path, not
// DNA).
func TestWindowsHyperVCollector(t *testing.T) {
	col := &WindowsHardwareCollector{}
	attrs := make(map[string]string)
	require.NoError(t, col.CollectMotherboard(context.Background(), attrs))

	// hyperv_role_installed is read from the registry (no elevation) and must
	// always be present as a strict boolean.
	role, ok := attrs["hyperv_role_installed"]
	require.True(t, ok, "hyperv_role_installed must be set")
	assert.Contains(t, []string{"true", "false"}, role,
		"hyperv_role_installed must be 'true' or 'false', got %q", role)

	// hyperv_enabled requires elevation (DISM). It is set when queryable and
	// omitted (not stubbed) otherwise — but when present it must be a strict
	// boolean.
	if enabled, ok := attrs["hyperv_enabled"]; ok {
		assert.Contains(t, []string{"true", "false"}, enabled,
			"hyperv_enabled, when present, must be 'true' or 'false', got %q", enabled)
	}

	// virtualization_type must be a non-empty string.
	vt, ok := attrs["virtualization_type"]
	require.True(t, ok, "virtualization_type must be set")
	assert.NotEmpty(t, vt, "virtualization_type must be non-empty")

	// virtualization_role must be one of the three allowed roles.
	role2, ok := attrs["virtualization_role"]
	require.True(t, ok, "virtualization_role must be set")
	assert.Contains(t, []string{"guest", "host", "baremetal"}, role2,
		"virtualization_role must be guest/host/baremetal, got %q", role2)

	// No VM inventory / count / name attribute may ever be emitted as DNA.
	assertNoVMInventoryKeys(t, attrs)
}

// assertNoVMInventoryKeys verifies that none of the forbidden VM-inventory /
// volatile-runtime keys are present (#1950 Out of Scope).
func assertNoVMInventoryKeys(t *testing.T, attrs map[string]string) {
	t.Helper()
	for _, forbidden := range []string{
		"hyperv_vm_running_count",
		"vm_inventory",
		"vm_count",
		"vm_running_count",
		"vm_names",
		"hyperv_vm_names",
	} {
		_, present := attrs[forbidden]
		assert.False(t, present, "forbidden VM-inventory key %q must not be emitted as DNA", forbidden)
	}
	// Defense in depth: no DNA key may reference per-VM inventory/state/identity,
	// regardless of exact spelling (tenant-sensitive — #1950 Out of Scope).
	for k := range attrs {
		assert.Falsef(t, keyReferencesVMInventory(k),
			"no DNA key may reference per-VM inventory/state; got %q", k)
	}
}

// keyReferencesVMInventory reports whether an attribute key names per-VM
// inventory, count, or identity (which must never enter DNA).
func keyReferencesVMInventory(key string) bool {
	k := strings.ToLower(key)
	return strings.HasPrefix(k, "vm_") ||
		strings.Contains(k, "_vm_") ||
		strings.Contains(k, "vm_inventory") ||
		strings.Contains(k, "vm_count") ||
		strings.Contains(k, "vm_running") ||
		strings.Contains(k, "vm_name")
}

// TestRunCommand_StuckGrandchildDoesNotHang is the regression guard for
// Issue #3600 (mirroring exec_darwin_test.go's TestDarwinRunCmd_StuckChildDoesNotHang
// for the identical root cause, Issue #2361). It reproduces the failure mode
// directly: cmd.exe backgrounds a long-lived grandchild (ping, 60s) via
// `start /b`, which inherits the stdout pipe Go redirected for Output(), then
// cmd.exe itself exits almost immediately. The grandchild keeps the pipe's
// write end open, so without WaitDelay, Output() cannot see EOF and blocks
// for the grandchild's full lifetime regardless of context cancellation.
//
// The passed-in context has a 2-second timeout — well under both
// commandTimeout (30s) and the grandchild's 60s lifetime — so a hang here is
// unmistakable: a regression blocks for ~60s (until the grandchild exits or
// the test's own -timeout fires), while the fixed path returns within
// roughly commandWaitDelay once the timer starts.
func TestRunCommand_StuckGrandchildDoesNotHang(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	_, err := runCommand(ctx, "cmd", "/c", "start /b ping -n 60 127.0.0.1 >nul & exit")
	elapsed := time.Since(start)

	require.Error(t, err, "a call whose grandchild outlives it must return an error, not silently succeed with truncated output")
	require.Less(t, elapsed, 30*time.Second,
		"runCommand must return within WaitDelay when a grandchild holds the stdout pipe open, not block on it")
}

// TestRunCommand_NormalCommandSucceeds confirms the WaitDelay fix does not
// disturb ordinary fast commands: output is returned intact with no error.
func TestRunCommand_NormalCommandSucceeds(t *testing.T) {
	out, err := runCommand(context.Background(), "cmd", "/c", "echo cfgms")
	require.NoError(t, err)
	assert.Contains(t, out, "cfgms")
}

// TestWindowsHardwareFacts compares the facts that this host stores with the
// README table, once read through CIM only and once with the collector as
// shipped. It reports keys only: the values can identify the host.
func TestWindowsHardwareFacts(t *testing.T) {
	var fromCIM, fromCollector map[string]map[string]string

	t.Run("read through CIM", func(t *testing.T) {
		attributes := cimHardwareAttributes(t)
		fragments, _, err := PartitionHostFacts(attributes, entitygraphtypes.DefaultTaxonomy(), nil)
		require.NoError(t, err)
		fromCIM = factsByFragment(fragments)
		assertDocumentedWindowsHardwareFacts(t, fromCIM)
	})

	t.Run("collector as shipped", func(t *testing.T) {
		collector := NewCollector(logging.NewLogger("error"))
		t.Cleanup(collector.Stop)
		collected, err := collector.Collect(t.Context())
		require.NoError(t, err)
		fromCollector = factsByFragment(collected.Fragments)
		assertDocumentedWindowsHardwareFacts(t, fromCollector)
		assertSystemDriveFacts(t, collector.RawAttributes(t.Context()))
	})

	t.Run("both give the same processor and memory facts", func(t *testing.T) {
		require.NotNil(t, fromCIM, "run this subtest together with the two before it")
		require.NotNil(t, fromCollector, "run this subtest together with the two before it")
		for _, kind := range []string{"host:cpu", "host:memory"} {
			assert.ElementsMatch(t, sortedKeysWithPrefix(fromCIM[kind], []string{""}),
				sortedKeysWithPrefix(fromCollector[kind], []string{""}), "keys of %s", kind)
			for key, value := range fromCIM[kind] {
				assert.True(t, value == fromCollector[kind][key], "%s has two different values", key)
			}
		}
	})
}

// cimHardwareAttributes returns the attributes of the hardware fragments and the
// disks, read without wmic whether or not this host has it.
func cimHardwareAttributes(t *testing.T) map[string]string {
	t.Helper()
	w := &WindowsHardwareCollector{}
	attributes := map[string]string{}
	for _, read := range []struct {
		name     string
		run      func(context.Context, map[string]string)
		optional bool // a virtual machine can have no such object
	}{
		{name: "processor", run: w.readCPUFromCIM},
		{name: "memory total", run: w.readMemoryTotalFromCIM},
		{name: "memory modules", run: w.readMemoryModulesFromCIM, optional: true},
		{name: "physical disks", run: w.readPhysicalDisksFromCIM},
		{name: "logical drives", run: w.readLogicalDrivesFromCIM},
		{name: "computer system", run: w.readComputerSystemFromCIM},
		{name: "BIOS", run: w.readBIOSFromCIM},
		{name: "baseboard", run: w.readBaseboardFromCIM, optional: true},
		{name: "system UUID", run: w.readSystemUUIDFromCIM},
	} {
		before := len(attributes)
		read.run(t.Context(), attributes)
		if !read.optional {
			assert.Greater(t, len(attributes), before, "the CIM read of the %s must give a fact", read.name)
		}
	}
	assertSystemDriveFacts(t, attributes)

	// These facts come from the Go runtime, the registry and DISM on every host.
	require.NoError(t, (&GenericHardwareCollector{}).CollectCPU(t.Context(), attributes))
	w.collectHyperVInfo(t.Context(), attributes)
	return attributes
}

// assertSystemDriveFacts checks the facts of the drive that Windows runs from: a
// fixed drive (type 3) with a file system and a size.
func assertSystemDriveFacts(t *testing.T, attributes map[string]string) {
	t.Helper()
	prefix := "logical_drive_" + strings.TrimSuffix(os.Getenv("SystemDrive"), ":")
	assert.True(t, attributes[prefix+"_drive_type"] == "3", "the system drive must have type 3")
	_, err := strconv.ParseFloat(attributes[prefix+"_filesystem"], 64)
	assert.Error(t, err, "the file system of the system drive must not be a number")
	for _, key := range []string{prefix + "_filesystem", prefix + "_free_space_gb", prefix + "_total_size_gb", "logical_drive_count"} {
		assert.True(t, attributes[key] != "", "%s must be collected", key)
	}
}

// factsByFragment decodes each fragment into its attribute keys and values.
func factsByFragment(fragments []*commonpb.Fragment) map[string]map[string]string {
	facts := make(map[string]map[string]string, len(fragments))
	for _, f := range fragments {
		facts[f.FragmentId] = pkgdna.FlattenFragments([]*commonpb.Fragment{f})
	}
	return facts
}

func assertDocumentedWindowsHardwareFacts(t *testing.T, facts map[string]map[string]string) {
	t.Helper()
	for kind, documented := range documentedWindowsHardwareFacts(t) {
		for key, always := range documented {
			if _, stored := facts[kind][key]; always && !stored {
				t.Errorf("README.md marks %s as always stored in %s, and this host does not store it", key, kind)
			}
		}
		for key := range facts[kind] {
			if _, listed := documented[key]; !listed {
				t.Errorf("this host stores %s in %s, and README.md does not list it", key, kind)
			}
		}
	}

	cpu := facts["host:cpu"]
	_, err := strconv.ParseFloat(cpu["cpu_name"], 64)
	assert.Error(t, err, "cpu_name must not be a number")
	cores, err := strconv.Atoi(cpu["cpu_cores"])
	assert.True(t, err == nil && cores > 0, "cpu_cores must be a number above 0")
	assert.True(t, clockSpeedPattern.MatchString(cpu["cpu_max_clock_speed"]), "cpu_max_clock_speed must have the form <n>MHz")
}

var clockSpeedPattern = regexp.MustCompile(`^[0-9]+MHz$`)
