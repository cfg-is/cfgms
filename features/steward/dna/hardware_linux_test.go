//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"

	entitygraphtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
)

// TestLinuxVirtualizationCollector runs the real Linux motherboard collector and
// asserts the shape of the virtualization guest/host attributes added by #1950.
// Values are host-dependent (bare metal vs guest), so only their shape is
// asserted. It also verifies no VM inventory / running-VM count is emitted.
func TestLinuxVirtualizationCollector(t *testing.T) {
	// Through the Collector: its first read fills the defaults for what the
	// sources of this host cannot say.
	c := NewCollector(logging.NewNoopLogger(), WithHardwareCollector(&LinuxHardwareCollector{}))
	t.Cleanup(c.Stop)
	attrs := make(map[string]string)
	c.collectHardwareInfo(t.Context(), attrs)

	// virtualization_type must be a non-empty string (at least "none").
	vt, ok := attrs["virtualization_type"]
	require.True(t, ok, "virtualization_type must be set")
	assert.NotEmpty(t, vt, "virtualization_type must be non-empty")

	// virtualization_role must be one of the three allowed roles.
	role, ok := attrs["virtualization_role"]
	require.True(t, ok, "virtualization_role must be set")
	assert.Contains(t, []string{"guest", "host", "baremetal"}, role,
		"virtualization_role must be guest/host/baremetal, got %q", role)

	// hyperv_host must be a strict boolean.
	hh, ok := attrs["hyperv_host"]
	require.True(t, ok, "hyperv_host must be set")
	assert.Contains(t, []string{"true", "false"}, hh,
		"hyperv_host must be 'true' or 'false', got %q", hh)

	// No VM inventory / count / name attribute may ever be emitted as DNA
	// (#1950 Out of Scope — VM presence is observed via the module path).
	for _, forbidden := range []string{
		"hyperv_vm_running_count", "vm_inventory", "vm_count",
		"vm_running_count", "vm_names", "hyperv_vm_names",
	} {
		_, present := attrs[forbidden]
		assert.False(t, present, "forbidden VM-inventory key %q must not be emitted as DNA", forbidden)
	}
	// Defense in depth: no DNA key may reference per-VM inventory/state/identity,
	// regardless of exact spelling (tenant-sensitive).
	for k := range attrs {
		lk := strings.ToLower(k)
		vmRef := strings.HasPrefix(lk, "vm_") || strings.Contains(lk, "_vm_") ||
			strings.Contains(lk, "vm_inventory") || strings.Contains(lk, "vm_count") ||
			strings.Contains(lk, "vm_running") || strings.Contains(lk, "vm_name")
		assert.Falsef(t, vmRef, "no DNA key may reference per-VM inventory/state; got %q", k)
	}
}

// procCPUInfoWithMHz returns a two-core /proc/cpuinfo text whose only varying
// value is the "cpu MHz" line, which reports the current (throttled) clock.
func procCPUInfoWithMHz(mhz string) string {
	core := func(n string) string {
		return strings.Join([]string{
			"processor\t: " + n,
			"vendor_id\t: AuthenticAMD",
			"cpu family\t: 25",
			"model\t\t: 68",
			"model name\t: AMD Ryzen 7 7735U with Radeon Graphics",
			"stepping\t: 1",
			"cpu MHz\t\t: " + mhz,
			"cache size\t: 512 KB",
			"flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr",
			"",
		}, "\n")
	}
	return core("0") + "\n" + core("1")
}

// hostCPUFragmentHash parses a /proc/cpuinfo text with the real Linux gatherer,
// partitions the result into host:* fragments and returns the parsed
// attributes plus the host:cpu FragmentHash.
func hostCPUFragmentHash(t *testing.T, cpuinfo string) (map[string]string, string) {
	t.Helper()
	attrs := make(map[string]string)
	(&LinuxHardwareCollector{}).parseProcCPUInfo(cpuinfo, attrs)

	fragments, _, err := PartitionHostFacts(attrs, entitygraphtypes.DefaultTaxonomy(), nil)
	require.NoError(t, err)
	for _, f := range fragments {
		if f.GetFragmentId() == "host:cpu" {
			require.NotEmpty(t, f.GetFragmentHash(), "host:cpu fragment must carry a hash")
			return attrs, f.GetFragmentHash()
		}
	}
	require.FailNow(t, "PartitionHostFacts produced no host:cpu fragment")
	return nil, ""
}

// TestParseProcCPUInfo_CurrentMHzDoesNotChangeHostCPUFragment proves that the
// current CPU clock reported by /proc/cpuinfo does not reach the host:cpu
// fragment: two collections of an unchanged machine that differ only in the
// "cpu MHz" value must hash the same, so the host aggregate root stays stable
// across steward restarts.
func TestParseProcCPUInfo_CurrentMHzDoesNotChangeHostCPUFragment(t *testing.T) {
	fast := procCPUInfoWithMHz("2400.000")
	slow := procCPUInfoWithMHz("1346.282")
	require.NotEqual(t, fast, slow, "inputs must differ in the cpu MHz line")

	fastAttrs, fastHash := hostCPUFragmentHash(t, fast)
	slowAttrs, slowHash := hostCPUFragmentHash(t, slow)

	assert.NotContains(t, fastAttrs, "cpu_frequency_mhz",
		"parseProcCPUInfo must not write the current clock as cpu_frequency_mhz")
	assert.NotContains(t, slowAttrs, "cpu_frequency_mhz",
		"parseProcCPUInfo must not write the current clock as cpu_frequency_mhz")

	// The stable facts are still parsed, so the fragment is not trivially empty.
	assert.Equal(t, "AMD Ryzen 7 7735U with Radeon Graphics", fastAttrs["cpu_model"])
	assert.Equal(t, "2", fastAttrs["proc_cpu_count"])

	assert.Equal(t, fastHash, slowHash,
		"host:cpu FragmentHash must not change when only the current CPU clock changes")
}

func TestParseProcStatBootTime(t *testing.T) {
	boot, err := parseProcStatBootTime("cpu 1 2 3\nbtime 1767225600\nprocesses 4\n")
	require.NoError(t, err)
	assert.Equal(t, int64(1767225600), boot.Unix())

	for _, stat := range []string{"", "cpu 1 2 3\n", "btime x\n", "btime 0\n"} {
		_, err := parseProcStatBootTime(stat)
		assert.Error(t, err, "%q", stat)
	}
}

func TestLinuxCollectCPU_CountsProcessors(t *testing.T) {
	attrs := make(map[string]string)
	require.NoError(t, (&LinuxHardwareCollector{}).CollectCPU(t.Context(), attrs))
	assert.Equal(t, attrs["proc_cpu_count"], attrs["cpu_count"])
}

func TestLinuxCollectOSVersion(t *testing.T) {
	dir := t.TempDir()
	release := filepath.Join(dir, "os-release")
	kernel := filepath.Join(dir, "osrelease")
	require.NoError(t, os.WriteFile(release, []byte("NAME=\"Example\"\nVERSION_ID=\"2\"\n"), 0o600))
	require.NoError(t, os.WriteFile(kernel, []byte("6.1.0\n"), 0o600))
	col := &LinuxSoftwareCollector{}

	attrs := make(map[string]string)
	require.NoError(t, col.readOSVersion(release, kernel, attrs))
	assert.Equal(t, map[string]string{"os_name": "Example", "os_version_id": "2", "kernel_version": "6.1.0"}, attrs)

	attrs = make(map[string]string)
	assert.Error(t, col.readOSVersion(filepath.Join(dir, "absent"), kernel, attrs))
	assert.Equal(t, map[string]string{"kernel_version": "6.1.0"}, attrs, "what could be read is kept")

	attrs = make(map[string]string)
	require.NoError(t, col.CollectOSVersion(t.Context(), attrs))
	assert.NotEmpty(t, attrs["kernel_version"])
	assert.NotContains(t, attrs, "os")
}

// virtualizationSources points the virtualization detection at files and
// commands in a temporary directory, none of which exist until the test makes them.
func virtualizationSources(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	detect, dmi, mshv, lsmod := linuxDetectVirtCommand, linuxDMIProductPath, linuxMSHVDevicePath, linuxLsmodCommand
	t.Cleanup(func() {
		linuxDetectVirtCommand, linuxDMIProductPath, linuxMSHVDevicePath, linuxLsmodCommand = detect, dmi, mshv, lsmod
	})
	linuxDetectVirtCommand = filepath.Join(dir, "systemd-detect-virt")
	linuxDMIProductPath = filepath.Join(dir, "product_name")
	linuxMSHVDevicePath = filepath.Join(dir, "mshv")
	linuxLsmodCommand = filepath.Join(dir, "lsmod")
}

func TestLinuxVirtualization_LeavesOutWhatItCannotDetermine(t *testing.T) {
	virtualizationSources(t)
	col := &LinuxHardwareCollector{}
	read := func() map[string]string {
		attrs := make(map[string]string)
		col.collectVirtualizationInfo(t.Context(), attrs)
		return attrs
	}

	assert.Empty(t, read(), "no source can be asked")

	require.NoError(t, os.WriteFile(linuxDMIProductPath, []byte("Unlisted Product\n"), 0o600))
	assert.Empty(t, read(), "a product name that names no hypervisor is not an answer of none")

	require.NoError(t, os.WriteFile(linuxDMIProductPath, []byte("KVM\n"), 0o600))
	assert.Equal(t, map[string]string{"virtualization_type": "kvm", "virtualization_role": "guest"}, read())

	// "true" prints nothing and succeeds: a module list without mshv.
	require.NoError(t, os.Remove(linuxDMIProductPath))
	linuxLsmodCommand = "true"
	assert.Equal(t, map[string]string{"hyperv_host": "false"}, read())

	// "echo" prints an empty line, so the type stays unknown.
	require.NoError(t, os.WriteFile(linuxMSHVDevicePath, nil, 0o600))
	linuxDetectVirtCommand = "echo"
	assert.Equal(t, map[string]string{"hyperv_host": "true"}, read())
}
