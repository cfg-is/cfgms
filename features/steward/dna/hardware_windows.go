//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/cfgis/cfgms/pkg/logging"
)

// WindowsHardwareCollector handles Windows-specific hardware collection.
// Each method accepts a context to enforce per-command timeouts on WMI calls.
type WindowsHardwareCollector struct{}

// commandTimeout is the per-command timeout applied to every WMI and PowerShell call.
const commandTimeout = 30 * time.Second

// commandWaitDelay bounds how long Output() will wait for a killed command's
// I/O to drain before its pipes are force-closed. Mirrors darwinCmdWaitDelay
// in exec_darwin.go (Issue #2361) for the identical root cause on Windows: a
// child (wmic.exe, powershell.exe) can pass its inherited stdout/stderr pipe
// handle to a grandchild it spawns, and if the child is killed before that
// grandchild exits, the pipe never closes — Output() then blocks forever
// waiting for EOF instead of returning once cmdCtx is cancelled. WaitDelay
// (Cmd.WaitDelay, added Go 1.20) is exactly the bounded grace period this
// needs: after cancellation, Go waits at most this long before forcibly
// closing the pipes regardless of whether the process tree has fully exited.
const commandWaitDelay = 5 * time.Second

// runCommand executes a command with a 30-second per-command timeout derived from ctx.
// If the command times out or ctx is cancelled, an error is returned. WaitDelay
// bounds subprocess cleanup after cancellation (Issue #3600) so a killed
// command's I/O pipes cannot block this call past the context deadline.
func runCommand(ctx context.Context, name string, args ...string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmd.WaitDelay = commandWaitDelay
	output, err := cmd.Output()
	return string(output), err
}

// hardwareRead is one read of a WMI class with both tools that can make it. Its
// commands are constants: no value may be put into them at run time.
type hardwareRead struct {
	wmicArgs []string
	// parseWMIC reads the output format that the last of wmicArgs selects.
	parseWMIC  func(output string) []map[string]string
	cimCommand string
	store      func(records []map[string]string, attributes map[string]string)
}

var (
	cpuRead = hardwareRead{
		wmicArgs:   []string{"cpu", "get", "Name,Manufacturer,MaxClockSpeed,NumberOfCores,NumberOfLogicalProcessors,Architecture", "/value"},
		parseWMIC:  wmicRecords,
		cimCommand: "Get-CimInstance -ClassName Win32_Processor | Select-Object Name,Manufacturer,MaxClockSpeed,NumberOfCores,NumberOfLogicalProcessors,Architecture | ConvertTo-Csv -NoTypeInformation",
		store:      setCPUAttributes,
	}

	memoryTotalRead = hardwareRead{
		wmicArgs:   []string{"computersystem", "get", "TotalPhysicalMemory", "/value"},
		parseWMIC:  wmicRecords,
		cimCommand: "Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object TotalPhysicalMemory | ConvertTo-Csv -NoTypeInformation",
		store:      setTotalMemory,
	}

	memoryModulesRead = hardwareRead{
		wmicArgs:   []string{"memorychip", "get", "Capacity,Speed,MemoryType,FormFactor", "/format:csv"},
		parseWMIC:  csvRecords,
		cimCommand: "Get-CimInstance -ClassName Win32_PhysicalMemory | Select-Object Capacity,FormFactor,MemoryType,Speed | ConvertTo-Csv -NoTypeInformation",
		store:      setMemoryModuleAttributes,
	}

	physicalDisksRead = hardwareRead{
		wmicArgs:   []string{"diskdrive", "get", "Model,Size,MediaType,InterfaceType", "/format:csv"},
		parseWMIC:  csvRecords,
		cimCommand: "Get-CimInstance -ClassName Win32_DiskDrive | Select-Object InterfaceType,MediaType,Model,Size | ConvertTo-Csv -NoTypeInformation",
		store:      setPhysicalDiskAttributes,
	}

	logicalDrivesRead = hardwareRead{
		wmicArgs:   []string{"logicaldisk", "get", "Size,FreeSpace,FileSystem,DriveType,DeviceID", "/format:csv"},
		parseWMIC:  csvRecords,
		cimCommand: "Get-CimInstance -ClassName Win32_LogicalDisk | Select-Object DeviceID,DriveType,Size,FreeSpace,FileSystem | ConvertTo-Csv -NoTypeInformation",
		store:      setLogicalDriveAttributes,
	}

	computerSystemRead = hardwareRead{
		wmicArgs:   []string{"computersystem", "get", "Manufacturer,Model,TotalPhysicalMemory", "/value"},
		parseWMIC:  wmicRecords,
		cimCommand: "Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object Manufacturer,Model,TotalPhysicalMemory | ConvertTo-Csv -NoTypeInformation",
		store:      setComputerSystemAttributes,
	}

	biosRead = hardwareRead{
		wmicArgs:   []string{"bios", "get", "Manufacturer,SMBIOSBIOSVersion,ReleaseDate,SerialNumber", "/value"},
		parseWMIC:  wmicRecords,
		cimCommand: "Get-CimInstance -ClassName Win32_BIOS | Select-Object Manufacturer,ReleaseDate,SMBIOSBIOSVersion,SerialNumber | ConvertTo-Csv -NoTypeInformation",
		store:      setBIOSAttributes,
	}

	baseboardRead = hardwareRead{
		wmicArgs:   []string{"baseboard", "get", "Manufacturer,Product,Version,SerialNumber", "/format:csv"},
		parseWMIC:  csvRecords,
		cimCommand: "Get-CimInstance -ClassName Win32_BaseBoard | Select-Object Manufacturer,Product,SerialNumber,Version | ConvertTo-Csv -NoTypeInformation",
		store:      setBaseboardAttributes,
	}

	systemUUIDRead = hardwareRead{
		wmicArgs:   []string{"csproduct", "get", "UUID", "/format:csv"},
		parseWMIC:  csvRecords,
		cimCommand: "Get-CimInstance -ClassName Win32_ComputerSystemProduct | Select-Object UUID | ConvertTo-Csv -NoTypeInformation",
		store:      setSystemUUID,
	}
)

// collect stores the facts of the read from wmic, or from CIM when wmic is absent
// (Windows Server 2025 / 11 24H2+), fails or gives no record.
func (r hardwareRead) collect(ctx context.Context, attributes map[string]string) {
	if output, err := runCommand(ctx, "wmic", r.wmicArgs...); err == nil {
		if records := r.parseWMIC(output); len(records) > 0 {
			r.store(records, attributes)
			return
		}
	}
	r.collectFromCIM(ctx, attributes)
}

// collectFromCIM stores the facts of the read from Get-CimInstance.
func (r hardwareRead) collectFromCIM(ctx context.Context, attributes map[string]string) {
	output, err := runCommand(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", r.cimCommand)
	if err == nil {
		r.store(csvRecords(output), attributes)
	}
}

// CollectCPU gathers detailed CPU information on Windows using WMI.
func (w *WindowsHardwareCollector) CollectCPU(ctx context.Context, attributes map[string]string) error {
	// Basic CPU count from runtime (always available)
	attributes["cpu_count"] = fmt.Sprintf("%d", runtime.NumCPU())
	attributes["cpu_arch"] = runtime.GOARCH

	cpuRead.collect(ctx, attributes)

	return nil
}

// CollectMemory gathers detailed memory information on Windows.
func (w *WindowsHardwareCollector) CollectMemory(ctx context.Context, attributes map[string]string) error {
	memoryTotalRead.collect(ctx, attributes)
	memoryModulesRead.collect(ctx, attributes)

	// Virtual memory — primary: PowerShell (no wmic equivalent)
	vmOutput, err := runCommand(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-CimInstance -ClassName Win32_PageFileUsage | Select-Object AllocatedBaseSize,CurrentUsage | ConvertTo-Csv -NoTypeInformation")
	if err == nil {
		w.parsePowerShellVirtualMemoryOutput(vmOutput, attributes)
	}

	return nil
}

// CollectDisk gathers disk and storage information on Windows.
func (w *WindowsHardwareCollector) CollectDisk(ctx context.Context, attributes map[string]string) error {
	physicalDisksRead.collect(ctx, attributes)
	logicalDrivesRead.collect(ctx, attributes)

	return nil
}

// CollectMotherboard gathers motherboard and system information on Windows.
func (w *WindowsHardwareCollector) CollectMotherboard(ctx context.Context, attributes map[string]string) error {
	computerSystemRead.collect(ctx, attributes)
	biosRead.collect(ctx, attributes)
	baseboardRead.collect(ctx, attributes)
	systemUUIDRead.collect(ctx, attributes)

	// OS version for hardware context — native registry reads (no process spawn)
	w.collectOSVersionFromRegistry(attributes)

	w.collectHyperVInfo(ctx, attributes)

	return nil
}

// collectHyperVInfo records Hyper-V host-capability and guest-detection
// attributes:
//   - hyperv_role_installed (true/false): the Virtual Machine Management service
//     (vmms) is registered. Read from the registry — no process spawn, no
//     elevation.
//   - virtualization_type / virtualization_role: guest detection from the BIOS
//     system identity (registry, no elevation).
//   - hyperv_enabled (true/false): the Microsoft-Hyper-V-All optional feature is
//     enabled. Queried with DISM in argv form (no PowerShell string
//     composition). This requires elevation; on any error the attribute is
//     omitted (not stubbed) with a WARN, per #1950.
//
// VM inventory / running-VM count / VM names are deliberately NOT collected
// (#1950): VM presence/state is observed via the hyperv module Get()/Monitor
// path, and VM names are tenant-sensitive and must never enter DNA.
func (w *WindowsHardwareCollector) collectHyperVInfo(ctx context.Context, attributes map[string]string) {
	// Hyper-V role installed: the vmms service key exists. Registry read only.
	roleInstalled := false
	if key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\vmms`, registry.QUERY_VALUE); err == nil {
		_ = key.Close()
		roleInstalled = true
	}
	attributes["hyperv_role_installed"] = strconv.FormatBool(roleInstalled)

	// Guest detection from the BIOS system identity (registry, no elevation).
	virtType := "none"
	if key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE); err == nil {
		manufacturer, _, _ := key.GetStringValue("SystemManufacturer")
		product, _, _ := key.GetStringValue("SystemProductName")
		_ = key.Close()
		combined := strings.ToLower(manufacturer + " " + product)
		switch {
		case strings.Contains(combined, "microsoft") && strings.Contains(combined, "virtual"):
			virtType = "hyperv"
		case strings.Contains(combined, "vmware"):
			virtType = "vmware"
		case strings.Contains(combined, "virtualbox"):
			virtType = "virtualbox"
		case strings.Contains(combined, "kvm"), strings.Contains(combined, "qemu"):
			virtType = "kvm"
		}
	}
	attributes["virtualization_type"] = virtType

	switch {
	case virtType != "none":
		attributes["virtualization_role"] = "guest"
	case roleInstalled:
		attributes["virtualization_role"] = "host"
	default:
		attributes["virtualization_role"] = "baremetal"
	}

	// Hyper-V enabled: query the optional feature via DISM in argv form. Requires
	// elevation; on any error, WARN and omit rather than emit a misleading value.
	out, err := runCommand(ctx, "dism", "/online", "/english", "/get-featureinfo",
		"/featurename:Microsoft-Hyper-V-All")
	if err != nil {
		_ = logging.Warn(ctx, "dna: could not query Hyper-V feature state via DISM (elevation may be required); omitting hyperv_enabled", nil)
		return
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "State :") {
			state := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "State :")))
			// DISM reports "Enabled", "Disabled", or transitional
			// "Enable Pending" / "Disable Pending".
			attributes["hyperv_enabled"] = strconv.FormatBool(strings.HasPrefix(state, "enable"))
			return
		}
	}
	// Feature info returned but no State line — treat as undeterminable.
	_ = logging.Warn(ctx, "dna: DISM returned no State for Microsoft-Hyper-V-All; omitting hyperv_enabled", nil)
}

// parsePowerShellVirtualMemoryOutput parses PowerShell virtual memory output
func (w *WindowsHardwareCollector) parsePowerShellVirtualMemoryOutput(output string, attributes map[string]string) {
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		if i == 0 { // Skip header
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		fields := w.parseCSVLine(line)
		if len(fields) >= 2 {
			if fields[0] != "" {
				attributes["pagefile_allocated_size"] = fields[0] + "MB"
			}
			if fields[1] != "" {
				attributes["pagefile_current_usage"] = fields[1] + "MB"
			}
		}
		break // Only process first pagefile
	}
}

// collectOSVersionFromRegistry reads Windows version info directly from the
// registry for the hardware cache fast path. No process spawn required.
func (w *WindowsHardwareCollector) collectOSVersionFromRegistry(attributes map[string]string) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer func() { _ = key.Close() }()

	if product, _, err := key.GetStringValue("ProductName"); err == nil {
		attributes["windows_caption"] = product
	}

	if build, _, err := key.GetStringValue("CurrentBuildNumber"); err == nil {
		attributes["windows_build_number"] = build
	}

	major, _, majorErr := key.GetIntegerValue("CurrentMajorVersionNumber")
	minor, _, minorErr := key.GetIntegerValue("CurrentMinorVersionNumber")
	buildStr, _, buildErr := key.GetStringValue("CurrentBuildNumber")
	if majorErr == nil && minorErr == nil && buildErr == nil {
		attributes["windows_version"] = fmt.Sprintf("%d.%d.%s", major, minor, buildStr)
	}
}

// parseCSVLine handles basic CSV parsing with quoted fields
func (w *WindowsHardwareCollector) parseCSVLine(line string) []string {
	var fields []string
	var current strings.Builder
	inQuotes := false

	for _, char := range line {
		switch char {
		case '"':
			inQuotes = !inQuotes
		case ',':
			if !inQuotes {
				fields = append(fields, strings.TrimSpace(current.String()))
				current.Reset()
			} else {
				current.WriteRune(char)
			}
		default:
			current.WriteRune(char)
		}
	}

	// Add the last field
	fields = append(fields, strings.TrimSpace(current.String()))

	return fields
}
