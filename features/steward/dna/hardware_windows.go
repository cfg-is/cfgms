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

// CollectCPU gathers detailed CPU information on Windows using WMI.
// The wmic call is attempted first; Get-CimInstance is the fallback when wmic is
// absent (Windows Server 2025 / 11 24H2+) or its output gives no processor name.
func (w *WindowsHardwareCollector) CollectCPU(ctx context.Context, attributes map[string]string) error {
	// Basic CPU count from runtime (always available)
	attributes["cpu_count"] = fmt.Sprintf("%d", runtime.NumCPU())
	attributes["cpu_arch"] = runtime.GOARCH

	// Primary: wmic
	output, err := runCommand(ctx, "wmic", "cpu", "get",
		"Name,Manufacturer,MaxClockSpeed,NumberOfCores,NumberOfLogicalProcessors,Architecture",
		"/format:csv")
	if err != nil || !parseCPU(output, attributes) {
		w.readCPUFromCIM(ctx, attributes)
	}

	return nil
}

// CollectMemory gathers detailed memory information on Windows.
// The wmic call is attempted first; Get-CimInstance is the fallback.
func (w *WindowsHardwareCollector) CollectMemory(ctx context.Context, attributes map[string]string) error {
	// Physical memory total — primary: wmic
	memOutput, err := runCommand(ctx, "wmic", "computersystem", "get",
		"TotalPhysicalMemory", "/format:csv")
	if err != nil || !parseMemoryTotal(memOutput, attributes) {
		w.readMemoryTotalFromCIM(ctx, attributes)
	}

	// Memory modules — primary: wmic
	modOutput, err := runCommand(ctx, "wmic", "memorychip", "get",
		"Capacity,Speed,MemoryType,FormFactor", "/format:csv")
	if err == nil {
		w.parseWMIMemoryModulesOutput(modOutput, attributes)
	} else {
		w.readMemoryModulesFromCIM(ctx, attributes)
	}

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
	// Physical disk — primary: wmic
	diskOutput, err := runCommand(ctx, "wmic", "diskdrive", "get",
		"Model,Size,MediaType,InterfaceType", "/format:csv")
	if err != nil || !parsePhysicalDisks(diskOutput, attributes) {
		w.readPhysicalDisksFromCIM(ctx, attributes)
	}

	// Logical disk — primary: wmic
	logicalOutput, err := runCommand(ctx, "wmic", "logicaldisk", "get",
		"Size,FreeSpace,FileSystem,DriveType,DeviceID", "/format:csv")
	if err != nil || !parseLogicalDrives(logicalOutput, attributes) {
		w.readLogicalDrivesFromCIM(ctx, attributes)
	}

	return nil
}

// CollectMotherboard gathers motherboard and system information on Windows.
func (w *WindowsHardwareCollector) CollectMotherboard(ctx context.Context, attributes map[string]string) error {
	// Computer system info — primary: wmic
	csOutput, err := runCommand(ctx, "wmic", "computersystem", "get",
		"Manufacturer,Model,TotalPhysicalMemory", "/format:csv")
	if err != nil || !parseComputerSystem(csOutput, attributes) {
		w.readComputerSystemFromCIM(ctx, attributes)
	}

	// BIOS info — primary: wmic
	biosOutput, err := runCommand(ctx, "wmic", "bios", "get",
		"Manufacturer,SMBIOSBIOSVersion,ReleaseDate", "/format:csv")
	if err != nil || !parseBIOS(biosOutput, attributes) {
		w.readBIOSFromCIM(ctx, attributes)
	}

	// Baseboard info — primary: wmic
	bbOutput, err := runCommand(ctx, "wmic", "baseboard", "get",
		"Manufacturer,Product,Version,SerialNumber", "/format:csv")
	if err != nil || !parseBaseboard(bbOutput, attributes) {
		w.readBaseboardFromCIM(ctx, attributes)
	}

	// System UUID — primary: wmic
	uuidOutput, err := runCommand(ctx, "wmic", "csproduct", "get",
		"UUID", "/format:csv")
	if err == nil {
		w.parseWMIUUIDOutput(uuidOutput, attributes)
	} else {
		w.readSystemUUIDFromCIM(ctx, attributes)
	}

	// OS version for hardware context — native registry reads (no process spawn)
	w.collectOSVersionFromRegistry(attributes)

	w.collectHyperVInfo(ctx, attributes)

	return nil
}

// runCIM returns the output of a Get-CimInstance pipeline, or "" when it fails.
// pipeline is always a constant: no value may be put into it at run time.
func runCIM(ctx context.Context, pipeline string) string {
	output, err := runCommand(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", pipeline)
	if err != nil {
		return ""
	}
	return output
}

// readCPUFromCIM stores the processor facts that Get-CimInstance reports.
func (w *WindowsHardwareCollector) readCPUFromCIM(ctx context.Context, attributes map[string]string) {
	output := runCIM(ctx, "Get-CimInstance -ClassName Win32_Processor | Select-Object Name,Manufacturer,MaxClockSpeed,NumberOfCores,NumberOfLogicalProcessors,Architecture | ConvertTo-Csv -NoTypeInformation")
	_ = parseCPU(output, attributes)
}

// readMemoryTotalFromCIM stores the physical memory total that Get-CimInstance reports.
func (w *WindowsHardwareCollector) readMemoryTotalFromCIM(ctx context.Context, attributes map[string]string) {
	output := runCIM(ctx, "Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object TotalPhysicalMemory | ConvertTo-Csv -NoTypeInformation")
	_ = parseMemoryTotal(output, attributes)
}

// readPhysicalDisksFromCIM stores the physical disk facts that Get-CimInstance reports.
func (w *WindowsHardwareCollector) readPhysicalDisksFromCIM(ctx context.Context, attributes map[string]string) {
	output := runCIM(ctx, "Get-CimInstance -ClassName Win32_DiskDrive | Select-Object InterfaceType,MediaType,Model,Size | ConvertTo-Csv -NoTypeInformation")
	_ = parsePhysicalDisks(output, attributes)
}

// readLogicalDrivesFromCIM stores the drive facts that Get-CimInstance reports.
func (w *WindowsHardwareCollector) readLogicalDrivesFromCIM(ctx context.Context, attributes map[string]string) {
	output := runCIM(ctx, "Get-CimInstance -ClassName Win32_LogicalDisk | Select-Object DeviceID,DriveType,Size,FreeSpace,FileSystem | ConvertTo-Csv -NoTypeInformation")
	_ = parseLogicalDrives(output, attributes)
}

// readMemoryModulesFromCIM stores the memory module facts that Get-CimInstance reports.
func (w *WindowsHardwareCollector) readMemoryModulesFromCIM(ctx context.Context, attributes map[string]string) {
	output := runCIM(ctx, "Get-CimInstance -ClassName Win32_PhysicalMemory | Select-Object Capacity,FormFactor,MemoryType,Speed | ConvertTo-Csv -NoTypeInformation")
	parseCIMMemoryModules(output, attributes)
}

// readComputerSystemFromCIM stores the system manufacturer, model and memory
// that Get-CimInstance reports.
func (w *WindowsHardwareCollector) readComputerSystemFromCIM(ctx context.Context, attributes map[string]string) {
	output := runCIM(ctx, "Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object Manufacturer,Model,TotalPhysicalMemory | ConvertTo-Csv -NoTypeInformation")
	_ = parseComputerSystem(output, attributes)
}

// readBIOSFromCIM stores the BIOS facts that Get-CimInstance reports.
func (w *WindowsHardwareCollector) readBIOSFromCIM(ctx context.Context, attributes map[string]string) {
	output := runCIM(ctx, "Get-CimInstance -ClassName Win32_BIOS | Select-Object Manufacturer,ReleaseDate,SMBIOSBIOSVersion | ConvertTo-Csv -NoTypeInformation")
	_ = parseBIOS(output, attributes)
}

// readBaseboardFromCIM stores the baseboard facts that Get-CimInstance reports.
func (w *WindowsHardwareCollector) readBaseboardFromCIM(ctx context.Context, attributes map[string]string) {
	output := runCIM(ctx, "Get-CimInstance -ClassName Win32_BaseBoard | Select-Object Manufacturer,Product,SerialNumber,Version | ConvertTo-Csv -NoTypeInformation")
	_ = parseBaseboard(output, attributes)
}

// readSystemUUIDFromCIM stores the system UUID that Get-CimInstance reports.
func (w *WindowsHardwareCollector) readSystemUUIDFromCIM(ctx context.Context, attributes map[string]string) {
	output := runCIM(ctx, "Get-CimInstance -ClassName Win32_ComputerSystemProduct | Select-Object UUID | ConvertTo-Csv -NoTypeInformation")
	parseCIMSystemUUID(output, attributes)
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

// parseWMIMemoryModulesOutput parses WMI memory modules output
func (w *WindowsHardwareCollector) parseWMIMemoryModulesOutput(output string, attributes map[string]string) {
	lines := strings.Split(output, "\n")
	var moduleCount int
	var totalCapacity int64

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Node") {
			continue
		}

		fields := strings.Split(line, ",")
		if len(fields) >= 5 {
			moduleCount++
			if capacity, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
				totalCapacity += capacity
			}

			// Store first module details as sample
			if moduleCount == 1 {
				if fields[1] != "" {
					attributes["memory_module_capacity"] = fields[1]
				}
				if fields[2] != "" {
					attributes["memory_module_form_factor"] = fields[2]
				}
				if fields[3] != "" {
					attributes["memory_module_type"] = fields[3]
				}
				if fields[4] != "" {
					attributes["memory_module_speed"] = fields[4] + "MHz"
				}
			}
		}
	}

	if moduleCount > 0 {
		attributes["memory_module_count"] = fmt.Sprintf("%d", moduleCount)
		attributes["memory_modules_total_capacity"] = fmt.Sprintf("%d", totalCapacity)
	}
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

func (w *WindowsHardwareCollector) parseWMIUUIDOutput(output string, attributes map[string]string) {
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Node") {
			continue
		}

		fields := strings.Split(line, ",")
		if len(fields) >= 2 && fields[1] != "" {
			attributes["system_uuid"] = fields[1]
		}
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
