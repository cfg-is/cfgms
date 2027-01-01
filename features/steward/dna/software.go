// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dna

import (
	"context"
	"fmt"
	"os"
	"runtime"
)

// SoftwareCollector defines the interface for platform-specific software inventory collection
type SoftwareCollector interface {
	// CollectOS gathers detailed operating system information
	CollectOS(ctx context.Context, attributes map[string]string) error

	// CollectOSVersion gathers only the operating system version and, on Linux
	// and macOS, the kernel version. It is cheap enough to run on every collection and does not set
	// "os". An error means that not every one of its facts was read.
	CollectOSVersion(ctx context.Context, attributes map[string]string) error

	// CollectPackages gathers installed packages/applications
	CollectPackages(ctx context.Context, attributes map[string]string) error

	// CollectServices gathers installed and running services
	CollectServices(ctx context.Context, attributes map[string]string) error

	// CollectProcesses gathers information about running processes
	CollectProcesses(ctx context.Context, attributes map[string]string) error
}

// NewSoftwareCollector creates a platform-specific software collector.
// The context is used by Windows implementations to enforce per-command timeouts.
func NewSoftwareCollector(ctx context.Context) SoftwareCollector {
	return newPlatformSoftwareCollector(ctx)
}

// GenericSoftwareCollector provides basic cross-platform software collection
// This is used as a fallback when platform-specific collectors are not available
type GenericSoftwareCollector struct{}

func (g *GenericSoftwareCollector) CollectOS(_ context.Context, attributes map[string]string) error {
	// Basic OS information available on all platforms
	attributes["os"] = runtime.GOOS
	attributes["go_version"] = runtime.Version()
	attributes["runtime_version"] = runtime.Version()

	// Architecture information
	attributes["runtime_arch"] = runtime.GOARCH
	attributes["runtime_os"] = runtime.GOOS
	attributes["runtime_compiler"] = runtime.Compiler

	return nil
}

// CollectOSVersion sets nothing: there is no portable source of the version.
func (g *GenericSoftwareCollector) CollectOSVersion(context.Context, map[string]string) error {
	return nil
}

func (g *GenericSoftwareCollector) CollectPackages(_ context.Context, attributes map[string]string) error {
	// Generic package collection - limited without platform-specific APIs
	attributes["package_info"] = "generic_collector_limited"
	return nil
}

func (g *GenericSoftwareCollector) CollectServices(_ context.Context, attributes map[string]string) error {
	// Generic service collection - limited without platform-specific APIs
	attributes["service_info"] = "generic_collector_limited"
	return nil
}

func (g *GenericSoftwareCollector) CollectProcesses(_ context.Context, attributes map[string]string) error {
	// Basic process information available on all platforms
	attributes["current_pid"] = fmt.Sprintf("%d", os.Getpid())
	attributes["parent_pid"] = fmt.Sprintf("%d", os.Getppid())

	// User/group IDs (Unix-like systems)
	if uid := os.Getuid(); uid >= 0 {
		attributes["current_uid"] = fmt.Sprintf("%d", uid)
	}

	if gid := os.Getgid(); gid >= 0 {
		attributes["current_gid"] = fmt.Sprintf("%d", gid)
	}

	// Number of goroutines as a basic runtime metric
	attributes["goroutine_count"] = fmt.Sprintf("%d", runtime.NumGoroutine())

	return nil
}

// Platform-specific collector types (implementations in separate files)

// WindowsSoftwareCollector handles Windows-specific software collection.
// Full definition (with ctx field) is in software_windows.go.

// LinuxSoftwareCollector handles Linux-specific software collection
type LinuxSoftwareCollector struct{}

// DarwinSoftwareCollector handles macOS-specific software collection
type DarwinSoftwareCollector struct{}
