// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dna

import "context"

// SecurityCollector defines the interface for platform-specific security attribute collection
type SecurityCollector interface {
	// CollectUsers gathers user account information
	CollectUsers(ctx context.Context, attributes map[string]string) error

	// CollectGroups gathers group information
	CollectGroups(ctx context.Context, attributes map[string]string) error

	// CollectPermissions gathers file/directory permission information
	CollectPermissions(ctx context.Context, attributes map[string]string) error

	// CollectCertificates gathers installed certificate information
	CollectCertificates(ctx context.Context, attributes map[string]string) error

	// CollectDomain gathers domain_joined and domain_name. It returns an error,
	// and no "false", when the membership is not certain.
	CollectDomain(ctx context.Context, attributes map[string]string) error
}

// NewSecurityCollector creates a platform-specific security collector
func NewSecurityCollector() SecurityCollector {
	return newPlatformSecurityCollector()
}

// GenericSecurityCollector provides basic cross-platform security collection
// This is used as a fallback when platform-specific collectors are not available
type GenericSecurityCollector struct{}

func (g *GenericSecurityCollector) CollectUsers(_ context.Context, attributes map[string]string) error {
	// Generic user collection - limited without platform-specific APIs
	attributes["user_info"] = "generic_collector_limited"
	return nil
}

func (g *GenericSecurityCollector) CollectGroups(_ context.Context, attributes map[string]string) error {
	// Generic group collection - limited without platform-specific APIs
	attributes["group_info"] = "generic_collector_limited"
	return nil
}

func (g *GenericSecurityCollector) CollectPermissions(_ context.Context, attributes map[string]string) error {
	// Generic permission collection - limited without platform-specific APIs
	attributes["permission_info"] = "generic_collector_limited"
	return nil
}

func (g *GenericSecurityCollector) CollectCertificates(_ context.Context, attributes map[string]string) error {
	// Generic certificate collection - limited without platform-specific APIs
	attributes["certificate_info"] = "generic_collector_limited"
	return nil
}

// CollectDomain sets nothing: there is no portable domain membership.
func (g *GenericSecurityCollector) CollectDomain(context.Context, map[string]string) error {
	return nil
}

// Platform-specific collector types — implementations live in per-platform files.
// Follow the hardware.go pattern: only struct declarations here; all methods in
// security_linux.go, security_windows.go, and security_darwin.go.

// WindowsSecurityCollector handles Windows-specific security collection
type WindowsSecurityCollector struct{}

// LinuxSecurityCollector handles Linux-specific security collection
type LinuxSecurityCollector struct{}

// DarwinSecurityCollector handles macOS-specific security collection
type DarwinSecurityCollector struct{}
