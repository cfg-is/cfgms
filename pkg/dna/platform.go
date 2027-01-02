// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dna

// Attribute names of a steward's platform and architecture.
//
// A steward reports its Go operating system name as "os" (host:os fragment) and
// its Go architecture name as "cpu_arch" (host:cpu fragment). The controller's
// selectors (platform:, arch:), its fleet results and its steward API read
// "platform" and "arch". No collector sets those two, so WithPlatformArch is the
// one place that derives them from what a steward reports.
const (
	OSAttr       = "os"
	CPUArchAttr  = "cpu_arch"
	PlatformAttr = "platform"
	ArchAttr     = "arch"
)

// WithPlatformArch returns attrs with "platform" set from "os" and "arch" set
// from "cpu_arch", each only when the target key is absent (or empty) and the
// source value is not empty. A non-empty value already present is kept. attrs
// is never modified: when a key is added the result is a copy; otherwise attrs
// itself is returned (nil stays nil).
//
// It is applied to the controller's views of a steward (fleet attributes, role
// selector attributes, steward API views), never inside FlattenFragments, whose
// output the controller hashes into the DNA fingerprint.
func WithPlatformArch(attrs map[string]string) map[string]string {
	addPlatform := attrs[OSAttr] != "" && attrs[PlatformAttr] == ""
	addArch := attrs[CPUArchAttr] != "" && attrs[ArchAttr] == ""
	if !addPlatform && !addArch {
		return attrs
	}
	out := make(map[string]string, len(attrs)+2)
	for k, v := range attrs {
		out[k] = v
	}
	if addPlatform {
		out[PlatformAttr] = attrs[OSAttr]
	}
	if addArch {
		out[ArchAttr] = attrs[CPUArchAttr]
	}
	return out
}
