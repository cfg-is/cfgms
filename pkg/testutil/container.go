// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package testutil

import "os"

// Marker files a container engine creates in the root of every container:
// Docker the first, podman the second.
const (
	dockerContainerMarker = "/.dockerenv"
	podmanContainerMarker = "/run/.containerenv"
)

// RunningInContainer reports whether this process runs inside a Docker or
// podman container. Tests use it to choose between a service name on the
// container network and a port published on the host.
func RunningInContainer() bool {
	return containerMarkerExists(dockerContainerMarker, podmanContainerMarker)
}

// containerMarkerExists reports whether at least one of the marker files exists.
func containerMarkerExists(markers ...string) bool {
	for _, marker := range markers {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	return false
}
