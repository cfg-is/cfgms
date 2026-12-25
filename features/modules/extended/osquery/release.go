// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"maps"
	goruntime "runtime"
)

// ReleaseBaseURL is the folder that holds the official files of the pinned
// osquery release.
const ReleaseBaseURL = "https://github.com/osquery/osquery/releases/download/" + pinnedVersion + "/"

// ReleasePin names one official release file and the osquery binary inside it.
type ReleasePin struct {
	// Archive is the file name below ReleaseBaseURL.
	Archive string
	// ArchiveSHA256 is the lowercase hex SHA-256 of the archive.
	ArchiveSHA256 string
	// Member is the exact path of the osquery binary inside the archive.
	Member string
	// BinarySHA256 is the lowercase hex SHA-256 of that binary. The runner
	// starts no other binary.
	BinarySHA256 string
}

// macOSPin is one universal binary, used for both darwin platforms.
var macOSPin = ReleasePin{
	Archive:       "osqueryd-macos-bare-5.24.1.tar.gz",
	ArchiveSHA256: "33b5ef57e24bb4af048ace9254562fdf125d396c77d3ccbfdca66ed99be1e903",
	Member:        "osqueryd",
	BinarySHA256:  "ee5d573ece371473d7aeae48dc7c413ad092010932a319534b7f7859895b9204",
}

// releasePins holds the pins of pinnedVersion for each steward platform. On
// Linux the .deb is used: the binary in the tar.gz carries debug data and is
// over the size limit of a bundle file.
var releasePins = map[string]ReleasePin{
	"linux-amd64": {
		Archive:       "osquery_5.24.1-1.linux_amd64.deb",
		ArchiveSHA256: "c6a37aec1156712cce0fafeb01a3697a2b73a1863a2b39fc3473b07600aea68d",
		Member:        "./opt/osquery/bin/osqueryd",
		BinarySHA256:  "76c15a250f5666feecb1211be1f12fc9dd3af27e7d9da83d15ef71bebbb5ec5c",
	},
	"linux-arm64": {
		Archive:       "osquery_5.24.1-1.linux_arm64.deb",
		ArchiveSHA256: "6a14f55b8be802e1e9b10108295ce7df82437e02161f28030ce71711fbf27a64",
		Member:        "./opt/osquery/bin/osqueryd",
		BinarySHA256:  "fe34ab56e68c5eb80415b39cec3d104c2c41fa377a1a9e5418d4dcaaec10e67f",
	},
	"darwin-amd64": macOSPin,
	"darwin-arm64": macOSPin,
	"windows-amd64": {
		Archive:       "osquery-5.24.1.windows_x86_64.zip",
		ArchiveSHA256: "a71d6d3f57b9fb051988c341fd5186c548fcf83bc94f73cc2cc0a83d702391e9",
		Member:        "osquery-5.24.1.windows_x86_64/Program Files/osquery/osqueryd/osqueryd.exe",
		BinarySHA256:  "fd7a974274f519387936f5f46a8e23e392a379861e65b633d02b74b8e404ebaa",
	},
}

// ReleasePins returns a copy of the release pins, keyed by os-arch.
func ReleasePins() map[string]ReleasePin { return maps.Clone(releasePins) }

// hostPin returns the pinned binary SHA-256 for this platform, or "" when the
// pinned release has no binary for it.
func hostPin() string {
	return releasePins[goruntime.GOOS+"-"+goruntime.GOARCH].BinarySHA256
}
