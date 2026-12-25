// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// stewardPlatforms are the platforms the steward is built for.
var stewardPlatforms = []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64"}

func TestReleasePins_MatchPinnedVersionAndPlatforms(t *testing.T) {
	pins := ReleasePins()
	var platforms []string
	hash := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for platform, pin := range pins {
		platforms = append(platforms, platform)
		if !strings.Contains(pin.Archive, pinnedVersion) {
			t.Errorf("%s: archive %q is not of release %s", platform, pin.Archive, pinnedVersion)
		}
		if !hash.MatchString(pin.ArchiveSHA256) || !hash.MatchString(pin.BinarySHA256) || pin.Member == "" {
			t.Errorf("%s: incomplete pin %+v", platform, pin)
		}
	}
	slices.Sort(platforms)
	if !slices.Equal(platforms, stewardPlatforms) {
		t.Errorf("pinned platforms = %v, want %v", platforms, stewardPlatforms)
	}
	if !strings.HasSuffix(ReleaseBaseURL, "/"+pinnedVersion+"/") {
		t.Errorf("ReleaseBaseURL = %q, want release %s", ReleaseBaseURL, pinnedVersion)
	}
	if slices.Contains(platforms, platformKey()) != (hostPin() != "") {
		t.Errorf("hostPin() = %q on %s", hostPin(), platformKey())
	}
}

func TestReleasePins_ReturnsACopy(t *testing.T) {
	ReleasePins()["linux-amd64"] = ReleasePin{}
	if releasePins["linux-amd64"].BinarySHA256 == "" {
		t.Error("a caller can change the pins")
	}
}
