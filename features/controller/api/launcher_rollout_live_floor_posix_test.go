// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build linux || darwin

package api_test

import (
	"context"
	"os/exec"
)

// liveFloorBuildScript is relative to this package.
const liveFloorBuildScript = "../../../scripts/compat/build-tag-steward.sh"

// liveBuildFloor builds the floor steward and launcher from the tag's tree src
// into outDir with the tag's own make recipe
// (scripts/compat/build-tag-steward.sh --source-dir), publisherKey baked in, and
// returns the build output.
func liveBuildFloor(src, tag, outDir, publisherKey string, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), liveBuildTimeout)
	defer cancel()
	// #nosec G204 -- bash runs the in-repo build script; the tag has release-tag characters only (checkFloorSource).
	cmd := exec.CommandContext(ctx, "bash", liveFloorBuildScript, "--source-dir", src, tag, outDir)
	cmd.Env = append(append([]string(nil), env...), "STEWARD_PUBLISHER_KEY="+publisherKey)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
