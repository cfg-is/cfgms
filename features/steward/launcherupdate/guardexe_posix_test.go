// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"testing"
)

func TestValidateGuardExe_PathShapes(t *testing.T) {
	root := "/opt/cfgms"
	ok := "/opt/cfgms/versions/1.2.3/cfgms-steward"
	if err := validateGuardExe(root, ok); err != nil {
		t.Fatalf("valid exe rejected: %v", err)
	}
	for _, bad := range []string{
		"", "cfgms-steward", "versions/1/x",
		"/opt/cfgms/versions/../bin/x", "/opt/cfgms/versions//1/x", "/opt/cfgms/versions/1/x/",
		"/opt/cfgms/versions", "/opt/cfgms/versionsx/1/x", "/usr/local/bin/x", "/tmp/opt/cfgms/versions/1/x",
	} {
		if err := validateGuardExe(root, bad); err == nil {
			t.Errorf("exe %q accepted", bad)
		}
	}
}
