// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsAgent(t *testing.T) {
	for program, want := range map[string]bool{
		"cfgms-launcher": true, "cfgms-steward": true, "cfgms-steward-launcher": true, "cfgms-steward-amd64": true,
		"cfgms-steward.EXE": true, "CFGMS-Steward.exe": true,
		"cfg": false, "cfgms-controller": false, "cfgms-steward.tmp": false, "my-cfgms-steward": false,
	} {
		assert.Equal(t, want, isAgent(program), program)
	}
}
