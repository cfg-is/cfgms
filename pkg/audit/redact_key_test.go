// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package audit_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cfgis/cfgms/pkg/audit"
)

func TestIsSensitiveKey(t *testing.T) {
	assert.True(t, audit.IsSensitiveKey("Registration_Token"))
	assert.True(t, audit.IsSensitiveKey("Authorization"))
	assert.False(t, audit.IsSensitiveKey("authorized_by"))
	assert.False(t, audit.IsSensitiveKey("steward_id"))
}
