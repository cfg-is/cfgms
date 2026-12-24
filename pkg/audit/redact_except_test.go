// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package audit_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cfgis/cfgms/pkg/audit"
)

func TestRedactStringExcept(t *testing.T) {
	for _, s := range []string{
		"password=abc, user=x", `{"api_key":"abc"}`, "secret: a b c\nnext", "no match here", "",
	} {
		never := audit.RedactStringExcept(s, func(string, string) bool { return false })
		assert.Equal(t, audit.RedactString(s), never, s)
	}

	keepProse := func(_, value string) bool { return strings.HasPrefix(value, "open ") }
	assert.Equal(t, "read token: open x: password=[REDACTED]",
		audit.RedactStringExcept("read token: open x: password=hunter2", keepProse),
		"a kept value is still scanned")
}

func TestIsSensitiveKey(t *testing.T) {
	assert.True(t, audit.IsSensitiveKey("Registration_Token"))
	assert.True(t, audit.IsSensitiveKey("Authorization"))
	assert.False(t, audit.IsSensitiveKey("authorized_by"))
	assert.False(t, audit.IsSensitiveKey("steward_id"))
}
