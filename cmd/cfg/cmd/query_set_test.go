// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package cmd

import (
	"bytes"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrintQuerySet_SetOfATenantAboveHasNoVersion(t *testing.T) {
	for name, tc := range map[string]struct{ raw, want string }{
		"above": {`{"data":{"id":"s1","tenant_id":"msp","name":"desk","read_only":true}}`, `(?m)^Version: +-$`},
		"own":   {`{"data":{"id":"s1","tenant_id":"client","name":"desk","version":3}}`, `(?m)^Version: +3$`},
	} {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		require.NoError(t, printQuerySet(cmd, []byte(tc.raw)), name)
		assert.Regexp(t, tc.want, out.String(), name)
	}
}
