// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package operatorpayload

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testOpening = TableOpening{TenantID: "msp-a", QuerySetID: "set-1", Table: "file"}

func TestTableOpeningEnvelope_HasOneCanonicalForm(t *testing.T) {
	expires := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	e, err := TableOpeningEnvelope(testOpening, "nonce", expires)
	require.NoError(t, err)
	assert.Equal(t, `{"v":1,"tenant_id":"msp-a","query_set_id":"set-1","table":"file"}`, string(e.Content))
	assert.Equal(t, TableOpeningShell, e.Shell)
	assert.Equal(t, []string{"msp-a"}, e.Targets)
	assert.Equal(t, "nonce", e.Nonce)
	assert.Equal(t, expires, e.ExpiresAt)
}

func TestTableOpeningEnvelope_EachFieldChangesTheChallenge(t *testing.T) {
	expires := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	hash := func(o TableOpening, nonce string) [32]byte {
		t.Helper()
		e, err := TableOpeningEnvelope(o, nonce, expires)
		require.NoError(t, err)
		sum, err := ChallengeHash(e)
		require.NoError(t, err)
		return sum
	}
	seen := map[[32]byte]bool{hash(testOpening, "nonce"): true}
	for name, sum := range map[string][32]byte{
		"tenant": hash(TableOpening{"msp-b", "set-1", "file"}, "nonce"),
		"set":    hash(TableOpening{"msp-a", "set-2", "file"}, "nonce"),
		"table":  hash(TableOpening{"msp-a", "set-1", "hash"}, "nonce"),
		"nonce":  hash(testOpening, "other"),
	} {
		assert.False(t, seen[sum], name)
		seen[sum] = true
	}
}

func TestTableOpeningEnvelope_RefusesAnUnclearOpening(t *testing.T) {
	expires := time.Now().Add(time.Minute)
	for name, tt := range map[string]struct {
		opening TableOpening
		nonce   string
		expires time.Time
	}{
		"no tenant":             {TableOpening{"", "set-1", "file"}, "nonce", expires},
		"no set":                {TableOpening{"msp-a", "", "file"}, "nonce", expires},
		"no table":              {TableOpening{"msp-a", "set-1", ""}, "nonce", expires},
		"table in upper case":   {TableOpening{"msp-a", "set-1", "File"}, "nonce", expires},
		"control character":     {TableOpening{"msp-a", "set\n1", "file"}, "nonce", expires},
		"tenant with separator": {TableOpening{"msp-a,msp-b", "set-1", "file"}, "nonce", expires},
		"no nonce":              {testOpening, "", expires},
		"no expiry":             {testOpening, "nonce", time.Time{}},
	} {
		_, err := TableOpeningEnvelope(tt.opening, tt.nonce, tt.expires)
		assert.ErrorIs(t, err, ErrInvalidEnvelope, name)
	}
}
