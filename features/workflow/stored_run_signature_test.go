// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func TestWithoutStoredRunSignature_RemovesItFromEveryOrigin(t *testing.T) {
	signature := &business.RunSignature{}
	payload, err := json.Marshal(executionPayload{RunOrigin: &business.RunOrigin{
		Kind: "trigger", ID: "t1", RunSignature: signature,
		By: &business.RunOrigin{Kind: "person", ID: "alice", RunSignature: signature,
			By: &business.RunOrigin{Kind: "person", ID: "bob", RunSignature: signature}},
	}})
	require.NoError(t, err)
	require.Equal(t, 3, strings.Count(string(payload), business.StoredRunSignatureMarker))

	cleaned, changed, err := WithoutStoredRunSignature(payload)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.NotContains(t, string(cleaned), business.StoredRunSignatureMarker)
	var got executionPayload
	require.NoError(t, json.Unmarshal(cleaned, &got))
	assert.Equal(t, withoutRunSignature(&business.RunOrigin{
		Kind: "trigger", ID: "t1",
		By: &business.RunOrigin{Kind: "person", ID: "alice", By: &business.RunOrigin{Kind: "person", ID: "bob"}},
	}), got.RunOrigin)
}

// Only the origin behind the run's origin holds a signature.
func TestWithoutStoredRunSignature_NestedOriginOnly(t *testing.T) {
	cleaned, changed, err := WithoutStoredRunSignature(
		[]byte(`{"run_origin":{"kind":"trigger","by":{"kind":"person","run_signature":{"nonce":"n"}}}}`))
	require.NoError(t, err)
	assert.True(t, changed)
	assert.JSONEq(t, `{"run_origin":{"kind":"trigger","by":{"kind":"person"}}}`, string(cleaned))
}

// Fields that this build does not know stay, and numbers keep every digit.
func TestWithoutStoredRunSignature_KeepsEveryOtherField(t *testing.T) {
	const big = "9007199254740993"
	cleaned, changed, err := WithoutStoredRunSignature([]byte(`{"later_field":{"n":` + big + `},"error":"a<b",` +
		`"run_origin":{"kind":"person","later":` + big + `,"run_signature":{"nonce":"n"},` +
		`"by":{"later":[` + big + `]}},` +
		`"step_results":{"s":{"run_signature":"output","n":` + big + `}}}`))
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, 4, strings.Count(string(cleaned), big))
	assert.JSONEq(t, `{"later_field":{"n":`+big+`},"error":"a<b","run_origin":{"kind":"person","later":`+big+`,`+
		`"by":{"later":[`+big+`]}},"step_results":{"s":{"run_signature":"output","n":`+big+`}}}`, string(cleaned))
}

func TestWithoutStoredRunSignature_NothingToRemove(t *testing.T) {
	for name, payload := range map[string]string{
		"empty":                  ``,
		"null":                   `null`,
		"no run origin":          `{ "error": "boom" }`,
		"run origin null":        `{"run_origin": null}`,
		"no signature":           `{"run_origin": {"kind":"person", "by": {"kind":"person"}}}`,
		"same name elsewhere":    `{"run_signature": 1, "step_results": {"s": {"run_signature": 2}}}`,
		"deeper than the origin": `{"run_origin": {"other": {"run_signature": 1}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			cleaned, changed, err := WithoutStoredRunSignature([]byte(payload))
			require.NoError(t, err)
			assert.False(t, changed)
			assert.Equal(t, payload, string(cleaned))
		})
	}
}

func TestWithoutStoredRunSignature_DamagedPayload(t *testing.T) {
	for name, payload := range map[string]string{
		"cut off":                 `{"run_origin":{"run_signature":{"nonce":"secret-value"`,
		"not an object":           `["secret-value"]`,
		"run origin no object":    `{"run_origin":"secret-value"}`,
		"nested origin no object": `{"run_origin":{"run_signature":{},"by":"secret-value"}}`,
		"not JSON":                `secret-value`,
	} {
		t.Run(name, func(t *testing.T) {
			cleaned, changed, err := WithoutStoredRunSignature([]byte(payload))
			require.ErrorIs(t, err, errUnreadableStoredPayload)
			assert.EqualError(t, err, "the execution payload is not readable JSON", "nothing of the payload is quoted")
			assert.False(t, changed)
			assert.Equal(t, payload, string(cleaned))
		})
	}
}
