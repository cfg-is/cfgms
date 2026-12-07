// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package types

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bytesWithBase64 returns the bytes whose standard base64 is exactly b64, so a
// test can pick bodies whose plain base64 would also parse as JSON.
func bytesWithBase64(t *testing.T, b64 string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)
	return b
}

func TestRelayBody_RoundTrip(t *testing.T) {
	cases := map[string][]byte{
		"empty":              {},
		"json":               []byte(`{"ok":true}`),
		"binary":             {0x00, 0xff, 0x10, 0x80, 0x0d, 0x0a},
		"base64 is 1234":     bytesWithBase64(t, "1234"),
		"base64 is true":     bytesWithBase64(t, "true"),
		"base64 is null":     bytesWithBase64(t, "null"),
		"base64 is 1e10":     bytesWithBase64(t, "1e10"),
		"base64 is 12345678": bytesWithBase64(t, "12345678"),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			enc := EncodeRelayBody(body)
			assert.Equal(t, "b64:", enc[:4])
			got, ok := DecodeRelayBody(enc)
			require.True(t, ok, "encoded body %q must decode", enc)
			assert.Equal(t, len(body), len(got))
			assert.Equal(t, string(body), string(got))
		})
	}
}

func TestRelayBody_DecodeRefusesOtherForms(t *testing.T) {
	refused := map[string]interface{}{
		"plain base64 without prefix": base64.StdEncoding.EncodeToString([]byte("hello")),
		"prefix with invalid base64":  "b64:!!!",
		"float64":                     float64(1234),
		"bool":                        true,
		"nil":                         nil,
		"byte slice":                  []byte("b64:aGVsbG8="),
		"map":                         map[string]interface{}{"body": "b64:"},
	}
	for name, v := range refused {
		t.Run(name, func(t *testing.T) {
			got, ok := DecodeRelayBody(v)
			assert.False(t, ok)
			assert.Nil(t, got)
		})
	}
}
