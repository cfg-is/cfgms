// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package grpc

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/controlplane/types"
)

// TestRelayBody_SurvivesStringMapConversion proves a relay body encoded with
// EncodeRelayBody is still a string after the map conversion every command param
// and event detail goes through, even when its plain base64 would decode as a
// JSON number, bool or null.
func TestRelayBody_SurvivesStringMapConversion(t *testing.T) {
	for _, b64 := range []string{"1234", "true", "null", ""} {
		body, err := base64.StdEncoding.DecodeString(b64)
		require.NoError(t, err)

		plain := stringMapToInterfaceMap(interfaceMapToStringMap(map[string]interface{}{"body": b64}))
		if b64 != "" {
			_, plainIsString := plain["body"].(string)
			require.False(t, plainIsString, "plain base64 %q must not survive as a string, or this test proves nothing", b64)
		}

		got := stringMapToInterfaceMap(interfaceMapToStringMap(map[string]interface{}{"body": types.EncodeRelayBody(body)}))
		s, isString := got["body"].(string)
		require.True(t, isString, "encoded body for %q must stay a string, got %T", b64, got["body"])
		decoded, ok := types.DecodeRelayBody(s)
		require.True(t, ok)
		assert.Equal(t, body, decoded)
	}
}
