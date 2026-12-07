// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package types

import (
	"encoding/base64"
	"strings"
)

// relayBodyPrefix marks a script API relay body. Command params and event details
// cross the transport as strings and the receiver JSON-decodes every value that
// parses as non-string JSON, so plain base64 such as "1234", "true" or "null"
// would arrive as a number, bool or nil. The prefix makes the value invalid JSON,
// so it always arrives as a string.
const relayBodyPrefix = "b64:"

// EncodeRelayBody encodes an HTTP body for the "body" field of an
// EventRelayRequest detail or a CommandRelayResponse param.
func EncodeRelayBody(body []byte) string {
	return relayBodyPrefix + base64.StdEncoding.EncodeToString(body)
}

// DecodeRelayBody decodes a value produced by EncodeRelayBody. It reports false
// for anything else: a non-string, a string without the prefix, or invalid base64.
func DecodeRelayBody(v interface{}) ([]byte, bool) {
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	encoded, ok := strings.CutPrefix(s, relayBodyPrefix)
	if !ok {
		return nil, false
	}
	body, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, false
	}
	return body, true
}
