// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package types

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResponseRejectionReason(t *testing.T) {
	tests := []struct {
		name string
		resp *Response
		want string
	}{
		{"nil response", nil, ""},
		{"details wins over message", &Response{Message: "wrong_steward", Details: map[string]interface{}{"reason": RejectionTermFenced}}, RejectionTermFenced},
		{"falls back to message", &Response{Message: RejectionDuplicateID}, RejectionDuplicateID},
		{"empty details reason falls back", &Response{Message: RejectionInvalidCommand, Details: map[string]interface{}{"reason": ""}}, RejectionInvalidCommand},
		{"non-string details reason falls back", &Response{Message: RejectionInvalidCommand, Details: map[string]interface{}{"reason": 7}}, RejectionInvalidCommand},
		{"nothing set", &Response{}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.resp.RejectionReason())
		})
	}
}

func TestIsRejectionReason(t *testing.T) {
	for _, code := range []string{
		RejectionTermFenced, RejectionUnauthenticated, RejectionWrongSteward,
		RejectionStaleTimestamp, RejectionDuplicateID, RejectionParamsTooLarge,
		RejectionInvalidCommand,
	} {
		assert.True(t, IsRejectionReason(code), code)
	}
	for _, code := range []string{"", "refused", "Unauthenticated", "unauthenticated ", "term_fenced\n"} {
		assert.False(t, IsRejectionReason(code), "%q", code)
	}
}
