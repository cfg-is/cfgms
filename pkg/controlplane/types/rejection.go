// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package types

// Reason codes a steward reports when it refuses a command on its receive path.
// The set is closed: a reason arrives from a steward that may be compromised, so
// a consumer acts only on these values.
const (
	RejectionTermFenced      = "term_fenced"
	RejectionUnauthenticated = "unauthenticated"
	RejectionWrongSteward    = "wrong_steward"
	RejectionStaleTimestamp  = "stale_timestamp"
	RejectionDuplicateID     = "duplicate_id"
	RejectionParamsTooLarge  = "params_too_large"
	RejectionInvalidCommand  = "invalid_command"
)

// IsRejectionReason reports whether code is one of the closed set of rejection
// reason codes above.
func IsRejectionReason(code string) bool {
	switch code {
	case RejectionTermFenced, RejectionUnauthenticated, RejectionWrongSteward,
		RejectionStaleTimestamp, RejectionDuplicateID, RejectionParamsTooLarge,
		RejectionInvalidCommand:
		return true
	}
	return false
}

// RejectionReason returns the reason code of a command rejection response, read
// from Details["reason"] and falling back to Message, which carries the same
// code by contract. It returns "" for a nil response.
func (r *Response) RejectionReason() string {
	if r == nil {
		return ""
	}
	if s, ok := r.Details["reason"].(string); ok && s != "" {
		return s
	}
	return r.Message
}
