// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package session

// AssuranceLevel is the identity assurance level of an authenticated principal
// (ADR-021 Decision 1). Higher values mean stronger proof of identity.
// The numeric values are load-bearing — they are compared with < and >= operators
// in requirePermission to enforce minimum assurance levels.
type AssuranceLevel int

const (
	// AssuranceMachine is assigned to API-key principals. These callers authenticate
	// with a long-lived credential that requires no human interaction at the time of
	// use, so they are unsuitable for credential-minting or catastrophic operations.
	AssuranceMachine AssuranceLevel = 0

	// AssuranceBasic is the level every session is issued at, and the level a session
	// holds while it has no current strong proof. A cfg-CLI Bearer session stays here;
	// a web session is here once Validate has downgraded it (source-IP change, or the
	// re-proof interval when one is configured). The session token alone does not
	// show that a person is present.
	AssuranceBasic AssuranceLevel = 1

	// AssuranceStrong is the level of an mTLS admin-certificate principal and of a
	// session that Elevate has raised after a WebAuthn assertion: a passkey login, or
	// the WebAuthn step-up of an existing web session. The certificate is a tightly
	// controlled credential and the assertion is a deliberate act by its holder, which
	// makes the level suitable for credential-minting operations.
	AssuranceStrong AssuranceLevel = 2
)

// String returns the lowercase name of the assurance level for use in API responses
// and the WWW-Authenticate header (ADR-021 Decision 6).
func (a AssuranceLevel) String() string {
	switch a {
	case AssuranceMachine:
		return "machine"
	case AssuranceBasic:
		return "basic"
	case AssuranceStrong:
		return "strong"
	default:
		return "unknown"
	}
}
