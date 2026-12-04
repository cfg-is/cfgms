// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package session

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// Device key algorithms a session can be bound with (ADR-014 Amendment 1, A1.5).
// The values are the JWS "alg" names of the proofs that pkg/session/dpop verifies.
const (
	KeyAlgorithmES256 = dpop.AlgES256
	KeyAlgorithmES384 = dpop.AlgES384
)

// DefaultKeyAlgorithms returns the allowlist used when Config.KeyAlgorithms is empty,
// strongest first.
func DefaultKeyAlgorithms() []string {
	return []string{KeyAlgorithmES384, KeyAlgorithmES256}
}

// KeyBinding names the device key of a session: the RFC 7638 SHA-256 thumbprint of
// its public JWK (base64url, no padding: 43 characters) and its JWS algorithm.
type KeyBinding struct {
	Thumbprint string
	Algorithm  string
}

// IssueParams is the input of Manager.IssueWith. Key is nil for a session with no
// device key.
type IssueParams struct {
	PrincipalID       string
	ConnectionName    string
	TenantID          string
	RootScoped        bool
	LoginCredentialID []byte
	CredentialID      []byte
	Key               *KeyBinding
}

// Proof is one verified per-request proof of possession of a device key (the DPoP
// proof of ADR-014 Amendment 1, A1.4). The HTTP layer builds it after it has checked
// the proof's signature, method, URL, token hash and age; this package compares the
// key with the session's and makes sure the proof is used once.
//
// A Proof is passed by pointer and never copied: the Manager marks it consumed, so
// Validate followed by Renew in one request spends its one-time ID once.
type Proof struct {
	key       KeyBinding
	id        string
	expiresAt time.Time
	tokenHash string
	consumed  atomic.Bool
}

// NewProof describes a verified proof: the key that signed it, its one-time ID (the
// "jti" claim), the instant after which the proof is no longer accepted (which is
// how long the ID has to be remembered), and the session token or cookie value the
// proof was verified for ("" for a request that carries none, such as issuance).
// Validate and Renew accept the proof only for that token, so a proof can never
// serve a second session of the same key.
func NewProof(key KeyBinding, id string, expiresAt time.Time, token string) *Proof {
	p := &Proof{key: key, id: id, expiresAt: expiresAt}
	if token != "" {
		p.tokenHash = HashToken(token)
	}
	return p
}

// ProofOf turns a proof that dpop.Verify accepted for a request carrying token ("" for
// a request with no session token or cookie) into the Proof the Manager consumes.
// token must be the value that was given to dpop.Verify as Expect.Token.
func ProofOf(verified *dpop.Verified, token string) *Proof {
	return NewProof(KeyBinding{Thumbprint: verified.Thumbprint, Algorithm: verified.Algorithm},
		verified.ID, verified.ExpiresAt, token)
}

// Key returns the key that signed the proof.
func (p *Proof) Key() KeyBinding { return p.key }

type proofKeyType struct{}

var proofKey = proofKeyType{}

// WithProof returns a context that carries the verified proof of the current
// request. Validate and Renew read it for a session that is bound to a device key.
func WithProof(ctx context.Context, proof *Proof) context.Context {
	return context.WithValue(ctx, proofKey, proof)
}

// ProofFromContext returns the proof stored by WithProof, or nil.
func ProofFromContext(ctx context.Context) *Proof {
	p, _ := ctx.Value(proofKey).(*Proof)
	return p
}
