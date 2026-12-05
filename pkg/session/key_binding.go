// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package session

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// thumbprintLen is the length of a base64url SHA-256 digest without padding.
const thumbprintLen = 43

const base64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// keyAlgorithms returns the device key algorithm allowlist in force: DefaultKeyAlgorithms
// when none is configured, otherwise the configured names this package knows. A list
// of only unknown names allows nothing; it never falls back to the defaults.
func (m *manager) keyAlgorithms() []string {
	if len(m.cfg.KeyAlgorithms) == 0 {
		return DefaultKeyAlgorithms()
	}
	known := make([]string, 0, len(m.cfg.KeyAlgorithms))
	for _, alg := range m.cfg.KeyAlgorithms {
		if alg == KeyAlgorithmES256 || alg == KeyAlgorithmES384 {
			known = append(known, alg)
		}
	}
	return known
}

// validThumbprint reports whether s is an RFC 7638 SHA-256 thumbprint: exactly 43
// characters of the unpadded base64url alphabet.
func validThumbprint(s string) bool {
	if len(s) != thumbprintLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(base64URLAlphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}

// checkIssueKey validates the key an issuance asks to bind. A nil key is refused when
// the manager requires key binding; a key whose thumbprint is not 43 base64url characters or with an algorithm
// outside the allowlist is refused.
func (m *manager) checkIssueKey(key *KeyBinding) error {
	if key == nil {
		if m.cfg.RequireKeyBinding {
			return ErrSessionProofInvalid
		}
		return nil
	}
	if !validThumbprint(key.Thumbprint) {
		return ErrSessionProofInvalid
	}
	if !slices.Contains(m.keyAlgorithms(), key.Algorithm) {
		return ErrKeyAlgorithmNotAllowed
	}
	return nil
}

// checkKey decides whether the request, which presents the token whose hash is
// hash, may use sess with respect to its device key. The proof must have been made
// for that token. A session with no key passes unless the manager requires key binding (a proof in the
// context is ignored and not consumed). A session with a key needs, in the context,
// a proof from that key and of that algorithm, whose one-time ID is not spent yet; the
// session's algorithm must also still be in the allowlist. It runs before any state
// check or write, so a caller without the key gets one answer whatever state the
// session is in and changes nothing.
func (m *manager) checkKey(ctx context.Context, sess *Session, hash string) error {
	if sess.KeyThumbprint == "" {
		if m.cfg.RequireKeyBinding {
			return ErrSessionProofInvalid
		}
		return nil
	}
	proof := ProofFromContext(ctx)
	if proof == nil || !slices.Contains(m.keyAlgorithms(), sess.KeyAlgorithm) ||
		subtle.ConstantTimeCompare([]byte(proof.key.Thumbprint), []byte(sess.KeyThumbprint)) != 1 ||
		proof.key.Algorithm != sess.KeyAlgorithm ||
		subtle.ConstantTimeCompare([]byte(proof.tokenHash), []byte(hash)) != 1 {
		// ErrSessionProofInvalid and ErrSessionNotFound (what loadFromStore yields for
		// a node that has not cached the session) must reach a client as the same
		// answer: the middleware maps both to its default invalid-token 401.
		return ErrSessionProofInvalid
	}
	return m.ConsumeProof(ctx, proof)
}

// ConsumeProof records the one-time ID of proof in the shared store. See the Manager
// interface doc comment.
func (m *manager) ConsumeProof(ctx context.Context, proof *Proof) error {
	if proof == nil || proof.id == "" || proof.key.Thumbprint == "" {
		return ErrSessionProofInvalid
	}
	if m.clockFn().After(proof.expiresAt) {
		return ErrSessionProofInvalid
	}
	if proof.consumed.Load() {
		return nil
	}
	sum := sha256.Sum256([]byte(proof.key.Thumbprint + "\x00" + proof.id))
	first, err := m.store.ReserveProofID(ctx, hex.EncodeToString(sum[:]), proof.expiresAt)
	if err != nil {
		return fmt.Errorf("session: record proof id: %w", err)
	}
	if !first {
		return ErrSessionProofInvalid
	}
	proof.consumed.Store(true)
	return nil
}
