// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package logredact removes secrets from a log entry before it is stored or
// sent. A string passes three filters, in this order:
//
//  1. every value registered with AddSecret, also URL-escaped, base64 encoded,
//     JSON or Go quoted, and with its line breaks flattened to "_";
//  2. secrets that are recognisable by their shape: PEM private key blocks,
//     Bearer, Basic and DPoP credentials, JWTs, credentials in URLs,
//     registration tokens, API keys, session-style tokens and automation grant
//     credentials;
//  3. values that follow a sensitive key of pkg/audit: key=value, key: value,
//     JSON (also escaped inside a string), {"name":key,"value":value}, and
//     --key value on a command line.
//
// A text that was cut ends in "[truncated]". What stands right before that mark
// is also removed when it is the beginning of a registered value, or could be the
// beginning of a token.
//
// The time taken grows linearly with the text, and redacting twice changes
// nothing more than redacting once.
//
// Secrets that are plain hex (enrolment tokens, collect secrets) or free text
// (passwords) have no shape of their own: they are removed only when they are
// registered or appear under a sensitive key.
package logredact

import (
	"strings"
	"sync"
	"sync/atomic"
)

// Placeholder replaces every removed secret.
const Placeholder = "[REDACTED]"

const (
	// MinSecretLength is the shortest value AddSecret registers: shorter ones
	// would blank ordinary text.
	MinSecretLength = 6
	// MaxSecrets is how many values are remembered. Registering one more drops
	// the oldest; registering a known value makes it the newest.
	MaxSecrets = 256
	// maxSecretLength bounds memory; longer values are ignored.
	maxSecretLength = 64 << 10
)

// Redactor removes secrets. It is safe for concurrent use.
type Redactor struct {
	mu      sync.Mutex // serialises AddSecret only
	secrets []secret   // oldest first
	index   atomic.Pointer[patternIndex]
}

// New returns a Redactor with no registered values.
func New() *Redactor {
	return &Redactor{}
}

// AddSecret registers a secret the process has handled. Every later occurrence
// is removed. Values shorter than MinSecretLength are ignored.
func (r *Redactor) AddSecret(value string) {
	if len(strings.TrimSpace(value)) < MinSecretLength || len(value) > maxSecretLength {
		return
	}
	// These would be found in this package's own output, over and over.
	if strings.Contains(Placeholder+cutMark, strings.TrimSpace(value)) {
		return
	}
	added := secret{value: value, forms: forms(value)}

	r.mu.Lock()
	defer r.mu.Unlock()
	for i, s := range r.secrets {
		if s.value == value {
			r.secrets = append(r.secrets[:i], r.secrets[i+1:]...)
			break
		}
	}
	r.secrets = append(r.secrets, added)
	if len(r.secrets) > MaxSecrets {
		r.secrets = r.secrets[1:]
	}
	// Readers take the finished index without a lock.
	r.index.Store(newPatternIndex(r.secrets))
}

// maxPasses bounds the repetition in String. Two passes settle nearly every text
// that holds a secret at all.
const maxPasses = 5

// String returns s without its secrets. What one filter removes can uncover
// something for a filter before it, so the filters run until nothing changes.
func (r *Redactor) String(s string) string {
	for range maxPasses {
		redacted := r.pass(s)
		if redacted == s {
			break
		}
		s = redacted
	}
	return s
}

func (r *Redactor) pass(s string) string {
	if index := r.index.Load(); index != nil {
		s = index.redact(s)
	}
	s = redactCut(redactShapes(s))
	if !mayHoldKey(s) {
		return s
	}
	return redactOptions(redactKeyValues(redactPairs(s)))
}
