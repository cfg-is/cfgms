// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package softauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// EnrollmentRequestPrefix starts the text form of an enrollment request and
// names its version. It is also part of the signed bytes. Version 2 names the
// intended tenant (or root scope) as well as the account.
const EnrollmentRequestPrefix = "CFGMS-ENROLL-2."

// enrollmentRequestPrefixV1 started the text form a previous cfg built. A version 1
// request names no tenant, so it is never accepted: an administrator of another
// tenant could approve it there (ErrEnrollmentRequestVersion).
const enrollmentRequestPrefixV1 = "CFGMS-ENROLL-1."

// MaxEnrollmentRequestLen bounds the text form an enrollment request may have.
const MaxEnrollmentRequestLen = 4096

// MaxEnrollmentAccountLen bounds the account name an enrollment request carries.
const MaxEnrollmentAccountLen = 64

// MaxEnrollmentTenantIDLen bounds the tenant ID an enrollment request carries.
const MaxEnrollmentTenantIDLen = 128

// fingerprintBytes is how much of the SHA-256 of the public key the fingerprint
// shows: 80 bits, 16 base32 characters.
const fingerprintBytes = 10

// ErrEnrollmentRequestInvalid is returned for every malformed or unverifiable
// enrollment request. The message never echoes the input.
var ErrEnrollmentRequestInvalid = errors.New("softauthn: invalid enrollment request")

// ErrEnrollmentRequestVersion is returned for a request in the version 1 form
// ("CFGMS-ENROLL-1."), which a previous cfg built. It names no tenant and is refused
// whether or not it verifies: the agent makes a new request with a current cfg. It
// is distinct from ErrEnrollmentRequestInvalid so callers can say so.
var ErrEnrollmentRequestVersion = errors.New("softauthn: enrollment request was made by an older cfg (version 1, " +
	"no tenant); make a new request with a current cfg")

// EnrollmentScope is the tenant binding of an enrollment request: exactly one of a
// non-empty TenantID or RootScope.
type EnrollmentScope struct {
	// TenantID is the tenant the account is to be in; empty for root scope.
	TenantID string
	// RootScope is set for a root-scope account, which is in no tenant.
	RootScope bool
}

// Validate returns nil when s names exactly one of a tenant (1..MaxEnrollmentTenantIDLen
// bytes of printable ASCII other than space) or root scope. The error does not echo
// the tenant ID.
func (s EnrollmentScope) Validate() error {
	switch {
	case s.RootScope && s.TenantID != "":
		return errors.New("softauthn: an enrollment request names a tenant ID or root scope, not both")
	case s.RootScope:
		return nil
	case s.TenantID == "":
		return errors.New("softauthn: an enrollment request needs a tenant ID or root scope")
	case !printableToken(s.TenantID, MaxEnrollmentTenantIDLen):
		return fmt.Errorf("softauthn: an enrollment request tenant ID is 1-%d characters of printable ASCII without "+
			"whitespace", MaxEnrollmentTenantIDLen)
	}
	return nil
}

// EnrollmentRequest is an authenticator's public key and credential ID, bound to
// one relying party, one account name and one tenant (or root scope), and signed by
// that key. It holds nothing secret: it asks an administrator to approve the key for
// that account, and only the holder of the private key can later register it
// (ADR-021 Amendment 14).
type EnrollmentRequest struct {
	// RPID is the relying party ID the authenticator is bound to.
	RPID string
	// Account is the username of the account the key is to be approved for. An
	// approval for any other account is refused.
	Account string
	// TenantID is the tenant the account is to be in; empty when RootScope is set.
	// The controller refuses to approve the key for an account in any other tenant,
	// so a request seen by an administrator of another tenant cannot be approved
	// there even under the same username.
	TenantID string
	// RootScope is set when the request is for a root-scope account, which the
	// controller then requires the account to be.
	RootScope bool
	// CredentialID is the credential ID the authenticator registers.
	CredentialID []byte
	// PublicKey is the PKIX (SubjectPublicKeyInfo) DER of the P-256 key.
	PublicKey []byte
	// Fingerprint is the short form of the key an operator compares on both sides.
	Fingerprint string
}

// Scope returns the tenant binding of r.
func (r *EnrollmentRequest) Scope() EnrollmentScope {
	return EnrollmentScope{TenantID: r.TenantID, RootScope: r.RootScope}
}

// enrollmentPayload is the signed JSON body of the text form. Exactly one of a
// non-empty tenant_id or root_scope true is present.
type enrollmentPayload struct {
	RPID         string `json:"rp_id"`
	Account      string `json:"account"`
	TenantID     string `json:"tenant_id,omitempty"`
	RootScope    bool   `json:"root_scope,omitempty"`
	CredentialID string `json:"credential_id"`
	PublicKey    string `json:"public_key"`
}

// KeyFingerprint returns the fingerprint of a PKIX DER public key: the first 80
// bits of its SHA-256, base32 without padding, in four groups of four.
func KeyFingerprint(pkixDER []byte) string {
	sum := sha256.Sum256(pkixDER)
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:fingerprintBytes])
	return s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
}

// NewEnrollmentRequest builds the text form of an enrollment request for the
// key signer holds, for the account named account in the tenant (or root scope)
// scope names, signed by that key. The signer's public key must be ECDSA P-256; a
// non-exportable signer works, the key is never read. account must be
// 1..MaxEnrollmentAccountLen bytes of printable ASCII without whitespace; scope
// must name exactly one of a tenant ID (1..MaxEnrollmentTenantIDLen bytes of the
// same characters) or root scope.
func NewEnrollmentRequest(signer crypto.Signer, rpID, account string, scope EnrollmentScope, credentialID []byte) (text string, req *EnrollmentRequest, err error) {
	der, err := signerPKIX(signer)
	if err != nil {
		return "", nil, err
	}
	if rpID == "" || !credentialIDLenOK(credentialID) {
		return "", nil, errors.New("softauthn: an enrollment request needs an rp id and a credential id")
	}
	if !enrollmentAccountOK(account) {
		return "", nil, errors.New("softauthn: an enrollment request needs an account name of printable ASCII without whitespace")
	}
	if err := scope.Validate(); err != nil {
		return "", nil, err
	}
	p := &enrollmentPayload{
		RPID:         rpID,
		Account:      account,
		TenantID:     scope.TenantID,
		RootScope:    scope.RootScope,
		CredentialID: base64.RawURLEncoding.EncodeToString(credentialID),
		PublicKey:    base64.RawURLEncoding.EncodeToString(der),
	}
	signed, err := encodeEnrollmentPayload(p)
	if err != nil {
		return "", nil, err
	}
	digest := sha256.Sum256([]byte(signed))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return "", nil, fmt.Errorf("softauthn: sign enrollment request: %w", err)
	}
	text = signed + "." + base64.RawURLEncoding.EncodeToString(sig)
	if len(text) > MaxEnrollmentRequestLen {
		return "", nil, errors.New("softauthn: enrollment request is too long")
	}
	return text, newEnrollmentRequest(p, credentialID, der), nil
}

// signerPKIX returns the PKIX DER of signer's public key, which must be ECDSA P-256.
func signerPKIX(signer crypto.Signer) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("softauthn: signer is required")
	}
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || pub == nil || pub.Curve != elliptic.P256() {
		return nil, errors.New("softauthn: signer public key must be ECDSA P-256")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("softauthn: encode public key: %w", err)
	}
	return der, nil
}

func credentialIDLenOK(id []byte) bool {
	return len(id) > 0 && len(id) <= maxCredentialIDLen
}

// enrollmentAccountOK reports whether account is 1..MaxEnrollmentAccountLen bytes,
// each printable ASCII other than space.
func enrollmentAccountOK(account string) bool {
	return printableToken(account, MaxEnrollmentAccountLen)
}

// printableToken reports whether s is 1..max bytes, each printable ASCII other than
// space.
func printableToken(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// encodeEnrollmentPayload returns the signed part of the text form: the prefix and
// the base64url payload.
func encodeEnrollmentPayload(p *enrollmentPayload) (string, error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("softauthn: encode enrollment request: %w", err)
	}
	return EnrollmentRequestPrefix + base64.RawURLEncoding.EncodeToString(payload), nil
}

func newEnrollmentRequest(p *enrollmentPayload, credentialID, der []byte) *EnrollmentRequest {
	return &EnrollmentRequest{
		RPID:         p.RPID,
		Account:      p.Account,
		TenantID:     p.TenantID,
		RootScope:    p.RootScope,
		CredentialID: append([]byte(nil), credentialID...),
		PublicKey:    der,
		Fingerprint:  KeyFingerprint(der),
	}
}

// ParseEnrollmentRequest decodes the text form and verifies that the key it
// carries signed it. Whitespace anywhere in text is ignored, so a request that a
// terminal or chat wrapped still parses. A version 1 request is
// ErrEnrollmentRequestVersion; every other failure is ErrEnrollmentRequestInvalid.
func ParseEnrollmentRequest(text string) (*EnrollmentRequest, error) {
	signed, sig, err := splitEnrollmentText(text)
	if err != nil {
		return nil, err
	}
	p, ok := decodeEnrollmentPayload(strings.TrimPrefix(signed, EnrollmentRequestPrefix))
	if !ok {
		return nil, ErrEnrollmentRequestInvalid
	}
	credID, der, pub, ok := p.decode()
	if !ok {
		return nil, ErrEnrollmentRequestInvalid
	}
	digest := sha256.Sum256([]byte(signed))
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return nil, ErrEnrollmentRequestInvalid
	}
	return newEnrollmentRequest(p, credID, der), nil
}

// splitEnrollmentText strips whitespace and returns the signed part and the
// decoded signature, ErrEnrollmentRequestVersion for a version 1 request and
// ErrEnrollmentRequestInvalid for anything else it cannot split.
func splitEnrollmentText(text string) (signed string, sig []byte, err error) {
	if len(text) > 2*MaxEnrollmentRequestLen {
		return "", nil, ErrEnrollmentRequestInvalid
	}
	compact := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, text)
	if strings.HasPrefix(compact, enrollmentRequestPrefixV1) {
		return "", nil, ErrEnrollmentRequestVersion
	}
	if len(compact) > MaxEnrollmentRequestLen || !strings.HasPrefix(compact, EnrollmentRequestPrefix) {
		return "", nil, ErrEnrollmentRequestInvalid
	}
	signed, sigPart, found := cutLast(compact, ".")
	if !found {
		return "", nil, ErrEnrollmentRequestInvalid
	}
	sig, decErr := base64.RawURLEncoding.DecodeString(sigPart)
	if decErr != nil || len(sig) == 0 {
		return "", nil, ErrEnrollmentRequestInvalid
	}
	return signed, sig, nil
}

// decodeEnrollmentPayload decodes the base64url payload strictly: no unknown
// fields, no trailing data, an rp id, a well-formed account name and exactly one of
// a well-formed tenant ID or root scope.
func decodeEnrollmentPayload(b64 string) (*enrollmentPayload, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, false
	}
	var p enrollmentPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil || dec.More() || p.RPID == "" || !enrollmentAccountOK(p.Account) ||
		(EnrollmentScope{TenantID: p.TenantID, RootScope: p.RootScope}).Validate() != nil {
		return nil, false
	}
	return &p, true
}

// decode returns the payload's credential ID, key DER and P-256 key.
func (p *enrollmentPayload) decode() (credID, der []byte, pub *ecdsa.PublicKey, ok bool) {
	credID, err1 := base64.RawURLEncoding.DecodeString(p.CredentialID)
	der, err2 := base64.RawURLEncoding.DecodeString(p.PublicKey)
	if err1 != nil || err2 != nil || !credentialIDLenOK(credID) {
		return nil, nil, nil, false
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, nil, nil, false
	}
	pub, isEC := parsed.(*ecdsa.PublicKey)
	if !isEC || pub.Curve != elliptic.P256() {
		return nil, nil, nil, false
	}
	return credID, der, pub, true
}

// cutLast splits s around the last sep.
func cutLast(s, sep string) (before, after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}
