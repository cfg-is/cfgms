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
// names its version. It is also part of the signed bytes.
const EnrollmentRequestPrefix = "CFGMS-ENROLL-1."

// MaxEnrollmentRequestLen bounds the text form an enrollment request may have.
const MaxEnrollmentRequestLen = 4096

// MaxEnrollmentAccountLen bounds the account name an enrollment request carries.
const MaxEnrollmentAccountLen = 64

// fingerprintBytes is how much of the SHA-256 of the public key the fingerprint
// shows: 80 bits, 16 base32 characters.
const fingerprintBytes = 10

// ErrEnrollmentRequestInvalid is returned for every malformed or unverifiable
// enrollment request. The message never echoes the input.
var ErrEnrollmentRequestInvalid = errors.New("softauthn: invalid enrollment request")

// EnrollmentRequest is an authenticator's public key and credential ID, bound to
// one relying party and one account name and signed by that key. It holds nothing
// secret: it asks an administrator to approve the key for that account, and only the
// holder of the private key can later register it (ADR-021 Amendment 14).
type EnrollmentRequest struct {
	// RPID is the relying party ID the authenticator is bound to.
	RPID string
	// Account is the username of the account the key is to be approved for. An
	// approval for any other account is refused, so a request seen by an
	// administrator of another tenant cannot be approved there.
	Account string
	// CredentialID is the credential ID the authenticator registers.
	CredentialID []byte
	// PublicKey is the PKIX (SubjectPublicKeyInfo) DER of the P-256 key.
	PublicKey []byte
	// Fingerprint is the short form of the key an operator compares on both sides.
	Fingerprint string
}

// enrollmentPayload is the signed JSON body of the text form.
type enrollmentPayload struct {
	RPID         string `json:"rp_id"`
	Account      string `json:"account"`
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
// key signer holds, for the account named account, signed by that key. The
// signer's public key must be ECDSA P-256; a non-exportable signer works, the key
// is never read. account must be 1..MaxEnrollmentAccountLen bytes of printable
// ASCII without whitespace.
func NewEnrollmentRequest(signer crypto.Signer, rpID, account string, credentialID []byte) (text string, req *EnrollmentRequest, err error) {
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
	signed, err := encodeEnrollmentPayload(rpID, account, credentialID, der)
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
	return text, newEnrollmentRequest(rpID, account, credentialID, der), nil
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
	if account == "" || len(account) > MaxEnrollmentAccountLen {
		return false
	}
	for i := 0; i < len(account); i++ {
		if account[i] <= ' ' || account[i] > '~' {
			return false
		}
	}
	return true
}

// encodeEnrollmentPayload returns the signed part of the text form: the prefix and
// the base64url payload.
func encodeEnrollmentPayload(rpID, account string, credentialID, der []byte) (string, error) {
	payload, err := json.Marshal(enrollmentPayload{
		RPID:         rpID,
		Account:      account,
		CredentialID: base64.RawURLEncoding.EncodeToString(credentialID),
		PublicKey:    base64.RawURLEncoding.EncodeToString(der),
	})
	if err != nil {
		return "", fmt.Errorf("softauthn: encode enrollment request: %w", err)
	}
	return EnrollmentRequestPrefix + base64.RawURLEncoding.EncodeToString(payload), nil
}

func newEnrollmentRequest(rpID, account string, credentialID, der []byte) *EnrollmentRequest {
	return &EnrollmentRequest{
		RPID:         rpID,
		Account:      account,
		CredentialID: append([]byte(nil), credentialID...),
		PublicKey:    der,
		Fingerprint:  KeyFingerprint(der),
	}
}

// ParseEnrollmentRequest decodes the text form and verifies that the key it
// carries signed it. Whitespace anywhere in text is ignored, so a request that a
// terminal or chat wrapped still parses. Every failure is
// ErrEnrollmentRequestInvalid.
func ParseEnrollmentRequest(text string) (*EnrollmentRequest, error) {
	signed, sig, ok := splitEnrollmentText(text)
	if !ok {
		return nil, ErrEnrollmentRequestInvalid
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
	return newEnrollmentRequest(p.RPID, p.Account, credID, der), nil
}

// splitEnrollmentText strips whitespace and returns the signed part and the
// decoded signature.
func splitEnrollmentText(text string) (signed string, sig []byte, ok bool) {
	if len(text) > 2*MaxEnrollmentRequestLen {
		return "", nil, false
	}
	compact := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, text)
	if len(compact) > MaxEnrollmentRequestLen || !strings.HasPrefix(compact, EnrollmentRequestPrefix) {
		return "", nil, false
	}
	signed, sigPart, found := cutLast(compact, ".")
	if !found {
		return "", nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigPart)
	if err != nil || len(sig) == 0 {
		return "", nil, false
	}
	return signed, sig, true
}

// decodeEnrollmentPayload decodes the base64url payload strictly: no unknown
// fields, no trailing data, an rp id and a well-formed account name.
func decodeEnrollmentPayload(b64 string) (*enrollmentPayload, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, false
	}
	var p enrollmentPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil || dec.More() || p.RPID == "" || !enrollmentAccountOK(p.Account) {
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
