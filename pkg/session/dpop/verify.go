// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dpop

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
)

const maxProofBytes = 4096

// Expect is what the verifier knows about the request the proof arrived with.
type Expect struct {
	Method     string    // the request's method
	URL        string    // the absolute URL the server was asked for (scheme://host[:port]/path)
	Token      string    // the session token or cookie value the request carries; "" for a request with none
	Now        time.Time // the verifier's clock
	Algorithms []string  // accepted "alg" values; empty refuses everything
}

// Verified is a proof that passed every stateless check.
type Verified struct {
	Thumbprint string    // RFC 7638 thumbprint of the key in the proof's "jwk" header
	Algorithm  string    // the proof's "alg"
	ID         string    // "jti"
	IssuedAt   time.Time // "iat"
	ExpiresAt  time.Time // IssuedAt + MaxAge: the last instant the proof is accepted
}

type object map[string]json.RawMessage

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidProof}, args...)...)
}

var (
	errNotBase64URL = errors.New("not base64url")
	errNotObject    = errors.New("not a JSON object")
	errTrailing     = errors.New("trailing data after the object")
)

// decodePart decodes one strict unpadded base64url part. The alphabet is
// checked first because the strict decoder still skips CR and LF.
func decodePart(part string) ([]byte, error) {
	for i := 0; i < len(part); i++ {
		if !isBase64URL(rune(part[i])) {
			return nil, errNotBase64URL
		}
	}
	return b64.Strict().DecodeString(part)
}

func decodeObject(part, what string) (object, error) {
	raw, err := decodePart(part)
	if err != nil {
		return nil, refuse("%s is not base64url", what)
	}
	o, err := decodeUnique(raw)
	if err != nil {
		return nil, refuse("%s: %v", what, err)
	}
	return o, nil
}

// decodeUnique decodes a JSON object whose member names are all distinct and
// that is followed by nothing. json.Unmarshal would silently keep the last of
// two equal names, so a verifier and another parser could read different values.
func decodeUnique(raw []byte) (object, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errNotObject
	}
	o := object{}
	for dec.More() {
		if err := readMember(dec, o); err != nil {
			return nil, err
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errNotObject
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errTrailing
	}
	return o, nil
}

func readMember(dec *json.Decoder, o object) error {
	tok, err := dec.Token()
	key, ok := tok.(string)
	if err != nil || !ok {
		return errNotObject
	}
	if _, dup := o[key]; dup {
		return errors.New("duplicate member")
	}
	var val json.RawMessage
	if err := dec.Decode(&val); err != nil {
		return errNotObject
	}
	o[key] = val
	return nil
}

// str returns the member as a JSON string; absent or non-string members are refused.
func (o object) str(name string) (string, error) {
	raw, ok := o[name]
	if !ok {
		return "", refuse("%s missing", name)
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", refuse("%s is not a string", name)
	}
	return v, nil
}

// Verify checks proof against exp. It does not know sessions and keeps no
// state: the caller compares Thumbprint with the session's key and refuses a
// reused ID. Every refusal is an error for which errors.Is(err,
// ErrInvalidProof) is true; the wrapped reason is for server-side logs only.
func Verify(proof string, exp Expect) (*Verified, error) {
	if len(proof) > maxProofBytes {
		return nil, refuse("proof too long")
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return nil, refuse("not three parts")
	}
	h, err := decodeObject(parts[0], "header")
	if err != nil {
		return nil, err
	}
	c, err := decodeObject(parts[1], "claims")
	if err != nil {
		return nil, err
	}
	s, err := checkHeader(h, exp.Algorithms)
	if err != nil {
		return nil, err
	}
	pub, err := parseJWK(h, s)
	if err != nil {
		return nil, err
	}
	if err := checkSignature(pub, s, parts); err != nil {
		return nil, err
	}
	return checkClaims(c, exp, pub, s)
}

func checkHeader(h object, algorithms []string) (*suite, error) {
	typ, err := h.str("typ")
	if err != nil {
		return nil, err
	}
	if typ != proofType {
		return nil, refuse("typ is not %s", proofType)
	}
	alg, err := h.str("alg")
	if err != nil {
		return nil, err
	}
	if !slices.Contains(algorithms, alg) {
		return nil, refuse("alg not accepted")
	}
	if _, ok := h["crit"]; ok {
		return nil, refuse("crit present")
	}
	s := suiteForAlg(alg)
	if s == nil {
		return nil, refuse("alg unsupported")
	}
	return s, nil
}

// jwkPrivateMembers are the JWK members that carry private or secret key
// material (RFC 7518 sections 6.2.2, 6.3.2 and 6.4); a proof carrying any of
// them is refused rather than ignored.
var jwkPrivateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

func parseJWK(h object, s *suite) (*ecdsa.PublicKey, error) {
	raw, ok := h["jwk"]
	if !ok {
		return nil, refuse("jwk missing")
	}
	k, err := decodeUnique(raw)
	if err != nil {
		return nil, refuse("jwk: %v", err)
	}
	if err := checkJWKShape(k, s); err != nil {
		return nil, err
	}
	x, err := k.coordinate("x", s.size)
	if err != nil {
		return nil, err
	}
	y, err := k.coordinate("y", s.size)
	if err != nil {
		return nil, err
	}
	point := append(append([]byte{0x04}, x...), y...)
	pub, err := ecdsa.ParseUncompressedPublicKey(s.curve, point)
	if err != nil {
		return nil, refuse("jwk point is not on the curve")
	}
	return pub, nil
}

func checkJWKShape(k object, s *suite) error {
	for _, m := range jwkPrivateMembers {
		if _, present := k[m]; present {
			return refuse("jwk carries private key material")
		}
	}
	if kty, err := k.str("kty"); err != nil || kty != keyType {
		return refuse("jwk kty is not EC")
	}
	if crv, err := k.str("crv"); err != nil || crv != s.crv {
		return refuse("jwk crv does not match alg")
	}
	return nil
}

func (o object) coordinate(name string, size int) ([]byte, error) {
	v, err := o.str(name)
	if err != nil {
		return nil, err
	}
	b, err := decodePart(v)
	if err != nil {
		return nil, refuse("jwk %s is not base64url", name)
	}
	if len(b) != size {
		return nil, refuse("jwk %s has the wrong size", name)
	}
	return b, nil
}

// checkSignature verifies the raw r||s signature over the exact received
// signing input bytes, so no re-encoding of header or claims is trusted.
func checkSignature(pub *ecdsa.PublicKey, s *suite, parts []string) error {
	sig, err := decodePart(parts[2])
	if err != nil {
		return refuse("signature is not base64url")
	}
	if len(sig) != 2*s.size {
		return refuse("signature has the wrong size")
	}
	r := new(big.Int).SetBytes(sig[:s.size])
	sv := new(big.Int).SetBytes(sig[s.size:])
	digest := s.digest([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest, r, sv) {
		return refuse("signature does not verify")
	}
	return nil
}

func checkClaims(c object, exp Expect, pub *ecdsa.PublicKey, s *suite) (*Verified, error) {
	if err := checkBinding(c, exp); err != nil {
		return nil, err
	}
	iat, err := checkIssuedAt(c, exp.Now)
	if err != nil {
		return nil, err
	}
	jti, err := checkID(c)
	if err != nil {
		return nil, err
	}
	if err := checkTokenHash(c, exp.Token); err != nil {
		return nil, err
	}
	tp, err := Thumbprint(pub)
	if err != nil {
		return nil, refuse("thumbprint: %v", err)
	}
	return &Verified{Thumbprint: tp, Algorithm: s.alg, ID: jti, IssuedAt: iat, ExpiresAt: iat.Add(MaxAge)}, nil
}

// checkBinding ties the proof to the request's method and URL.
func checkBinding(c object, exp Expect) error {
	htm, err := c.str("htm")
	if err != nil {
		return err
	}
	if exp.Method == "" || htm != exp.Method {
		return refuse("htm does not match")
	}
	htu, err := c.str("htu")
	if err != nil {
		return err
	}
	want, err := normalizeURL(exp.URL)
	if err != nil {
		return refuse("expected url: %v", err)
	}
	got, err := normalizeURL(htu)
	if err != nil || got != want {
		return refuse("htu does not match")
	}
	return nil
}

func checkIssuedAt(c object, now time.Time) (time.Time, error) {
	raw, ok := c["iat"]
	if !ok {
		return time.Time{}, refuse("iat missing")
	}
	secs, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return time.Time{}, refuse("iat is not an integer")
	}
	if secs < -1<<40 || secs > 1<<40 {
		return time.Time{}, refuse("iat out of range")
	}
	iat := time.Unix(secs, 0)
	if iat.Before(now.Add(-MaxAge)) || iat.After(now.Add(MaxFuture)) {
		return time.Time{}, refuse("iat outside the accepted window")
	}
	return iat, nil
}

func checkID(c object) (string, error) {
	jti, err := c.str("jti")
	if err != nil {
		return "", err
	}
	if len(jti) < 22 || len(jti) > 128 {
		return "", refuse("jti has the wrong length")
	}
	for _, r := range jti {
		if !isBase64URL(r) {
			return "", refuse("jti has a character outside base64url")
		}
	}
	return jti, nil
}

func isBase64URL(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
}

// checkTokenHash binds the proof to the session token the request carries; a
// request with no token must not carry an ath either.
func checkTokenHash(c object, token string) error {
	_, present := c["ath"]
	if token == "" {
		if present {
			return refuse("ath present for a request with no token")
		}
		return nil
	}
	ath, err := c.str("ath")
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(ath), []byte(TokenHash(token))) != 1 {
		return refuse("ath does not match")
	}
	return nil
}
