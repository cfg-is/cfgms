// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package dpop makes and verifies DPoP proofs (RFC 9449 section 4.2, narrowed
// to ECDSA P-256 and P-384 keys carried in the proof's jwk header) with the
// standard library only. A controller uses Verify to decide whether a session
// token was presented by the device that holds a private key.
package dpop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
)

const (
	// HeaderName is the HTTP request header that carries the proof.
	HeaderName = "DPoP"
	// AuthScheme is the Authorization scheme for a bound bearer session.
	AuthScheme = "DPoP"
	// AlgES256 is the JWS algorithm for ECDSA P-256 with SHA-256.
	AlgES256 = "ES256"
	// AlgES384 is the JWS algorithm for ECDSA P-384 with SHA-384.
	AlgES384 = "ES384"
	// MaxAge is how far in the past a proof's iat may be.
	MaxAge = 60 * time.Second
	// MaxFuture is how far in the future a proof's iat may be, by the verifier's clock.
	MaxFuture = 5 * time.Second

	proofType = "dpop+jwt"
	keyType   = "EC"
)

// ErrInvalidProof is the one error Verify returns for every refusal. Verify
// wraps it with a short reason for server-side debug logs; callers must not
// show the reason to the client.
var ErrInvalidProof = errors.New("dpop: invalid proof")

var b64 = base64.RawURLEncoding

// suite is everything that depends on the algorithm: curve, JWK curve name,
// coordinate width and digest.
type suite struct {
	alg    string
	crv    string
	curve  elliptic.Curve
	size   int
	digest func([]byte) []byte
	hashID crypto.Hash
}

var (
	suiteES256 = &suite{AlgES256, "P-256", elliptic.P256(), 32, sum256, crypto.SHA256}
	suiteES384 = &suite{AlgES384, "P-384", elliptic.P384(), 48, sum384, crypto.SHA384}
)

func sum256(b []byte) []byte { d := sha256.Sum256(b); return d[:] }

func sum384(b []byte) []byte { d := sha512.Sum384(b); return d[:] }

func suiteForAlg(alg string) *suite {
	switch alg {
	case AlgES256:
		return suiteES256
	case AlgES384:
		return suiteES384
	}
	return nil
}

func suiteForKey(pub crypto.PublicKey) (*suite, *ecdsa.PublicKey, error) {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k == nil || k.Curve == nil {
		return nil, nil, errors.New("dpop: public key is not an ECDSA P-256 or P-384 key")
	}
	switch k.Curve {
	case elliptic.P256():
		return suiteES256, k, nil
	case elliptic.P384():
		return suiteES384, k, nil
	}
	return nil, nil, errors.New("dpop: public key is not an ECDSA P-256 or P-384 key")
}

// AlgorithmFor returns the JWS algorithm for a public key: ES256 for an ECDSA
// P-256 key, ES384 for P-384. Any other key is an error.
func AlgorithmFor(pub crypto.PublicKey) (string, error) {
	s, _, err := suiteForKey(pub)
	if err != nil {
		return "", err
	}
	return s.alg, nil
}

// coordinates returns the fixed-width x and y of a key after checking that the
// point is on the curve.
func coordinates(s *suite, k *ecdsa.PublicKey) (x, y []byte, err error) {
	raw, err := k.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("dpop: invalid public key: %w", err)
	}
	return raw[1 : 1+s.size], raw[1+s.size:], nil
}

func thumbprintOf(crv string, x, y []byte) string {
	canonical := `{"crv":"` + crv + `","kty":"EC","x":"` + b64.EncodeToString(x) + `","y":"` + b64.EncodeToString(y) + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return b64.EncodeToString(sum[:])
}

// Thumbprint returns the RFC 7638 SHA-256 JWK thumbprint of pub, base64url
// without padding.
func Thumbprint(pub *ecdsa.PublicKey) (string, error) {
	s, k, err := suiteForKey(pub)
	if err != nil {
		return "", err
	}
	x, y, err := coordinates(s, k)
	if err != nil {
		return "", err
	}
	return thumbprintOf(s.crv, x, y), nil
}

// TokenHash returns the "ath" value for a session token or cookie value:
// base64url (no padding) of SHA-256 of the ASCII token.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return b64.EncodeToString(sum[:])
}

// normalizeURL reduces a URL to the form compared as "htu": lower-case scheme
// and host, default port dropped, escaped path ("/" when empty), no userinfo,
// query or fragment. Both the signer and the verifier use it, so a proof is
// bound to scheme, host, port and path.
func normalizeURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("url does not parse")
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "https" && scheme != "http") || u.Opaque != "" {
		return "", errors.New("url is not an absolute http(s) url")
	}
	if u.User != nil {
		return "", errors.New("url carries userinfo")
	}
	authority, err := normalizeAuthority(u, scheme)
	if err != nil {
		return "", err
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + authority + path, nil
}

func normalizeAuthority(u *url.URL, scheme string) (string, error) {
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("url has no host")
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port == "" || (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		return host, nil
	}
	return host + ":" + port, nil
}

// Request describes the HTTP request a proof is made for.
type Request struct {
	Method string    // "htm"
	URL    string    // absolute request URL; query and fragment are dropped for "htu"
	Token  string    // session token or cookie value sent with the request; "" when none (then no "ath" claim)
	Time   time.Time // "iat"; the caller passes the controller's time. Zero is an error.
}

type jwk struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type header struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
	JWK jwk    `json:"jwk"`
}

type claims struct {
	HTM string `json:"htm"`
	HTU string `json:"htu"`
	IAT int64  `json:"iat"`
	JTI string `json:"jti"`
	ATH string `json:"ath,omitempty"`
}

func newClaims(req Request) (*claims, error) {
	if req.Method == "" {
		return nil, errors.New("dpop: empty method")
	}
	if req.Time.IsZero() {
		return nil, errors.New("dpop: zero time")
	}
	htu, err := normalizeURL(req.URL)
	if err != nil {
		return nil, fmt.Errorf("dpop: %w", err)
	}
	id := make([]byte, 24)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("dpop: random jti: %w", err)
	}
	c := &claims{HTM: req.Method, HTU: htu, IAT: req.Time.Unix(), JTI: b64.EncodeToString(id)}
	if req.Token != "" {
		c.ATH = TokenHash(req.Token)
	}
	return c, nil
}

// rawSignature converts an ASN.1 DER ECDSA signature to the fixed-size r||s
// form JWS requires.
func rawSignature(der []byte, size int) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil {
		return nil, errors.New("dpop: signer returned a malformed signature")
	}
	if sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > size*8 || sig.S.BitLen() > size*8 {
		return nil, errors.New("dpop: signer returned an out-of-range signature")
	}
	out := make([]byte, 2*size)
	sig.R.FillBytes(out[:size])
	sig.S.FillBytes(out[size:])
	return out, nil
}

func encodeJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("dpop: encode: %w", err)
	}
	return b64.EncodeToString(raw), nil
}

// Sign makes a proof for req with signer. signer.Public() must be an ECDSA
// P-256 or P-384 key. signer.Sign is called with the SHA-256 (ES256) or SHA-384
// (ES384) digest of the signing input and crypto.SHA256 / crypto.SHA384 as
// opts, and must return an ASN.1 DER ECDSA signature; Sign converts it to the
// fixed-size raw r||s form JWS requires.
func Sign(signer crypto.Signer, req Request) (string, error) {
	if signer == nil {
		return "", errors.New("dpop: nil signer")
	}
	s, pub, err := suiteForKey(signer.Public())
	if err != nil {
		return "", err
	}
	x, y, err := coordinates(s, pub)
	if err != nil {
		return "", err
	}
	c, err := newClaims(req)
	if err != nil {
		return "", err
	}
	h := header{Typ: proofType, Alg: s.alg, JWK: jwk{Crv: s.crv, Kty: keyType, X: b64.EncodeToString(x), Y: b64.EncodeToString(y)}}
	hPart, err := encodeJSON(h)
	if err != nil {
		return "", err
	}
	cPart, err := encodeJSON(c)
	if err != nil {
		return "", err
	}
	input := hPart + "." + cPart
	der, err := signer.Sign(rand.Reader, s.digest([]byte(input)), s.hashID)
	if err != nil {
		return "", fmt.Errorf("dpop: sign: %w", err)
	}
	raw, err := rawSignature(der, s.size)
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(raw), nil
}
