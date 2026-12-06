// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
)

// The cfg CLI keeps the device key of each stored session in the Secure Enclave
// when the process can hold one there (ADR-014 Amendment 1, A1.2). Each session
// has its own P-256 key under its own application tag, in the user's
// data-protection keychain, created with the same attributes as the steward's
// machine key (secAPI.create): non-exportable, usable for signing only, and
// available after first unlock on this device only. These keys never use the
// steward's tags, and UserKeysSupported stays false on macOS: the authenticator
// does not use the Secure Enclave.

// EnclaveUserKeyTagPrefix starts the application tag of every cfg session key. A
// tag is this prefix followed by 32 lower-case hex characters.
const EnclaveUserKeyTagPrefix = "io.cfgms.cfg.session-key."

// enclaveTagRandomBytes is the number of random bytes in a tag (32 hex characters).
const enclaveTagRandomBytes = 16

// ErrEnclaveUserKeyNotFound means no key is stored under the tag: it was deleted,
// or the keychain it lived in is not this user's on this device.
var ErrEnclaveUserKeyNotFound = errors.New("no Secure Enclave session key is stored under this tag")

// errEnclaveTag refuses a tag that is not a cfg session key tag.
var errEnclaveTag = errors.New("not a cfg session key tag")

// enclaveSecAPI resolves the Security framework. Tests replace it to count calls.
var enclaveSecAPI = loadSecAPI

// newEnclaveTag returns a fresh tag. Tests replace it to learn the tag a create used.
var newEnclaveTag = randomEnclaveTag

func randomEnclaveTag() (string, error) {
	var b [enclaveTagRandomBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("session key tag: %w", err)
	}
	return EnclaveUserKeyTagPrefix + hex.EncodeToString(b[:]), nil
}

// validateEnclaveTag accepts exactly EnclaveUserKeyTagPrefix plus 32 lower-case
// hex characters. It runs before any Security framework call.
func validateEnclaveTag(tag string) error {
	rest, ok := strings.CutPrefix(tag, EnclaveUserKeyTagPrefix)
	if !ok || len(rest) != 2*enclaveTagRandomBytes {
		return errEnclaveTag
	}
	for _, c := range rest {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return errEnclaveTag
		}
	}
	return nil
}

// enclaveUserClass is the key class of a cfg session key: Secure Enclave,
// persistent, under its own tag.
func enclaveUserClass(tag string) keyClass {
	return keyClass{secureEnclave: true, permanent: true, tag: tag}
}

// enclaveUnavailable wraps err as ErrUserKeyUnavailable, keeping err reachable.
func enclaveUnavailable(err error) error {
	return fmt.Errorf("%w: the Secure Enclave: %w", ErrUserKeyUnavailable, err)
}

// EnclaveUserKey is a cfg session key in the Secure Enclave. It holds a reference
// to the key, never key bytes. It implements crypto.Signer for ES256: Sign takes
// a 32-byte SHA-256 digest and returns an ASN.1 DER signature.
type EnclaveUserKey struct {
	api *secAPI
	key uintptr // retained SecKeyRef, released when the EnclaveUserKey is collected
	pub *ecdsa.PublicKey
	tag string

	// mu serializes signatures, as the steward's key store does.
	mu sync.Mutex
}

var _ crypto.Signer = (*EnclaveUserKey)(nil)

// newEnclaveUserKey takes ownership of the retained key ref.
func newEnclaveUserKey(api *secAPI, key uintptr, pub *ecdsa.PublicKey, tag string) *EnclaveUserKey {
	k := &EnclaveUserKey{api: api, key: key, pub: pub, tag: tag}
	runtime.AddCleanup(k, func(ref uintptr) { api.cfRelease(ref) }, key)
	return k
}

// CreateEnclaveUserKey creates a new session key in the Secure Enclave under a
// fresh tag and proves it (reload by tag, sign, verify) before returning it; a
// key that fails the proof is deleted. When this process cannot hold a Secure
// Enclave key (the framework does not load, the binary lacks the entitlement,
// the Mac has no enclave) the error wraps ErrUserKeyUnavailable.
func CreateEnclaveUserKey() (*EnclaveUserKey, error) {
	api, err := enclaveSecAPI()
	if err != nil {
		return nil, enclaveUnavailable(err)
	}
	tag, err := newEnclaveTag()
	if err != nil {
		return nil, err
	}
	c := enclaveUserClass(tag)
	key, pub, err := api.createChecked(c, tag, func(key uintptr, pub *ecdsa.PublicKey) error {
		return api.selfTest(c, tag, key, pub)
	})
	if err != nil {
		if keyCannotExist(err) {
			return nil, enclaveUnavailable(err)
		}
		return nil, fmt.Errorf("session key in the Secure Enclave: %w", err)
	}
	return newEnclaveUserKey(api, key, pub, tag), nil
}

// OpenEnclaveUserKey returns the session key stored under tag. A tag that is not
// a cfg session key tag is refused before any Security framework call; a key
// that is not there is ErrEnclaveUserKeyNotFound.
func OpenEnclaveUserKey(tag string) (*EnclaveUserKey, error) {
	if err := validateEnclaveTag(tag); err != nil {
		return nil, err
	}
	api, err := enclaveSecAPI()
	if err != nil {
		return nil, enclaveUnavailable(err)
	}
	key, err := api.lookup(enclaveUserClass(tag), tag)
	if err != nil {
		return nil, fmt.Errorf("session key in the Secure Enclave: %w", err)
	}
	if key == 0 {
		return nil, ErrEnclaveUserKeyNotFound
	}
	pub, err := api.publicKey(key)
	if err != nil {
		api.cfRelease(key)
		return nil, fmt.Errorf("session key in the Secure Enclave: %w", err)
	}
	return newEnclaveUserKey(api, key, pub, tag), nil
}

// DeleteEnclaveUserKey deletes the session key stored under tag. A tag that is not
// a cfg session key tag is refused before any Security framework call. A key that
// does not exist, or a host that cannot hold one, is not an error.
func DeleteEnclaveUserKey(tag string) error {
	if err := validateEnclaveTag(tag); err != nil {
		return err
	}
	api, err := enclaveSecAPI()
	if err != nil {
		return nil
	}
	if err := api.remove(enclaveUserClass(tag), tag); err != nil && !keyCannotExist(err) {
		return fmt.Errorf("delete Secure Enclave session key: %w", err)
	}
	return nil
}

// Tag returns the application tag the key is stored under, to be recorded and
// passed to OpenEnclaveUserKey and DeleteEnclaveUserKey.
func (k *EnclaveUserKey) Tag() string { return k.tag }

// Public returns the *ecdsa.PublicKey (P-256).
func (k *EnclaveUserKey) Public() crypto.PublicKey { return k.pub }

// Sign signs a 32-byte SHA-256 digest and returns an ASN.1 DER signature. The
// digest is signed as it is; nothing is hashed again. Any other hash is refused.
func (k *EnclaveUserKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("session key in the Secure Enclave: only SHA-256 digests are signed")
	}
	if len(digest) != crypto.SHA256.Size() {
		return nil, fmt.Errorf("session key in the Secure Enclave: digest must be 32 bytes, got %d", len(digest))
	}
	k.mu.Lock()
	sig, err := k.api.sign(k.key, digest)
	k.mu.Unlock()
	// The key ref must stay retained until SecKeyCreateSignature returns.
	runtime.KeepAlive(k)
	return sig, err
}
