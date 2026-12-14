// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// userKeyNamePrefix namespaces the per-user keys CreateUserKey makes. The full
// name appends a random suffix, so each key has its own name and deleting one
// never touches another.
const userKeyNamePrefix = "cfgms-user-key-"

// userKeySuffixBytes is the size of the random part of a user key name.
const userKeySuffixBytes = 16

// PlatformCryptoProvider is the CNG provider CreatePlatformUserKey keeps its
// keys in, as Provider reports it and OpenUserKey expects it.
const PlatformCryptoProvider = platformCryptoProvider

// userKeyProviders is the order CreateUserKey tries: the Platform Crypto
// Provider (TPM) first, then the Software Key Storage Provider. Both keep the
// private key inside the provider, where it cannot be read back out.
var userKeyProviders = []string{platformCryptoProvider, softwareKeyStorageProvider}

// Transient TPM statuses: the TPM was busy or interrupted and the same call may
// succeed when made again.
const (
	tpm20ECanceled = 0x80280909 // TPM_20_E_CANCELED
	tpm20EYielded  = 0x80280908 // TPM_20_E_YIELDED
	tpm20ERetry    = 0x80280922 // TPM_20_E_RETRY
)

// userKeySignAttempts is how many times Sign tries in total when the TPM
// answers with a transient status.
const userKeySignAttempts = 5

// userKeySignRetryWaits are the waits before the second and later attempts.
var userKeySignRetryWaits = []time.Duration{
	20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond, 160 * time.Millisecond,
}

// userKeySignMu serializes the CNG calls of every UserKeySigner.Sign in the
// process. It is one lock for all signers, since OpenUserKey returns a new value
// for each call and the TPM fails concurrent use of one key.
var userKeySignMu sync.Mutex

// ErrUserKeyUnavailable means no platform key provider can hold a user key on
// this host. The caller may fall back to another way of keeping its key.
var ErrUserKeyUnavailable = errors.New("no platform key provider is available")

// ErrUserKeyUnsupported means this OS has no platform user-key support. It is
// never returned on Windows.
var ErrUserKeyUnsupported = errors.New("platform user keys are not supported on this OS")

// ErrUserKeyCurveUnsupported means the platform key provider can hold a key but
// not one on the curve asked for. The caller may try another curve.
var ErrUserKeyCurveUnsupported = errors.New("the platform key provider does not support this curve")

// UserKeysSupported reports whether CreateUserKey can be used on this OS.
func UserKeysSupported() bool { return true }

// userKeyConfig is the CNG configuration of a user key in provider: a per-user
// key (no NCRYPT_MACHINE_KEY_FLAG) under userKeyNamePrefix.
func userKeyConfig(provider string) cngKeyConfig {
	return cngKeyConfig{provider: provider, keyPrefix: userKeyNamePrefix, machine: false}
}

// validateUserKeyRef checks a provider and key name read back from storage
// before either is passed to CNG.
func validateUserKeyRef(provider, keyName string) error {
	known := false
	for _, p := range userKeyProviders {
		if p == provider {
			known = true
		}
	}
	if !known {
		return fmt.Errorf("unknown key provider %q", provider)
	}
	suffix, ok := strings.CutPrefix(keyName, userKeyNamePrefix)
	if !ok || len(suffix) != 2*userKeySuffixBytes {
		return fmt.Errorf("invalid user key name %q", keyName)
	}
	if _, err := hex.DecodeString(suffix); err != nil || strings.ToLower(suffix) != suffix {
		return fmt.Errorf("invalid user key name %q", keyName)
	}
	return nil
}

// UserKeySigner is a crypto.Signer whose P-256 or P-384 private key is a persisted,
// non-exportable, sign-only key of the calling user in a CNG key storage
// provider. The private key bytes never exist in this process. Provider and
// key handles are opened per operation and freed before it returns. Sign runs
// one signature at a time per process, across every UserKeySigner, and retries a
// bounded number of times when the TPM answers with a transient status.
//
// No CNG call returns the private key. In the Platform Crypto Provider it never
// leaves the TPM. The Software Key Storage Provider enforces the export policy
// itself and persists the key under the user's DPAPI, so a same-user process
// that decrypts that file directly can recover it. Neither provider stops
// another process running as the same user asking the provider to sign.
type UserKeySigner struct {
	cfg  cngKeyConfig
	name string
	pub  *ecdsa.PublicKey
}

var _ crypto.Signer = (*UserKeySigner)(nil)

// CreateUserKey creates a new user key in the first provider that can hold
// one, proves it signs, and returns its signer. The Platform Crypto Provider is
// passed over for any failure, since a host without a usable TPM fails in
// several ways. The Software Key Storage Provider is the last resort: if it
// cannot be opened the result is ErrUserKeyUnavailable; any other failure there
// is returned as it is. A key that fails its self-test is deleted.
func CreateUserKey() (*UserKeySigner, error) {
	if err := loadNCrypt(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUserKeyUnavailable, err)
	}
	name, err := newUserKeyName()
	if err != nil {
		return nil, err
	}

	var passed []error
	for _, provider := range userKeyProviders {
		s, err := createUserKeyIn(userKeyConfig(provider), name)
		if err == nil {
			return s, nil
		}
		var openErr *providerOpenError
		if provider == platformCryptoProvider || errors.As(err, &openErr) {
			passed = append(passed, err)
			continue
		}
		return nil, err
	}
	return nil, fmt.Errorf("%w: %w", ErrUserKeyUnavailable, errors.Join(passed...))
}

// CreatePlatformUserKey creates a new user key on curve (P-256 or P-384) in the
// Platform Crypto Provider only, proves it signs, and returns its signer. The key
// is per-user, non-exportable and sign-only, and persists until DeleteUserKey; a
// key that fails its self-test is deleted. The Software Key Storage Provider is
// never used: it keeps the private key in a file of the user profile.
//
// It returns ErrUserKeyUnavailable (wrapped) when the provider cannot be opened
// or cannot hold a key on this host (no usable TPM), and
// ErrUserKeyCurveUnsupported (wrapped) when the provider refuses the curve's
// algorithm. Any other failure is returned as it is.
func CreatePlatformUserKey(curve elliptic.Curve) (*UserKeySigner, error) {
	if _, err := curveSpec(curve); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUserKeyCurveUnsupported, err)
	}
	if err := loadNCrypt(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUserKeyUnavailable, err)
	}
	name, err := newUserKeyName()
	if err != nil {
		return nil, err
	}
	c := userKeyConfig(platformCryptoProvider)
	c.curve = curve
	s, err := createUserKeyIn(c, name)
	if err != nil {
		return nil, classifyPlatformKeyError(err)
	}
	return s, nil
}

// classifyPlatformKeyError maps a failed platform key creation to the sentinel
// the caller acts on. A provider that cannot open, a status meaning it cannot
// hold a key, or a host whose TPM Base Services report no TPM is unavailable; a
// status naming the algorithm is an unsupported curve; anything else is returned
// as it is.
func classifyPlatformKeyError(err error) error {
	var openErr *providerOpenError
	switch {
	case errors.As(err, &openErr), keyCannotExist(err), !hostHasTPM():
		return fmt.Errorf("%w: %w", ErrUserKeyUnavailable, err)
	case algorithmNotSupported(err):
		return fmt.Errorf("%w: %w", ErrUserKeyCurveUnsupported, err)
	}
	return err
}

var procTbsiGetDeviceInfo = windows.NewLazySystemDLL("tbs.dll").NewProc("Tbsi_GetDeviceInfo")

// hostHasTPM asks the TPM Base Services whether this host has a TPM.
func hostHasTPM() bool {
	if procTbsiGetDeviceInfo.Find() != nil {
		return false
	}
	var info [4]uint32 // TPM_DEVICE_INFO
	r, _, _ := procTbsiGetDeviceInfo.Call(unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info[0])))
	return r == 0
}

// newUserKeyName returns a new user key name: userKeyNamePrefix and a random
// suffix.
func newUserKeyName() (string, error) {
	var b [userKeySuffixBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate user key name: %w", err)
	}
	return userKeyNamePrefix + hex.EncodeToString(b[:]), nil
}

// providerOpenError is a provider that could not be opened at all.
type providerOpenError struct{ err error }

func (e *providerOpenError) Error() string { return e.err.Error() }
func (e *providerOpenError) Unwrap() error { return e.err }

// createUserKeyIn creates, self-tests (reopen by name, sign, verify) and returns
// the user key name configured by c. On any failure the key is deleted.
func createUserKeyIn(c cngKeyConfig, name string) (*UserKeySigner, error) {
	prov, err := openProvider(c.provider)
	if err != nil {
		return nil, &providerOpenError{err: fmt.Errorf("open %s: %w", c.provider, err)}
	}
	defer freeObject(prov)
	pub, err := c.createTested(prov, name)
	if err != nil {
		return nil, fmt.Errorf("create user key in %s: %w", c.provider, err)
	}
	return &UserKeySigner{cfg: c, name: name, pub: pub}, nil
}

// OpenUserKey opens the user key keyName in provider, as recorded from an
// earlier CreateUserKey or CreatePlatformUserKey. The key may be P-256 or P-384.
func OpenUserKey(provider, keyName string) (*UserKeySigner, error) {
	if err := validateUserKeyRef(provider, keyName); err != nil {
		return nil, err
	}
	c := userKeyConfig(provider)
	prov, err := openProvider(provider)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", provider, err)
	}
	defer freeObject(prov)
	h, err := c.openKey(prov, keyName)
	if isKeyNotFound(err) {
		return nil, fmt.Errorf("user key %s not found in %s", keyName, provider)
	}
	if err != nil {
		return nil, fmt.Errorf("open user key: %w", err)
	}
	defer freeObject(h)
	pub, err := publicKeyOf(h)
	if err != nil {
		return nil, fmt.Errorf("read user key public key: %w", err)
	}
	c.curve = pub.Curve
	return &UserKeySigner{cfg: c, name: keyName, pub: pub}, nil
}

// DeleteUserKey deletes the user key keyName from provider. A key that does not
// exist is not an error, and neither is a provider that cannot load or cannot
// hold a key at all: as in removeCNGKeys, there is then nothing to remove. A
// provider or name that is not one CreateUserKey makes is refused.
func DeleteUserKey(provider, keyName string) error {
	if err := validateUserKeyRef(provider, keyName); err != nil {
		return err
	}
	c := userKeyConfig(provider)
	prov, err := openProvider(provider)
	if err != nil {
		return nil
	}
	defer freeObject(prov)
	if err := c.deleteKey(prov, keyName); err != nil && !keyCannotExist(err) {
		return fmt.Errorf("delete user key: %w", err)
	}
	return nil
}

// KeyName is the CNG name of the key, to be recorded for OpenUserKey.
func (s *UserKeySigner) KeyName() string { return s.name }

// Provider is the CNG provider holding the key, to be recorded for OpenUserKey.
func (s *UserKeySigner) Provider() string { return s.cfg.provider }

// Public returns the *ecdsa.PublicKey.
func (s *UserKeySigner) Public() crypto.PublicKey { return s.pub }

// Sign signs a digest in the provider and returns ASN.1 DER: a 32-byte SHA-256
// digest for a P-256 key, a 48-byte SHA-384 digest for a P-384 key. rand is
// unused: the provider supplies its own randomness.
func (s *UserKeySigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	cv, err := curveSpec(s.pub.Curve)
	if err != nil {
		return nil, err
	}
	if opts == nil || opts.HashFunc() != cv.hash {
		return nil, fmt.Errorf("user key signs %s digests only", cv.hash)
	}
	if len(digest) != cv.hash.Size() {
		return nil, fmt.Errorf("digest must be %d bytes, got %d", cv.hash.Size(), len(digest))
	}
	return retryTransientTPM(func() ([]byte, error) { return s.signOnce(digest, cv.size) })
}

// signOnce makes one signature attempt with userKeySignMu held: open the
// provider, open the key, sign, free both handles.
func (s *UserKeySigner) signOnce(digest []byte, size int) ([]byte, error) {
	userKeySignMu.Lock()
	defer userKeySignMu.Unlock()
	prov, err := openProvider(s.cfg.provider)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", s.cfg.provider, err)
	}
	defer freeObject(prov)
	h, err := s.cfg.openKey(prov, s.name)
	if err != nil {
		return nil, fmt.Errorf("open user key: %w", err)
	}
	defer freeObject(h)
	return signDigest(h, digest, size)
}

// transientTPMStatus reports whether err carries a SECURITY_STATUS meaning the
// TPM was busy or interrupted, so the same call may succeed when made again.
func transientTPMStatus(err error) bool {
	switch cngStatus(err) {
	case tpm20ECanceled, tpm20EYielded, tpm20ERetry, nteDeviceNotReady:
		return true
	}
	return false
}

// retryTransientTPM runs op up to userKeySignAttempts times. It runs op again,
// after the next wait of userKeySignRetryWaits, only after a transient TPM
// status; any other error is returned at once. When every attempt fails with a
// transient status the last error is returned, wrapped with the attempt count.
func retryTransientTPM(op func() ([]byte, error)) ([]byte, error) {
	var err error
	for attempt := 1; attempt <= userKeySignAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(retryWait(attempt - 2))
		}
		var out []byte
		out, err = op()
		if err == nil || !transientTPMStatus(err) {
			return out, err
		}
	}
	return nil, fmt.Errorf("TPM busy after %d attempts: %w", userKeySignAttempts, err)
}

// retryWait is the i-th wait of userKeySignRetryWaits, the last one repeated
// past its end, or none when the list is empty.
func retryWait(i int) time.Duration {
	if len(userKeySignRetryWaits) == 0 {
		return 0
	}
	return userKeySignRetryWaits[min(i, len(userKeySignRetryWaits)-1)]
}
