// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !darwin

package identity

import (
	"crypto"
	"io"
)

// EnclaveUserKey is a cfg session key in the macOS Secure Enclave. It cannot be
// created on this OS; see enclave_user_key_darwin.go.
type EnclaveUserKey struct{}

var _ crypto.Signer = (*EnclaveUserKey)(nil)

// CreateEnclaveUserKey returns ErrUserKeyUnsupported: there is no Secure Enclave
// on this OS.
func CreateEnclaveUserKey() (*EnclaveUserKey, error) { return nil, ErrUserKeyUnsupported }

// OpenEnclaveUserKey returns ErrUserKeyUnsupported.
func OpenEnclaveUserKey(string) (*EnclaveUserKey, error) { return nil, ErrUserKeyUnsupported }

// DeleteEnclaveUserKey returns ErrUserKeyUnsupported.
func DeleteEnclaveUserKey(string) error { return ErrUserKeyUnsupported }

// Tag returns "".
func (*EnclaveUserKey) Tag() string { return "" }

// Public returns nil.
func (*EnclaveUserKey) Public() crypto.PublicKey { return nil }

// Sign returns ErrUserKeyUnsupported.
func (*EnclaveUserKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, ErrUserKeyUnsupported
}
