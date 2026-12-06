// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package cmd

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/pkg/registration/identity"
)

// deviceKeyKindPlatform is the kind of a device key held in the Windows platform key
// store (the TPM behind the Platform Crypto Provider). It is stored in keychain items:
// never change it.
const deviceKeyKindPlatform = "platform"

// The platform key store is tried before the TPM source on Windows.
func init() { registerDeviceKeyChip(platformChipSource{}, true) }

// platformChipSource keeps a session's device key in the Windows platform key store:
// a per-user, non-exportable, sign-only CNG key of the Platform Crypto Provider, never
// the Software Key Storage Provider (which keeps the private key in a file). Such a
// key persists until it is deleted, so it is only made on a host with an OS keychain,
// where the item naming it is stored; without one the software key in memory is used
// and nothing outlives the command. The reference of a key is its provider and name;
// it holds no key bytes.
type platformChipSource struct{}

// platformKeyRef is the stored reference of a platform key.
type platformKeyRef struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
}

func (platformChipSource) kind() string { return deviceKeyKindPlatform }

func (platformChipSource) make(algorithm string) (crypto.Signer, json.RawMessage, error) {
	if store, err := sessionStoreFn(); err != nil || store == nil {
		return nil, nil, errNoChip
	}
	curve, err := tpmCurve(algorithm)
	if err != nil {
		return nil, nil, err
	}
	s, err := identity.CreatePlatformUserKey(curve)
	if err != nil {
		return nil, nil, platformKeyError(err)
	}
	ref, err := json.Marshal(platformKeyRef{Provider: s.Provider(), Name: s.KeyName()})
	if err != nil {
		_ = identity.DeleteUserKey(s.Provider(), s.KeyName())
		return nil, nil, fmt.Errorf("device key: encode: %w", err)
	}
	return s, ref, nil
}

// platformKeyError maps a failed CreatePlatformUserKey to the chip source contract.
func platformKeyError(err error) error {
	switch {
	case errors.Is(err, identity.ErrUserKeyCurveUnsupported):
		return errChipAlgorithm
	case errors.Is(err, identity.ErrUserKeyUnavailable), errors.Is(err, identity.ErrUserKeyUnsupported):
		return fmt.Errorf("%w: %v", errNoChip, err)
	}
	return fmt.Errorf("device key: platform key store: %w", err)
}

// parsePlatformKeyRef decodes a stored reference. Only a key of the Platform Crypto
// Provider is accepted; OpenUserKey and DeleteUserKey validate the name.
func parsePlatformKeyRef(ref json.RawMessage) (platformKeyRef, error) {
	var r platformKeyRef
	if err := json.Unmarshal(ref, &r); err != nil || r.Provider != identity.PlatformCryptoProvider || r.Name == "" {
		return r, errors.New("device key: the platform key reference is not valid")
	}
	return r, nil
}

// open returns the signer of a stored key after one probe signature: a key the store
// no longer holds fails OpenUserKey, and a key whose TPM was cleared may still open
// (its public part is in the key file) but does not sign, so the probe fails here.
func (platformChipSource) open(ref json.RawMessage) (crypto.Signer, error) {
	r, err := parsePlatformKeyRef(ref)
	if err != nil {
		return nil, err
	}
	s, err := identity.OpenUserKey(r.Provider, r.Name)
	if err != nil {
		return nil, fmt.Errorf("device key: platform key store: %w", err)
	}
	if err := probeDeviceSigner(s); err != nil {
		return nil, fmt.Errorf("device key: the platform key does not sign: %w", err)
	}
	return s, nil
}

// delete removes the key from the platform key store. A key that is gone is not an
// error.
func (platformChipSource) delete(ref json.RawMessage) error {
	r, err := parsePlatformKeyRef(ref)
	if err != nil {
		return err
	}
	return identity.DeleteUserKey(r.Provider, r.Name)
}
