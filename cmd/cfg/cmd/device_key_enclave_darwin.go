// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package cmd

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/pkg/registration/identity"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// deviceKeyKindEnclave is the kind of a device key held in the macOS Secure Enclave.
// It is stored in keychain items: never change it.
const deviceKeyKindEnclave = "enclave"

// The Secure Enclave calls of enclaveChipSource. Tests wrap them to count calls.
var (
	enclaveCreate = identity.CreateEnclaveUserKey
	enclaveOpen   = identity.OpenEnclaveUserKey
	enclaveDelete = identity.DeleteEnclaveUserKey
)

// enclaveChipSource keeps a session's device key in the Secure Enclave: one P-256
// key per session under its own tag (ADR-014 Amendment 1, A1.2). The reference of a
// key is its tag, which holds no key bytes. A Secure Enclave key persists until it is
// deleted, so the source is used only on a host with an OS keychain, where the
// session record and the item naming the key are kept and deletion finds the key
// again; with no keychain it answers errNoChip and the in-memory software key is
// used, so nothing outlives the command. A cfg binary that may not hold a Secure
// Enclave key (no entitlement, no enclave) also answers errNoChip.
type enclaveChipSource struct{}

func init() { registerDeviceKeyChip(enclaveChipSource{}, false) }

func (enclaveChipSource) kind() string { return deviceKeyKindEnclave }

// enclaveKeyRef is the stored reference of a Secure Enclave key.
type enclaveKeyRef struct {
	Tag string `json:"tag"`
}

func (enclaveChipSource) make(algorithm string) (crypto.Signer, json.RawMessage, error) {
	if algorithm != dpop.AlgES256 {
		return nil, nil, errChipAlgorithm // the Secure Enclave has P-256 only
	}
	if store, err := sessionStoreFn(); err != nil || store == nil {
		return nil, nil, errNoChip
	}
	key, err := enclaveCreate()
	if errors.Is(err, identity.ErrUserKeyUnavailable) || errors.Is(err, identity.ErrUserKeyUnsupported) {
		return nil, nil, fmt.Errorf("%w: %v", errNoChip, err)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("device key: Secure Enclave: %w", err)
	}
	ref, err := json.Marshal(enclaveKeyRef{Tag: key.Tag()})
	if err != nil {
		_ = enclaveDelete(key.Tag())
		return nil, nil, fmt.Errorf("device key: encode: %w", err)
	}
	return key, ref, nil
}

// open returns the signer of a stored key after one probe signature, so that the
// session is not used with a key that is gone or cannot sign.
func (enclaveChipSource) open(ref json.RawMessage) (crypto.Signer, error) {
	tag, err := enclaveRefTag(ref)
	if err != nil {
		return nil, err
	}
	key, err := enclaveOpen(tag)
	if err != nil {
		return nil, fmt.Errorf("device key: Secure Enclave: %w", err)
	}
	if err := probeDeviceSigner(key); err != nil {
		return nil, fmt.Errorf("device key: the Secure Enclave key does not sign: %w", err)
	}
	return key, nil
}

// delete deletes the key from the Secure Enclave.
func (enclaveChipSource) delete(ref json.RawMessage) error {
	tag, err := enclaveRefTag(ref)
	if err != nil {
		return err
	}
	return enclaveDelete(tag)
}

func enclaveRefTag(ref json.RawMessage) (string, error) {
	var r enclaveKeyRef
	if err := json.Unmarshal(ref, &r); err != nil || r.Tag == "" {
		return "", errors.New("device key: the Secure Enclave key reference is not valid")
	}
	return r.Tag, nil
}
