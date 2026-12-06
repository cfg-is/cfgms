// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// deviceKeyItemPrefix namespaces the device keys of stored sessions in the OS keychain.
// A key is stored under this prefix plus its thumbprint, in the same store as the
// session record that names it (ADR-014 Amendment 1, A1.2). It is its own item, not a
// field of the record: a keychain value is limited to 2560 bytes and a record already
// carries the controller's CA certificate.
const deviceKeyItemPrefix = "cfgms/session-key/" // #nosec G101 — keychain storage key, not a credential

// errDeviceKeyUnusable reports a stored session whose device key is missing or cannot
// be used on this device. There is no recovery: the session is not used and the
// operator signs in again (ADR-014 Amendment 1, A1.8).
var errDeviceKeyUnusable = errors.New("the device key of the stored session is missing or cannot be used on this device")

// deviceKeyAlgorithms lists the algorithms of a device key that cfg keeps itself (in
// the OS keychain, or in memory on a host with none), strongest first. A sign-in uses
// the first one the controller accepts.
var deviceKeyAlgorithms = []string{dpop.AlgES384, dpop.AlgES256}

// deviceKey is the key pair a cfg session is bound to. Every request of that session
// carries a DPoP proof made with it.
type deviceKey struct {
	signer     crypto.Signer
	thumbprint string
	algorithm  string
	// pkcs8 is the private key of a key cfg keeps itself, for storeDeviceKey. It is
	// never written to a file.
	pkcs8 []byte
}

// newDeviceKey makes a device key of the given algorithm in memory.
func newDeviceKey(algorithm string) (*deviceKey, error) {
	var curve elliptic.Curve
	switch algorithm {
	case dpop.AlgES384:
		curve = elliptic.P384()
	case dpop.AlgES256:
		curve = elliptic.P256()
	default:
		return nil, fmt.Errorf("device key: unsupported algorithm %q", algorithm)
	}
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("device key: generate: %w", err)
	}
	return deviceKeyFromPrivate(priv)
}

// deviceKeyFromPrivate wraps a private key cfg holds itself.
func deviceKeyFromPrivate(priv *ecdsa.PrivateKey) (*deviceKey, error) {
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("device key: encode: %w", err)
	}
	thumbprint, err := dpop.Thumbprint(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("device key: %w", err)
	}
	algorithm, err := dpop.AlgorithmFor(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("device key: %w", err)
	}
	return &deviceKey{signer: priv, thumbprint: thumbprint, algorithm: algorithm, pkcs8: pkcs8}, nil
}

// deviceKeyItem returns the keychain key of the device key with the given thumbprint.
func deviceKeyItem(thumbprint string) string { return deviceKeyItemPrefix + thumbprint }

// storeDeviceKey writes k to the OS keychain, beside the session records. It returns
// errSessionStoreUnavailable on a host with no keychain: there the key stays in memory
// and ends with the command.
func storeDeviceKey(k *deviceKey) error {
	store, err := sessionStoreFn()
	if err != nil {
		return fmt.Errorf("device key: open store: %w", err)
	}
	if store == nil {
		return errSessionStoreUnavailable
	}
	return store.StoreSecret(context.Background(), &interfaces.SecretRequest{
		Key:   deviceKeyItem(k.thumbprint),
		Value: base64.StdEncoding.EncodeToString(k.pkcs8),
	})
}

// loadDeviceKey reads the device key with the given thumbprint and algorithm from the
// OS keychain. Every failure (no keychain, no item, an item that does not decode, a key
// that is not the one named) is errDeviceKeyUnusable: the caller does not use the
// session.
func loadDeviceKey(thumbprint, algorithm string) (*deviceKey, error) {
	if thumbprint == "" {
		return nil, errDeviceKeyUnusable
	}
	store, err := sessionStoreFn()
	if err != nil || store == nil {
		return nil, errDeviceKeyUnusable
	}
	secret, err := store.GetSecret(context.Background(), deviceKeyItem(thumbprint))
	if err != nil {
		return nil, errDeviceKeyUnusable
	}
	k, err := parseDeviceKeyItem(secret.Value)
	if err != nil || k.thumbprint != thumbprint || k.algorithm != algorithm {
		return nil, errDeviceKeyUnusable
	}
	return k, nil
}

// parseDeviceKeyItem decodes the value of a device key item: base64 of the PKCS#8
// encoding of an ECDSA private key.
func parseDeviceKeyItem(value string) (*deviceKey, error) {
	der, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	priv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("device key: not an ECDSA key")
	}
	return deviceKeyFromPrivate(priv)
}

// deleteDeviceKey removes the device key with the given thumbprint from the OS
// keychain. It returns nil when there is no such item or no keychain.
func deleteDeviceKey(thumbprint string) error {
	if thumbprint == "" {
		return nil
	}
	store, err := sessionStoreFn()
	if err != nil || store == nil {
		return nil
	}
	if err := store.DeleteSecret(context.Background(), deviceKeyItem(thumbprint)); err != nil && !errors.Is(err, interfaces.ErrSecretNotFound) {
		return fmt.Errorf("device key: delete: %w", err)
	}
	return nil
}

// proofRefusedError reports a sign-in request whose DPoP proof the controller refused
// (401 INVALID_DPOP_PROOF), with the key algorithms the controller says it accepts
// (the algs parameter of its WWW-Authenticate: DPoP header; empty when it named none).
type proofRefusedError struct {
	algorithms []string
	message    string
}

func (e *proofRefusedError) Error() string {
	if e.message != "" {
		return e.message
	}
	return "the controller refused the device key proof"
}

// withNewDeviceKey runs signIn with a new device key and returns the key signIn
// succeeded with. It starts with the strongest of deviceKeyAlgorithms and moves to a
// weaker one only when the controller refused the proof and its list of accepted
// algorithms names that weaker one and not the one just tried: an operator has retired
// the stronger algorithm. Every other failure is returned as it is.
func withNewDeviceKey(signIn func(key *deviceKey) error) (*deviceKey, error) {
	var lastErr error
	for i, algorithm := range deviceKeyAlgorithms {
		key, err := newDeviceKey(algorithm)
		if err != nil {
			return nil, err
		}
		if lastErr = signIn(key); lastErr == nil {
			return key, nil
		}
		var refused *proofRefusedError
		if !errors.As(lastErr, &refused) || containsString(refused.algorithms, algorithm) ||
			!anyAccepted(refused.algorithms, deviceKeyAlgorithms[i+1:]) {
			return nil, lastErr
		}
	}
	return nil, lastErr
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func anyAccepted(accepted, candidates []string) bool {
	for _, candidate := range candidates {
		if containsString(accepted, candidate) {
			return true
		}
	}
	return false
}
