// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/google/go-tpm/tpm2/transport"

	"github.com/cfgis/cfgms/pkg/session/dpop"
	"github.com/cfgis/cfgms/pkg/softauthn/tpmkey"
)

// deviceKeyKindTPM is the kind of a device key held in the host TPM.
const deviceKeyKindTPM = "tpm"

// tpmChipSource keeps a session's device key in the host TPM. The reference of a key is
// its two TPM-wrapped blobs, which load only on the TPM that made them and hold no key
// bytes. The TPM keeps no state for the key, so there is nothing to delete. It opens the
// host TPM through the same seam as a TPM authenticator (openAuthenticatorTPM).
type tpmChipSource struct{}

func (tpmChipSource) kind() string { return deviceKeyKindTPM }

// tpmKeyRef is the stored reference of a TPM key.
type tpmKeyRef struct {
	Public  []byte `json:"public"`
	Private []byte `json:"private"`
}

// tpmCurve returns the curve of a device key algorithm.
func tpmCurve(algorithm string) (elliptic.Curve, error) {
	switch algorithm {
	case dpop.AlgES384:
		return elliptic.P384(), nil
	case dpop.AlgES256:
		return elliptic.P256(), nil
	}
	return nil, errChipAlgorithm
}

func (tpmChipSource) make(algorithm string) (crypto.Signer, json.RawMessage, error) {
	curve, err := tpmCurve(algorithm)
	if err != nil {
		return nil, nil, err
	}
	t, err := openAuthenticatorTPM()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errNoChip, err)
	}
	defer func() { _ = t.Close() }()
	blobs, pub, err := tpmkey.CreateSigningKey(t, curve)
	if errors.Is(err, tpmkey.ErrCurveUnsupported) {
		return nil, nil, errChipAlgorithm
	}
	if err != nil {
		return nil, nil, fmt.Errorf("device key: TPM: %w", err)
	}
	ref, err := json.Marshal(tpmKeyRef{Public: blobs.Public, Private: blobs.Private})
	if err != nil {
		return nil, nil, fmt.Errorf("device key: encode: %w", err)
	}
	return &tpmDeviceSigner{blobs: blobs, pub: pub}, ref, nil
}

// open returns the signer of a stored key after one probe signature: the blobs of a
// cleared TPM or another machine parse but do not load, and the session must not be
// used with a key that cannot sign.
func (tpmChipSource) open(ref json.RawMessage) (crypto.Signer, error) {
	var r tpmKeyRef
	if err := json.Unmarshal(ref, &r); err != nil || len(r.Public) == 0 || len(r.Private) == 0 {
		return nil, errors.New("device key: the TPM key reference is not valid")
	}
	pub, err := tpmkey.SigningPublicKey(r.Public)
	if err != nil {
		return nil, fmt.Errorf("device key: %w", err)
	}
	s := &tpmDeviceSigner{blobs: tpmkey.Blobs{Public: r.Public, Private: r.Private}, pub: pub}
	if err := probeDeviceSigner(s); err != nil {
		return nil, fmt.Errorf("device key: the TPM does not load the key: %w", err)
	}
	return s, nil
}

// delete does nothing: no persistent object exists in the TPM for the key.
func (tpmChipSource) delete(json.RawMessage) error { return nil }

// tpmDeviceSigner signs with a TPM key. It opens the TPM for each signature and closes
// it again, so parallel cfg processes do not hold the device open. Its public key
// comes from the public blob, without the TPM.
type tpmDeviceSigner struct {
	blobs tpmkey.Blobs
	pub   *ecdsa.PublicKey
}

func (s *tpmDeviceSigner) Public() crypto.PublicKey { return s.pub }

func (s *tpmDeviceSigner) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return withHostTPM(func(t transport.TPM) ([]byte, error) {
		key, err := tpmkey.OpenSigningKey(t, s.blobs)
		if err != nil {
			return nil, err
		}
		return key.Sign(rnd, digest, opts)
	})
}
