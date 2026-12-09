// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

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
	// kind is deviceKeyKindSoftware for a key cfg keeps itself, else the kind of the
	// chip source that holds it.
	kind string
	// pkcs8 is the private key of a software key, for storeDeviceKey. It is never
	// written to a file.
	pkcs8 []byte
	// ref names a chip key to its source (for the TPM, the wrapped blobs). It holds no
	// key bytes.
	ref json.RawMessage
}

// deviceKeyKindSoftware is the kind of a key cfg keeps itself: PKCS#8 in the OS
// keychain, or in memory on a host with none.
const deviceKeyKindSoftware = "software"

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
	return &deviceKey{signer: priv, thumbprint: thumbprint, algorithm: algorithm, kind: deviceKeyKindSoftware, pkcs8: pkcs8}, nil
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
	value, err := k.itemValue()
	if err != nil {
		return err
	}
	if err := store.StoreSecret(context.Background(), &interfaces.SecretRequest{
		Key:   deviceKeyItem(k.thumbprint),
		Value: value,
	}); err != nil {
		return newSecretStoreError("", err)
	}
	return nil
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

// parseDeviceKeyItem decodes the value of a device key item: a JSON object naming a
// chip key (see chipKeyItem), or else base64 of the PKCS#8 encoding of an ECDSA
// private key, which is what every software key has always been stored as.
func parseDeviceKeyItem(value string) (*deviceKey, error) {
	if item, isChip, err := parseChipKeyItem(value); isChip {
		if err != nil {
			return nil, err
		}
		return openChipKey(item)
	}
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
// keychain, after releasing what the chip holds for it. It returns nil when there is
// no such item or no keychain.
func deleteDeviceKey(thumbprint string) error {
	if thumbprint == "" {
		return nil
	}
	store, err := sessionStoreFn()
	if err != nil || store == nil {
		return nil
	}
	releaseStoredChipKey(store, thumbprint)
	return deleteDeviceKeyItem(store, thumbprint)
}

// deleteDeviceKeyItem removes the keychain item of the device key with the given
// thumbprint and nothing else: what a chip holds for the key is the caller's to
// release. It returns nil when there is no such item.
func deleteDeviceKeyItem(store interfaces.SecretStore, thumbprint string) error {
	if err := store.DeleteSecret(context.Background(), deviceKeyItem(thumbprint)); err != nil && !errors.Is(err, interfaces.ErrSecretNotFound) {
		return newSecretStoreError("device key: delete", err)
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
// succeeded with. Candidates, in order: a chip key of each of deviceKeyAlgorithms
// (strongest first), then a software key of each. A key in the chip is always
// preferred over a stronger key outside it. A chip candidate the host cannot make (no
// usable chip, a chip without the algorithm, a chip that fails) is passed over
// without a sign-in. When the controller refuses a key's proof and its list of
// accepted algorithms does not name the algorithm just tried, the candidates of
// algorithms not on the list are passed over. Every other sign-in failure is returned
// as it is.
func withNewDeviceKey(signIn func(key *deviceKey) error) (*deviceKey, error) {
	var lastErr error
	var accepted []string
	for _, c := range deviceKeyCandidates() {
		if accepted != nil && !containsString(accepted, c.algorithm) {
			continue
		}
		key, err := c.make()
		if err != nil {
			if c.chip != nil {
				continue // a host whose chip misbehaves still signs in with a software key
			}
			return nil, err
		}
		if lastErr = signIn(key); lastErr == nil {
			return key, nil
		}
		releaseDeviceKey(key)
		list, retry := retryAlgorithms(lastErr, c.algorithm)
		if !retry {
			return nil, lastErr
		}
		accepted = list
	}
	if lastErr == nil {
		return nil, errors.New("device key: no key could be made")
	}
	return nil, lastErr
}

// retryAlgorithms reports whether a failed sign-in with a key of algorithm should go on
// with another key, and the algorithms the controller accepts: it refused the proof
// and names algorithms, not the one just tried.
func retryAlgorithms(err error, algorithm string) ([]string, bool) {
	var refused *proofRefusedError
	if !errors.As(err, &refused) || len(refused.algorithms) == 0 || containsString(refused.algorithms, algorithm) {
		return nil, false
	}
	return refused.algorithms, true
}

// deviceKeyCandidate is one key a sign-in can try: a key of algorithm held by chip,
// or by cfg itself when chip is nil.
type deviceKeyCandidate struct {
	algorithm string
	chip      chipKeySource
}

func (c deviceKeyCandidate) make() (*deviceKey, error) {
	if c.chip == nil {
		return newDeviceKey(c.algorithm)
	}
	return makeChipKey(c.chip, c.algorithm)
}

// deviceKeyCandidates lists the keys a sign-in tries, in order.
func deviceKeyCandidates() []deviceKeyCandidate {
	var list []deviceKeyCandidate
	for _, algorithm := range deviceKeyAlgorithms {
		for _, src := range deviceKeyChips {
			list = append(list, deviceKeyCandidate{algorithm: algorithm, chip: src})
		}
	}
	for _, algorithm := range deviceKeyAlgorithms {
		list = append(list, deviceKeyCandidate{algorithm: algorithm})
	}
	return list
}

// releaseDeviceKey releases what a key that was made holds in its chip, once the key
// is abandoned with no keychain item naming it: a sign-in that did not take it, or a
// session that was not stored. Without this a persistent chip key (the Windows
// platform key store) would outlive the command with nothing pointing at it. A
// software key holds nothing. A key whose item is stored is released through the item
// (deleteDeviceKey) instead.
func releaseDeviceKey(k *deviceKey) {
	if k == nil {
		return
	}
	if src := chipSourceFor(k.kind); src != nil {
		_ = src.delete(k.ref)
	}
}

// releaseUnstoredDeviceKey releases k unless the keychain holds an item for it, which
// then owns the key and releases it when it is deleted.
func releaseUnstoredDeviceKey(k *deviceKey) {
	if k == nil || k.kind == deviceKeyKindSoftware {
		return
	}
	if store, err := sessionStoreFn(); err == nil && store != nil {
		if _, err := store.GetSecret(context.Background(), deviceKeyItem(k.thumbprint)); err == nil {
			return
		}
	}
	releaseDeviceKey(k)
}

// probeDeviceSigner signs one digest with s, of the hash its curve signs (SHA-384 for
// P-384, SHA-256 for P-256), and checks the signature against s's public key. A chip
// source's open uses it so that a stored key that opens but cannot sign (a cleared
// TPM, a key that is gone) makes the session unusable at once, not at the first
// request.
func probeDeviceSigner(s crypto.Signer) error {
	pub, ok := s.Public().(*ecdsa.PublicKey)
	if !ok || pub == nil {
		return errors.New("not an ECDSA key")
	}
	msg := []byte("cfg device key probe")
	var digest []byte
	var hash crypto.Hash
	switch pub.Curve {
	case elliptic.P384():
		d := sha512.Sum384(msg)
		digest, hash = d[:], crypto.SHA384
	case elliptic.P256():
		d := sha256.Sum256(msg)
		digest, hash = d[:], crypto.SHA256
	default:
		return errors.New("unsupported curve")
	}
	sig, err := s.Sign(rand.Reader, digest, hash)
	if err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(pub, digest, sig) {
		return errors.New("the probe signature does not verify")
	}
	return nil
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// ── keys held in a platform secure chip ──────────────────────────────────────────────

// chipKeySource is one platform secure chip that can hold a device key: the TPM today,
// the Windows platform key store and the macOS Secure Enclave later. A new kind is one
// file that implements this interface and registers itself with registerDeviceKeyChip
// from an init function; the selection (withNewDeviceKey), the keychain item and the deletion
// need no change.
type chipKeySource interface {
	// kind names the source in the keychain item. It is stored: never change it.
	kind() string
	// make creates a key of algorithm in the chip. It returns the signer, which holds
	// no key bytes, and the reference that open needs to find the key again. It
	// returns errNoChip when this host has no usable chip and errChipAlgorithm when
	// the chip does not do the algorithm; any other error is a failure of the chip.
	make(algorithm string) (signer crypto.Signer, ref json.RawMessage, err error)
	// open returns the signer of the key a reference names, failing when the chip does
	// not hold the key (another machine, a cleared chip).
	open(ref json.RawMessage) (crypto.Signer, error)
	// delete releases what the chip holds for a reference. It is a no-op for a chip
	// with no persistent key.
	delete(ref json.RawMessage) error
}

var (
	// errNoChip: this host has no usable secure chip for this source.
	errNoChip = errors.New("device key: this host has no usable secure chip")
	// errChipAlgorithm: the chip does not implement the algorithm.
	errChipAlgorithm = errors.New("device key: the secure chip does not support this algorithm")
)

// deviceKeyChipsBeforeTPM and deviceKeyChipsAfterTPM are the chip sources of this OS
// that registerDeviceKeyChip added in front of and behind the TPM source. Each OS
// registers at most one source today (the Windows platform key store in front, the
// macOS Secure Enclave behind), so the order of init functions does not matter.
var deviceKeyChipsBeforeTPM, deviceKeyChipsAfterTPM []chipKeySource

// defaultDeviceKeyChips returns the production chip sources of this OS, in the order
// they are tried: the sources registered before the TPM, the TPM, the sources
// registered after it.
func defaultDeviceKeyChips() []chipKeySource {
	list := append([]chipKeySource(nil), deviceKeyChipsBeforeTPM...)
	list = append(list, tpmChipSource{})
	return append(list, deviceKeyChipsAfterTPM...)
}

// registerDeviceKeyChip adds src to the production sources, in front of the TPM source
// when beforeTPM is set, else behind it, and resets deviceKeyChips to them. It is
// called from init functions only.
func registerDeviceKeyChip(src chipKeySource, beforeTPM bool) { //nolint:unused // called by the init of the Windows and macOS chip sources, invisible to a GOOS=linux lint run
	if beforeTPM {
		deviceKeyChipsBeforeTPM = append(deviceKeyChipsBeforeTPM, src)
	} else {
		deviceKeyChipsAfterTPM = append(deviceKeyChipsAfterTPM, src)
	}
	deviceKeyChips = defaultDeviceKeyChips()
}

// deviceKeyChips lists the chip sources in use, in the order they are tried: the
// production sources (defaultDeviceKeyChips). Tests replace it.
var deviceKeyChips = defaultDeviceKeyChips()

// chipSourceFor returns the source of a kind, or nil.
func chipSourceFor(kind string) chipKeySource {
	for _, src := range deviceKeyChips {
		if src.kind() == kind {
			return src
		}
	}
	return nil
}

// chipKeyItem is the keychain value of a chip key: its kind and the source's reference.
type chipKeyItem struct {
	Kind string          `json:"kind"`
	Ref  json.RawMessage `json:"ref"`
}

// parseChipKeyItem reports whether value is a chip key item (a JSON object) and, if so,
// decodes it.
func parseChipKeyItem(value string) (item chipKeyItem, isChip bool, err error) {
	if !strings.HasPrefix(value, "{") {
		return item, false, nil
	}
	if err := json.Unmarshal([]byte(value), &item); err != nil {
		return item, true, errors.New("device key: item is not valid")
	}
	if item.Kind == "" || len(item.Ref) == 0 {
		return item, true, errors.New("device key: item is incomplete")
	}
	return item, true, nil
}

// itemValue is the keychain value of k: bare base64 PKCS#8 for a software key, else a
// chip key item.
func (k *deviceKey) itemValue() (string, error) {
	if k.kind == deviceKeyKindSoftware {
		return base64.StdEncoding.EncodeToString(k.pkcs8), nil
	}
	b, err := json.Marshal(chipKeyItem{Kind: k.kind, Ref: k.ref})
	if err != nil {
		return "", fmt.Errorf("device key: encode: %w", err)
	}
	return string(b), nil
}

// chipDeviceKey wraps the signer of a chip key.
func chipDeviceKey(kind string, signer crypto.Signer, ref json.RawMessage) (*deviceKey, error) {
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("device key: not an ECDSA key")
	}
	thumbprint, err := dpop.Thumbprint(pub)
	if err != nil {
		return nil, fmt.Errorf("device key: %w", err)
	}
	algorithm, err := dpop.AlgorithmFor(pub)
	if err != nil {
		return nil, fmt.Errorf("device key: %w", err)
	}
	return &deviceKey{signer: signer, thumbprint: thumbprint, algorithm: algorithm, kind: kind, ref: ref}, nil
}

// makeChipKey makes a device key of algorithm in src. The key it returns has the
// algorithm asked for.
func makeChipKey(src chipKeySource, algorithm string) (*deviceKey, error) {
	signer, ref, err := src.make(algorithm)
	if err != nil {
		return nil, err
	}
	k, err := chipDeviceKey(src.kind(), signer, ref)
	if err != nil {
		_ = src.delete(ref)
		return nil, err
	}
	if k.algorithm != algorithm {
		_ = src.delete(ref)
		return nil, errChipAlgorithm
	}
	return k, nil
}

// openChipKey opens the key a stored chip key item names.
func openChipKey(item chipKeyItem) (*deviceKey, error) {
	src := chipSourceFor(item.Kind)
	if src == nil {
		return nil, fmt.Errorf("device key: unknown kind %q", item.Kind)
	}
	signer, err := src.open(item.Ref)
	if err != nil {
		return nil, err
	}
	return chipDeviceKey(item.Kind, signer, item.Ref)
}

// releaseStoredChipKey releases what the chip holds for the stored key item of
// thumbprint, if it is a chip key item. It is best effort: the item is removed anyway.
func releaseStoredChipKey(store interfaces.SecretStore, thumbprint string) {
	secret, err := store.GetSecret(context.Background(), deviceKeyItem(thumbprint))
	if err != nil {
		return
	}
	item, isChip, err := parseChipKeyItem(secret.Value)
	if !isChip || err != nil {
		return
	}
	if src := chipSourceFor(item.Kind); src != nil {
		_ = src.delete(item.Ref)
	}
}
