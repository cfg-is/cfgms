// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	_ "github.com/cfgis/cfgms/pkg/secrets/providers/oskeychain" // register OS-keychain provider
)

// sessionTokenKey is the key used to store the active session record in the OS keychain.
const sessionTokenKey = "cfgms/active-session" // #nosec G101 — keychain storage key, not a credential

// authenticatorSessionKeyPrefix namespaces the stored web sessions of software
// authenticators. It is distinct from authenticatorKeychainKeyPrefix, which holds
// private keys.
const authenticatorSessionKeyPrefix = "cfgms/authenticator-session/" // #nosec G101 — keychain storage key, not a credential

// sessionKindWeb marks a stored web session (cookie + CSRF token) of a software
// authenticator. The zero Kind is the person's bearer session record.
const sessionKindWeb = "web"

// errSessionRecordUndecodable reports a stored record that is not a session record.
var errSessionRecordUndecodable = errors.New("session token: decode")

// errSessionStoreUnavailable reports that this host has no usable OS keychain.
var errSessionStoreUnavailable = errors.New("session token: OS secret store unavailable")

// secretStoreError is an error returned by the OS secret store, with the cfg operation
// that met it. Its text is op, ": " and the store's text with control characters
// escaped (only the escaped store text when op is empty): the store text can be what a
// store tool printed on stderr (another process of the same user), and cmd/cfg/main.go
// prints a command error as it is. Unwrap keeps errors.Is and errors.As on the store
// error working.
type secretStoreError struct {
	op  string
	err error
}

// newSecretStoreError wraps err, an error returned by the OS secret store, for op.
// Every store error that the session, device-key and authenticator-key helpers return
// is built here. An empty op keeps the message of a helper that has always returned
// the store error with no prefix.
func newSecretStoreError(op string, err error) error {
	return &secretStoreError{op: op, err: err}
}

func (e *secretStoreError) Error() string {
	if e.op == "" {
		return escapeControl(e.err.Error())
	}
	return e.op + ": " + escapeControl(e.err.Error())
}

func (e *secretStoreError) Unwrap() error { return e.err }

// sessionRecord holds the active session state stored in the OS-native secret store.
// No token material is ever written to a file on disk.
//
// A bearer record (Kind == "") is a person's CLI session. A web record (Kind ==
// sessionKindWeb) is an authenticator's web session: Token is the session cookie
// value and CSRFToken the session's CSRF token; the controller URL must equal the
// authenticator record's, and the CA comes from that record, never from here.
type sessionRecord struct {
	Token          string    `json:"token"`
	SessionID      string    `json:"session_id"`
	ControllerURL  string    `json:"controller_url"`
	ConnectionName string    `json:"connection_name"`
	AbsoluteExpiry time.Time `json:"absolute_expiry"`
	CACertPEM      string    `json:"ca_cert_pem,omitempty"` // CA used to verify the controller; empty → system pool
	Kind           string    `json:"kind,omitempty"`
	Authenticator  string    `json:"authenticator,omitempty"`
	CSRFToken      string    `json:"csrf_token,omitempty"`
	// Credential identifies the authenticator registration a web record's session was
	// created with (authenticatorCredentialDigest); a record of another registration of
	// the same name is never used.
	Credential string `json:"credential,omitempty"`
	// KeyThumbprint and KeyAlgorithm name the device key the session is bound to
	// (ADR-014 Amendment 1): the key is the keychain item deviceKeyItem(KeyThumbprint)
	// in the same store. A record without them, or whose key item is gone, is not
	// used: the operator signs in again.
	KeyThumbprint string `json:"key_thumbprint,omitempty"`
	KeyAlgorithm  string `json:"key_algorithm,omitempty"`
	// ClockOffsetMS is the controller's clock minus this host's clock, in milliseconds,
	// as last learned from the Date header of a controller response. Proofs are made on
	// the controller's time (ADR-014 Amendment 1, A1.6).
	ClockOffsetMS int64 `json:"clock_offset_ms,omitempty"`
}

// storeBoundSession stores a session and the device key it is bound to: the key item
// first, then the record under recordKey with the key's thumbprint, algorithm and the
// clock offset. If the record cannot be written the key item is removed again. The
// key item of a record this one replaces is removed when it is another key. It returns
// errSessionStoreUnavailable, with nothing stored, on a host with no OS keychain.
//
// On failure no item names key, and key itself is left intact: the caller may still
// need it (to revoke the session, or to use it for the rest of the command) and
// releases it when done (releaseDeviceKey).
func storeBoundSession(recordKey string, rec *sessionRecord, key *deviceKey) error {
	previous, _ := loadSessionRecord(recordKey)
	if err := storeDeviceKey(key); err != nil {
		return err
	}
	rec.KeyThumbprint, rec.KeyAlgorithm = key.thumbprint, key.algorithm
	if err := storeSessionRecord(recordKey, rec); err != nil {
		if store, sErr := sessionStoreFn(); sErr == nil && store != nil {
			_ = deleteDeviceKeyItem(store, key.thumbprint)
		}
		return err
	}
	if previous != nil && previous.KeyThumbprint != key.thumbprint {
		_ = deleteDeviceKey(previous.KeyThumbprint)
	}
	return nil
}

// sessionDeviceKey loads the device key a stored session record is bound to. It
// returns errDeviceKeyUnusable for a record that names no key or whose key cannot be
// loaded.
func sessionDeviceKey(rec *sessionRecord) (*deviceKey, error) {
	return loadDeviceKey(rec.KeyThumbprint, rec.KeyAlgorithm)
}

// deleteBoundSession removes the record stored under recordKey and its device key
// item. It returns nil when nothing is stored or there is no store (idempotent).
func deleteBoundSession(recordKey string) error {
	rec, _ := loadSessionRecord(recordKey)
	if err := deleteSessionRecord(recordKey); err != nil {
		return err
	}
	if rec != nil {
		return deleteDeviceKey(rec.KeyThumbprint)
	}
	return nil
}

// authenticatorSessionKey returns the keychain key of the named authenticator's
// stored web session. Names are limited by validateAuthenticatorName.
func authenticatorSessionKey(name string) string {
	return authenticatorSessionKeyPrefix + name
}

// sessionStoreFn opens the OS-native secret store for session token management.
// Overridable in tests to inject an in-memory SecretStore.
var sessionStoreFn = openSessionStore

// openSessionStore opens the oskeychain SecretStore.
// Returns (nil, nil) when the provider is unavailable on this platform.
func openSessionStore() (interfaces.SecretStore, error) {
	p, err := interfaces.GetSecretProvider("oskeychain")
	if err != nil {
		return nil, nil // provider not registered; treat as unavailable
	}
	avail, err := p.Available()
	if err != nil || !avail {
		return nil, nil // keychain service not reachable on this system
	}
	store, err := p.CreateSecretStore(map[string]interface{}{})
	if err != nil {
		return nil, fmt.Errorf("session store: create: %w", err)
	}
	return store, nil
}

// loadSessionToken reads and deserialises the person's active session record from the
// OS keychain. Returns (nil, nil) when no session is stored, the store is unavailable,
// or the stored record is not a person's bearer record (an authenticator's web record
// is never a person's session).
func loadSessionToken() (*sessionRecord, error) {
	rec, err := loadSessionRecord(sessionTokenKey)
	if err != nil || rec == nil || rec.Kind != "" {
		return nil, err
	}
	return rec, nil
}

// storeSessionRecord serialises rec as JSON and writes it to the OS keychain under
// key. Returns errSessionStoreUnavailable when there is no OS keychain.
func storeSessionRecord(key string, rec *sessionRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("session token: marshal: %w", err)
	}
	store, err := sessionStoreFn()
	if err != nil {
		return fmt.Errorf("session token: open store: %w", err)
	}
	if store == nil {
		return errSessionStoreUnavailable
	}
	if err := store.StoreSecret(context.Background(), &interfaces.SecretRequest{
		Key:   key,
		Value: string(data),
	}); err != nil {
		return newSecretStoreError("", err)
	}
	return nil
}

// loadSessionRecord reads and deserialises the record stored under key.
// Returns (nil, nil) when nothing is stored or the store is unavailable.
func loadSessionRecord(key string) (*sessionRecord, error) {
	store, err := sessionStoreFn()
	if err != nil || store == nil {
		return nil, nil // treat unavailability as "no session"
	}
	secret, err := store.GetSecret(context.Background(), key)
	if err != nil {
		if errors.Is(err, interfaces.ErrSecretNotFound) {
			return nil, nil
		}
		return nil, newSecretStoreError("session token: get", err)
	}
	var rec sessionRecord
	if err := json.Unmarshal([]byte(secret.Value), &rec); err != nil {
		return nil, fmt.Errorf("%w: %w", errSessionRecordUndecodable, err)
	}
	return &rec, nil
}

// updateSessionRecord applies mutate to the record stored under key and writes it
// back; mutate returning false writes nothing. Best effort without a store.
func updateSessionRecord(key string, mutate func(rec *sessionRecord) bool) error {
	store, err := sessionStoreFn()
	if err != nil || store == nil {
		return nil // best-effort; don't fail commands on keychain hiccups
	}
	secret, err := store.GetSecret(context.Background(), key)
	if err != nil {
		return newSecretStoreError("session token: load for update", err)
	}
	var rec sessionRecord
	if err := json.Unmarshal([]byte(secret.Value), &rec); err != nil {
		return fmt.Errorf("session token: decode for update: %w", err)
	}
	if !mutate(&rec) {
		return nil
	}
	data, err := json.Marshal(&rec)
	if err != nil {
		return fmt.Errorf("session token: marshal for update: %w", err)
	}
	if err := store.StoreSecret(context.Background(), &interfaces.SecretRequest{
		Key:   key,
		Value: string(data),
	}); err != nil {
		return newSecretStoreError("", err)
	}
	return nil
}

// deleteSessionRecord removes the record stored under key.
// Returns nil when the key is not present or there is no store (idempotent).
func deleteSessionRecord(key string) error {
	store, err := sessionStoreFn()
	if err != nil || store == nil {
		return nil // nothing to delete
	}
	if err := store.DeleteSecret(context.Background(), key); err != nil {
		if errors.Is(err, interfaces.ErrSecretNotFound) {
			return nil
		}
		return newSecretStoreError("session token: delete", err)
	}
	return nil
}
