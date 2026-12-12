// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Package oskeychain implements a cross-platform OS-native secret-store provider
// for CFGMS. It holds small `cfg` operator secrets in the operating system's own
// credential store so they are never written to disk as cleartext: session
// tokens and, in a native-only store, long-lived secrets such as the cfg
// software authenticator key.
//
// Backends (selected at build time):
//   - Windows: Credential Manager (CredRead/CredWrite/CredDelete, CRED_TYPE_GENERIC)
//   - macOS:   Keychain (security add/find/delete-generic-password)
//   - Linux:   Secret Service (libsecret) with a kernel session-keyring (keyctl)
//     fallback for headless hosts with no Secret Service.
//
// No backend passes a secret value on a process command line. Windows and the
// Linux kernel keyring take the value in a system call of this process. The
// macOS `security` tool and the Linux `secret-tool` read it from their standard
// input.
//
// How long an item lives depends on the platform and on how the store was
// opened. A caller that stores a long-lived secret passes ConfigNativeOnly to
// CreateSecretStore and gets a persistent store or an error:
//   - Windows: a native-only store writes its items with
//     CRED_PERSIST_LOCAL_MACHINE. They are kept for later logon sessions of the
//     same user on the same machine and do not roam to other machines.
//   - macOS: the login Keychain is persistent however the store was opened.
//   - Linux: a native-only store uses only the Secret Service, which is
//     persistent. The kernel session keyring, which is lost at logout and
//     reboot, is refused.
//
// A store opened without ConfigNativeOnly is for the session token. On Windows
// it stays session-scoped: its items are written with CRED_PERSIST_SESSION and
// are gone at logoff. On Linux it may fall back to the kernel session keyring,
// which has the same lifetime.
//
// The provider stores only small values. Larger credential bundles use the
// machine-bound encrypted-file path (a separate story) because a full bundle
// exceeds Windows Credential Manager's per-entry blob limit.
package oskeychain

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

const (
	providerName    = "oskeychain"
	providerVersion = "1.0.0"

	// serviceName groups CFGMS entries in OS stores that split identity into a
	// service + account pair (macOS Keychain, Secret Service attributes).
	serviceName = "cfgms" //nolint:unused // cross-platform: used by provider_darwin.go and provider_linux.go, invisible to a GOOS=windows lint run

	// maxSecretSize bounds the stored value to a small secret. Windows
	// Credential Manager caps a CRED_TYPE_GENERIC blob at 2560 bytes
	// (CRED_MAX_CREDENTIAL_BLOB_SIZE = 5*512); larger bundles use the
	// encrypted-file path (story Out of Scope).
	maxSecretSize = 2560

	// maxKeyLength bounds the namespaced key (e.g. cfgms/session/<connection>).
	maxKeyLength = 256

	// casVersionKeySuffix names the companion OS-keychain entry
	// CompareAndSwapSecret uses to track a key's version, since the underlying
	// backend has no notion of versioning of its own (GetCapabilities reports
	// SupportsVersioning: false; GetSecret always reports Version 1).
	//
	// It must stay printable ASCII. Every backend passes the key to the OS as a
	// process argument or a kernel keyring description — secret-tool takes it in
	// argv and add_key takes it as the key description — and none of those accept
	// a NUL byte, so a NUL separator here fails every write with a bare "invalid
	// argument" from exec or the keyring rather than a storage error (Issue #3775).
	//
	// "#" cannot occur in the cfgms/<namespace>/<name> key shape this provider is
	// given, and every Store operation that takes a caller key — StoreSecret,
	// GetSecret, DeleteSecret and CompareAndSwapSecret — rejects a key that
	// contains the suffix (checkCallerKey) before it reaches the backend, so a
	// caller cannot address a version entry as if it were a secret.
	casVersionKeySuffix = "#cfgms-cas-version"
)

// errSecretNotFound is the sentinel a backend returns when a key is absent.
// Store.GetSecret maps it to interfaces.ErrSecretNotFound.
var errSecretNotFound = errors.New("oskeychain: secret not found")

// backend is the platform-specific OS keychain implementation. Each platform
// file (provider_windows.go, provider_darwin.go, provider_linux.go) provides a
// concrete implementation and a platformNewBackend constructor.
type backend interface {
	// set stores value under key, overwriting any existing value.
	set(key string, value []byte) error
	// get returns the value stored under key, or errSecretNotFound.
	get(key string) ([]byte, error)
	// del removes the value stored under key. Absent keys are not an error.
	del(key string) error
	// available reports whether this backend can be used on the current host.
	available() bool
	// name identifies the backend for diagnostics.
	name() string
}

// sessionScopedBackend is implemented by a backend whose entries do not outlive
// the login session (the Linux kernel session keyring). A caller that holds a
// long-lived secret asks for ConfigNativeOnly to refuse such a backend.
type sessionScopedBackend interface {
	sessionScoped() bool
}

// persistentBackend is implemented by a backend whose entries are scoped to the
// login session unless it is told otherwise (the Windows Credential Manager).
// CreateSecretStore takes the persistent variant for a ConfigNativeOnly store.
type persistentBackend interface {
	// persistent returns the backend configured to write entries that outlive
	// the login session.
	persistent() backend
}

// ConfigNativeOnly is the CreateSecretStore config key that restricts the store
// to the OS's persistent native credential store: the Windows Credential Manager,
// the macOS login Keychain or the Linux Secret Service. A true value has two
// effects:
//   - On Windows the store writes every item with CRED_PERSIST_LOCAL_MACHINE: the
//     item is persistent for that user on that machine, across logoff and reboot,
//     and does not roam.
//   - On Linux CreateSecretStore returns an error rather than a store backed by
//     the kernel session keyring, which is lost at logout and reboot.
//
// The session-token callers leave it unset. On Windows their store stays
// session-scoped: it writes with CRED_PERSIST_SESSION, so an item is gone at
// logoff. On Linux it keeps the keyring fallback. The option changes nothing on
// macOS, where the login Keychain is persistent either way.
const ConfigNativeOnly = "native_only"

// Provider implements interfaces.SecretProvider using the host OS keychain.
type Provider struct{}

// Name returns the provider name.
func (p *Provider) Name() string { return providerName }

// Description returns a human-readable description.
func (p *Provider) Description() string {
	return "OS-native keychain secret storage (Windows Credential Manager, macOS Keychain, Linux Secret Service/keyring) " +
		"for session tokens and long-lived secrets such as the cfg authenticator key. " +
		"No backend passes a secret value on a process command line. " +
		"A native-only store keeps long-lived secrets: on Windows its items persist per user and machine. " +
		"Any other store is for session tokens and on Windows stays scoped to the logon session"
}

// GetVersion returns the provider version.
func (p *Provider) GetVersion() string { return providerVersion }

// GetCapabilities returns the provider's capabilities. The OS store encrypts at
// rest; the provider intentionally does not implement versioning, rotation,
// metadata, or listing (it holds a few small operator secrets).
func (p *Provider) GetCapabilities() interfaces.ProviderCapabilities {
	return interfaces.ProviderCapabilities{
		SupportsVersioning:     false,
		SupportsRotation:       false,
		SupportsEncryption:     true, // OS keychain encrypts at rest
		SupportsAuditTrail:     false,
		SupportsLeasing:        false,
		SupportsRenewal:        false,
		SupportsRevocation:     true, // DeleteSecret removes immediately
		SupportsMetadata:       false,
		SupportsTags:           false,
		SupportsAccessPolicies: false,
		MaxSecretSize:          maxSecretSize,
		MaxKeyLength:           maxKeyLength,
		EncryptionAlgorithm:    "os-native",
	}
}

// ClusterCapable returns true if this provider can serve as shared state across
// multiple CFGMS controller nodes in cluster mode.
func (p *Provider) ClusterCapable() bool { return false }

// Available reports whether a usable OS keychain backend exists on this host.
// It returns (false, nil) — never an error — when no backend is usable (e.g.
// Linux with neither Secret Service nor a kernel keyring), so callers fall back
// to the one-shot --bundle path rather than failing hard.
func (p *Provider) Available() (bool, error) {
	b, err := platformNewBackend()
	if err != nil {
		return false, nil
	}
	return b.available(), nil
}

// CreateSecretStore creates an OS-keychain-backed secret store. The backend is
// selected by platform. The only config key read is ConfigNativeOnly (a bool); a
// true value gives a persistent store or an error, see ConfigNativeOnly.
func (p *Provider) CreateSecretStore(config map[string]interface{}) (interfaces.SecretStore, error) {
	nativeOnly := false
	if v, ok := config[ConfigNativeOnly]; ok {
		nativeOnly, ok = v.(bool)
		if !ok {
			return nil, fmt.Errorf("oskeychain: config %q must be a bool", ConfigNativeOnly)
		}
	}
	b, err := platformNewBackend()
	if err != nil {
		return nil, fmt.Errorf("oskeychain: no OS keychain backend available: %w", err)
	}
	if !b.available() {
		return nil, errors.New("oskeychain: no OS keychain backend available on this host")
	}
	if nativeOnly {
		if b, err = nativeOnlyBackend(b); err != nil {
			return nil, err
		}
	}
	return newStore(b), nil
}

// nativeOnlyBackend returns the backend a ConfigNativeOnly store writes through.
// A backend that is always scoped to the login session is refused. A backend that
// is session-scoped only by default (persistentBackend) is replaced by its
// persistent variant. Any other backend is persistent as it is.
func nativeOnlyBackend(b backend) (backend, error) {
	if ss, ok := b.(sessionScopedBackend); ok && ss.sessionScoped() {
		return nil, fmt.Errorf("oskeychain: no persistent OS keychain is available on this host (only the %s, which is lost at logout)", b.name())
	}
	if pb, ok := b.(persistentBackend); ok {
		return pb.persistent(), nil
	}
	return b, nil
}

// Store implements interfaces.SecretStore backed by an OS keychain. Only the
// three core operations are real; the remaining contract methods are
// unsupported (the provider holds a few small operator secrets, not a versioned,
// listable secret database).
type Store struct {
	backend backend
	// casMu serializes CompareAndSwapSecret's read-check-write sequence against
	// the version companion entry, and DeleteSecret's removal of the value and
	// that entry. This is in-process only — oskeychain is not
	// cluster-capable (ClusterCapable returns false): it holds the local secrets
	// of one cfg operator, not state shared across controller nodes.
	casMu sync.Mutex
}

// newStore wraps a backend in a Store.
func newStore(b backend) *Store { return &Store{backend: b} }

// checkCallerKey refuses a caller key that contains casVersionKeySuffix, anywhere
// in the key, so no caller can read, overwrite or delete a version entry as if it
// were a secret. Every Store operation that takes a caller key calls it before it
// touches the backend.
func checkCallerKey(key string) error {
	if strings.Contains(key, casVersionKeySuffix) {
		return fmt.Errorf("oskeychain: secret key must not contain %q", casVersionKeySuffix)
	}
	return nil
}

// checkValue applies the value rules StoreSecret and CompareAndSwapSecret share:
// a value is non-empty and fits the smallest backend's blob limit.
func checkValue(value string) error {
	if value == "" {
		return errors.New("oskeychain: secret value cannot be empty")
	}
	if len(value) > maxSecretSize {
		return fmt.Errorf("oskeychain: secret value exceeds maximum size of %d bytes", maxSecretSize)
	}
	return nil
}

// StoreSecret writes the secret to the OS keychain.
func (s *Store) StoreSecret(_ context.Context, req *interfaces.SecretRequest) error {
	if req == nil {
		return errors.New("oskeychain: secret request is nil")
	}
	if req.Key == "" {
		return errors.New("oskeychain: secret key cannot be empty")
	}
	if len(req.Key) > maxKeyLength {
		return fmt.Errorf("oskeychain: secret key exceeds maximum length of %d characters", maxKeyLength)
	}
	if err := checkCallerKey(req.Key); err != nil {
		return err
	}
	if err := checkValue(req.Value); err != nil {
		return err
	}
	if err := s.backend.set(req.Key, []byte(req.Value)); err != nil {
		return fmt.Errorf("oskeychain: store %q: %w", req.Key, err)
	}
	return nil
}

// GetSecret retrieves the secret from the OS keychain. Only Key and Value are
// populated — the OS store holds the value alone, not metadata.
func (s *Store) GetSecret(_ context.Context, key string) (*interfaces.Secret, error) {
	if err := checkCallerKey(key); err != nil {
		return nil, err
	}
	value, err := s.backend.get(key)
	if err != nil {
		if errors.Is(err, errSecretNotFound) {
			return nil, fmt.Errorf("oskeychain: %q: %w", key, interfaces.ErrSecretNotFound)
		}
		return nil, fmt.Errorf("oskeychain: get %q: %w", key, err)
	}
	now := time.Now()
	return &interfaces.Secret{
		Key:       key,
		Value:     string(value),
		Version:   1,
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

// DeleteSecret removes the secret from the OS keychain: the value entry first,
// then the version entry CompareAndSwapSecret keeps beside it
// (key+casVersionKeySuffix), so that a later create-if-absent finds no secret at
// key. The value goes first because it is the secret; it is gone even when the
// second delete fails. A failed second delete returns an error and leaves the
// version entry behind, as does a crash between the two; a repeated DeleteSecret
// removes it, since deleting the absent value is not an error. casMu keeps a
// CompareAndSwapSecret on this store from running between the two. A key that
// contains casVersionKeySuffix is refused before anything is deleted.
func (s *Store) DeleteSecret(_ context.Context, key string) error {
	if err := checkCallerKey(key); err != nil {
		return err
	}
	s.casMu.Lock()
	defer s.casMu.Unlock()

	if err := s.backend.del(key); err != nil {
		return fmt.Errorf("oskeychain: delete %q: %w", key, err)
	}
	if err := s.backend.del(key + casVersionKeySuffix); err != nil {
		return fmt.Errorf("oskeychain: delete version for %q: %w", key, err)
	}
	return nil
}

// CompareAndSwapSecret implements interfaces.SecretStore.CompareAndSwapSecret. The
// backend has no atomic check-and-set primitive of its own, so this tracks a
// version number in a companion OS-keychain entry (key+casVersionKeySuffix) and
// serializes the read-check-write sequence with casMu.
//
// The interface's "an expired secret does not exist" rule needs no code here:
// this provider has no notion of expiry at all — StoreSecret ignores
// SecretRequest.TTL, GetSecret never refuses a record as expired, and nothing
// records an ExpiresAt — so no stored record can ever be in the expired state the
// rule is about. It holds local cfg operator secrets, not TTL-bounded claims.
func (s *Store) CompareAndSwapSecret(_ context.Context, key string, expectedVersion int, req *interfaces.SecretRequest) (int, bool, error) {
	if req == nil {
		return 0, false, errors.New("oskeychain: secret request is nil")
	}
	if req.Key == "" {
		return 0, false, errors.New("oskeychain: secret key cannot be empty")
	}
	if key == "" {
		return 0, false, errors.New("oskeychain: secret key cannot be empty")
	}
	if len(req.Key) > maxKeyLength {
		return 0, false, fmt.Errorf("oskeychain: secret key exceeds maximum length of %d characters", maxKeyLength)
	}
	if len(key) > maxKeyLength {
		return 0, false, fmt.Errorf("oskeychain: secret key exceeds maximum length of %d characters", maxKeyLength)
	}
	if err := checkCallerKey(key); err != nil {
		return 0, false, err
	}
	if err := checkValue(req.Value); err != nil {
		return 0, false, err
	}

	s.casMu.Lock()
	defer s.casMu.Unlock()

	// The swap is keyed on the caller's lookup key, not req.Key: the interface
	// stores req "at key", and GetSecret reads that same string back, so writing
	// under req.Key would file the record where no reader looks whenever a caller
	// passes a qualified key (every controller caller passes tenantID+"/"+req.Key).
	versionKey := key + casVersionKeySuffix
	currentVersion := 0
	if raw, err := s.backend.get(versionKey); err == nil {
		if v, convErr := strconv.Atoi(string(raw)); convErr == nil {
			currentVersion = v
		}
	} else if !errors.Is(err, errSecretNotFound) {
		return 0, false, fmt.Errorf("oskeychain: read version for %q: %w", key, err)
	}

	if currentVersion != expectedVersion {
		return 0, false, nil
	}

	if err := s.backend.set(key, []byte(req.Value)); err != nil {
		return 0, false, fmt.Errorf("oskeychain: compare-and-swap %q: %w", key, err)
	}
	newVersion := currentVersion + 1
	if err := s.backend.set(versionKey, []byte(strconv.Itoa(newVersion))); err != nil {
		return 0, false, fmt.Errorf("oskeychain: persist version for %q: %w", key, err)
	}
	return newVersion, true, nil
}

// unsupported wraps errors.ErrUnsupported with the operation name. The OS
// keychain provider deliberately implements only the three core operations.
func unsupported(op string) error {
	return fmt.Errorf("oskeychain: %s not supported by oskeychain provider: %w", op, errors.ErrUnsupported)
}

// ListSecrets is not supported.
func (s *Store) ListSecrets(_ context.Context, _ *interfaces.SecretFilter) ([]*interfaces.SecretMetadata, error) {
	return nil, unsupported("ListSecrets")
}

// GetSecrets is not supported.
func (s *Store) GetSecrets(_ context.Context, _ []string) (map[string]*interfaces.Secret, error) {
	return nil, unsupported("GetSecrets")
}

// StoreSecrets is not supported.
func (s *Store) StoreSecrets(_ context.Context, _ map[string]*interfaces.SecretRequest) error {
	return unsupported("StoreSecrets")
}

// GetSecretVersion is not supported.
func (s *Store) GetSecretVersion(_ context.Context, _ string, _ int) (*interfaces.Secret, error) {
	return nil, unsupported("GetSecretVersion")
}

// ListSecretVersions is not supported.
func (s *Store) ListSecretVersions(_ context.Context, _ string) ([]*interfaces.SecretVersion, error) {
	return nil, unsupported("ListSecretVersions")
}

// GetSecretMetadata is not supported.
func (s *Store) GetSecretMetadata(_ context.Context, _ string) (*interfaces.SecretMetadata, error) {
	return nil, unsupported("GetSecretMetadata")
}

// UpdateSecretMetadata is not supported.
func (s *Store) UpdateSecretMetadata(_ context.Context, _ string, _ map[string]string) error {
	return unsupported("UpdateSecretMetadata")
}

// RotateSecret is not supported.
func (s *Store) RotateSecret(_ context.Context, _ string, _ string) error {
	return unsupported("RotateSecret")
}

// ExpireSecret is not supported.
func (s *Store) ExpireSecret(_ context.Context, _ string) error {
	return unsupported("ExpireSecret")
}

// HealthCheck is a no-op — the OS keychain has no connection to verify.
func (s *Store) HealthCheck(_ context.Context) error { return nil }

// Close is a no-op — the OS keychain holds no open handles.
func (s *Store) Close() error { return nil }

// Auto-register this provider (Salt-style).
func init() {
	interfaces.RegisterSecretProvider(&Provider{})
}
