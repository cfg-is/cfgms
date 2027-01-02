// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #2490: web-admin credential store.
// Issue #2993: password removed — accounts are now passkey-only (ADR-021 Amendment 1).
// Issue #2974: account-create mints a single-use TTL-bounded enrollment magic link (step-up gated).
//
// Accounts back the browser passkey login (ADR-018 addendum, ADR-021): the store holds
// the account identity and registered WebAuthn credentials, persisted durably through the
// central pkg/secrets seam — the same seam API keys use (handlers_apikeys.go) — with the
// in-memory map as cache only. Provisioning needs AssuranceStrong, which an admin
// certificate, a passkey login and a WebAuthn step-up all reach; creating and updating
// an account also take a user-presence tap for each request (permissionAssurance). A
// script relay principal whose run lists the permission passes both checks.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"

	controller "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/softauthn"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ErrInvalidWebCredential is the uniform verification failure sentinel. Kept for
// backward compatibility with any callers that check for this error type.
var ErrInvalidWebCredential = errors.New("invalid credentials")

const (
	// accountSecretType is the distinct MetadataKeySecretType value for
	// web-admin account records in the central secret store.
	accountSecretType = "account"

	// accountKeyPrefix namespaces account records in the secret store,
	// mirroring how API-key records use their hash as the key.
	accountKeyPrefix = "account-"

	// enrollmentTokenBytes is the random source length for enrollment magic links.
	// 20 bytes = 160 bits of entropy — exceeds the >=128-bit requirement (Issue #2974).
	enrollmentTokenBytes = 20
)

// usernameRegex keeps usernames log- and path-safe (security A4.1): usernames
// appear in DELETE /api/v1/accounts/{username} URL paths, which are logged.
// 3..64 characters, starting alphanumeric; then alphanumerics, '.', '_', '-'.
var usernameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`)

// account is a web-admin account record.
// Accounts carry the same principal fields the session path builds (Principal).
// A tenant-scoped account is held to its explicit Permissions, as an API-key
// principal is (ADR-014 §7 parity). For root-scope accounts, see the section
// "Principal Model and Implicit Admin" in docs/security/architecture.md.
//
// RootScope: true means this account has no tenant restriction (TenantID == "").
// It must be set explicitly at creation — an empty TenantID alone never grants
// root scope (defense-in-depth; Issue #2919).
//
// Credentials holds registered WebAuthn passkeys / FIDO2 credentials (Issue #2782).
// These are public keys — they are stored in the same secrets-store record as the
// account identity (one persistence path per account). See WebAuthnCredential.
//
// Disabled: true prevents login via VerifyCredential regardless of valid
// credentials. It does not remove RBAC role assignments or WebAuthn credentials
// (Issue #3126: it is a login gate, not a data-removal operation).
type account struct {
	ID          string
	Username    string
	TenantID    string
	RootScope   bool // true when TenantID == "" by explicit grant (Issue #2919)
	Permissions []string
	Disabled    bool // Issue #3126: login gate — does not remove credentials or roles
	// LastDisabledAt is the last time the account was stored disabled (Epic #6900): a
	// run the account started before it stays revoked when the account is enabled
	// again. Zero when it never was; an account stored before the field reads zero.
	LastDisabledAt time.Time
	// storedDisabled is whether the account was disabled in the store when this copy
	// was read or last written: a write that enables it stamps LastDisabledAt too.
	storedDisabled bool
	// AllowSoftwareAuthenticator is the account half of the software-authenticator
	// policy (Issue #6140, ADR-021 Amendment 10): necessary, never sufficient — the
	// account's tenant must also be listed in controller.cfg.
	AllowSoftwareAuthenticator bool
	CreatedAt                  time.Time
	Credentials                []WebAuthnCredential // Issue #2782: registered WebAuthn credentials (public keys only)
	CertBindings               []CertBinding        // Issue #3578: bound mTLS admin certificates, keyed by serial
	// RevokedCredentialIDs lists passkey credential IDs removed from this account.
	// A revoked ID is never accepted again, so re-registering the same authenticator
	// cannot bring the web sessions its revocation ended back to life (Issue #5166).
	// Survives reset_credentials.
	RevokedCredentialIDs [][]byte
	// Issue #2974: enrollment magic link (minted on create; #2966 redeems it).
	// EnrollmentLinkHash stores the SHA-256 hex digest of the raw token — never the plaintext.
	// EnrollmentLinkExpiresAt is zero when no outstanding link exists.
	// EnrollmentLinkRevoked is true after an admin explicitly revokes the link.
	EnrollmentLinkHash      string
	EnrollmentLinkExpiresAt time.Time
	EnrollmentLinkRevoked   bool
	// ApprovedKey is the authenticator public key an administrator approved for an
	// account with no passkey yet (Epic #6825, ADR-021 Amendment 14). It takes the
	// place of an enrollment link: an account never holds both. nil when none is
	// pending; a successful registration removes it.
	ApprovedKey *approvedEnrollmentKey

	// Version is the secret store's version for this record at the time it was
	// read (SecretMetadata.Version) — 0 for a record that does not yet exist.
	// Callers pass it as CompareAndSwapSecret's expectedVersion so a concurrent
	// writer cannot silently clobber this record (Issue #3775).
	Version int
}

// AccountRequest is the POST /api/v1/accounts body. The same endpoint
// creates a new account or resets an existing one (upsert): on reset, omitted
// tenant_id/permissions are retained from the existing record.
//
// root_scope and tenant_id are mutually exclusive. Setting root_scope:true grants
// cross-tenant visibility; an explicit tenant_id scopes to that subtree. If neither
// is set on creation the account takes the caller's own tenant; a caller with no
// tenant is refused with 403 NO_TENANT_SCOPE. On reset the existing scope is retained.
//
// ResetCredentials is the admin-mediated reset of ADR-021 Amendment 1 Decision 4:
// it re-provisions an existing account to the zero-authenticator state, discarding
// every registered passkey, so that a fresh enrollment magic link may be minted.
// It is the only way to obtain a new link for an account that already holds a
// passkey — Decision 3 states "no magic link is involved after the first passkey".
// An account that enrolls only by an enrollment request (account.enrollmentRequestOnly)
// never gets a link: its reset must carry EnrollmentRequest (409 otherwise).
type AccountRequest struct {
	Username         string   `json:"username"`
	TenantID         string   `json:"tenant_id,omitempty"`
	RootScope        bool     `json:"root_scope,omitempty"` // Issue #2919: explicit root grant
	Permissions      []string `json:"permissions,omitempty"`
	ResetCredentials bool     `json:"reset_credentials,omitempty"` // Issue #2974: ADR-021 Am.1 Decision 4
	// EnrollmentRequest is the text form of an agent's signed enrollment request
	// (softauthn.ParseEnrollmentRequest). When set, the account's first authenticator
	// is the key the request names, approved by this call, and no enrollment link is
	// minted (Epic #6825, ADR-021 Amendment 14).
	EnrollmentRequest string `json:"enrollment_request,omitempty"`
}

// AccountInfo is the response shape for account list, get-one, and update. It never
// carries any secret material. HasOutstandingEnrollmentLink is true when an
// unredeemed, non-expired, non-revoked link exists for the account (Issue #2974).
// Disabled is true when the account has been administratively disabled (Issue #3126).
type AccountInfo struct {
	ID                           string    `json:"id"`
	Username                     string    `json:"username"`
	TenantID                     string    `json:"tenant_id"`
	RootScope                    bool      `json:"root_scope"` // Issue #2919
	Permissions                  []string  `json:"permissions"`
	Disabled                     bool      `json:"disabled"` // Issue #3126
	CreatedAt                    time.Time `json:"created_at"`
	HasOutstandingEnrollmentLink bool      `json:"has_outstanding_enrollment_link"` // Issue #2974
	// EnrollmentKey is the approved, not yet registered authenticator key, when one is
	// pending (Epic #6825). Public material only.
	EnrollmentKey *EnrollmentKeyInfo `json:"enrollment_key,omitempty"`
	// Roles lists the names of the RBAC roles bound to the account (Issue #4602).
	// Populated by the list endpoint only, and only for callers holding
	// rbac:list-subject-roles; nil (field omitted) otherwise, which is distinct
	// from an empty non-nil slice (account holds no roles).
	Roles *[]string `json:"roles,omitempty"`
}

// AccountDetail is the GET /api/v1/accounts/{username} result: AccountInfo plus the
// software-authenticator flag (Issue #6141). The flag is read-only here: only
// PUT /accounts/{username}/software-authenticator sets it, and it has no effect
// unless the account's tenant is also listed in controller.cfg.
type AccountDetail struct {
	AccountInfo
	AllowSoftwareAuthenticator bool `json:"allow_software_authenticator"`
}

// AccountUpdateRequest is the PUT /api/v1/accounts/{username} body (Issue #3126).
// All fields are optional — omitted fields retain their current values, allowing
// independent update of permissions, disabled state, and credentials without
// requiring a full account record. A nil pointer means "not provided; keep
// existing value".
//
// ResetCredentials is the update-side equivalent of AccountRequest.ResetCredentials
// (ADR-021 Amendment 1 Decision 4): accounts are passkey-only, so "reset the
// password" re-provisions the account to the zero-authenticator state and mints
// a fresh enrollment magic link, exactly mirroring handleCreateAccount's
// reset path. It is independent of Permissions and Disabled. An account that enrolls
// only by an enrollment request (account.enrollmentRequestOnly) is never given a link:
// its reset must carry EnrollmentRequest, and one without is refused with 409.
//
// EnrollmentRequest re-keys an agent account (Epic #6825): it is checked as on create
// (parseAccountEnrollmentRequest) and approves the key it names, with no link. It is
// accepted with ResetCredentials or for an account that holds no credential. Either
// field provisions a credential, so the update is refused with PERMISSION_ESCALATION
// as on create when the account would sign in with a permission the caller does not
// hold (refuseCredentialEscalation).
type AccountUpdateRequest struct {
	Permissions       *[]string `json:"permissions"`
	Disabled          *bool     `json:"disabled"`
	ResetCredentials  bool      `json:"reset_credentials,omitempty"`
	EnrollmentRequest string    `json:"enrollment_request,omitempty"`
	// RevokeSetUp also revokes every trigger and schedule the account owns, after the
	// update was written (Epic #6490). Without it they keep running.
	RevokeSetUp bool `json:"revoke_set_up,omitempty"`
}

// AccountUpdateResponse is returned by PUT /api/v1/accounts/{username}.
// EnrollmentMagicLink is present only when reset_credentials minted a link —
// the same single-use, TTL-bounded token minted by the create/reset path
// (Issue #2974); absent for all other update shapes since no new link is minted,
// including a reset that approved an enrollment request.
type AccountUpdateResponse struct {
	AccountInfo
	EnrollmentMagicLink string `json:"enrollment_magic_link,omitempty"`
	SetUpRevocation
}

// AccountCreateResponse is returned by POST /api/v1/accounts only.
// EnrollmentMagicLink is the single-use, TTL-bounded token shown exactly once
// to the admin for out-of-band handoff (Issue #2974). It is never stored in
// plaintext and is not present in list or subsequent responses. It is absent
// when no link was minted — an account that already holds a passkey gets none
// (ADR-021 Amendment 1 Decision 3).
type AccountCreateResponse struct {
	AccountInfo
	// EnrollmentMagicLink is the raw token (>=128-bit random, hex-encoded).
	// Shown once in the admin UI for copy-to-clipboard; not logged or audited.
	EnrollmentMagicLink string `json:"enrollment_magic_link,omitempty"`
}

// accountStorageTenant returns the tenant key to use in the secret store
// for an account. A root-scope account's stored record carries no tenant and is
// stored under the system sentinel because the secret store requires a
// non-empty TenantID. This is storage routing only: the metadata field
// "root_scope" (account.RootScope) is the authority on root scope, and a root
// account's tenant is the deployment's root tenant (accountPrincipalTenant,
// Issue #4665) — an empty stored tenant is never read as root (Issue #2919).
func accountStorageTenant(logicalTenantID string) string {
	if logicalTenantID == "" {
		return audit.SystemTenantID
	}
	return logicalTenantID
}

// --- input validation (security A4.1) ---

func validateUsername(username string) error {
	if !usernameRegex.MatchString(username) {
		return fmt.Errorf("username must be 3-64 characters: alphanumerics, '.', '_', '-', starting with an alphanumeric")
	}
	return nil
}

// --- account store: in-memory cache over the central secret store ---

// accountStoreKey returns the secret-store lookup key for an account.
// The key is an identifier (prefix + username), never credential material.
func accountStoreKey(username string) string {
	return accountKeyPrefix + username
}

// cacheAccount inserts acct into the in-memory cache (lazy-init under s.mu).
func (s *Server) cacheAccount(acct *account) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accounts == nil {
		s.accounts = make(map[string]*account)
	}
	s.accounts[acct.Username] = acct
}

// getAccount returns the account for username, re-verifying the disabled status
// from the durable store on every call — including a cache hit — so that a disable
// performed on another controller node is honoured on this node's very next request
// (Issue #3311). On a cache hit the store is queried; if the store has no entry (e.g.
// the account was injected into the cache for testing without a backing store record),
// the cached value is returned so callers are not surprised by a sudden nil.
func (s *Server) getAccount(ctx context.Context, username string) (*account, error) {
	s.mu.RLock()
	cached := s.accounts[username]
	s.mu.RUnlock()
	if cached == nil {
		return s.loadAccountFromStore(ctx, username, "")
	}
	// Issue #3311: Re-verify from the durable store on every cache hit so a status
	// change written by another controller node propagates on this node's very next
	// request. If the store returns nil (no matching record — e.g. account injected
	// into cache for tests but not persisted, or concurrently deleted), fall back to
	// the cached value so behaviour is equivalent to the pre-fix cache-hit path.
	fresh, err := s.loadAccountFromStore(ctx, username, "")
	if err != nil {
		return nil, err
	}
	if fresh != nil {
		return fresh, nil
	}
	return cached, nil
}

// getAccountByID resolves the durable principal ID stored in a web session
// back to its account. Session principal IDs are deliberately stable across
// account updates, so authentication middleware must not treat the ID
// as a username when loading permissions and tenant scope.
//
// Issue #3311: On a cache hit the disabled status is re-verified against the
// durable store, so a disable on another controller node propagates on this
// node's very next request. If the store returns no matching record (e.g. account
// was injected via cacheAccount without a backing store record, or was
// concurrently deleted), the cached value is returned so behaviour matches the
// pre-fix cache-hit path.
//
// The cache is keyed by username while this lookup is by principal ID, so the
// re-verified record is only trusted when its ID still matches the requested
// principal. A username that has been deleted and recreated resolves to a
// different principal, which must never inherit the requesting session's identity.
func (s *Server) getAccountByID(ctx context.Context, principalID string) (*account, error) {
	acct, _, err := s.lookupAccountByID(ctx, principalID)
	return acct, err
}

// cachedAccountByID is the account this node caches for principalID, or nil.
func (s *Server) cachedAccountByID(principalID string) *account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, acct := range s.accounts {
		if acct != nil && acct.ID == principalID {
			return acct
		}
	}
	return nil
}

// lookupAccountByID is getAccountByID and reports whether the durable store holds the
// account it returns. That is false for a cached account with no store record, for
// example one deleted through another controller node.
func (s *Server) lookupAccountByID(ctx context.Context, principalID string) (*account, bool, error) {
	if cached := s.cachedAccountByID(principalID); cached != nil {
		// Issue #3311: Re-verify from the durable store on every cache hit.
		// Issue #3347: Scope the first lookup to the cached account's tenant so only
		// that tenant's secrets are decrypted (the hot path).
		fresh, err := s.loadAccountFromStore(ctx, cached.Username, accountStorageTenant(cached.TenantID))
		if err != nil {
			return nil, false, err
		}
		if fresh == nil {
			// Scoped lookup returned nil. Two causes are possible:
			//   a) No backing store record (account injected via cacheAccount for tests,
			//      or concurrently deleted): return the cached value as before.
			//   b) Account recreated under a different tenant: the stale cache entry must
			//      NOT be returned — returning it would hand an orphaned session the old
			//      principal's permissions and tenant scope.
			// Distinguish by a follow-up unscoped reload. If the unscoped lookup also
			// returns nil (case a), return the cached account. If it finds a record, fall
			// through to the identity check below (case b).
			fresh, err = s.loadAccountFromStore(ctx, cached.Username, "")
			if err != nil {
				return nil, false, err
			}
			if fresh == nil {
				// Truly absent: return the cached account (e.g. test-injected or deleted).
				return cached, false, nil
			}
			// fresh != nil means the account moved to a different tenant; identity check follows.
		}
		if fresh.ID == principalID {
			return fresh, true, nil
		}
		// Identity guard: the cache is keyed by username, but this lookup is by
		// principal ID, and IDs are minted fresh on every create (uuid.New). A
		// delete-and-recreate of the same username therefore yields a record whose
		// ID differs from the one this session holds. Returning it would hand the
		// caller a different principal's permissions and tenant scope, so the
		// mismatched record is discarded here. loadAccountFromStore has already
		// replaced the stale username-keyed cache entry with what it just read, so
		// nothing stale is left behind; fall through to the authoritative
		// ID-filtered store lookup, which reports the orphaned principal as absent.
	}

	if s.secretStore == nil {
		return nil, false, nil
	}
	acct, err := s.storedAccountByID(ctx, principalID)
	return acct, acct != nil, err
}

// errAccountStoreUnavailable is returned by loadAccountByIDFresh when no durable account
// store is wired.
var errAccountStoreUnavailable = errors.New("account store not available")

// loadAccountByIDFresh reads principalID's account from the durable store only, never
// from the account cache: (nil, nil) means the store holds no such account (deleted, or
// recreated under a new ID). A store that is not wired is an error, never "absent".
// The fire-time trigger check uses it, so a deleted owner cached on this node does not
// keep its triggers firing.
func (s *Server) loadAccountByIDFresh(ctx context.Context, principalID string) (*account, error) {
	if s.secretStore == nil {
		return nil, errAccountStoreUnavailable
	}
	acct, err := s.storedAccountByID(ctx, principalID)
	if err != nil || acct == nil || acct.ID != principalID {
		return nil, err
	}
	return acct, nil
}

// storedAccountByID locates principalID's account record in the durable store by its
// id metadata and decodes it through loadAccountFromStore.
func (s *Server) storedAccountByID(ctx context.Context, principalID string) (*account, error) {
	metas, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		Tags: []string{"account"},
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: accountSecretType,
			"id":                            principalID,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list accounts by principal ID: %w", err)
	}
	if len(metas) == 0 {
		return nil, nil
	}
	username := metas[0].Metadata["username"]
	if username == "" {
		return nil, fmt.Errorf("account for principal ID is missing username metadata")
	}
	return s.loadAccountFromStore(ctx, username, metas[0].TenantID)
}

const (
	// deletedAccountSecretType is the MetadataKeySecretType of a deleted-account record:
	// its own record kind, so no account list, username or ID lookup or login path (all
	// filter on accountSecretType) ever reads it as an account.
	deletedAccountSecretType = "deleted-account"
	// deletedAccountKeyPrefix keys a deleted-account record by the account's ID (never
	// its username), so a recreated username, which gets a new ID, writes a new record.
	deletedAccountKeyPrefix = "deleted-account-"
	// deletedAccountStorageTenant is the one storage tenant every deleted-account record
	// lives in, whatever the account's tenant: one account ID is one record, so a later
	// delete of the same account (after a failed record removal and a reset that moved
	// it) replaces the earlier record and never leaves a second one beside it.
	deletedAccountStorageTenant = audit.SystemTenantID
)

// deletedAccountRecord is what the controller keeps of a deleted account (Epic #6490):
// public data only, enough to show whether the person was root-bound (the fire-time
// trigger check) and to verify what they signed (the registered WebAuthn public keys,
// the revoked credential IDs and the bound certificates the software-authenticator
// policy reads). It holds no secret.
type deletedAccountRecord struct {
	ID                         string               `json:"id"`
	Username                   string               `json:"username"`
	TenantID                   string               `json:"tenant_id,omitempty"`
	RootScope                  bool                 `json:"root_scope,omitempty"`
	AllowSoftwareAuthenticator bool                 `json:"allow_software_authenticator,omitempty"`
	Credentials                []WebAuthnCredential `json:"credentials,omitempty"`
	RevokedCredentialIDs       [][]byte             `json:"revoked_credential_ids,omitempty"`
	// CertBindings are the account's bound admin certificates (public data: serial,
	// fingerprint, label and times), kept so the software-authenticator policy decides a
	// deleted root agent account as it decided the live one: a root-scope account with a
	// bound certificate may not use a software credential (rootAgentRefusalReason).
	CertBindings []CertBinding `json:"cert_bindings,omitempty"`
	DeletedAt    time.Time     `json:"deleted_at"`
}

// errDeletedAccountInvalid: a stored deleted-account record that does not decode or is
// not the record of the ID it is stored under. The reader fails closed on it.
var errDeletedAccountInvalid = errors.New("deleted-account record is not valid")

// consistent reports whether rec is a well-formed record of id: exactly one of root
// scope (with no tenant) or a tenant that is not the system storage sentinel.
func (rec *deletedAccountRecord) consistent(id string) bool {
	if rec.ID == "" || rec.ID != id {
		return false
	}
	if rec.RootScope {
		return rec.TenantID == ""
	}
	return rec.TenantID != "" && rec.TenantID != audit.SystemTenantID
}

// persistDeletedAccount writes the deleted-account record of acct to the account secret
// store, under deletedAccountStorageTenant and the key deleted-account-<id>: writing it
// again for the same account replaces it, another ID never does. An account record
// with no ID (an account stored before account IDs existed) gets no record: no trigger
// or run can name an empty owner ID (a trigger with no owner never fires), so there is
// nothing to decide on it.
func (s *Server) persistDeletedAccount(ctx context.Context, acct *account, by string) error {
	if s.secretStore == nil {
		return errAccountStoreUnavailable
	}
	if acct.ID == "" {
		return nil
	}
	req, err := deletedAccountSecretRequest(&deletedAccountRecord{ID: acct.ID, Username: acct.Username, TenantID: acct.TenantID,
		RootScope: acct.RootScope, AllowSoftwareAuthenticator: acct.AllowSoftwareAuthenticator,
		Credentials: acct.Credentials, RevokedCredentialIDs: acct.RevokedCredentialIDs, CertBindings: acct.CertBindings,
		DeletedAt: time.Now().UTC()}, by)
	if err != nil {
		return err
	}
	return s.secretStore.StoreSecret(ctx, req)
}

// deletedAccountSecretRequest is the store request that writes rec as the
// deleted-account record of rec.ID.
func deletedAccountSecretRequest(rec *deletedAccountRecord, by string) (*secretsif.SecretRequest, error) {
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("failed to encode deleted-account record: %w", err)
	}
	return &secretsif.SecretRequest{
		Key:         deletedAccountKeyPrefix + rec.ID,
		Value:       "", // public data only, in the metadata like an account record
		TenantID:    deletedAccountStorageTenant,
		CreatedBy:   by,
		Description: "deleted web admin account",
		Tags:        []string{deletedAccountSecretType},
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: deletedAccountSecretType,
			"id":                            rec.ID,
			"record":                        string(raw),
		},
	}, nil
}

// readDeletedAccountSecret reads the stored record deleted-account-<id> directly by its
// (tenant, key), never through a listing: through TenantSecretAccessor when the store
// offers it (it reads the backing store, not a per-instance cache), else by the
// combined reference.
func (s *Server) readDeletedAccountSecret(ctx context.Context, key string) (*secretsif.Secret, error) {
	if acc, ok := s.secretStore.(secretsif.TenantSecretAccessor); ok {
		return acc.GetTenantSecret(ctx, deletedAccountStorageTenant, key)
	}
	return s.secretStore.GetSecret(ctx, keyRecordRef(deletedAccountStorageTenant, key))
}

// decodeDeletedAccount decodes sec, the secret read under key, as the deleted-account
// record of id: errDeletedAccountInvalid unless it is stored under key, is of the
// deleted-account kind, names id in its metadata and its record, and is consistent.
func decodeDeletedAccount(sec *secretsif.Secret, key, id string) (*deletedAccountRecord, error) {
	return decodeDeletedAccountMetadata(sec.Key, sec.Metadata, key, id)
}

// decodeDeletedAccountMetadata is decodeDeletedAccount over a record's stored key and
// metadata, as a read by key and a listing both return them.
func decodeDeletedAccountMetadata(storedKey string, md map[string]string, key, id string) (*deletedAccountRecord, error) {
	var rec deletedAccountRecord
	if storedKey != key || md[secretsif.MetadataKeySecretType] != deletedAccountSecretType ||
		md["id"] != id || json.Unmarshal([]byte(md["record"]), &rec) != nil || !rec.consistent(id) {
		return nil, errDeletedAccountInvalid
	}
	return &rec, nil
}

// deletedAccountByID reads the deleted-account record of id fresh from the durable
// store: (nil, nil) when there is none; an error when the store is not wired or cannot
// be read, or when the record is not a valid record of id (errDeletedAccountInvalid:
// it does not decode, is not of the deleted-account kind, names another ID or key, or
// is neither root-scope with no tenant nor of a real tenant). The account it returns is
// a view of the record: its identity, tenant, root scope, software-authenticator flag
// and bound certificates (so the software-authenticator policy decides it as it did the
// account) and credentials, disabled (a deleted person never logs in) and with no
// permissions. A live account record wins over it: callers read the account first.
// accountOrDeletedRecord reads the account with this id fresh and, when it is gone,
// its deleted-account record (deletedAccountByID), so a person's publication or tapped
// record keeps standing after the account is deleted until what they set up is
// revoked. It returns nil when neither exists; a failed read of either is an error.
func (s *Server) accountOrDeletedRecord(ctx context.Context, id string) (*account, error) {
	acct, err := s.loadAccountByIDFresh(ctx, id)
	if err != nil || acct != nil {
		return acct, err
	}
	return s.deletedAccountByID(ctx, id)
}

func (s *Server) deletedAccountByID(ctx context.Context, id string) (*account, error) {
	if s.secretStore == nil {
		return nil, errAccountStoreUnavailable
	}
	if id == "" {
		return nil, nil
	}
	key := deletedAccountKeyPrefix + id
	sec, err := s.readDeletedAccountSecret(ctx, key)
	switch {
	case errors.Is(err, secretsif.ErrSecretNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("failed to read deleted account: %w", err)
	case sec == nil:
		return nil, nil
	}
	rec, err := decodeDeletedAccount(sec, key, id)
	if err != nil {
		return nil, err
	}
	return &account{ID: rec.ID, Username: rec.Username, TenantID: rec.TenantID, RootScope: rec.RootScope,
		AllowSoftwareAuthenticator: rec.AllowSoftwareAuthenticator, Credentials: rec.Credentials,
		RevokedCredentialIDs: rec.RevokedCredentialIDs, CertBindings: rec.CertBindings, Disabled: true, storedDisabled: true,
		LastDisabledAt: rec.DeletedAt}, nil
}

// loadAccountFromStore reloads an account record from the central secret store
// and re-caches it. The tenant is not known at lookup time, so the record is
// located by metadata filter.
//
// All account fields are stored in the ListSecrets metadata map; the secret
// Value is always empty (Issue #2993 passkey-only). Reading from the metadata
// returned by ListSecrets avoids a second GetSecret round-trip and works correctly
// for multi-level tenant IDs (e.g., root/msp-a/client-2) where GetSecret's
// single-slash key splitting would produce the wrong TenantID. ListSecrets also
// bypasses the SOPS in-process cache, so the result always reflects the latest
// on-disk state — which is the property required for cross-node propagation (Issue #3311).
func (s *Server) loadAccountFromStore(ctx context.Context, username, tenantHint string) (*account, error) {
	if s.secretStore == nil {
		return nil, nil
	}
	metas, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		TenantID: tenantHint,
		Tags:     []string{"account"},
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: accountSecretType,
			"username":                      username,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list accounts: %w", err)
	}
	if len(metas) == 0 {
		return nil, nil
	}
	m := metas[0]
	acct := &account{
		ID:          m.Metadata["id"],
		Username:    m.Metadata["username"],
		TenantID:    m.TenantID,
		Permissions: parsePermissions(m.Metadata["permissions"]),
		CreatedAt:   accountCreatedAt(m.Metadata, m.CreatedAt),
	}
	// Issue #2919: restore root-scoped accounts. They are stored under the
	// "system" sentinel tenant; the metadata flag is the authoritative marker.
	if m.Metadata["root_scope"] == "true" {
		acct.TenantID = ""
		acct.RootScope = true
	}
	// Issue #3126: restore the disabled flag. Absent key means not disabled.
	acct.Disabled = m.Metadata["disabled"] == "true"
	acct.storedDisabled = acct.Disabled
	if at, err := time.Parse(time.RFC3339Nano, m.Metadata["last_disabled_at"]); err == nil {
		acct.LastDisabledAt = at
	}
	acct.AllowSoftwareAuthenticator = m.Metadata["allow_software_authenticator"] == "true" // Issue #6140
	// Issue #2782: deserialize stored WebAuthn credentials (public keys; non-secret).
	decodeMetadataJSON(m.Metadata, "credentials", &acct.Credentials)
	decodeMetadataJSON(m.Metadata, "revoked_credentials", &acct.RevokedCredentialIDs)
	// Issue #3578: deserialize bound mTLS certificate bindings (public metadata; non-secret).
	decodeMetadataJSON(m.Metadata, "cert_bindings", &acct.CertBindings)
	// Issue #2974: restore enrollment magic link state (hash only — never plaintext).
	acct.EnrollmentLinkHash = m.Metadata["enrollment_link_hash"]
	acct.EnrollmentLinkRevoked = m.Metadata["enrollment_link_revoked"] == "true"
	if ts, ok := m.Metadata["enrollment_link_expires_at"]; ok && ts != "" {
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			acct.EnrollmentLinkExpiresAt = t
		}
	}
	acct.ApprovedKey = enrollmentKeyFromMetadata(m.Metadata) // Epic #6825
	acct.Version = m.Version
	s.cacheAccount(acct)
	return acct, nil
}

// persistAccount writes the account record through the central pkg/secrets seam
// (same seam as API keys — handlers_apikeys.go). WebAuthn credentials (public keys)
// are serialized to JSON in the metadata.
func (s *Server) persistAccount(ctx context.Context, acct *account, createdBy string) error {
	if err := s.secretStore.StoreSecret(ctx, buildAccountSecretRequest(acct, createdBy)); err != nil {
		return err
	}
	return s.narrowDeletedAccountRecord(ctx, acct, createdBy)
}

// persistAccountCAS writes acct through CompareAndSwapSecret, keyed on
// acct.Version — the version read alongside the record being transitioned. A lost
// race (ok=false) means a concurrent writer already modified this account; the
// caller must treat that as a conflict, never retry with the stale in-memory value
// (Issue #3775).
//
// Like persistAccount, a written account that is disabled also narrows its
// deleted-account record when there is one (narrowDeletedAccountRecord); an error from
// that comes back with ok=true: the account record was written.
func (s *Server) persistAccountCAS(ctx context.Context, acct *account, createdBy string) (newVersion int, ok bool, err error) {
	req := buildAccountSecretRequest(acct, createdBy)
	newVersion, ok, err = s.secretStore.CompareAndSwapSecret(ctx, accountStorageTenant(acct.TenantID)+"/"+req.Key, acct.Version, req)
	if err != nil || !ok {
		return newVersion, ok, err
	}
	return newVersion, true, s.narrowDeletedAccountRecord(ctx, acct, createdBy)
}

// errDeletedAccountRecordContended: the deleted-account record kept changing while a
// credential removal was being carried into it.
var errDeletedAccountRecordContended = errors.New("deleted-account record was concurrently modified")

// narrowDeletedAccountRecord carries a credential removal on acct, just written, into
// acct's deleted-account record when there is one: the record keeps only the
// credentials acct still holds and every credential ID acct records as revoked. Only a
// disabled account can have a record that matters (a delete disables the account first,
// and a record left by a failed delete is read only once the account is gone), so it
// does nothing for an enabled account. Without it a passkey revoked (or reset away)
// between the delete's record write and its removal of the account record would stay
// in the record, and what it signed would verify again after the delete. A record that
// is not valid is left as it is (every reader already refuses it); a store failure is
// returned, so the write that removed the credential is answered as failed and can be
// retried.
func (s *Server) narrowDeletedAccountRecord(ctx context.Context, acct *account, by string) error {
	if acct == nil || !acct.Disabled || acct.ID == "" {
		return nil
	}
	for attempt := 0; attempt < 3; attempt++ {
		if done, err := s.narrowDeletedAccountRecordOnce(ctx, acct, by); done || err != nil {
			return err
		}
	}
	return errDeletedAccountRecordContended
}

// narrowDeletedAccountRecordOnce is one read-narrow-swap attempt of
// narrowDeletedAccountRecord: done is false only when the swap lost to a concurrent
// write of the record.
func (s *Server) narrowDeletedAccountRecordOnce(ctx context.Context, acct *account, by string) (bool, error) {
	key := deletedAccountKeyPrefix + acct.ID
	sec, readErr := s.readDeletedAccountSecret(ctx, key)
	switch {
	case errors.Is(readErr, secretsif.ErrSecretNotFound), readErr == nil && sec == nil:
		return true, nil
	case readErr != nil:
		return true, fmt.Errorf("failed to read deleted-account record: %w", readErr)
	}
	rec, decodeErr := decodeDeletedAccount(sec, key, acct.ID)
	if decodeErr != nil || !rec.narrowTo(acct) {
		return true, nil
	}
	req, encErr := deletedAccountSecretRequest(rec, by)
	if encErr != nil {
		return true, encErr
	}
	_, ok, casErr := s.secretStore.CompareAndSwapSecret(ctx, keyRecordRef(deletedAccountStorageTenant, key), sec.Version, req)
	if casErr != nil {
		return true, fmt.Errorf("failed to update deleted-account record: %w", casErr)
	}
	return ok, nil
}

// narrowTo drops from rec every credential live no longer holds and adds every
// credential ID live records as revoked, reporting whether rec changed.
func (rec *deletedAccountRecord) narrowTo(live *account) bool {
	held := make(map[string]bool, len(live.Credentials))
	for i := range live.Credentials {
		held[string(live.Credentials[i].ID)] = true
	}
	kept := make([]WebAuthnCredential, 0, len(rec.Credentials))
	for i := range rec.Credentials {
		if held[string(rec.Credentials[i].ID)] {
			kept = append(kept, rec.Credentials[i])
		}
	}
	changed := len(kept) != len(rec.Credentials)
	rec.Credentials = kept
	known := (&account{RevokedCredentialIDs: rec.RevokedCredentialIDs})
	for _, id := range live.RevokedCredentialIDs {
		if !known.credentialIDRevoked(id) {
			rec.RevokedCredentialIDs = append(rec.RevokedCredentialIDs, id)
			changed = true
		}
	}
	return changed
}

// decodeMetadataJSON restores a JSON-encoded account field from record metadata.
// An absent, empty or undecodable value leaves dst untouched, as before.
func decodeMetadataJSON[T any](metadata map[string]string, key string, dst *T) {
	raw := metadata[key]
	if raw == "" {
		return
	}
	var v T
	if err := json.Unmarshal([]byte(raw), &v); err == nil {
		*dst = v
	}
}

// accountCreatedAt is the creation date of an account record: the created_at
// metadata it was stored with, set once when the account was created. recordTime,
// the store's time of the latest write of the record, is used only when that value
// is missing or does not parse; it moves on every write, so it is never preferred.
func accountCreatedAt(metadata map[string]string, recordTime time.Time) time.Time {
	if createdAt := metaTime(metadata, "created_at"); !createdAt.IsZero() {
		return createdAt
	}
	return recordTime
}

// retainOnReset keeps, on a reset (upsert) of existing, its identity (ID, creation
// time), the time it was last disabled (Epic #6900: a reset never revives a run a
// disable ended) and the fields the request omits: the scope when the reset sets
// neither field (Issue #2919: an empty TenantID alone must not silently grant root
// scope) and the permissions.
func retainOnReset(acct, existing *account, req AccountRequest) {
	acct.ID = existing.ID
	acct.CreatedAt = existing.CreatedAt
	acct.LastDisabledAt = existing.LastDisabledAt
	if !req.RootScope && req.TenantID == "" {
		acct.TenantID = existing.TenantID
		acct.RootScope = existing.RootScope
	}
	if acct.Permissions == nil {
		acct.Permissions = existing.Permissions
	}
}

// lastDisabledAt is the last-disabled time an account is stored with: now for a
// disabled account and for one being enabled again (no run starts while it is
// disabled, so a run started before the re-enable stays revoked whatever the node
// clocks), else the time it was last disabled. It is recorded on acct too, so the
// copy this node caches agrees with the store.
func lastDisabledAt(acct *account) time.Time {
	if acct.Disabled || acct.storedDisabled {
		acct.LastDisabledAt = time.Now().UTC()
	}
	acct.storedDisabled = acct.Disabled
	return acct.LastDisabledAt
}

// setMetadataJSON stores v JSON-encoded under key; a value that cannot be
// marshalled is omitted, as before.
func setMetadataJSON(meta map[string]string, key string, v any) {
	if b, err := json.Marshal(v); err == nil {
		meta[key] = string(b)
	}
}

func buildAccountSecretRequest(acct *account, createdBy string) *secretsif.SecretRequest {
	meta := map[string]string{
		secretsif.MetadataKeySecretType: accountSecretType,
		"id":                            acct.ID,
		"username":                      acct.Username,
		"permissions":                   serializePermissions(acct.Permissions),
		"created_at":                    acct.CreatedAt.UTC().Format(time.RFC3339),
	}
	// Issue #2919: mark root-scoped accounts so loadAccountFromStore can restore
	// TenantID="" on reload (the store holds them under the "system" sentinel tenant).
	if acct.RootScope {
		meta["root_scope"] = "true"
	}
	// Issue #3126: persist the disabled flag. Only stored when true to keep
	// metadata sparse for non-disabled accounts (omitted key == not disabled).
	if acct.Disabled {
		meta["disabled"] = "true"
	}
	// Epic #6900: every write of a disabled account moves when it was last disabled
	// to now, so a run it started before is never live again, even once re-enabled.
	// An enabled account keeps the time it was last disabled.
	if disabledAt := lastDisabledAt(acct); !disabledAt.IsZero() {
		meta["last_disabled_at"] = disabledAt.UTC().Format(time.RFC3339Nano)
	}
	// Issue #6140: persist the software-authenticator flag; sparse like disabled.
	if acct.AllowSoftwareAuthenticator {
		meta["allow_software_authenticator"] = "true"
	}
	// Issue #2782: persist WebAuthn credentials (public keys) in metadata.
	if len(acct.Credentials) > 0 {
		setMetadataJSON(meta, "credentials", acct.Credentials)
	}
	if len(acct.RevokedCredentialIDs) > 0 {
		setMetadataJSON(meta, "revoked_credentials", acct.RevokedCredentialIDs)
	}
	// Issue #3578: persist bound mTLS certificate bindings (public metadata) in metadata.
	if len(acct.CertBindings) > 0 {
		setMetadataJSON(meta, "cert_bindings", acct.CertBindings)
	}
	// Issue #2974: persist enrollment magic link state (hash only — never plaintext).
	if acct.EnrollmentLinkHash != "" {
		meta["enrollment_link_hash"] = acct.EnrollmentLinkHash
		meta["enrollment_link_expires_at"] = acct.EnrollmentLinkExpiresAt.UTC().Format(time.RFC3339)
		if acct.EnrollmentLinkRevoked {
			meta["enrollment_link_revoked"] = "true"
		}
	}
	setEnrollmentKeyMetadata(meta, acct.ApprovedKey) // Epic #6825: approved key, public only
	return &secretsif.SecretRequest{
		Key:         accountStoreKey(acct.Username),
		Value:       "",                                  // no secret value — accounts are passkey-only (Issue #2993)
		TenantID:    accountStorageTenant(acct.TenantID), // Issue #2919: sentinel for root-scope
		CreatedBy:   createdBy,
		Description: "web admin account",
		Tags:        []string{"account"},
		Metadata:    meta,
	}
}

// --- audit (founder condition 2) ---

// emitAccountAudit records an account lifecycle audit event with the
// sanitized username and the acting admin principal. No-op when auditManager is
// nil. In-package precedent: emitDecommissionAudit (handlers_stewards.go).
// details is optional extra context (delivery_method, etc.); the raw token is
// NEVER a key or value here (Issue #2974 audit requirement).
func (s *Server) emitAccountAudit(ctx context.Context, action, tenantID, actingPrincipalID, username string, details map[string]interface{}) {
	s.emitAccountAuditResult(ctx, action, tenantID, actingPrincipalID, username, business.AuditResultSuccess, details)
}

// emitAccountAuditResult is emitAccountAudit with the event's result given, for an
// account action that can be left partly done (a revocation of what a person set up).
func (s *Server) emitAccountAuditResult(ctx context.Context, action, tenantID, actingPrincipalID, username string, result business.AuditResult, details map[string]interface{}) {
	if s.auditManager == nil {
		return
	}
	if tenantID == "" {
		tenantID = audit.SystemTenantID
	}
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventSystemAccess).
		Action(action).
		User(actingPrincipalID, business.AuditUserTypeHuman).
		Resource("account", logging.SanitizeLogValue(username), "").
		Result(result).
		Severity(business.AuditSeverityHigh)
	if len(details) > 0 {
		b = b.Details(details)
	}
	if err := s.auditManager.RecordEvent(ctx, b); err != nil {
		s.logger.Warn("Failed to emit account audit event",
			"action", action,
			"username", logging.SanitizeLogValue(username),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// getAccountByCertSerial resolves the account whose CertBindings contains serial.
// Cache scan first (O(n)); re-verifies via the durable store on a cache hit (Issue #3311
// cross-node disable propagation). On a cache miss performs a full store scan — the same
// accepted O(n) limitation as the bind-collision scan in handleBindCert.
//
// Returns (nil, nil) when no account has serial in its CertBindings.
func (s *Server) getAccountByCertSerial(ctx context.Context, serial string) (*account, error) {
	s.mu.RLock()
	var cached *account
	for _, acct := range s.accounts {
		if acct == nil {
			continue
		}
		for _, b := range acct.CertBindings {
			if b.Serial == serial {
				cached = acct
				break
			}
		}
		if cached != nil {
			break
		}
	}
	s.mu.RUnlock()

	if cached != nil {
		fresh, err := s.loadAccountFromStore(ctx, cached.Username, accountStorageTenant(cached.TenantID))
		if err != nil {
			return nil, err
		}
		if fresh != nil {
			// Verify the serial is still in the fresh bindings — it may have been removed
			// since the cache was last populated (e.g. binding revoked via handleRevokeCertBinding).
			for _, b := range fresh.CertBindings {
				if b.Serial == serial {
					return fresh, nil
				}
			}
			// Serial no longer bound: binding removed after cache was populated.
			return nil, nil
		}
		// Store returned nil: account not persisted (test-injected) or concurrently deleted.
		return cached, nil
	}

	// Cache miss: scan all account records in the store.
	if s.secretStore == nil {
		return nil, nil
	}
	metas, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		Tags: []string{"account"},
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: accountSecretType,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list accounts for cert serial lookup: %w", err)
	}
	for _, m := range metas {
		bindJSON, ok := m.Metadata["cert_bindings"]
		if !ok || bindJSON == "" {
			continue
		}
		var bindings []CertBinding
		if jsonErr := json.Unmarshal([]byte(bindJSON), &bindings); jsonErr != nil {
			continue
		}
		for _, b := range bindings {
			if b.Serial == serial {
				username := m.Metadata["username"]
				if username == "" {
					continue
				}
				return s.loadAccountFromStore(ctx, username, m.TenantID)
			}
		}
	}
	return nil, nil
}

// getAccountByEnrollmentToken finds the account whose enrollment token hash
// matches hash(rawToken). The scan is necessary because tokens identify accounts —
// the lookup direction is token→account, not account→token. Cache is checked first;
// if not found there, the durable store is scanned.
//
// Returns (nil, nil) when no account with the given token exists. The caller MUST
// call verifyEnrollmentToken on the returned account to confirm validity, expiry, and
// revocation status — the store lookup finds by hash only and does not check liveness.
func (s *Server) getAccountByEnrollmentToken(ctx context.Context, rawToken string) (*account, error) {
	tokenHash := hashEnrollmentToken(rawToken)

	// Check the in-memory cache first — the fresh handler path uses loadAccountFromStore
	// for CAS purposes, but begin can use the cache for a fast validity check.
	s.mu.RLock()
	for _, acct := range s.accounts {
		if acct != nil && acct.EnrollmentLinkHash == tokenHash {
			s.mu.RUnlock()
			return acct, nil
		}
	}
	s.mu.RUnlock()

	if s.secretStore == nil {
		return nil, nil
	}
	// Cache miss: scan the store by token hash. Filtering by the hash directly avoids
	// loading all accounts. An account with a consumed/expired token will still match
	// here; the caller checks validity separately via verifyEnrollmentToken.
	metas, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: accountSecretType,
			"enrollment_link_hash":          tokenHash,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to scan accounts by enrollment token: %w", err)
	}
	if len(metas) == 0 {
		return nil, nil
	}
	username := metas[0].Metadata["username"]
	if username == "" {
		return nil, fmt.Errorf("account matched by enrollment token is missing username metadata")
	}
	return s.loadAccountFromStore(ctx, username, "")
}

// --- enrollment magic link (Issue #2974) ---

// hashEnrollmentToken returns the SHA-256 hex digest of a raw enrollment token.
// Only the hash is stored — the raw token is returned to the admin once and then
// discarded. Constant-time compare is used at redemption time (#2966).
func hashEnrollmentToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// mintEnrollmentToken generates a new single-use enrollment magic link token.
// Returns the raw hex-encoded token (for the admin UI) and its SHA-256 hash
// (for durable storage). Token entropy: 20 bytes = 160 bits > 128-bit requirement.
func mintEnrollmentToken() (rawToken, tokenHash string, err error) {
	buf := make([]byte, enrollmentTokenBytes)
	if _, err = rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("failed to generate enrollment token: %w", err)
	}
	rawToken = hex.EncodeToString(buf)
	tokenHash = hashEnrollmentToken(rawToken)
	return rawToken, tokenHash, nil
}

// enrollmentLinkOutstanding reports whether acct has an outstanding (non-expired,
// non-revoked) enrollment link. This is exposed in list responses so admins can see
// which accounts are still awaiting first-passkey enrollment.
func enrollmentLinkOutstanding(acct *account) bool {
	return acct.EnrollmentLinkHash != "" &&
		!acct.EnrollmentLinkRevoked &&
		!acct.EnrollmentLinkExpiresAt.IsZero() &&
		time.Now().Before(acct.EnrollmentLinkExpiresAt)
}

// verifyEnrollmentToken performs constant-time comparison of a presented raw token
// against the stored hash. Returns true only when the presented token is valid,
// unexpired, and not revoked — satisfying the constant-time compare requirement.
// Called at redemption time (#2966) when the recipient presents the link.
func verifyEnrollmentToken(acct *account, presentedRaw string) bool {
	if acct == nil || !enrollmentLinkOutstanding(acct) {
		return false
	}
	presentedHash := hashEnrollmentToken(presentedRaw)
	storedHash := acct.EnrollmentLinkHash
	return subtle.ConstantTimeCompare([]byte(presentedHash), []byte(storedHash)) == 1
}

// firstUnknownPermission returns the first entry of permissions that is not a known,
// grantable permission ID ("*", reserved IDs and the empty string included); the bool is
// false when every entry is known.
func firstUnknownPermission(permissions []string) (string, bool) {
	for _, p := range permissions {
		if !isKnownPermission(p) {
			return p, true
		}
	}
	return "", false
}

// lookupAccountForWrite loads the account req names (nil when it does not exist yet) and
// applies the root agent limits to the write. It writes the response and returns false
// when the lookup failed (500) or the write is refused (403).
func (s *Server) lookupAccountForWrite(w http.ResponseWriter, r *http.Request, principal *Principal, req *AccountRequest) (*account, bool) {
	existing, err := s.getAccount(r.Context(), req.Username)
	if err != nil {
		s.logger.Error("Failed to look up account", "error", logging.SanitizeLogValue(err.Error()),
			"username", logging.SanitizeLogValue(req.Username))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up account", "STORE_ERROR")
		return nil, false
	}
	if s.refuseRootAgentAccountWrite(w, r, principal, req, existing) {
		return nil, false
	}
	return existing, true
}

// refuseRootAgentAccountWrite refuses, with 403 ROOT_AGENT_LIMITED, the account writes
// a root agent principal (Issue #6225, ADR-021 Amendment 11) may not make although it
// holds account:create: minting a root-scope account, and the upsert path (an existing
// username, including a reset of its credentials and the new enrollment link). Only
// the creation of a new tenant-scoped account passes; its permissions are bounded by
// the allowlist through the PERMISSION_ESCALATION check. It writes the response and
// returns true when it refused.
func (s *Server) refuseRootAgentAccountWrite(w http.ResponseWriter, r *http.Request, principal *Principal, req *AccountRequest, existing *account) bool {
	if principal == nil || !principal.RootAgent {
		return false
	}
	var reason string
	switch {
	case req.RootScope:
		reason = "root_agent_creates_root_scope"
	case existing != nil:
		reason = "root_agent_updates_existing_account"
	case req.ResetCredentials:
		reason = "root_agent_resets_credentials"
	default:
		return false
	}
	s.auditRootAgentRefusal(r, principal, reason, "")
	s.writeErrorResponse(w, http.StatusForbidden,
		"A root agent account may only create a new tenant-scoped account", errCodeRootAgentLimited)
	return true
}

// --- account handlers (the assurance floors are in permissionAssurance) ---

// decodeAccountCreateRequest reads and validates the create-account body, writing the 400
// and returning false for a malformed body, an invalid username or scope, or an unknown
// permission. Identifier fields come back with CR/LF stripped.
func (s *Server) decodeAccountCreateRequest(w http.ResponseWriter, r *http.Request) (AccountRequest, *softauthn.EnrollmentRequest, bool) {
	var req AccountRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return req, nil, false
	}

	if err := validateUsername(req.Username); err != nil {
		// Error text describes the rule only — never echoes the submitted value.
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_USERNAME")
		return req, nil, false
	}
	// root_scope and tenant_id are mutually exclusive (Issue #2919).
	if req.RootScope && req.TenantID != "" {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"root_scope and tenant_id are mutually exclusive", "INVALID_SCOPE")
		return req, nil, false
	}
	// Same permission allow-list discipline as API keys ("*" and unknown IDs rejected):
	// a tenant-scoped account is held to its explicit Permissions, as an API-key
	// principal is. For root-scope accounts, see the section "Principal Model and
	// Implicit Admin" in docs/security/architecture.md.
	if p, unknown := firstUnknownPermission(req.Permissions); unknown {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Unknown or reserved permission ID: "+p, "INVALID_PERMISSION")
		return req, nil, false
	}
	// go/log-injection (CWE-117) + storage-key safety: strip CR/LF from json.Decoded
	// identifier fields at the source using strings.ReplaceAll — the form CodeQL's
	// ReplaceSanitizer recognises. Runs after validateUsername (a mangled username
	// cannot pass the regex); TenantID has no charset guard, so this is its guard.
	req.Username = strings.ReplaceAll(strings.ReplaceAll(req.Username, "\n", ""), "\r", "")
	req.TenantID = strings.ReplaceAll(strings.ReplaceAll(req.TenantID, "\n", ""), "\r", "")
	// Epic #6825: the enrollment request is validated with the rest of the body, before
	// any account is read.
	enrollReq, ok := s.parseAccountEnrollmentRequest(w, req.EnrollmentRequest, req.Username)
	return req, enrollReq, ok
}

// handleCreateAccount handles POST /api/v1/accounts (account:create). It creates a
// web-admin account, or resets an existing one (upsert): on reset, omitted
// tenant_id/permissions are retained. Passkeys are registered separately via the
// WebAuthn registration endpoints (Issue #2993).
func (s *Server) handleCreateAccount(w http.ResponseWriter, r *http.Request) {
	req, enrollReq, ok := s.decodeAccountCreateRequest(w, r)
	if !ok {
		return
	}

	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	actingPrincipalID := principal.ID

	existing, ok := s.lookupAccountForWrite(w, r, principal, &req)
	if !ok {
		return
	}

	acct := &account{
		ID:          uuid.New().String(),
		Username:    req.Username,
		TenantID:    req.TenantID,
		RootScope:   req.RootScope,
		Permissions: req.Permissions,
		CreatedAt:   time.Now().UTC(),
	}
	action := "account.created"
	status := http.StatusCreated
	if existing != nil {
		// Reset (upsert): keep the principal identity stable; retain omitted fields.
		retainOnReset(acct, existing, req)
		// Issue #3126: a reset must never re-enable a disabled account. Disable is a
		// containment control (an admin account suspected of takeover); persistAccount
		// rebuilds the metadata from the record it is handed, so dropping this carry-forward
		// would silently clear the "disabled" key and revive the account — with retained
		// passkeys — under an account.reset audit action that never reads as an enable.
		// Re-enabling is an explicit PUT {"disabled": false}, which emits account.enabled.
		acct.Disabled = existing.Disabled
		// Issue #6140/#6141: the software-authenticator flag is carried forward only
		// where it is decided below, after the final scope is known. A request body
		// cannot set it (AccountRequest has no such field); it is granted only by
		// PUT /accounts/{username}/software-authenticator.
		// Issue #3578: a reset must never drop the account's mTLS certificate bindings.
		// The bindings are what resolve a certificate to its account in
		// extractAdminPrincipal; a certificate with no binding authenticates and holds no
		// permission. persistAccount rebuilds the metadata from the record it is handed and
		// writes cert_bindings only when the slice is non-empty, and cacheAccount replaces
		// the in-memory copy, so omitting this carry-forward would erase the bindings from
		// both the durable record and the cache that getAccountByCertSerial scans — and lock
		// every certificate of the account out, in one request.
		//
		// Carry-forward rather than a 409 refusal (the DELETE rule at handleDeleteAccount):
		// a reset is the takeover-containment operation — it re-provisions to the
		// zero-authenticator state and terminates live sessions — so refusing it for exactly
		// the accounts that hold admin certificates would block containment on the most
		// privileged accounts in the deployment. Unlike a delete, a reset keeps the account
		// record and its ID, so the record that scopes each binding survives; carrying the
		// slice forward closes the transition completely. A reset that also moves the
		// account's scope moves the bindings with it, and the destination scope is already
		// bounded by the caller's own subtree by the isWithinTenantScope checks below.
		acct.CertBindings = existing.CertBindings
		// Issue #5166: a revoked passkey stays revoked across a reset.
		acct.RevokedCredentialIDs = existing.RevokedCredentialIDs
		// Issue #2782: preserve registered WebAuthn credentials across account resets,
		// unless the admin explicitly re-provisions to the zero-authenticator state
		// (ADR-021 Amendment 1 Decision 4 — reset_credentials invalidates residual
		// credentials so a fresh enrollment link may be issued).
		if !req.ResetCredentials {
			acct.Credentials = existing.Credentials
		}
		action = "account.reset"
		status = http.StatusOK
	}
	// Resolve final scope (Issue #2919):
	//   RootScope:true  → explicit root grant; clear TenantID for uniformity
	//   TenantID != ""  → tenant-scoped (already set above)
	//   neither         → the caller's own tenant (never silently root, and never a
	//                     substituted tenant the caller did not name, Issue #4543)
	if acct.RootScope {
		acct.TenantID = ""
	} else if acct.TenantID == "" {
		own, ok := callerOwnTenant(r.Context())
		if !ok {
			s.writeErrorResponse(w, http.StatusForbidden, "No tenant scope", "NO_TENANT_SCOPE")
			return
		}
		acct.TenantID = own
	}
	if acct.Permissions == nil {
		acct.Permissions = []string{}
	}
	// Issue #6141: the upsert leaves the software-authenticator flag as it was, except
	// where carrySoftwareAuthenticatorFlag clears it.
	flagCleared := carrySoftwareAuthenticatorFlag(existing, acct, req.ResetCredentials)

	// Issue #2974/#4334: enforce tenant-subtree scope via the fail-closed
	// isAuthorizedForTenant (Issue #4316), matching handleRevokeEnrollmentLink and
	// handleListAccounts. This endpoint issues a bearer enrollment credential, so a
	// tenant-scoped caller must not be able to target a username outside its own
	// subtree, nor mint a root-scoped account (root scope resolves to TenantID "",
	// which is inside no scoped caller's subtree). Both the record being replaced and
	// the requested destination scope are checked, so a reset cannot pull an
	// out-of-subtree account into the caller's tenant. An unset scope is refused
	// outright — holding account:create does not by itself prove a valid caller
	// scope was established.
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if existing != nil {
		if access := s.tenantAccessForScope(r.Context(), scope, existing.TenantID, "POST /api/v1/accounts"); access != tenantAuthAllowed {
			if !s.writeTenantCrossingIfNeeded(w, access, existing.TenantID) {
				s.writeErrorResponse(w, http.StatusForbidden, "Access to this account is not permitted", "FORBIDDEN")
			}
			return
		}
	}
	if access := s.tenantAccessForScope(r.Context(), scope, acct.TenantID, "POST /api/v1/accounts"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, acct.TenantID) {
			s.writeErrorResponse(w, http.StatusForbidden, "Access to this account is not permitted", "FORBIDDEN")
		}
		return
	}

	// Issue #4334: a caller may not grant a permission it does not itself hold — the
	// catalogue check above only proves each requested permission exists, not that this
	// caller holds it. This closes the privilege-escalation path where a caller holding
	// only account:create mints an account carrying any permission in the catalogue.
	//
	// The check runs against acct — the EFFECTIVE resulting account — and not against
	// req.Permissions, because this endpoint is an upsert: when permissions are omitted,
	// the retention block above copies the target account's existing set onto acct, so a
	// loop over req.Permissions iterates zero times and passes while the resulting
	// principal keeps every privileged permission the target held. A create/reset also
	// provisions a credential — a bearer EnrollmentMagicLink returned in the response
	// body, or an approved enrollment key — so a caller holding only account:create could
	// otherwise POST {"username":"<privileged admin>","reset_credentials":true}, receive
	// a link for the wiped account, register its own passkey and authenticate with that
	// account's full breadth. refuseCredentialEscalation compares the breadth the account
	// would sign in with; PUT /accounts/{username} applies the same check whenever it
	// provisions a credential (applyAccountUpdateEnrollment).
	//
	// Placed after both tenant checks so an out-of-subtree caller is refused by the
	// generic FORBIDDEN above: the message below may name a permission, and for a
	// retained (omitted-permissions) reset that permission comes from the stored
	// account, which would otherwise make this an out-of-subtree permission oracle.
	if s.refuseCredentialEscalation(w, principal, acct) {
		return
	}

	// Enrollment state (Issue #2974, Epic #6825): an approved agent key, a carried-forward
	// pending key, or a link for an account in the zero-authenticator state; never a
	// link for an account that enrolls only by an enrollment request. Decided after
	// every authorization check above.
	rawToken, ok := s.decideAccountEnrollment(w, acct, existing, enrollReq, req.ResetCredentials, actingPrincipalID)
	if !ok {
		return
	}

	// The CAS version comes from the record this reset was built on, so a disable or
	// credential revocation committed since that read is never silently undone. A
	// record moved to a different storage tenant is a new key: create-if-absent.
	moved := existing != nil && accountStorageTenant(existing.TenantID) != accountStorageTenant(acct.TenantID)
	if existing != nil && !moved {
		acct.Version = existing.Version
	}
	newVersion, swapped, subjectFailed, persistErr := s.persistAccountWithSubject(r.Context(), acct, existing, actingPrincipalID)
	if persistErr != nil {
		s.logger.Error("Failed to persist account to secret store", "error", logging.SanitizeLogValue(persistErr.Error()),
			"username", logging.SanitizeLogValue(acct.Username))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to persist account", "STORE_ERROR")
		return
	}
	if !swapped {
		// No cache update, session revocation, audit event or returned link.
		s.writeErrorResponse(w, http.StatusConflict,
			"Account was concurrently modified; retry", "ACCOUNT_MODIFIED")
		return
	}
	acct.Version = newVersion

	// If a reset moved the account to a different storage tenant, remove the old
	// record so the store never holds two live records for one username (Issue #5205).
	if moved {
		if status, code, msg := s.removeMovedAccountRecord(r.Context(), existing, acct); status != 0 {
			s.writeErrorResponse(w, status, msg, code)
			return
		}
	}
	s.cacheAccount(acct)
	s.settleAfterAccountWrite(r.Context(), acct.ID)

	s.revokeSessionsOnReset(r.Context(), acct, existing, req.ResetCredentials)

	// Audit records account + whether a link was minted and how it is delivered, and
	// whether this request approved an enrollment key. The raw token is NEVER logged
	// or audited.
	approvedNow := approvedKeyOf(acct, enrollReq)
	s.emitAccountAudit(r.Context(), action, acct.TenantID, actingPrincipalID, acct.Username,
		noteSubjectStoreFailure(subjectFailed,
			addEnrollmentKeyAudit(accountMintAuditDetails(rawToken, flagCleared), acct, existing, enrollReq)))
	s.logger.Info("Web admin account provisioned",
		"action", action,
		"username", logging.SanitizeLogValue(acct.Username),
		"tenant_id", logging.SanitizeLogValue(acct.TenantID),
		"root_scope", logging.SanitizeLogValue(strconv.FormatBool(acct.RootScope)),
		"enrollment_link_minted", rawToken != "",
		"enrollment_key_approved", approvedNow != nil,
		"principal_id", logging.SanitizeLogValue(actingPrincipalID))

	s.writeResponse(w, status, AccountCreateResponse{
		AccountInfo: AccountInfo{
			ID:                           acct.ID,
			Username:                     acct.Username,
			TenantID:                     s.accountPrincipalTenant(r.Context(), acct),
			RootScope:                    acct.RootScope,
			Permissions:                  acct.Permissions,
			Disabled:                     acct.Disabled, // Issue #3126: a reset retains the disable
			CreatedAt:                    acct.CreatedAt,
			HasOutstandingEnrollmentLink: enrollmentLinkOutstanding(acct),
			EnrollmentKey:                acct.ApprovedKey.info(),
		},
		EnrollmentMagicLink: rawToken,
	})
}

// revokeSessionsOnReset ends an account's live sessions after a credential reset.
func (s *Server) revokeSessionsOnReset(ctx context.Context, acct, existing *account, reset bool) {
	// Issue #3126: a reset that re-provisions to the zero-authenticator state must also
	// terminate the account's live browser sessions. Same reasoning as the PUT path —
	// this is the takeover-containment operation, and sessions minted by the passkeys
	// being wiped would otherwise stay usable for the absolute session lifetime.
	if existing != nil && reset {
		// Best-effort: account still exists, so session-revocation failure does not escalate
		// privileges (the disabled-or-absent-passkey check still rejects the session on next
		// use). Error is logged inside revokeSessionsForPrincipal.
		revoked, _ := s.revokeSessionsForPrincipal(ctx, acct.ID)
		s.logger.Info("Revoked live web sessions for credential reset",
			"username", logging.SanitizeLogValue(acct.Username),
			"revoked_sessions", revoked)
	}
}

// removeMovedAccountRecord removes the previous-tenant record after a reset moved the
// account, which already wrote the destination record (Issue #5205). The secrets
// interface has no version-conditional delete, so the old record is re-read and removed
// only when its Version still equals the one the reset was built on. If it changed (or
// vanished) or the delete fails, the new destination record is removed so no second
// live record exists, and the old record is left as it is. A non-zero status means the
// request must fail with that status, code and message.
func (s *Server) removeMovedAccountRecord(ctx context.Context, old, dest *account) (status int, code, msg string) {
	// An aborted move leaves the account where it was: its subject goes back with it.
	defer func() {
		if status != 0 {
			s.undoAccountSubject(ctx, dest, old, false)
		}
	}()
	rollback := func() {
		destKey := fmt.Sprintf("%s/%s", accountStorageTenant(dest.TenantID), accountStoreKey(dest.Username))
		if err := s.secretStore.DeleteSecret(ctx, destKey); err != nil {
			s.logger.Error("Failed to remove destination account record after aborted move",
				"username", logging.SanitizeLogValue(dest.Username),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	current, err := s.loadAccountFromStore(ctx, old.Username, accountStorageTenant(old.TenantID))
	if err != nil {
		s.logger.Error("Failed to re-read account record from previous tenant",
			"username", logging.SanitizeLogValue(old.Username),
			"error", logging.SanitizeLogValue(err.Error()))
		rollback()
		return http.StatusInternalServerError, "STORE_ERROR", "Failed to persist account"
	}
	if current == nil || current.Version != old.Version {
		rollback()
		return http.StatusConflict, "ACCOUNT_MODIFIED", "Account was concurrently modified; retry"
	}
	oldKey := fmt.Sprintf("%s/%s", accountStorageTenant(old.TenantID), accountStoreKey(old.Username))
	if err := s.secretStore.DeleteSecret(ctx, oldKey); err != nil {
		s.logger.Error("Failed to delete account record from previous tenant",
			"username", logging.SanitizeLogValue(old.Username),
			"error", logging.SanitizeLogValue(err.Error()))
		rollback()
		return http.StatusInternalServerError, "STORE_ERROR", "Failed to persist account"
	}
	return 0, "", ""
}

// handleRevokeEnrollmentLink handles POST /api/v1/accounts/{username}/enrollment-link/revoke.
// It invalidates an outstanding enrollment magic link before it is redeemed — for wrong
// recipient, departed employee, or suspected token leak (Issue #2974).
func (s *Server) handleRevokeEnrollmentLink(w http.ResponseWriter, r *http.Request) {
	s.revokePendingEnrollment(w, r, pendingEnrollmentRevoke{
		route:        "POST /api/v1/accounts/{username}/enrollment-link/revoke",
		what:         "enrollment link",
		noPendingMsg: "No outstanding enrollment link to revoke",
		noPendingErr: "NO_OUTSTANDING_LINK",
		pending:      enrollmentLinkOutstanding,
		apply:        func(a *account) { a.EnrollmentLinkRevoked = true },
		auditAction:  "account.enrollment_link.revoked",
		auditDetails: func(*account) map[string]interface{} { return map[string]interface{}{"action": "revoke"} },
		logMessage:   "Enrollment magic link revoked",
	})
}

// pendingEnrollmentRevoke describes one kind of pending, unredeemed enrollment state
// (a link, an approved key) that an administrator may withdraw.
type pendingEnrollmentRevoke struct {
	route        string
	what         string // used in log and error text
	noPendingMsg string
	noPendingErr string
	pending      func(*account) bool
	apply        func(*account) // withdraws the state on the record it is handed
	auditAction  string
	auditDetails func(*account) map[string]interface{} // read before apply runs
	logMessage   string
	response     func(*account) map[string]interface{} // extra response fields, read before apply
}

// revocableEnrollmentTarget loads the account a revocation names and checks the caller's
// tenant scope before revealing any state. It returns the record, which may be the
// shared cached pointer, and a copy of it taken under s.mu that every read before the
// cache update uses. It writes the refusal and returns false when the caller may not
// revoke, or when nothing is pending.
func (s *Server) revocableEnrollmentTarget(w http.ResponseWriter, r *http.Request, spec pendingEnrollmentRevoke) (*account, *account, bool) {
	username := mux.Vars(r)["username"]
	if err := validateUsername(username); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_USERNAME")
		return nil, nil, false
	}
	acct, err := s.getAccount(r.Context(), username)
	if err != nil {
		s.logger.Error("Failed to look up account for "+spec.what+" revoke",
			"error", logging.SanitizeLogValue(err.Error()),
			"username", logging.SanitizeLogValue(username))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up account", "STORE_ERROR")
		return nil, nil, false
	}
	if acct == nil {
		s.writeErrorResponse(w, http.StatusNotFound, "Account not found", "ACCOUNT_NOT_FOUND")
		return nil, nil, false
	}
	// Issue #2974: enforce tenant-subtree scope before revealing any pending state.
	// An out-of-subtree caller receives 403 regardless of whether anything is
	// pending — checking pending state first would create an enrollment-state oracle.
	if access := s.tenantAccessForScope(r.Context(), callerTenantScope(r), acct.TenantID, spec.route); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, acct.TenantID) {
			s.writeErrorResponse(w, http.StatusForbidden, "Access to this account is not permitted", "FORBIDDEN")
		}
		return nil, nil, false
	}
	// getAccount may hand back the pointer held in s.accounts, which a concurrent
	// revocation mutates under s.mu; read it only through a copy taken under the lock.
	s.mu.RLock()
	snapshot := *acct
	s.mu.RUnlock()
	if !spec.pending(&snapshot) {
		s.writeErrorResponse(w, http.StatusConflict, spec.noPendingMsg, spec.noPendingErr)
		return nil, nil, false
	}
	return acct, &snapshot, true
}

// responseFor is the response body of a revocation, read before the state is withdrawn.
func (spec pendingEnrollmentRevoke) responseFor(acct *account) map[string]interface{} {
	resp := map[string]interface{}{"username": acct.Username, "revoked": true}
	if spec.response != nil {
		for k, v := range spec.response(acct) {
			resp[k] = v
		}
	}
	return resp
}

// revokePendingEnrollment is the shared body of the two enrollment revocations: check
// the caller's scope and that something is pending, persist a withdrawn copy by
// compare-and-swap, then update the cache.
func (s *Server) revokePendingEnrollment(w http.ResponseWriter, r *http.Request, spec pendingEnrollmentRevoke) {
	acct, snapshot, ok := s.revocableEnrollmentTarget(w, r, spec)
	if !ok {
		return
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	actingPrincipalID := principal.ID
	username := snapshot.Username

	// Read what the audit and response report before the state is withdrawn, from the
	// snapshot, never the shared record.
	details, resp := spec.auditDetails(snapshot), spec.responseFor(snapshot)

	// Persist a copy first, then mutate the cache — never the other way round.
	// getAccount hands back the pointer held in s.accounts, so revoking on
	// that object before the durable write would leave the cache claiming "revoked"
	// while the store still holds the live state: the retry would see nothing
	// pending and answer 409, making revocation unrecoverable, and a restart would
	// reload the live state. Revocation must fail closed.
	pending := *snapshot
	spec.apply(&pending)
	newVersion, swapped, persistErr := s.persistAccountCAS(r.Context(), &pending, actingPrincipalID)
	if persistErr != nil {
		s.logger.Error("Failed to persist "+spec.what+" revocation",
			"error", logging.SanitizeLogValue(persistErr.Error()),
			"username", logging.SanitizeLogValue(username))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to revoke "+spec.what, "STORE_ERROR")
		return
	}
	if !swapped {
		s.writeErrorResponse(w, http.StatusConflict,
			"Account was concurrently modified; retry the revocation", "ACCOUNT_MODIFIED")
		return
	}
	// Durable write succeeded — now reflect it in the cached record. The cached
	// pointer identity is preserved so concurrent holders observe the revocation.
	s.mu.Lock()
	spec.apply(acct)
	acct.Version = newVersion
	s.mu.Unlock()
	s.cacheAccount(acct)

	s.emitAccountAudit(r.Context(), spec.auditAction, snapshot.TenantID, actingPrincipalID, username, details)
	s.logger.Info(spec.logMessage,
		"username", logging.SanitizeLogValue(username),
		"principal_id", logging.SanitizeLogValue(actingPrincipalID))

	s.writeSuccessResponse(w, resp)
}

// listAccountSecrets returns the metadata of every account record in the durable
// secret store, across all tenants. It is the single account listing shared by
// handleListAccounts (which scopes the result to the caller) and the billing
// roll-up (which needs every account and scopes afterward). Reading the durable
// store rather than s.accounts matters: that cache is populated lazily by login
// and lookup, so it is not warm at startup.
func (s *Server) listAccountSecrets(ctx context.Context) ([]*secretsif.SecretMetadata, error) {
	return s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: accountSecretType,
		},
	})
}

// handleListAccounts handles GET /api/v1/accounts (requirePermission only:
// account:list has no permissionAssurance entry). The response uses AccountInfo: no secret material is ever
// included.
//
// Issue #3137: results are scoped to the caller's tenant subtree. For a root caller
// (callerTenant == "") the tenant read scope decides which client tenants' accounts
// are listed (listedAccountTenant). Any other caller sees only
// accounts whose storage TenantID equals callerTenant or is a descendant of it
// (resolved once through the tenant manager's ParentID ancestry), which covers
// the full subtree of child tenants without requiring an exact-match-only
// TenantID filter.
func (s *Server) handleListAccounts(w http.ResponseWriter, r *http.Request) {
	if s.secretStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Secret store not available", "SERVICE_UNAVAILABLE")
		return
	}

	callerTenant := callerTenantFilter(r.Context())

	metas, err := s.listAccountSecrets(r.Context())
	if err != nil {
		s.logger.Error("Failed to list accounts", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list accounts", "STORE_ERROR")
		return
	}

	// Resolve the caller's subtree once rather than per account.
	subtree := s.tenantSubtreeIDs(r.Context(), callerTenant)
	readScope := s.tenantReadScope(r, "GET /api/v1/accounts")
	defer readScope.LogSummary()

	// Issue #4602: role names are resolved per account only for callers who may
	// read subject roles; everyone else gets the list without the field.
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	includeRoles := s.rbacService != nil && s.hasPermission(principal, "rbac:list-subject-roles")

	accounts := make([]AccountInfo, 0, len(metas))
	for _, meta := range metas {
		rootScope := meta.Metadata["root_scope"] == "true"
		tenantID, listed := s.listedAccountTenant(r.Context(), callerTenant, subtree, readScope, meta.TenantID, rootScope)
		if !listed {
			continue
		}
		hasOutstandingLink := outstandingLinkInMetadata(meta.Metadata)

		info := AccountInfo{
			ID:                           meta.Metadata["id"],
			Username:                     meta.Metadata["username"],
			TenantID:                     tenantID,
			RootScope:                    rootScope,
			Permissions:                  parsePermissions(meta.Metadata["permissions"]),
			Disabled:                     meta.Metadata["disabled"] == "true", // Issue #3126
			CreatedAt:                    accountCreatedAt(meta.Metadata, meta.CreatedAt),
			HasOutstandingEnrollmentLink: hasOutstandingLink,
			EnrollmentKey:                enrollmentKeyFromMetadata(meta.Metadata).info(),
		}
		if includeRoles {
			info.Roles = s.accountRoleNames(r.Context(), info.ID, tenantID)
		}
		accounts = append(accounts, info)
	}

	s.writeSuccessResponse(w, accounts)
}

// listedAccountTenant decides whether an account list shows a record of an account
// stored under storageTenant (root-scope when rootScope) to the caller, and the tenant
// it is listed under. It is the one list rule of the account list and the
// deleted-account list. Issue #3137: an account outside the caller's subtree is not
// listed; an unscoped admin (callerTenant == "") sees every tenant. Issue #2919: a
// root-scope account is stored under the system sentinel, which no tenant subtree holds,
// and belongs to the deployment's root tenant (Issue #4665), so it stays listed for a
// root caller; a client tenant's account needs a crossing for a boundary-subject root
// caller (readScope).
func (s *Server) listedAccountTenant(ctx context.Context, callerTenant string, subtree tenantSubtreeSet,
	readScope *tenantReadScope, storageTenant string, rootScope bool) (string, bool) {
	if callerTenant != "" && !subtree.Contains(storageTenant) { //architecture:allow-root-scope -- tenant-scoped subtree filter; a boundary-subject root caller is decided by readScope below
		return "", false
	}
	tenantID := storageTenant
	if rootScope {
		tenantID = s.rootTenantID(ctx)
	}
	if readScope.Skips(tenantID) {
		return "", false
	}
	return tenantID, true
}

// outstandingLinkInMetadata reports whether stored account metadata holds an
// unredeemed, unrevoked, unexpired enrollment link (Issue #2974).
func outstandingLinkInMetadata(m map[string]string) bool {
	if m["enrollment_link_hash"] == "" || m["enrollment_link_revoked"] == "true" {
		return false
	}
	expiry, err := time.Parse(time.RFC3339, m["enrollment_link_expires_at"])
	return err == nil && time.Now().Before(expiry)
}

// accountRoleNames resolves the role names bound to an account's RBAC subject
// (Issue #4602). The RBAC manager has no batch read, so the list handler calls
// this once per returned account. An account with no RBAC subject record (the
// store reports it as not found) holds no roles, so a lookup failure yields an
// empty list rather than failing the whole list.
func (s *Server) accountRoleNames(ctx context.Context, subjectID, tenantID string) *[]string {
	resp, err := s.rbacService.GetSubjectRoles(ctx, &controller.GetSubjectRolesRequest{
		SubjectId: subjectID,
		TenantId:  tenantID,
	})
	if err != nil {
		s.logger.Debug("No roles resolved for account in list",
			"subject_id", logging.SanitizeLogValue(subjectID),
			"error", logging.SanitizeLogValue(err.Error()))
		return &[]string{}
	}
	names := make([]string, 0, len(resp.Roles))
	for _, role := range resp.Roles {
		names = append(names, role.Name)
	}
	return &names
}

// VerifyCredential is the login-gate enforcement point for accounts (Issue #3126).
// It is called after successful WebAuthn assertion to check whether the account may
// proceed to session issuance. Returns ErrInvalidWebCredential when the account is
// disabled — the caller must not leak whether the account is disabled vs. not found.
func (s *Server) VerifyCredential(acct *account) error {
	if acct == nil {
		return ErrInvalidWebCredential
	}
	if acct.Disabled {
		return ErrInvalidWebCredential
	}
	return nil
}

// revokeSessionsForPrincipal revokes every live web session belonging to the
// given account ID (Issue #3126, retrofitted in Issue #3581). The session-bound CSRF
// token hash lives on the durable session record, so revocation removes it too. Returns the number of sessions revoked.
//
// The revocation path calls webSessionManager.RevokeAllForPrincipal, which queries
// the durable store directly — cluster-safe: sessions issued on other controller nodes
// are found and revoked regardless of this node's in-memory state (Issue #3581, Story 3).
//
// A preceding List call collects the session IDs visible on this node so they can be
// marked revoked in this node's in-memory state after the durable revocation runs.
//
// A second pass calls mgr.Revoke on each locally-visible session. This is necessary
// because the cliMgr.RevokeAllForPrincipal step (step 3) may have already deleted the
// web sessions from the shared store, leaving this webMgr's in-memory map with sessions
// that are marked as NOT revoked. Without the individual Revoke calls, webMgr.Validate
// would still succeed for those tokens on this node until the process restarts.
//
// Returns the durable-store revocation count and any error from RevokeAllForPrincipal.
// The error matters for the offboarding cascade (caller must abort before delete on error);
// credential-reset callers may discard the error (account still exists; sessions expire).
func (s *Server) revokeSessionsForPrincipal(ctx context.Context, principalID string) (int, error) {
	if principalID == "" {
		return 0, nil
	}
	s.mu.RLock()
	mgr := s.webSessionManager
	s.mu.RUnlock()
	if mgr == nil {
		return 0, nil
	}

	// Collect locally-visible sessions for in-memory revocation.
	var localIDs []string
	if sessions, listErr := mgr.List(ctx); listErr == nil {
		for _, sess := range sessions {
			if sess != nil && sess.PrincipalID == principalID {
				localIDs = append(localIDs, sess.ID)
			}
		}
	} else {
		s.logger.Warn("Failed to list web sessions for local revocation; this node may keep stale in-memory sessions for this principal",
			"principal_id", logging.SanitizeLogValue(principalID),
			"error", logging.SanitizeLogValue(listErr.Error()))
	}

	// RevokeAllForPrincipal queries the durable store directly — cluster-safe.
	// Returns (0, err) only when the initial ListAll fails; individual delete
	// failures are logged inside RevokeAllForPrincipal and do not stop the rest.
	revoked, err := mgr.RevokeAllForPrincipal(ctx, principalID)
	if err != nil {
		s.logger.Error("Failed to revoke all web sessions for principal",
			"principal_id", logging.SanitizeLogValue(principalID),
			"error", logging.SanitizeLogValue(err.Error()))
		return 0, err
	}

	// Mark each locally-visible session as revoked in this manager's in-memory map.
	// RevokeAllForPrincipal mirrors in-memory only for sessions it finds in the store.
	// If step 3 (cliMgr) already deleted them from the store, this ensures the
	// webMgr's in-memory state is also updated — preventing stale in-memory sessions
	// from validating on this node.
	for _, id := range localIDs {
		if revokeErr := mgr.Revoke(ctx, id); revokeErr != nil {
			s.logger.Warn("Failed to mark web session as revoked in local state",
				"session_id", logging.SanitizeLogValue(id),
				"error", logging.SanitizeLogValue(revokeErr.Error()))
		}
	}

	return revoked, nil
}

// handleGetAccount handles GET /api/v1/accounts/{username} (Issue #3126).
// Returns the account's identity and status — no secret material, no WebAuthn credentials.
// A cross-tenant caller gets 404 to avoid disclosing account existence.
func (s *Server) handleGetAccount(w http.ResponseWriter, r *http.Request) {
	acct, ok := s.accountForRead(w, r, "GET /api/v1/accounts/{username}")
	if !ok {
		return
	}

	s.writeSuccessResponse(w, AccountDetail{
		AccountInfo: AccountInfo{
			ID:                           acct.ID,
			Username:                     acct.Username,
			TenantID:                     s.accountPrincipalTenant(r.Context(), acct),
			RootScope:                    acct.RootScope,
			Permissions:                  acct.Permissions,
			Disabled:                     acct.Disabled,
			CreatedAt:                    acct.CreatedAt,
			HasOutstandingEnrollmentLink: enrollmentLinkOutstanding(acct),
			EnrollmentKey:                acct.ApprovedKey.info(),
		},
		AllowSoftwareAuthenticator: acct.AllowSoftwareAuthenticator,
	})
}

// accountForRead loads the account the request's {username} names for a read on route
// and enforces the caller's scope (Issue #3126): a cross-tenant caller gets 404 — not
// 403 — to avoid disclosing that the account exists in another tenant, and a
// boundary-subject root caller reaches a client tenant's account only through a crossing
// (a root-scope account belongs to the root tenant). It writes the refusal and returns
// false when the account may not be read.
func (s *Server) accountForRead(w http.ResponseWriter, r *http.Request, route string) (*account, bool) {
	username := mux.Vars(r)["username"]
	if err := validateUsername(username); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_USERNAME")
		return nil, false
	}
	acct, err := s.getAccount(r.Context(), username)
	if err != nil {
		s.logger.Error("Failed to look up account", "error", logging.SanitizeLogValue(err.Error()),
			"username", logging.SanitizeLogValue(username))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up account", "STORE_ERROR")
		return nil, false
	}
	if acct == nil {
		s.writeAccountNotFound(w)
		return nil, false
	}
	return acct, s.accountReadable(w, r, acct, route)
}

// writeAccountNotFound writes the one 404 every account route answers for an account
// that does not exist and for one outside the caller's scope alike.
func (s *Server) writeAccountNotFound(w http.ResponseWriter) {
	s.writeErrorResponse(w, http.StatusNotFound, "Account not found", "ACCOUNT_NOT_FOUND")
}

// accountReadable enforces the caller's read scope on acct for route (accountForRead's
// rule, shared with the deleted-account routes): it writes the refusal and returns false
// when the account may not be read.
func (s *Server) accountReadable(w http.ResponseWriter, r *http.Request, acct *account, route string) bool {
	notFound := func() { s.writeAccountNotFound(w) }
	if !s.authorizeCrossingRead(w, r, s.accountPrincipalTenant(r.Context(), acct), route, notFound) {
		return false
	}
	if !s.accountInCallerSubtree(r, acct) {
		notFound()
		return false
	}
	return true
}

// accountInCallerSubtree reports whether acct is in the caller's tenant subtree. A
// boundary-subject root caller passes it for every account: its crossing is decided apart.
func (s *Server) accountInCallerSubtree(r *http.Request, acct *account) bool {
	return s.isWithinTenantScope(r.Context(), callerTenantFilter(r.Context()), acct.TenantID) //architecture:allow-root-scope -- tenant-scoped subtree check; a boundary-subject root caller is decided by its callers' crossing check
}

// accountReadableBy is accountReadable's decision with no response written, for a read
// that shows an account's name beside another record.
func (s *Server) accountReadableBy(r *http.Request, acct *account, route string) bool {
	return s.accountReadableIn(r, acct, s.tenantReadScope(r, route))
}

// accountReadableIn is accountReadableBy with the read scope of r, for a read that shows
// more than one account.
func (s *Server) accountReadableIn(r *http.Request, acct *account, read *tenantReadScope) bool {
	return !read.Skips(s.accountPrincipalTenant(r.Context(), acct)) && s.accountInCallerSubtree(r, acct)
}

// mayReadAccountsNow reports whether principal passes the gate of GET
// /api/v1/accounts/{username} as it is: it holds account:get and meets the permission's
// assurance requirement, with the tenant overrides, without a step-up. A requirement that
// asks for a tap, or that cannot be read, answers false for every principal.
func (s *Server) mayReadAccountsNow(r *http.Request, principal *Principal) bool {
	permissionID := s.buildPermissionID("account", "get")
	if !s.hasPermission(principal, permissionID) {
		return false
	}
	pr, err := s.assuranceForRead(r, principal, permissionID)
	return err == nil && assuranceFloorMet(pr) && !pr.assuranceReq.RequireUserPresence
}

// assuranceForRead is principal's request for permissionID with its assurance requirement
// loaded, for a read that adds data another route guards. It logs a failure.
func (s *Server) assuranceForRead(r *http.Request, principal *Principal, permissionID string) (*permissionRequest, error) {
	tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string)
	pr := &permissionRequest{principal: principal, tenantID: tenantID, permissionID: permissionID}
	if err := s.loadAssuranceRequirement(r.Context(), pr); err != nil {
		s.logger.Warn("Assurance requirement of a permission could not be resolved",
			"permission_id", logging.SanitizeLogValue(permissionID),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, err
	}
	return pr, nil
}

// accountInCallerScope loads the account named by username for a mutation and enforces
// the caller's tenant-subtree scope before anything is changed, through the fail-closed
// tenantAccessForScope (Issue #3126/#4334/#4316). A cross-tenant caller gets 404 — not
// 403 — to avoid disclosing account existence, and an unset scope is refused outright:
// holding the account permission does not by itself prove a valid caller scope was
// established. It writes the refusal (500 on a store error, 404 otherwise) and returns
// false when the account may not be changed.
func (s *Server) accountInCallerScope(w http.ResponseWriter, r *http.Request, username, route string) (*account, bool) {
	acct, err := s.getAccount(r.Context(), username)
	if err != nil {
		s.logger.Error("Failed to look up account", "error", logging.SanitizeLogValue(err.Error()),
			"username", logging.SanitizeLogValue(username))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up account", "STORE_ERROR")
		return nil, false
	}
	if acct == nil {
		s.writeAccountNotFound(w)
		return nil, false
	}
	return acct, s.accountChangeAllowed(w, r, acct, route)
}

// accountChangeAllowed enforces the caller's tenant-subtree scope on acct for a change
// on route (accountInCallerScope's rule, shared with the deleted-account routes): it
// writes the refusal (the crossing challenge or the account 404) and returns false when
// the account may not be changed.
func (s *Server) accountChangeAllowed(w http.ResponseWriter, r *http.Request, acct *account, route string) bool {
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.tenantAccessForScope(r.Context(), scope, acct.TenantID, route); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, acct.TenantID) {
			s.writeAccountNotFound(w)
		}
		return false
	}
	return true
}

// handleUpdateAccount handles PUT /api/v1/accounts/{username} (Issue #3126, account:update).
// All request fields are optional — omitted fields retain existing values.
// A cross-tenant caller gets 404 to avoid disclosing account existence.
func (s *Server) handleUpdateAccount(w http.ResponseWriter, r *http.Request) {
	username := mux.Vars(r)["username"]
	if err := validateUsername(username); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_USERNAME")
		return
	}

	var req AccountUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return
	}

	// Validate any provided permissions against the allow-list.
	if req.Permissions != nil {
		if p, unknown := firstUnknownPermission(*req.Permissions); unknown {
			s.writeErrorResponse(w, http.StatusBadRequest,
				"Unknown or reserved permission ID: "+p, "INVALID_PERMISSION")
			return
		}
	}
	// Epic #6825: the enrollment request is validated with the rest of the body, before
	// any account is read, as on create.
	enrollReq, ok := s.parseAccountEnrollmentRequest(w, req.EnrollmentRequest, username)
	if !ok {
		return
	}

	acct, ok := s.accountInCallerScope(w, r, username, "PUT /api/v1/accounts/{username}")
	if !ok {
		return
	}

	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	actingPrincipalID := principal.ID

	if s.refuseUnheldPermissions(w, principal, req.Permissions) {
		return
	}

	// Apply partial updates — only modify fields that were provided.
	updated := *acct
	if req.Permissions != nil {
		updated.Permissions = *req.Permissions
		if updated.Permissions == nil {
			updated.Permissions = []string{}
		}
	}
	disabledChanged := req.Disabled != nil && *req.Disabled != acct.Disabled
	if req.Disabled != nil {
		updated.Disabled = *req.Disabled
	}

	rawToken, flagCleared, ok := s.applyAccountUpdateEnrollment(w, &updated, acct, enrollReq, req.ResetCredentials, principal)
	if !ok {
		return
	}

	newVersion, swapped, persistErr := s.persistAccountCAS(r.Context(), &updated, actingPrincipalID)
	if persistErr != nil {
		s.logger.Error("Failed to persist account update", "error", logging.SanitizeLogValue(persistErr.Error()),
			"username", logging.SanitizeLogValue(username))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to update account", "STORE_ERROR")
		return
	}
	if !swapped {
		// Nothing below may run for a lost write: no session revocation, no audit,
		// and the raw enrollment link minted above is never returned.
		s.writeErrorResponse(w, http.StatusConflict,
			"Account was concurrently modified; retry the update", "ACCOUNT_MODIFIED")
		return
	}
	updated.Version = newVersion
	s.cacheAccount(&updated)
	// Only after the account change was written: what the person set up keeps running
	// unless the administrator also asked to revoke it.
	setUpRev := s.revokeSetUpIf(r.Context(), req.RevokeSetUp, updated.ID, actingPrincipalID, "PUT /api/v1/accounts/{username}")

	// Issue #3126: both containment operations terminate the account's live browser
	// sessions. The login gate alone would leave an already-authenticated session
	// usable for the remainder of the absolute session lifetime, so containment must
	// reach sessions that already exist — authenticationMiddleware rejects any that
	// survive a revocation failure, this makes the termination immediate.
	//   - disable: the account is being taken out of service.
	//   - reset_credentials: in the passkey-only model (ADR-021 Amendment 1 Decision 4)
	//     this is the "reset the password" operation an admin reaches for on a suspected
	//     account takeover. Wiping the passkeys without cutting the sessions they already
	//     minted would leave the attacker's cookie live, so the containment operation
	//     would not contain.
	if (disabledChanged && updated.Disabled) || req.ResetCredentials {
		// Best-effort: account still exists, so session-revocation failure does not escalate
		// privileges (authentication middleware rejects future requests for the account).
		// Error is logged inside revokeSessionsForPrincipal.
		revoked, _ := s.revokeSessionsForPrincipal(r.Context(), updated.ID)
		// go/log-injection: derive from an explicit branch to a string literal so no
		// value flows from the request to the log sink (CodeQL taint-tracks request
		// booleans through struct fields regardless of type; strconv.FormatBool would
		// still count as a value-propagating conversion).
		disabledState, resetState := boolLiteral(updated.Disabled), boolLiteral(req.ResetCredentials)
		s.logger.Info("Revoked live web sessions for account",
			"username", logging.SanitizeLogValue(username),
			"disabled", logging.SanitizeLogValue(disabledState),
			"credentials_reset", logging.SanitizeLogValue(resetState),
			"revoked_sessions", revoked)
	}

	actions := s.emitAccountUpdateAudits(r.Context(), actingPrincipalID, accountUpdateChange{
		existing: acct, updated: &updated, enrollReq: enrollReq,
		disabledChanged: disabledChanged, reset: req.ResetCredentials, rawToken: rawToken, flagCleared: flagCleared,
		setUp: setUpRev,
	})
	s.logger.Info("Web admin account updated",
		"actions", logging.SanitizeLogValue(strings.Join(actions, ",")),
		"username", logging.SanitizeLogValue(username),
		"tenant_id", logging.SanitizeLogValue(updated.TenantID),
		"principal_id", logging.SanitizeLogValue(actingPrincipalID))

	s.writeSuccessResponse(w, AccountUpdateResponse{
		AccountInfo: AccountInfo{
			ID:                           updated.ID,
			Username:                     updated.Username,
			TenantID:                     updated.TenantID,
			RootScope:                    updated.RootScope,
			Permissions:                  updated.Permissions,
			Disabled:                     updated.Disabled,
			CreatedAt:                    updated.CreatedAt,
			HasOutstandingEnrollmentLink: enrollmentLinkOutstanding(&updated),
			EnrollmentKey:                updated.ApprovedKey.info(),
		},
		EnrollmentMagicLink: rawToken,
		SetUpRevocation:     setUpRev,
	})
}

// refuseUnheldPermissions writes 403 PERMISSION_ESCALATION and returns true when perms
// (nil for none) names a permission principal does not itself hold (Issue #4334): the
// catalogue check only proves the permission exists, not that this caller holds it.
func (s *Server) refuseUnheldPermissions(w http.ResponseWriter, principal *Principal, perms *[]string) bool {
	if perms == nil {
		return false
	}
	for _, p := range *perms {
		if !s.hasPermission(principal, p) {
			s.writeErrorResponse(w, http.StatusForbidden,
				"Cannot grant a permission you do not hold: "+p, "PERMISSION_ESCALATION")
			return true
		}
	}
	return false
}

// applyAccountUpdateEnrollment applies the credential half of PUT /accounts/{username}
// to updated, the record about to be written over existing, for principal, and returns
// the raw link token when one was minted and whether an enabled software-authenticator
// flag was cleared. It runs after the route's scope check.
//
// With neither reset nor an enrollment request it changes nothing. A reset
// (Issue #3126, ADR-021 Amendment 1) re-provisions to the zero-authenticator state and
// clears the flag (Issue #6141: re-enabling needs the tap route again). Either one
// provisions a credential, so it is refused with 403 PERMISSION_ESCALATION when the
// account, as this update leaves it, would sign in with a permission the caller does
// not hold (refuseCredentialEscalation, the check POST create applies). The enrollment
// state is then decided as on create (decideAccountEnrollment): the request's key is
// approved and any link neutralised; an account that enrolls only by an enrollment
// request is refused a reset without one (409); any other reset mints a link. A request
// without a reset on an account that holds a credential is refused (409
// ALREADY_ENROLLED). It writes the refusal and returns false when the update must not
// be written.
func (s *Server) applyAccountUpdateEnrollment(w http.ResponseWriter, updated, existing *account, enrollReq *softauthn.EnrollmentRequest, reset bool, principal *Principal) (rawToken string, flagCleared, ok bool) {
	if !reset && enrollReq == nil {
		return "", false, true
	}
	if reset {
		updated.Credentials = nil
		flagCleared = updated.AllowSoftwareAuthenticator
		updated.AllowSoftwareAuthenticator = false
	}
	if s.refuseCredentialEscalation(w, principal, updated) {
		return "", false, false
	}
	rawToken, ok = s.decideAccountEnrollment(w, updated, existing, enrollReq, reset, principal.ID)
	return rawToken, flagCleared, ok
}

// errCodePermissionEscalation refuses a write that would give an account a breadth the
// caller does not hold (Issue #4334).
const errCodePermissionEscalation = "PERMISSION_ESCALATION"

// refuseCredentialEscalation writes 403 PERMISSION_ESCALATION and returns true when
// target, the account as a create, reset or enrollment approval leaves it, would sign in
// with a permission principal does not hold. POST create and a provisioning PUT both use
// it, so the two routes cannot disagree. The breadth is what the account's principal
// would carry (accountPrincipalBreadth): a root agent account the root-agent set, any
// other root-scope account implicit admin, whatever its stored permissions (only an
// implicit-admin caller holds that, and the refusal names no permission), and a
// tenant-scoped account its own permissions. Callers run it after their scope check, so
// a named permission is never disclosed to a caller outside the account's scope.
func (s *Server) refuseCredentialEscalation(w http.ResponseWriter, principal *Principal, target *account) bool {
	rootAgent := rootAgentSession(target)
	permissions, implicitAdmin := accountPrincipalBreadth(target, rootAgent)
	if implicitAdmin {
		if principal != nil && principal.ImplicitAdmin && !principal.RootAgent {
			return false
		}
		s.writeErrorResponse(w, http.StatusForbidden,
			"Cannot provision a credential for an account broader than your own", errCodePermissionEscalation)
		return true
	}
	if rootAgent {
		permissions = sortedRootAgentPermissions()
	}
	for _, p := range permissions {
		if !s.hasPermission(principal, p) {
			s.writeErrorResponse(w, http.StatusForbidden,
				"Cannot grant a permission you do not hold: "+p, errCodePermissionEscalation)
			return true
		}
	}
	return false
}

// boolLiteral maps b to a string literal, so no value flows from the request to a log
// sink through a conversion.
func boolLiteral(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// carrySoftwareAuthenticatorFlag decides the software-authenticator flag of acct, the
// record an upsert is about to write over existing (Issue #6141). The flag is not a
// request field, so the upsert leaves it as it was, with two exceptions that clear it:
// a credential reset re-provisions the account to zero authenticators, so the flag
// must be granted again with a tap; and a move to another tenant or scope is a
// different account for the policy, because the tap that granted the flag named the
// account in its old tenant. It reports whether an enabled flag was cleared.
func carrySoftwareAuthenticatorFlag(existing, acct *account, reset bool) (cleared bool) {
	if existing == nil || !existing.AllowSoftwareAuthenticator {
		return false
	}
	if reset || existing.RootScope != acct.RootScope || existing.TenantID != acct.TenantID {
		return true
	}
	acct.AllowSoftwareAuthenticator = true
	return false
}

// accountMintAuditDetails are the audit details of an account write that may have
// minted a bearer enrollment credential: whether one was minted and how it is
// delivered (Issue #2974), and whether the software-authenticator flag was cleared
// (Issue #6141). The raw token is NEVER logged or audited. The flag key is not named
// after the flag because the audit redactor withholds the value of any key containing
// "auth".
func accountMintAuditDetails(rawToken string, flagCleared bool) map[string]interface{} {
	details := map[string]interface{}{"enrollment_link_minted": rawToken != ""}
	if rawToken != "" {
		details["delivery_method"] = "ui-shown"
	}
	if flagCleared {
		details["flag_cleared"] = "allow_software_authenticator"
	}
	return details
}

// accountUpdateChange is what one PUT /accounts/{username} changed, for its audit
// events: the record before and after, the enrollment request it approved (nil for
// none), whether the disabled state changed, whether the credentials were reset, the
// raw link token minted (never audited, only whether there was one) and whether the
// software-authenticator flag was cleared.
type accountUpdateChange struct {
	existing, updated *account
	enrollReq         *softauthn.EnrollmentRequest
	disabledChanged   bool
	reset             bool
	rawToken          string
	flagCleared       bool
	// setUp is the administrator's choice to revoke what the person set up and its outcome,
	// recorded on every event of the update.
	setUp SetUpRevocation
}

// emitAccountUpdateAudits emits the audit events of PUT /accounts/{username} and
// returns the action names. A disable/enable transition and a credential reset
// are independent operations that one request can perform together, so each emits
// its own event: a first-match switch would let a combined request bury the
// credential reset behind account.disabled, leaving the passkey wipe and the
// bearer enrollment-link mint with no audit trace at all — an audit-evasion path
// for a privileged actor. The reset event carries the approved-key facts the create
// path records (addEnrollmentKeyAudit); an enrollment request approved without a reset
// is recorded on its own account.updated event with the same facts. Other field
// changes fall back to the generic action.
func (s *Server) emitAccountUpdateAudits(ctx context.Context, actingPrincipalID string, c accountUpdateChange) []string {
	var actions []string
	updated := c.updated
	if c.disabledChanged {
		action := "account.enabled"
		if updated.Disabled {
			action = "account.disabled"
		}
		actions = append(actions, action)
		s.emitAccountAudit(ctx, action, updated.TenantID, actingPrincipalID, updated.Username, c.setUp.auditDetails(nil))
	}
	switch {
	case c.reset:
		// Mirrors handleCreateAccount: minting a bearer enrollment credential or
		// approving an enrollment key.
		actions = append(actions, "account.credentials_reset")
		s.emitAccountAudit(ctx, "account.credentials_reset", updated.TenantID, actingPrincipalID, updated.Username,
			c.setUp.auditDetails(addEnrollmentKeyAudit(accountMintAuditDetails(c.rawToken, c.flagCleared), updated, c.existing, c.enrollReq)))
	case c.enrollReq != nil:
		actions = append(actions, "account.updated")
		s.emitAccountAudit(ctx, "account.updated", updated.TenantID, actingPrincipalID, updated.Username,
			c.setUp.auditDetails(addEnrollmentKeyAudit(accountMintAuditDetails(c.rawToken, false), updated, c.existing, c.enrollReq)))
	}
	if len(actions) == 0 {
		actions = append(actions, "account.updated")
		s.emitAccountAudit(ctx, "account.updated", updated.TenantID, actingPrincipalID, updated.Username, c.setUp.auditDetails(nil))
	}
	return actions
}

// handleDeleteAccount handles DELETE /api/v1/accounts/{username} (account:delete).
// It executes the offboarding cascade: disable → (with ?revoke_set_up=true) store the
// person's set-up revocation record → revoke certs → revoke sessions → write the
// deleted-account record and delete → (with the revoke choice) revoke the person's
// triggers. A set-up revocation record that cannot be stored stops the cascade
// (SET_UP_REVOCATION_FAILED) before any revocation step, leaving the account disabled.
//
// Ordering is the safety property (Issue #3581): the account is disabled before any
// revocation attempt so that a bound certificate or live session is rejected by the
// existing disabled-account checks on its very next request, even before the revocation
// steps complete. Do not reorder steps 1–5 for convenience.
//
// Certificate revocation is best-effort per serial: all bindings are attempted even if
// one fails, but the operation stops before step 5 (delete) if any revocation could not
// be completed — leaving the account disabled and undeleted for retry. Session revocation
// (steps 3–4) calls RevokeAllForPrincipal, which is cluster-safe: sessions issued on
// other controller nodes are revoked via the shared durable store. Step 5 writes the
// deleted-account record (deletedAccountByID) before it removes the account record; a
// failed write removes nothing.
//
// A partial failure leaves the account in the more-restrictive state (disabled, partially
// or fully revoked) — never the less-restrictive one — so a repeated delete call is safe.
func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	username := mux.Vars(r)["username"]
	if err := validateUsername(username); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_USERNAME")
		return
	}

	acct, ok := s.accountInCallerScope(w, r, username, "DELETE /api/v1/accounts/{username}")
	if !ok {
		return
	}

	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	actingPrincipalID := principal.ID

	// Step 1: disable the account first (fail-closed — the safety property, not an
	// implementation detail). A bound certificate or live session is rejected on its
	// very next request by the disabled-account check, even if steps 2–4 haven't run.
	// Copy before mutating — acct points into the in-memory cache and a concurrent
	// getAccountByCertSerial iterates s.accounts under RLock; writing a field on the
	// shared pointer without holding the write lock is a data race.
	//
	// The write is a compare-and-swap keyed on the version just read (Issue #5205): a
	// concurrent cert bind, credential revocation or permission change moves the version, the
	// swap loses, and the handler reloads and retries on the fresh record rather than
	// reverting that change. Step 2 revokes the bindings of the record actually written.
	acct, ok = s.disableForOffboarding(w, r, username, acct, actingPrincipalID)
	if !ok {
		return
	}

	// With the revoke choice, the person's set-up revocation record is stored now, right
	// after the disable: a later step failing leaves the account undeleted and its
	// triggers running, but the person's publications revoked. Every error from here says
	// so (offboardingError). When it cannot be stored the delete stops: a delete that asked
	// for the revocation never completes without it (a deleted signer's publications keep
	// verifying until POST /deleted-accounts/{id}/revoke-set-up revokes them).
	setUpRev := s.storeSetUpRevocationIf(r.Context(), revokeSetUpRequested(r), acct.ID, actingPrincipalID)
	fail := func(status int, message, code string) {
		s.offboardingError(w, r, acct, username, actingPrincipalID, setUpRev, status, message, code)
	}
	if setUpRev.recordFailed() {
		fail(http.StatusInternalServerError,
			"The revocation of what the person set up could not be stored; the account is disabled but not deleted — retry to complete",
			"SET_UP_REVOCATION_FAILED")
		return
	}

	// Step 2: revoke every bound certificate (best effort per serial — try all even
	// when one fails, then stop before delete if any revocation could not be completed).
	certsRevoked, certRevokeFailed := s.revokeOffboardedCertBindings(username, acct)
	if certRevokeFailed {
		s.logger.Error("One or more certificate revocations failed during offboarding; account is disabled but not deleted — retry to complete",
			"username", logging.SanitizeLogValue(username),
			"certs_revoked", certsRevoked,
			"binding_count", len(acct.CertBindings))
		fail(http.StatusInternalServerError,
			"One or more certificate revocations failed; account is disabled but not deleted",
			"CERT_REVOKE_FAILED")
		return
	}

	// Steps 3–4: revoke all CLI Bearer and web sessions (cluster-safe). Abort before delete
	// on failure: a surviving session for a deleted account would resolve to acct==nil in
	// the CLI Bearer middleware, yielding ImplicitAdmin=true.
	cliSessionsRevoked, webSessionsRevoked, sessionsOK := s.revokeOffboardedSessions(r.Context(), username, acct.ID)
	if !sessionsOK {
		fail(http.StatusInternalServerError,
			"One or more session revocations failed; account is disabled but not deleted",
			"SESSION_REVOKE_FAILED")
		return
	}

	// Step 5: record the deleted account, then delete the account record. Reached only
	// when all revocations succeeded. When it fails the account record stays (disabled),
	// so the account is not deleted: the deleted-owner rule does not apply to what it set
	// up. Say so rather than answer deleted, and revoke no trigger; a retry completes the
	// delete.
	if !s.removeOffboardedAccount(r.Context(), acct, actingPrincipalID) {
		fail(http.StatusInternalServerError,
			"The account could not be deleted; it is disabled — retry to complete", "ACCOUNT_DELETE_FAILED")
		return
	}

	s.emitAccountAudit(r.Context(), "account.offboarded", acct.TenantID, actingPrincipalID, username,
		map[string]interface{}{
			"certs_revoked":        certsRevoked,
			"cli_sessions_revoked": cliSessionsRevoked,
			"web_sessions_revoked": webSessionsRevoked,
		})
	// Only after the account record was deleted: the triggers and schedules the person set
	// up keep running unless the administrator also asked to revoke them (the record was
	// stored after the disable).
	s.revokeOwnedSetUp(r.Context(), &setUpRev, acct.ID, actingPrincipalID, "DELETE /api/v1/accounts/{username}")
	// The account record is gone, so its RBAC subject and role assignments go too.
	s.emitAccountAudit(r.Context(), "account.deleted", acct.TenantID, actingPrincipalID, username,
		s.removeDeletedAccountSubject(r.Context(), acct.ID, setUpRev.auditDetails(nil)))
	s.logger.Info("Web admin account offboarded and deleted",
		"username", logging.SanitizeLogValue(username),
		"tenant_id", logging.SanitizeLogValue(acct.TenantID),
		"root_scope", logging.SanitizeLogValue(strconv.FormatBool(acct.RootScope)),
		"certs_revoked", certsRevoked,
		"cli_sessions_revoked", cliSessionsRevoked,
		"web_sessions_revoked", webSessionsRevoked,
		"principal_id", logging.SanitizeLogValue(actingPrincipalID))

	s.writeSuccessResponse(w, struct {
		Username string `json:"username"`
		Deleted  bool   `json:"deleted"`
		SetUpRevocation
	}{Username: username, Deleted: true, SetUpRevocation: setUpRev})
}

// disableForOffboarding is step 1 of handleDeleteAccount: it stores acct disabled with a
// compare-and-swap keyed on the version read, reloading and retrying on a lost swap, then
// caches the disabled record and returns it. It writes the response and returns false
// when the account cannot be disabled (store error, gone, or modified on every attempt).
func (s *Server) disableForOffboarding(w http.ResponseWriter, r *http.Request, username string, acct *account, actingPrincipalID string) (*account, bool) {
	const maxDisableAttempts = 3
	var disabled account
	disableCommitted := false
	for attempt := 0; attempt < maxDisableAttempts; attempt++ {
		if attempt > 0 {
			var err error
			acct, err = s.loadAccountFromStore(r.Context(), username, accountStorageTenant(acct.TenantID))
			if err != nil {
				s.logger.Error("Failed to reload account before offboarding",
					"username", logging.SanitizeLogValue(username),
					"error", logging.SanitizeLogValue(err.Error()))
				s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up account", "STORE_ERROR")
				return nil, false
			}
			if acct == nil {
				s.writeErrorResponse(w, http.StatusNotFound, "Account not found", "ACCOUNT_NOT_FOUND")
				return nil, false
			}
		}
		disabled = *acct
		disabled.Disabled = true
		newVersion, swapped, persistErr := s.persistAccountCAS(r.Context(), &disabled, actingPrincipalID)
		if persistErr != nil {
			s.logger.Error("Failed to disable account before offboarding",
				"username", logging.SanitizeLogValue(username),
				"error", logging.SanitizeLogValue(persistErr.Error()))
			s.writeErrorResponse(w, http.StatusInternalServerError,
				"Failed to disable account before offboarding", "STORE_ERROR")
			return nil, false
		}
		if swapped {
			disabled.Version = newVersion
			disableCommitted = true
			break
		}
	}
	if !disableCommitted {
		// Nothing cached; no revocation or delete runs on a record we did not disable.
		s.writeErrorResponse(w, http.StatusConflict,
			"Account was concurrently modified; retry", "ACCOUNT_MODIFIED")
		return nil, false
	}
	s.cacheAccount(&disabled)
	return &disabled, true
}

// offboardingError answers a DELETE /accounts/{username} that failed after the account
// was disabled. With the revoke choice the error carries the set-up revocation's outcome
// in its details (publications_revoked: whether the person's set-up revocation record
// was stored; revoke_incomplete: always, since no trigger was revoked), and the
// revocation is audited as account.set_up_revoked; the triggers keep running until a
// retry completes the delete.
func (s *Server) offboardingError(w http.ResponseWriter, r *http.Request, acct *account, username, by string, rev SetUpRevocation, status int, message, code string) {
	if !rev.requested {
		s.writeErrorResponse(w, status, message, code)
		return
	}
	rev.RevokeIncomplete = true
	s.emitAccountAuditResult(r.Context(), "account.set_up_revoked", acct.TenantID, by, username, rev.auditResult(), rev.auditDetails(nil))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	s.encodeJSONBody(w, ErrorResponse{
		Error: &APIError{Code: code, Message: message, Details: map[string]interface{}{
			"publications_revoked": rev.PublicationsRevoked,
			"revoke_incomplete":    true,
		}},
		Timestamp: time.Now().UTC(),
	}, "error")
}

// revokeOffboardedSessions is steps 3–4 of the offboarding cascade: it revokes every CLI
// Bearer session (cluster-safe via RevokeAllForPrincipal) and then every web session
// (cluster-safe via revokeSessionsForPrincipal) of accountID, and returns how many of each
// were revoked and false when either step failed (the failure is logged).
func (s *Server) revokeOffboardedSessions(ctx context.Context, username, accountID string) (int, int, bool) {
	cliSessionsRevoked := 0
	if s.sessionManager != nil {
		revoked, revokeErr := s.sessionManager.RevokeAllForPrincipal(ctx, accountID)
		if revokeErr != nil {
			s.logger.Error("Failed to revoke CLI sessions during account offboarding; account is disabled but not deleted — retry to complete",
				"username", logging.SanitizeLogValue(username),
				"error", logging.SanitizeLogValue(revokeErr.Error()))
			return 0, 0, false
		}
		cliSessionsRevoked = revoked
	}
	webSessionsRevoked, webRevokeErr := s.revokeSessionsForPrincipal(ctx, accountID)
	if webRevokeErr != nil {
		s.logger.Error("Failed to revoke web sessions during account offboarding; account is disabled but not deleted — retry to complete",
			"username", logging.SanitizeLogValue(username),
			"error", logging.SanitizeLogValue(webRevokeErr.Error()))
		return cliSessionsRevoked, 0, false
	}
	return cliSessionsRevoked, webSessionsRevoked, true
}

// removeOffboardedAccount is step 5 of the offboarding cascade: it writes the
// deleted-account record (persistDeletedAccount), then removes the account record. The
// deleted-account record is written first so no reader ever sees the account gone
// without it (the fire-time trigger check decides a deleted owner on it).
//
// The record is built from the account as stored now, never from the copy taken at the
// disable: a passkey revoked on the live record during steps 2-4 must not come back in
// the record a deleted signer's publications are verified on. After the record write the
// stored account is rewritten unchanged at the version it was read at (a fence): a lost
// swap means the account changed after the read, and the read, the record and the fence
// run again on the new version, at most maxDeletedRecordAttempts times. The store offers
// no conditional delete, so the removal follows the fence; a change landing between the
// two is the one it does not see.
//
// When the account is no longer the disabled account being deleted (a different ID, no
// longer disabled, or a certificate bound since step 2 that was not revoked), when it
// keeps changing, or when a write fails, it logs the failure and returns false (the
// caller answers 500 ACCOUNT_DELETE_FAILED): the account record stays (disabled), so the
// account is not deleted and no trigger it set up is revoked; a retry completes the
// delete. A deleted-account record left by a failed removal is ignored while the live
// account record exists: the live record wins on every read, the deleted-account list
// leaves it out and the deleted-account routes answer 404.
func (s *Server) removeOffboardedAccount(ctx context.Context, acct *account, actingPrincipalID string) bool {
	fail := func(msg string, err error) bool {
		s.logger.Error(msg,
			"username", logging.SanitizeLogValue(acct.Username),
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	const maxDeletedRecordAttempts = 3
	for attempt := 0; attempt < maxDeletedRecordAttempts; attempt++ {
		fresh, readErr := s.loadAccountFromStore(ctx, acct.Username, accountStorageTenant(acct.TenantID))
		if readErr != nil {
			return fail("Failed to re-read the account before recording its deletion; account is disabled but not deleted — retry to complete", readErr)
		}
		if fresh == nil {
			return s.offboardedByAnotherDelete(ctx, acct)
		}
		if changeErr := offboardedAccountUnchanged(acct, fresh); changeErr != nil {
			return fail("Account changed during offboarding; account is not deleted — retry to complete", changeErr)
		}
		if writeErr := s.persistDeletedAccount(ctx, fresh, actingPrincipalID); writeErr != nil {
			return fail("Failed to record the deleted account; account is disabled but not deleted — retry to complete", writeErr)
		}
		_, unchanged, fenceErr := s.persistAccountCAS(ctx, fresh, actingPrincipalID)
		if fenceErr != nil {
			return fail("Failed to confirm the account before deleting it; account is disabled but not deleted — retry to complete", fenceErr)
		}
		if !unchanged {
			continue
		}
		s.mu.Lock()
		delete(s.accounts, acct.Username)
		s.mu.Unlock()
		storeKey := fmt.Sprintf("%s/%s", accountStorageTenant(acct.TenantID), accountStoreKey(acct.Username))
		if delErr := s.secretStore.DeleteSecret(ctx, storeKey); delErr != nil {
			return fail("Failed to delete account from secret store; account is disabled but not deleted — retry to complete", delErr)
		}
		return true
	}
	return fail("Account kept changing during offboarding; account is disabled but not deleted — retry to complete",
		errAccountChangedDuringOffboarding)
}

// offboardedByAnotherDelete decides step 5 when the account record is already gone: a
// concurrent delete of the same account completed it when the deleted-account record of
// acct.ID is there and valid, and this delete is then done too (true). With no such
// record, or one that cannot be read, the account was not deleted by this cascade and it
// fails (false).
func (s *Server) offboardedByAnotherDelete(ctx context.Context, acct *account) bool {
	deleted, err := s.deletedAccountByID(ctx, acct.ID)
	if err == nil && deleted == nil {
		err = errAccountChangedDuringOffboarding
	}
	if err != nil {
		s.logger.Error("Account record gone during offboarding with no deleted-account record; not deleted by this request",
			"username", logging.SanitizeLogValue(acct.Username),
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	s.mu.Lock()
	delete(s.accounts, acct.Username)
	s.mu.Unlock()
	return true
}

// errAccountChangedDuringOffboarding: the stored account is no longer the disabled
// account the offboarding cascade revoked the certificates and sessions of.
var errAccountChangedDuringOffboarding = errors.New("account changed during offboarding")

// offboardedAccountUnchanged reports whether fresh, the account as stored now, is still
// the account the cascade disabled as acct: the same ID, still disabled, and holding no
// certificate binding step 2 did not revoke.
func offboardedAccountUnchanged(acct, fresh *account) error {
	if fresh == nil || fresh.ID != acct.ID || !fresh.Disabled {
		return errAccountChangedDuringOffboarding
	}
	revoked := make(map[string]bool, len(acct.CertBindings))
	for _, b := range acct.CertBindings {
		revoked[b.Serial] = true
	}
	for _, b := range fresh.CertBindings {
		if !revoked[b.Serial] {
			return errAccountChangedDuringOffboarding
		}
	}
	return nil
}

// revokeOffboardedCertBindings is step 2 of the offboarding cascade: it revokes every
// certificate bound to acct, trying all even when one fails, and returns how many were
// revoked and whether any could not be.
func (s *Server) revokeOffboardedCertBindings(username string, acct *account) (int, bool) {
	certsRevoked := 0
	var certRevokeFailed bool
	for _, binding := range acct.CertBindings {
		if s.certManager == nil {
			s.logger.Warn("Cannot revoke certificate binding: certManager not configured; account remains disabled",
				"username", logging.SanitizeLogValue(username),
				"serial", logging.SanitizeLogValue(binding.Serial))
			certRevokeFailed = true
			continue
		}
		if revokeErr := s.certManager.Revoke(binding.Serial); revokeErr != nil {
			s.logger.Warn("Failed to revoke bound certificate during account offboarding; continuing to attempt remaining certs",
				"username", logging.SanitizeLogValue(username),
				"serial", logging.SanitizeLogValue(binding.Serial),
				"error", logging.SanitizeLogValue(revokeErr.Error()))
			certRevokeFailed = true
			continue
		}
		certsRevoked++
	}
	return certsRevoked, certRevokeFailed
}

// credentialIDRevoked reports whether id was removed from the account by a
// passkey revocation (Issue #5166).
func (a *account) credentialIDRevoked(id []byte) bool {
	for _, r := range a.RevokedCredentialIDs {
		if bytes.Equal(r, id) {
			return true
		}
	}
	return false
}

// What a person set up (Epic #6490). A change to a person's access leaves the triggers
// and schedules they own running. An administrator who changes or removes that access
// may also revoke what the person set up: PUT /accounts/{username} with revoke_set_up,
// DELETE /accounts/{username}?revoke_set_up=true, DELETE
// /rbac/subjects/{id}/roles/{role_id}?revoke_set_up=true for an account subject, and
// POST /accounts/{username}/revoke-set-up on its own. The revocation runs only after the
// account change was written; it removes authority only, so it needs nothing beyond the
// route's own gate and assurance. GET /accounts/{username}/set-up lists what a revoke
// would stop.

// revokeSetUpQuery is the query parameter of the DELETE routes that asks to revoke
// what the person set up.
const revokeSetUpQuery = "revoke_set_up"

// revokeSetUpTimeout bounds a revocation: it runs without the request's cancellation (a
// client that goes away must not cut it short), so it gets its own deadline. Two minutes
// covers listing every stored trigger and one conditional write per owned trigger; a
// revocation cut short is reported incomplete and is completed by the standalone route.
const revokeSetUpTimeout = 2 * time.Minute

// SetUpRevocation is the revoke-set-up part of a route's response. RevokedSetUp lists
// the triggers this request revoked, RevokeFailed the ones it could not revoke, both
// only in tenants the caller may see; PublicationsRevoked is true when the person's
// set-up revocation record was stored, which revokes every workflow publication they
// signed before it; RevokeIncomplete is true when anything was not revoked (the record
// could not be stored, a trigger failed, a stored trigger could not be read, or the
// owner's triggers could not be listed). A trigger that was already revoked, was claimed
// by someone else or is gone is in neither list. The unexported fields are the totals
// over every tenant and the revocation time, for the audit only.
type SetUpRevocation struct {
	RevokedSetUp        []string `json:"revoked_set_up"`
	RevokeFailed        []string `json:"revoke_failed,omitempty"`
	PublicationsRevoked bool     `json:"publications_revoked"`
	RevokeIncomplete    bool     `json:"revoke_incomplete,omitempty"`

	requested  bool
	revokedAt  time.Time
	notListed  bool
	revoked    int
	failed     int
	unreadable int
}

// SetUpItem is one trigger or schedule an account owns (GET /accounts/{username}/set-up).
type SetUpItem struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	TenantID      string `json:"tenant_id"`
	Status        string `json:"status"`
	StoppedReason string `json:"stopped_reason,omitempty"`
}

// AccountSetUpResponse is GET /accounts/{username}/set-up.
type AccountSetUpResponse struct {
	Username string      `json:"username"`
	SetUp    []SetUpItem `json:"set_up"`
}

// ownerSetUp is the wired trigger manager's view of what an account set up, or nil.
func (s *Server) ownerSetUp() trigger.OwnerSetUp {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.workflowHandler == nil {
		return nil
	}
	setUp, _ := s.workflowHandler.triggerManager.(trigger.OwnerSetUp)
	return setUp
}

// revokeSetUpIf revokes what ownerID set up when requested, for by, the acting
// administrator, and returns the response part; an empty revocation when not requested.
// route names the request for the caller-scope check of the listed triggers.
//
// It stores the person's set-up revocation record first (storeSetUpRevocation), which
// revokes every workflow publication they signed before it, then revokes the triggers
// and schedules they own (revokeOwnedSetUp). A record that could not be stored leaves
// the revocation incomplete; the triggers are still revoked.
func (s *Server) revokeSetUpIf(ctx context.Context, requested bool, ownerID, by, route string) SetUpRevocation {
	out := s.storeSetUpRevocationIf(ctx, requested, ownerID, by)
	s.revokeOwnedSetUp(ctx, &out, ownerID, by, route)
	return out
}

// storeSetUpRevocationIf is storeSetUpRevocation when requested, and an empty revocation
// that was not asked for otherwise.
func (s *Server) storeSetUpRevocationIf(ctx context.Context, requested bool, ownerID, by string) SetUpRevocation {
	if !requested {
		return SetUpRevocation{RevokedSetUp: []string{}}
	}
	return s.storeSetUpRevocation(ctx, ownerID, by)
}

// storeSetUpRevocation stores ownerID's set-up revocation record for by, the acting
// administrator, and returns a requested revocation carrying its outcome: the stored
// time and PublicationsRevoked, or RevokeIncomplete when it could not be stored. The
// triggers are revoked separately (revokeOwnedSetUp), so a route can store the record
// as early as it must.
func (s *Server) storeSetUpRevocation(ctx context.Context, ownerID, by string) SetUpRevocation {
	out := SetUpRevocation{RevokedSetUp: []string{}, requested: true}
	// A client that goes away must not leave the record unwritten: the write keeps the
	// request's values but not its cancellation.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revokeSetUpTimeout)
	defer cancel()
	at, err := s.recordSetUpRevocation(ctx, ownerID, by, time.Now())
	if err != nil {
		s.logger.Warn("Revoke set-up: the person's set-up revocation record could not be stored",
			"owner", logging.RedactedID(ownerID), "error", logging.SanitizeLogValue(err.Error()))
		out.RevokeIncomplete = true
		return out
	}
	out.revokedAt, out.PublicationsRevoked = at, true
	return out
}

// revokeOwnedSetUp revokes the triggers and schedules ownerID owns, for by, adding the
// outcome to out, whose set-up revocation record was stored first. It does nothing for a
// revocation that was not asked for.
func (s *Server) revokeOwnedSetUp(ctx context.Context, out *SetUpRevocation, ownerID, by, route string) {
	if !out.requested {
		return
	}
	// A client that goes away mid-loop must not leave a partial, unaudited revocation:
	// the revocation keeps the request's values but not its cancellation. Each
	// trigger.revoke event names the administrator who revoked it; an empty by never
	// replaces the request's actor.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revokeSetUpTimeout)
	defer cancel()
	setUp := s.ownerSetUp()
	if setUp == nil {
		s.logger.Warn("Revoke set-up requested but no trigger manager is wired", "route", logging.SanitizeLogValue(route))
		out.RevokeIncomplete, out.notListed = true, true
		return
	}
	if by != "" {
		ctx = context.WithValue(ctx, ctxkeys.UserIDKey, by)
	}
	results, err := setUp.RevokeTriggersOwnedBy(ctx, ownerID, by)
	if err != nil {
		s.logger.Warn("Revoke set-up: the owner's triggers could not be listed",
			"owner", logging.RedactedID(ownerID), "error", logging.SanitizeLogValue(err.Error()))
		out.RevokeIncomplete, out.notListed = true, true
		return
	}
	scope, _ := ctx.Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	for _, r := range results {
		out.add(r, s.isAuthorizedForTenant(ctx, scope, r.TenantID, route))
	}
}

// auditResult is the result of an account.set_up_revoked event: success only when the
// revocation fully happened (the record stored and nothing left unrevoked), else failure.
func (o SetUpRevocation) auditResult() business.AuditResult {
	if o.PublicationsRevoked && !o.RevokeIncomplete {
		return business.AuditResultSuccess
	}
	return business.AuditResultFailure
}

// recordFailed reports whether the revocation was asked for and its set-up revocation
// record could not be stored.
func (o SetUpRevocation) recordFailed() bool {
	return o.requested && !o.PublicationsRevoked
}

// add records one trigger's outcome, naming it only when visible to the caller. A
// stored record that could not be read is counted, never named: it may not be the
// owner's.
func (o *SetUpRevocation) add(r trigger.OwnerRevocation, visible bool) {
	switch r.Outcome {
	case trigger.RevokeOutcomeRevoked:
		o.revoked++
		if visible {
			o.RevokedSetUp = append(o.RevokedSetUp, r.TriggerID)
		}
	case trigger.RevokeOutcomeFailed:
		o.failed++
		o.RevokeIncomplete = true
		if visible {
			o.RevokeFailed = append(o.RevokeFailed, r.TriggerID)
		}
	case trigger.RevokeOutcomeUnreadable:
		o.unreadable++
		o.RevokeIncomplete = true
	}
}

// revokeSetUpRequested reports whether a DELETE request asks to revoke what the person
// set up (?revoke_set_up=true).
func revokeSetUpRequested(r *http.Request) bool {
	return r.URL.Query().Get(revokeSetUpQuery) == "true"
}

// auditDetails adds to details (a new map when nil) the administrator's revoke-set-up
// choice and, when it was asked for, its outcome over every tenant: when it was made
// (the time stored in the set-up revocation record, when stored), whether that record
// was stored and
// so the person's workflow publications revoked, how many triggers were revoked, failed
// and could not be read, whether the owner's triggers could not be listed at all, and
// whether anything was left unrevoked.
func (o SetUpRevocation) auditDetails(details map[string]interface{}) map[string]interface{} {
	if details == nil {
		details = map[string]interface{}{}
	}
	details["revoke_set_up"] = o.requested
	if o.requested {
		if o.PublicationsRevoked {
			details["set_up_revoked_at"] = o.revokedAt.Format(time.RFC3339Nano)
		}
		details["publications_revoked"] = o.PublicationsRevoked
		details["revoked_count"] = o.revoked
		details["revoke_failed_count"] = o.failed
		details["revoke_unreadable_count"] = o.unreadable
		details["revoke_not_listed"] = o.notListed
		details["revoke_incomplete"] = o.RevokeIncomplete
	}
	return details
}

// The set-up revocation record (Epic #6490) is the one durable record of "an
// administrator revoked what this person set up", one per account, keyed by account ID:
// the one per-person revocation record that any check of what a person set up must
// read. Every revoke-set-up route stores it before it revokes the person's triggers.
// Every run start checks it through Server.VerifyWorkflowPublication
// (workflow.VerifyPublication): a workflow publication the person signed before it no
// longer verifies, at a manual run, a trigger fire and an automation grant run alike.
//
// It is stored in the same secret store as accounts but never with them: its own secret
// type and key prefix, under the system tenant, so no account lookup or listing (each
// filters on accountSecretType) ever reads it, and it can never log in. It is separate
// from the account record on purpose: a controller of the previous release rewrites a
// whole account record and would drop a field it does not know, and it never writes this
// record. It outlives the account: deleting the account leaves it in place. Its stored
// time only moves forward (recordSetUpRevocation), and that holds across controller
// nodes only because the store's compare-and-swap is atomic across the cluster.
const (
	// setUpRevocationSecretType is the secret_type metadata of a set-up revocation record.
	setUpRevocationSecretType = "set-up-revocation"
	// setUpRevocationKeyPrefix namespaces set-up revocation records: the key is the
	// prefix and the account ID.
	setUpRevocationKeyPrefix = "set-up-revocation-"
	// setUpRevocationAccountKey is the metadata field naming the record's account.
	setUpRevocationAccountKey = "account_id"
	// setUpRevocationWriteAttempts bounds the compare-and-swap retries of one write.
	setUpRevocationWriteAttempts = 5
)

// setUpRevocationAccountID keeps an account ID usable in a record key: account IDs are
// UUIDs, and nothing else is written.
var setUpRevocationAccountID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// errSetUpRevocationContended is returned when a record write kept losing its
// compare-and-swap to concurrent writers.
var errSetUpRevocationContended = errors.New("set-up revocation record kept changing during the write")

// setUpRevocationRecord reads accountID's set-up revocation record fresh from the
// durable store by its exact key, (nil, nil) when there is none. Only the store's
// not-found answer means there is none: any other failure (a record that no longer
// decrypts included) is an error, never "no record", because a listing would skip such
// a record silently. A record that is not a set-up revocation of accountID is an error.
func (s *Server) setUpRevocationRecord(ctx context.Context, accountID string) (*secretsif.Secret, error) {
	if s.secretStore == nil {
		return nil, errAccountStoreUnavailable
	}
	if !setUpRevocationAccountID.MatchString(accountID) {
		return nil, errors.New("account id cannot name a set-up revocation record")
	}
	key := setUpRevocationKeyPrefix + accountID
	var rec *secretsif.Secret
	var err error
	if a, ok := s.secretStore.(secretsif.TenantSecretAccessor); ok {
		rec, err = a.GetTenantSecret(ctx, audit.SystemTenantID, key)
	} else {
		rec, err = s.secretStore.GetSecret(ctx, keyRecordRef(audit.SystemTenantID, key))
	}
	if errors.Is(err, secretsif.ErrSecretNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read set-up revocation record: %w", err)
	}
	if rec == nil || rec.Metadata[secretsif.MetadataKeySecretType] != setUpRevocationSecretType ||
		rec.Metadata[setUpRevocationAccountKey] != accountID {
		return nil, errors.New("stored set-up revocation record does not match its key")
	}
	return rec, nil
}

// setUpRevokedAt is when an administrator last revoked what accountID set up, read fresh
// from the durable store on every call (no cache): found is false when that was never
// done. A store that is not wired, a failed read or a record whose time does not parse
// is an error, never "not revoked".
func (s *Server) setUpRevokedAt(ctx context.Context, accountID string) (time.Time, bool, error) {
	rec, err := s.setUpRevocationRecord(ctx, accountID)
	if err != nil || rec == nil {
		return time.Time{}, false, err
	}
	at, err := time.Parse(time.RFC3339Nano, rec.Metadata["revoked_at"])
	if err != nil {
		return time.Time{}, false, errors.New("set-up revocation record has no valid revoked_at")
	}
	return at.UTC(), true, nil
}

// recordSetUpRevocation stores that by revoked what accountID set up at at, and returns
// the time stored. It only moves the stored time forward: an earlier at leaves a later
// stored revocation (and who made it) in place, and that later time is returned. Each
// write is a compare-and-swap on the version read, retried on a lost race; a record
// whose stored time does not parse is replaced, and one that cannot be read is an error.
func (s *Server) recordSetUpRevocation(ctx context.Context, accountID, by string, at time.Time) (time.Time, error) {
	at = at.UTC()
	for attempt := 0; attempt < setUpRevocationWriteAttempts; attempt++ {
		existing, err := s.setUpRevocationRecord(ctx, accountID)
		if err != nil {
			return time.Time{}, err
		}
		version, revokedAt, revokedBy := 0, at, by
		if existing != nil {
			version = existing.Version
			if prev, perr := time.Parse(time.RFC3339Nano, existing.Metadata["revoked_at"]); perr == nil && prev.After(at) {
				revokedAt, revokedBy = prev.UTC(), existing.Metadata["revoked_by"]
			}
		}
		req := &secretsif.SecretRequest{
			Key:         setUpRevocationKeyPrefix + accountID,
			Value:       "",
			TenantID:    audit.SystemTenantID,
			CreatedBy:   by,
			Description: "revocation of what a person set up",
			Tags:        []string{setUpRevocationSecretType},
			Metadata: map[string]string{
				secretsif.MetadataKeySecretType: setUpRevocationSecretType,
				setUpRevocationAccountKey:       accountID,
				"revoked_at":                    revokedAt.Format(time.RFC3339Nano),
				"revoked_by":                    revokedBy,
				"updated_at":                    time.Now().UTC().Format(time.RFC3339Nano),
			},
		}
		_, ok, err := s.secretStore.CompareAndSwapSecret(ctx, keyRecordRef(audit.SystemTenantID, req.Key), version, req)
		if err != nil {
			return time.Time{}, fmt.Errorf("failed to store set-up revocation record: %w", err)
		}
		if ok {
			return revokedAt, nil
		}
	}
	return time.Time{}, errSetUpRevocationContended
}

// handleRevokeAccountSetUp handles POST /api/v1/accounts/{username}/revoke-set-up: it
// revokes every trigger and schedule the account owns, with the account update gate and
// the same caller-scope rule (accountInCallerScope). The account itself is not changed.
func (s *Server) handleRevokeAccountSetUp(w http.ResponseWriter, r *http.Request) {
	const route = "POST /api/v1/accounts/{username}/revoke-set-up"
	username := mux.Vars(r)["username"]
	if err := validateUsername(username); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_USERNAME")
		return
	}
	acct, ok := s.accountInCallerScope(w, r, username, route)
	if !ok {
		return
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	rev := s.revokeSetUpIf(r.Context(), true, acct.ID, principal.ID, route)
	s.emitAccountAuditResult(r.Context(), "account.set_up_revoked", acct.TenantID, principal.ID, username, rev.auditResult(), rev.auditDetails(nil))
	s.writeSuccessResponse(w, struct {
		Username string `json:"username"`
		SetUpRevocation
	}{Username: username, SetUpRevocation: rev})
}

// handleGetAccountSetUp handles GET /api/v1/accounts/{username}/set-up: the triggers and
// schedules the account owns, read from the durable store, in tenants the caller may see.
// The route is gated on trigger:manage, so it has the trigger routes' assurance; the
// caller must also hold account:get. The account lookup is GET /accounts/{username}'s:
// an unknown account and one outside the caller's scope answer the same 404.
func (s *Server) handleGetAccountSetUp(w http.ResponseWriter, r *http.Request) {
	const route = "GET /api/v1/accounts/{username}/set-up"
	if !s.callerHoldsAccountGet(w, r) {
		return
	}
	acct, ok := s.accountForRead(w, r, route)
	if !ok {
		return
	}
	s.writeAccountSetUp(w, r, acct, route)
}

// callerHoldsAccountGet reports whether the caller holds account:get, the second
// permission of the set-up lists (their gate is trigger:manage), and writes the 403
// when it does not.
func (s *Server) callerHoldsAccountGet(w http.ResponseWriter, r *http.Request) bool {
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if !s.hasPermission(principal, "account:get") {
		s.writeErrorResponse(w, http.StatusForbidden, "Insufficient permissions", "INSUFFICIENT_PERMISSIONS")
		return false
	}
	return true
}

// writeAccountSetUp writes the triggers and schedules acct owns, read from the durable
// store, cut to the tenants the caller may see on route.
func (s *Server) writeAccountSetUp(w http.ResponseWriter, r *http.Request, acct *account, route string) {
	setUp := s.ownerSetUp()
	if setUp == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Triggers are not available", "SERVICE_UNAVAILABLE")
		return
	}
	owned, err := setUp.TriggersOwnedBy(r.Context(), acct.ID)
	if err != nil {
		s.logger.Error("Failed to list an account's triggers", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list the account's set-up", "STORE_ERROR")
		return
	}
	s.writeSuccessResponse(w, AccountSetUpResponse{Username: acct.Username, SetUp: s.visibleSetUp(r.Context(), owned, route)})
}

// visibleSetUp is owned cut to the triggers in tenants the caller may see.
func (s *Server) visibleSetUp(ctx context.Context, owned []*trigger.Trigger, route string) []SetUpItem {
	scope, _ := ctx.Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	out := []SetUpItem{}
	for _, t := range owned {
		if !s.isAuthorizedForTenant(ctx, scope, t.TenantID, route) {
			continue
		}
		item := SetUpItem{ID: t.ID, Name: t.Name, Type: string(t.Type), TenantID: t.TenantID, Status: string(t.Status)}
		if t.Stopped != nil {
			item.StoppedReason = t.Stopped.Reason
		}
		out = append(out, item)
	}
	return out
}

// The deleted accounts (Epic #6490). A deleted person's triggers keep running and their
// workflow publications keep verifying until an administrator revokes what they set up,
// so that revocation stays possible after the delete: GET /deleted-accounts lists the
// deleted-account records in the caller's scope, POST /deleted-accounts/{id}/revoke-set-up
// revokes what the person set up and GET /deleted-accounts/{id}/set-up lists what that
// would stop. The routes live under their own prefix, never under /accounts: "deleted"
// is a valid username. Each route decides the caller's scope on a record as the account
// routes decide it for a live account in the record's tenant, and an unknown ID and one
// outside the caller's scope answer the same 404.

// DeletedAccountInfo is one deleted-account record as GET /deleted-accounts lists it:
// public data only. TenantID is the deployment's root tenant for a root-scope account,
// as in the account list.
type DeletedAccountInfo struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	TenantID  string    `json:"tenant_id"`
	RootScope bool      `json:"root_scope"`
	DeletedAt time.Time `json:"deleted_at"`
}

// DeletedAccountList is GET /deleted-accounts: the records in the caller's scope, most
// recently deleted first, and how many stored records did not decode (Skipped). A record
// that does not decode is counted, never named: its tenant cannot be known, so the count
// is given to an unrestricted root caller only and is 0 for every other caller.
type DeletedAccountList struct {
	DeletedAccounts []DeletedAccountInfo `json:"deleted_accounts"`
	Skipped         int                  `json:"skipped"`
}

// handleListDeletedAccounts handles GET /api/v1/deleted-accounts behind account:list: it
// reads every deleted-account record of the system storage tenant and lists the ones the
// account list would show for a live account in the record's tenant (listedAccountTenant),
// most recently deleted first. A record whose live account still exists (a delete that
// did not complete) is not listed. A record that does not decode is never named; only an
// unrestricted root caller is told how many were skipped (0 for every other caller).
func (s *Server) handleListDeletedAccounts(w http.ResponseWriter, r *http.Request) {
	const route = "GET /api/v1/deleted-accounts"
	if s.secretStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Secret store not available", "SERVICE_UNAVAILABLE")
		return
	}
	recs, skipped, err := s.storedDeletedAccounts(r.Context())
	if err != nil {
		s.logger.Error("Failed to list deleted accounts", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list deleted accounts", "STORE_ERROR")
		return
	}
	callerTenant := callerTenantFilter(r.Context())
	subtree := s.tenantSubtreeIDs(r.Context(), callerTenant)
	readScope := s.tenantReadScope(r, route)
	defer readScope.LogSummary()
	out := DeletedAccountList{DeletedAccounts: []DeletedAccountInfo{}}
	for _, rec := range recs {
		tenantID, listed := s.listedAccountTenant(r.Context(), callerTenant, subtree, readScope,
			accountStorageTenant(rec.TenantID), rec.RootScope)
		if listed {
			out.DeletedAccounts = append(out.DeletedAccounts, DeletedAccountInfo{ID: rec.ID, Username: rec.Username,
				TenantID: tenantID, RootScope: rec.RootScope, DeletedAt: rec.DeletedAt})
		}
	}
	if skipped > 0 {
		s.logger.Warn("Deleted-account records that do not decode were skipped", "count", skipped)
	}
	// An undecodable record names no tenant, so only a caller of the whole deployment is
	// told how many there are.
	if callerTenant == "" { //architecture:allow-root-scope -- the skipped count is for unrestricted root callers only
		out.Skipped = skipped
	}
	sort.SliceStable(out.DeletedAccounts, func(i, j int) bool {
		return out.DeletedAccounts[i].DeletedAt.After(out.DeletedAccounts[j].DeletedAt)
	})
	s.writeSuccessResponse(w, out)
}

// storedDeletedAccounts reads every deleted-account record of the system storage tenant:
// the valid records of accounts that are deleted (a record whose live account record
// still exists, left by a delete that did not complete, is left out) and how many stored
// records do not decode.
func (s *Server) storedDeletedAccounts(ctx context.Context) ([]*deletedAccountRecord, int, error) {
	metas, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		TenantID: deletedAccountStorageTenant,
		Metadata: map[string]string{secretsif.MetadataKeySecretType: deletedAccountSecretType},
	})
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list deleted accounts: %w", err)
	}
	live, err := s.liveAccountIDs(ctx)
	if err != nil {
		return nil, 0, err
	}
	var recs []*deletedAccountRecord
	skipped := 0
	for _, meta := range metas {
		id := meta.Metadata["id"]
		rec, decodeErr := decodeDeletedAccountMetadata(meta.Key, meta.Metadata, deletedAccountKeyPrefix+id, id)
		switch {
		case decodeErr != nil || meta.TenantID != deletedAccountStorageTenant:
			skipped++
		case !live[rec.ID]:
			recs = append(recs, rec)
		}
	}
	return recs, skipped, nil
}

// liveAccountIDs is the set of the IDs of every live account record, in every tenant.
func (s *Server) liveAccountIDs(ctx context.Context) (map[string]bool, error) {
	metas, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		Tags:     []string{"account"},
		Metadata: map[string]string{secretsif.MetadataKeySecretType: accountSecretType},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list accounts: %w", err)
	}
	ids := make(map[string]bool, len(metas))
	for _, m := range metas {
		if id := m.Metadata["id"]; id != "" {
			ids[id] = true
		}
	}
	return ids, nil
}

// deletedAccountForRoute loads the deleted account the request's {id} names and enforces
// the caller's scope on it: the change rule (accountChangeAllowed) when change, else the
// read rule (accountReadable). An ID that cannot be an account ID, an unknown ID, a
// record that is not valid and an ID outside the caller's scope all answer the account
// 404; a store failure answers 500. A live account record with the ID (its removal
// failed after the record was written) means the account is not deleted: the scope is
// decided on the live account and a caller who may reach it gets 404
// ACCOUNT_NOT_DELETED, pointing at the account routes. It writes the refusal and returns
// false when the route may not go on.
func (s *Server) deletedAccountForRoute(w http.ResponseWriter, r *http.Request, route string, change bool) (*account, bool) {
	id := mux.Vars(r)["id"]
	if !setUpRevocationAccountID.MatchString(id) {
		s.writeAccountNotFound(w)
		return nil, false
	}
	deleted, readErr := s.deletedAccountByID(r.Context(), id)
	switch {
	case errors.Is(readErr, errDeletedAccountInvalid):
		s.logger.Warn("A deleted-account record is not valid", "route", logging.SanitizeLogValue(route),
			"account", logging.RedactedID(id))
		s.writeAccountNotFound(w)
		return nil, false
	case readErr != nil:
		s.logger.Error("Failed to look up a deleted account", "route", logging.SanitizeLogValue(route),
			"error", logging.SanitizeLogValue(readErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up account", "STORE_ERROR")
		return nil, false
	case deleted == nil:
		s.writeAccountNotFound(w)
		return nil, false
	}
	// A record left by a delete that did not complete: the live account wins. The caller
	// is answered on the live account's scope (the plain 404 when it is out of it), and
	// one who may reach it is pointed at the account routes: nothing here acts on an
	// account that is not deleted.
	live, liveErr := s.loadAccountByIDFresh(r.Context(), id)
	if liveErr != nil {
		s.logger.Error("Failed to look up the live account of a deleted-account record", "route", logging.SanitizeLogValue(route),
			"error", logging.SanitizeLogValue(liveErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up account", "STORE_ERROR")
		return nil, false
	}
	target := deleted
	if live != nil {
		target = live
	}
	allowed := s.accountReadable
	if change {
		allowed = s.accountChangeAllowed
	}
	if !allowed(w, r, target, route) {
		return nil, false
	}
	if live != nil {
		s.writeErrorResponse(w, http.StatusNotFound,
			"The account is not deleted; use /api/v1/accounts/{username}", "ACCOUNT_NOT_DELETED")
		return nil, false
	}
	return deleted, true
}

// handleRevokeDeletedAccountSetUp handles POST /api/v1/deleted-accounts/{id}/revoke-set-up:
// POST /accounts/{username}/revoke-set-up for a deleted person, with its gate
// (account:update) and assurance. It stores the person's set-up revocation record, which
// revokes every workflow publication they signed before it, revokes the triggers and
// schedules they own, audits account.set_up_revoked (deleted: true) under the record's
// tenant and answers the same revocation report.
func (s *Server) handleRevokeDeletedAccountSetUp(w http.ResponseWriter, r *http.Request) {
	const route = "POST /api/v1/deleted-accounts/{id}/revoke-set-up"
	acct, ok := s.deletedAccountForRoute(w, r, route, true)
	if !ok {
		return
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	rev := s.revokeSetUpIf(r.Context(), true, acct.ID, principal.ID, route)
	details := rev.auditDetails(map[string]interface{}{"deleted": true, "account_id": acct.ID})
	s.emitAccountAuditResult(r.Context(), "account.set_up_revoked", acct.TenantID, principal.ID, acct.Username, rev.auditResult(), details)
	s.writeSuccessResponse(w, struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		SetUpRevocation
	}{ID: acct.ID, Username: acct.Username, SetUpRevocation: rev})
}

// handleGetDeletedAccountSetUp handles GET /api/v1/deleted-accounts/{id}/set-up: GET
// /accounts/{username}/set-up for a deleted person, with its gate (trigger:manage and
// account:get) and the account read scope.
func (s *Server) handleGetDeletedAccountSetUp(w http.ResponseWriter, r *http.Request) {
	const route = "GET /api/v1/deleted-accounts/{id}/set-up"
	if !s.callerHoldsAccountGet(w, r) {
		return
	}
	acct, ok := s.deletedAccountForRoute(w, r, route, false)
	if !ok {
		return
	}
	s.writeAccountSetUp(w, r, acct, route)
}
