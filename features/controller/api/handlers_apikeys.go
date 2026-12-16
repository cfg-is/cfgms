// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// metadataKeyRoleID is the secret-store record metadata key that holds the role ID an
// API key was minted with. It is a recorded label for the fixed permission set copied
// onto the key; the permission list on the record stays the only input to authorization.
const metadataKeyRoleID = "role_id"

// roleIDMetadata is the record metadata that labels a key with the role it was minted
// for, or nil for a key minted with a plain permission list. handleCreateAPIKey passes
// it only the validated role_id, so no other request field reaches the record's metadata.
func roleIDMetadata(roleID string) map[string]string {
	if roleID == "" {
		return nil
	}
	return map[string]string{metadataKeyRoleID: roleID}
}

// agentDevAPIPermissions is the API-key permission set for the agent.dev role.
// Corresponds to the RBAC permissions in features/rbac/defaults.go: steward.read,
// config.read, module.read, tenant.read, and config.validate. No write or admin perms.
var agentDevAPIPermissions = []string{
	"steward:read",
	"steward:list",
	"steward:read-config",
	"steward:read-modules",
	"steward:validate-config",
	"config:list",
	"config:list-deployments",
	"tenant:read",
}

// handleListAPIKeys handles GET /api/v1/api-keys
// M-AUTH-1: List API keys from central secret store, filtered to the authenticated tenant.
// Issue #4574: the store is the source of truth — a key that has never been used on this
// node (and so is not in its cache) is listed all the same.
func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string)
	if tenantID == "" {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return
	}

	records, err := s.secretStore.ListSecrets(r.Context(), &secretsif.SecretFilter{
		TenantID: tenantID,
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: string(secretsif.SecretTypeAPIKey),
		},
	})
	if err != nil {
		s.logger.Error("Failed to list API keys from secret store",
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list API keys", "STORE_ERROR")
		return
	}

	apiKeys := make([]APIKeyInfo, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for _, rec := range records {
		// Exact tenant match, as before: the store filter narrows the scan, this
		// check is what bounds the result to the caller's own tenant.
		if rec.TenantID != tenantID {
			continue
		}
		info := apiKeyInfoFromRecord(rec)
		seen[info.ID] = struct{}{}
		apiKeys = append(apiKeys, info)
	}

	// Local-only entries (recordRef == "": the env-gated test keys seeded in New) have
	// no durable record, but they authenticate on this node, so they are listed too.
	s.mu.RLock()
	for _, key := range s.keyCache {
		if key.recordRef != "" || key.TenantID != tenantID {
			continue
		}
		if _, dup := seen[key.ID]; dup {
			continue
		}
		apiKeys = append(apiKeys, apiKeyInfoFromCache(key))
	}
	s.mu.RUnlock()

	s.writeSuccessResponse(w, apiKeys)
}

// resolveAPIKeyRole resolves a request's role_id to the role's permission copy and sets it
// as the request's permissions. RoleID takes precedence: only agent.dev is supported in
// this release; future roles extend the switch. It writes the 400 response and returns
// false for a role_id combined with permissions, or for an unknown role_id. A request
// without a role_id is left as it is.
func (s *Server) resolveAPIKeyRole(w http.ResponseWriter, createReq *APIKeyCreateRequest) bool {
	if createReq.RoleID == "" {
		return true
	}
	switch createReq.RoleID {
	case "agent.dev":
		if len(createReq.Permissions) > 0 {
			s.writeErrorResponse(w, http.StatusBadRequest,
				"Cannot specify both role_id and permissions", "CONFLICTING_FIELDS")
			return false
		}
		createReq.Permissions = agentDevAPIPermissions
	default:
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Unknown role_id: "+createReq.RoleID, "UNKNOWN_ROLE")
		return false
	}
	return true
}

// handleCreateAPIKey handles POST /api/v1/api-keys
// M-AUTH-1: Create API key and store in central secret store
func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	// Parse request body
	var createReq APIKeyCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&createReq); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return
	}

	// Validate required fields
	if createReq.Name == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "API key name is required", "MISSING_NAME")
		return
	}

	if !s.resolveAPIKeyRole(w, &createReq) {
		return
	}

	// C1: Validate permissions against the known allow-list. "*" and unknown IDs are rejected.
	for _, p := range createReq.Permissions {
		if !isKnownPermission(p) {
			s.writeErrorResponse(w, http.StatusBadRequest,
				"Unknown or reserved permission ID: "+p, "INVALID_PERMISSION")
			return
		}
	}

	// Issue #4334: a caller may not grant a permission it does not itself hold. This
	// is independent of the tenant-containment check below — it closes the
	// privilege-escalation path where a caller holding only api-key:create could
	// mint a key carrying any permission in the catalogue, including ones the
	// caller was never granted.
	for _, p := range createReq.Permissions {
		if !s.hasPermission(principal, p) {
			s.writeErrorResponse(w, http.StatusForbidden,
				"Cannot grant a permission you do not hold: "+p, "PERMISSION_ESCALATION")
			return
		}
	}

	// A key with no tenant named belongs to the caller's own tenant — the root
	// tenant for a root caller (Issue #4665) — never a substituted one (Issue #4543).
	tenantID := createReq.TenantID
	if tenantID == "" {
		own, ok := callerOwnTenant(r.Context())
		if !ok {
			s.writeErrorResponse(w, http.StatusForbidden, "No tenant scope", "NO_TENANT_SCOPE")
			return
		}
		tenantID = own
	}

	// Issue #4334: the created key's tenant is bounded by the caller's own scope — a
	// tenant-scoped caller cannot mint a key for a sibling tenant, nor for the
	// catch-all "default" tenant outside its own subtree. An unset scope is refused
	// outright (Issue #4316 fail-closed contract): holding api-key:create does not by
	// itself prove a valid caller scope was established.
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.tenantAccessForScope(r.Context(), scope, tenantID, "POST /api/v1/api-keys"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, tenantID) {
			s.writeErrorResponse(w, http.StatusForbidden,
				"Cannot create an API key outside your tenant scope", "FORBIDDEN")
		}
		return
	}

	minted, err := s.mintAPIKey(r.Context(), apiKeyMintSpec{
		Name:          createReq.Name,
		Permissions:   createReq.Permissions,
		TenantID:      tenantID,
		ExpiresAt:     createReq.ExpiresAt,
		ExtraMetadata: roleIDMetadata(createReq.RoleID),
		ActorID:       principal.ID,
	})
	if err != nil {
		s.writeMintAPIKeyError(w, err)
		return
	}
	keyID := minted.apiKey.ID

	// Create response (includes the actual key only on creation)
	result := APIKeyCreateResult{
		APIKeyInfo: APIKeyInfo{
			ID:          keyID,
			Name:        createReq.Name,
			Permissions: createReq.Permissions,
			CreatedAt:   minted.apiKey.CreatedAt,
			ExpiresAt:   createReq.ExpiresAt,
			TenantID:    tenantID,
			RoleID:      createReq.RoleID,
		},
		Key: minted.plaintext,
	}

	s.logger.Info("Created new API key",
		"id", keyID,
		"name", logging.SanitizeLogValue(createReq.Name),
		"tenant_id", logging.SanitizeLogValue(tenantID))

	s.emitOperatorAudit(r, principal, auditTenantOrSystem(tenantID), business.AuditEventSecurityEvent,
		"api_key_created", "api_key", keyID,
		business.AuditResultSuccess, business.AuditSeverityHigh,
		map[string]interface{}{"key_id": keyID})

	s.writeResponse(w, http.StatusCreated, result)
}

// apiKeyMintSpec describes one API key for mintAPIKey. ActorID is required: mintAPIKey
// refuses a spec without one. ExtraMetadata is merged into the secret-store record's
// Metadata beneath the core fields (type, id, permissions), which it can never override.
// Only a route that owns a durable key attribute passes it: handleCreateAPIKey passes
// the role ID of a validated role_id and nothing else, so no other request field can
// reach the record's metadata.
type apiKeyMintSpec struct {
	Name          string
	Permissions   []string
	TenantID      string
	ExpiresAt     *time.Time
	ExtraMetadata map[string]string
	// ActorID is the ID of the principal minting the key; it is recorded as the
	// secret-store record's CreatedBy.
	ActorID string
}

// errMintAPIKeyNoActor is returned by mintAPIKey for a spec with no ActorID: a key is
// never minted without the principal that minted it on its record.
var errMintAPIKeyNoActor = errors.New("API key mint refused: no acting principal")

// mintedAPIKey is the outcome of mintAPIKey: the cache entry and the plaintext, which
// exists only here and in the response the caller writes.
type mintedAPIKey struct {
	apiKey    *APIKey
	plaintext string
}

// mintAPIKeyError says which step of mintAPIKey failed, so the caller maps it to a
// response without the helper writing one.
type mintAPIKeyError struct {
	generate bool
}

func (e *mintAPIKeyError) Error() string {
	if e.generate {
		return "failed to generate API key"
	}
	return "failed to persist API key"
}

// mintAPIKey generates an API key (256-bit, cryptographically secure), caches it and
// persists its hash to the secret store. It is the only key-generation and storage path:
// handleCreateAPIKey and handleCreateRolloutCredential are its production callers. The
// caller has already validated the permissions, tenant and expiry. A spec with no
// ActorID is refused with errMintAPIKeyNoActor before anything is generated, cached or
// stored.
func (s *Server) mintAPIKey(ctx context.Context, spec apiKeyMintSpec) (*mintedAPIKey, error) {
	if spec.ActorID == "" {
		return nil, errMintAPIKeyNoActor
	}
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		s.logger.Error("Failed to generate API key", "error", logging.SanitizeLogValue(err.Error()))
		return nil, &mintAPIKeyError{generate: true}
	}

	keyString := base64.URLEncoding.EncodeToString(keyBytes)
	keyID := uuid.New().String()

	// Hash the key for storage (SHA-256)
	keyHash := hashAPIKey(keyString)

	apiKey := &APIKey{
		ID:          keyID,
		Key:         keyString,
		Name:        spec.Name,
		Permissions: spec.Permissions,
		CreatedAt:   time.Now().UTC(),
		ExpiresAt:   spec.ExpiresAt,
		TenantID:    spec.TenantID,
		Kind:        spec.ExtraMetadata[metadataKeyCredentialKind],
		RoleID:      spec.ExtraMetadata[metadataKeyRoleID],
		recordRef:   keyHash,
		validatedAt: s.apiKeyNow(),
	}

	// Store API key in memory cache
	s.mu.Lock()
	s.keyCache[keyString] = apiKey
	s.mu.Unlock()

	recordReq := keyRequestRecord(spec, keyID, keyHash)

	if err := s.secretStore.StoreSecret(ctx, recordReq); err != nil {
		s.logger.Error("Failed to persist API key to secret store", "error", logging.SanitizeLogValue(err.Error()), "id", keyID)
		// Remove from memory cache since we couldn't persist
		s.mu.Lock()
		delete(s.keyCache, keyString)
		s.mu.Unlock()
		return nil, &mintAPIKeyError{}
	}
	s.apiKeyIdx.put(keyHash, apiKeyIndexEntry{TenantID: spec.TenantID, ID: keyID})
	return &mintedAPIKey{apiKey: apiKey, plaintext: keyString}, nil
}

// keyRequestRecord builds the secret-store record for a minted key (M-AUTH-1): the
// hash is the record's key and value (plaintext keys are never stored), and the metadata
// carries the type, id and permissions over any spec.ExtraMetadata.
func keyRequestRecord(spec apiKeyMintSpec, keyID, keyHash string) *secretsif.SecretRequest {
	metadata := make(map[string]string, len(spec.ExtraMetadata)+3)
	for k, v := range spec.ExtraMetadata {
		metadata[k] = v
	}
	metadata[secretsif.MetadataKeySecretType] = string(secretsif.SecretTypeAPIKey)
	metadata["id"] = keyID
	metadata["permissions"] = serializePermissions(spec.Permissions)

	req := &secretsif.SecretRequest{
		Key:         keyHash,
		Value:       keyHash,
		TenantID:    spec.TenantID,
		CreatedBy:   spec.ActorID,
		Description: spec.Name,
		Tags:        []string{"api-key"},
		Metadata:    metadata,
	}
	// Set TTL if expiration is specified
	if spec.ExpiresAt != nil {
		req.TTL = time.Until(*spec.ExpiresAt)
	}
	return req
}

// writeMintAPIKeyError writes the response for a mintAPIKey failure.
func (s *Server) writeMintAPIKeyError(w http.ResponseWriter, err error) {
	if errors.Is(err, errMintAPIKeyNoActor) {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return
	}
	var mintErr *mintAPIKeyError
	if errors.As(err, &mintErr) && mintErr.generate {
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to generate API key", "INTERNAL_ERROR")
		return
	}
	s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to persist API key", "STORE_ERROR")
}

// handleGetAPIKey handles GET /api/v1/api-keys/{id}
// M-AUTH-1 / Issue #4574: read the key's record from the secret store, so the answer is
// the same on every controller node whether or not the key is cached here.
func (s *Server) handleGetAPIKey(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	keyID := vars["id"]

	if keyID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "API key ID is required", "MISSING_KEY_ID")
		return
	}

	// Issue #4334: tenant containment. Out-of-scope and not-found return the same
	// response so this endpoint cannot be used to probe for a key's existence across
	// tenants.
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	rec, local, err := s.findAPIKeyInScope(r.Context(), keyID, scope, "GET /api/v1/api-keys/{id}")
	var crossing *tenantCrossingRequiredError
	if errors.As(err, &crossing) {
		s.writeTenantCrossingChallenge(w, crossing.tenant)
		return
	}
	if err != nil {
		s.logger.Error("Failed to look up API key in secret store",
			"id", logging.SanitizeLogValue(keyID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up API key", "STORE_ERROR")
		return
	}

	switch {
	case rec != nil:
		s.writeSuccessResponse(w, apiKeyInfoFromRecord(rec))
	case local != nil:
		s.writeSuccessResponse(w, apiKeyInfoFromCache(local))
	default:
		s.writeErrorResponse(w, http.StatusNotFound, "API key not found", "KEY_NOT_FOUND")
	}
}

// handleDeleteAPIKey handles DELETE /api/v1/api-keys/{id}
// M-AUTH-1 / Issue #4574: delete the key's record from the secret store — found there
// whether or not this node has it cached — then evict this node's cache entry. Other
// nodes drop their cached copy on their next re-validation (apiKeyRevalidateInterval).
func (s *Server) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	vars := mux.Vars(r)
	keyID := vars["id"]

	if keyID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "API key ID is required", "MISSING_KEY_ID")
		return
	}

	// Issue #4334: tenant containment. Out-of-scope and not-found return the same
	// response so this endpoint cannot be used to probe for a key's existence across
	// tenants.
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	rec, local, err := s.findAPIKeyInScope(r.Context(), keyID, scope, "DELETE /api/v1/api-keys/{id}")
	var crossing *tenantCrossingRequiredError
	if errors.As(err, &crossing) {
		s.writeTenantCrossingChallenge(w, crossing.tenant)
		return
	}
	if err != nil {
		s.logger.Error("Failed to look up API key in secret store",
			"id", logging.SanitizeLogValue(keyID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up API key", "STORE_ERROR")
		return
	}

	var name, tenantID string
	switch {
	case rec != nil:
		if err := s.deleteAPIKeyRecord(r.Context(), rec.TenantID, rec.Key); err != nil &&
			!errors.Is(err, secretsif.ErrSecretNotFound) {
			// Log a category, never err.Error(): the secret ref embeds the key hash.
			// The durable record survives, so the key still authenticates on every
			// node: report the failure rather than claim a revocation that did not
			// happen. (Not-found means a concurrent delete already won — success.)
			s.logger.Warn("Failed to delete API key from secret store",
				"reason", "secret_store_error", "id", logging.SanitizeLogValue(keyID))
			s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to delete API key", "STORE_ERROR")
			return
		}
		s.apiKeyIdx.remove(rec.Key)
		name, tenantID = rec.Description, rec.TenantID
	case local != nil:
		name, tenantID = local.Name, local.TenantID
	default:
		s.writeErrorResponse(w, http.StatusNotFound, "API key not found", "KEY_NOT_FOUND")
		return
	}

	keyHash := ""
	if rec != nil {
		keyHash = rec.Key
	}
	s.evictCachedAPIKeyByID(keyID, keyHash)

	s.logger.Info("Deleted API key",
		"id", logging.SanitizeLogValue(keyID),
		"name", logging.SanitizeLogValue(name),
		"tenant_id", logging.SanitizeLogValue(tenantID))

	s.emitOperatorAudit(r, principal, auditTenantOrSystem(tenantID), business.AuditEventSecurityEvent,
		"api_key_deleted", "api_key", keyID,
		business.AuditResultSuccess, business.AuditSeverityHigh,
		map[string]interface{}{"key_id": keyID})

	s.writeSuccessResponse(w, map[string]interface{}{
		"id":      keyID,
		"deleted": true,
	})
}

// localAPIKeyByID is the local-only key (no durable record, recordRef == "") cached
// under keyID, or nil.
func (s *Server) localAPIKeyByID(keyID string) *APIKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, key := range s.keyCache {
		if key.recordRef == "" && key.ID == keyID {
			return key
		}
	}
	return nil
}

// apiKeyByIDFresh is the API key keyID as its record holds it now, read from the
// secret store (never this node's cache), or nil when it is deleted or expired. A
// local-only key (no durable record) is the cached one while it is cached and not
// expired. A store read error is returned; it is never "deleted". A running run
// started by the key checks it is still live with it (RunOriginLive).
func (s *Server) apiKeyByIDFresh(ctx context.Context, keyID string) (*APIKey, error) {
	keyHash, entry, found, err := s.locateKeyEntryByID(ctx, keyID)
	if err != nil {
		return nil, err
	}
	if !found {
		local := s.localAPIKeyByID(keyID)
		if local == nil || local.ExpiresAt != nil && s.apiKeyNow().After(*local.ExpiresAt) {
			return nil, nil
		}
		return local, nil
	}
	rec, err := s.readAPIKeyRecord(ctx, entry.TenantID, keyHash)
	if err != nil || rec == nil {
		return nil, err
	}
	key := keyFromRecord("", rec, s.apiKeyNow())
	if key.ID != keyID {
		return nil, nil
	}
	return key, nil
}

// findAPIKeyInScope locates the API key with the given ID for a caller holding scope
// (Issue #4574). The secret store is authoritative: the API-key index names the
// record's tenant, and the record is then read from that tenant alone. The local cache
// is consulted only for local-only entries (recordRef == ""), which have no durable
// record. A key outside the caller's scope is reported exactly like a missing one (both
// return nil, nil) so callers cannot distinguish the two; a key a root caller may reach
// only through an ADR-025 crossing returns *tenantCrossingRequiredError (Issue #4665).
// A store read error is returned as-is; it is never treated as not-found.
func (s *Server) findAPIKeyInScope(ctx context.Context, keyID string, scope ctxkeys.TenantScope, route string) (*secretsif.SecretMetadata, *APIKey, error) {
	keyHash, entry, found, err := s.locateKeyEntryByID(ctx, keyID)
	if err != nil {
		return nil, nil, err
	}
	if found {
		switch s.tenantAccessForScope(ctx, scope, entry.TenantID, route) {
		case tenantAuthAllowed:
		case tenantAuthNeedsCrossing:
			return nil, nil, &tenantCrossingRequiredError{tenant: entry.TenantID}
		default:
			return nil, nil, nil
		}
		// A tenant-scoped, name-filtered listing rather than GetSecret, because an
		// expired key is still a record an operator may inspect or remove and
		// GetSecret refuses expired records. The store skips every other record
		// before decrypting it, so this opens exactly one record.
		records, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
			TenantID:       entry.TenantID,
			KeyPrefix:      keyHash,
			IncludeExpired: true,
			Metadata: map[string]string{
				secretsif.MetadataKeySecretType: string(secretsif.SecretTypeAPIKey),
			},
		})
		if err != nil {
			return nil, nil, err
		}
		for _, rec := range records {
			if rec.Key == keyHash && rec.TenantID == entry.TenantID && rec.Metadata["id"] == keyID {
				return rec, nil, nil
			}
		}
		// Indexed but gone: deleted by another node since the last refresh.
		s.apiKeyIdx.remove(keyHash)
		return nil, nil, nil
	}

	local := s.localAPIKeyByID(keyID)
	if local == nil {
		return nil, nil, nil
	}
	switch s.tenantAccessForScope(ctx, scope, local.TenantID, route) {
	case tenantAuthAllowed:
		return nil, local, nil
	case tenantAuthNeedsCrossing:
		return nil, nil, &tenantCrossingRequiredError{tenant: local.TenantID}
	default:
		return nil, nil, nil
	}
}

// evictCachedAPIKeyByID drops every cache entry for the key with the given ID and,
// for a store-backed key (keyHash != ""), leaves a tombstone so a load that read the
// record before the delete cannot re-cache it afterwards. Tombstone and eviction
// happen under one hold of s.mu, the same lock cacheAPIKeyUnlessDeleted checks under.
func (s *Server) evictCachedAPIKeyByID(keyID, keyHash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if keyHash != "" {
		s.tombstoneAPIKeyLocked(keyHash, s.apiKeyNow())
	}
	for keyString, key := range s.keyCache {
		if key.ID == keyID {
			delete(s.keyCache, keyString)
		}
	}
}

// apiKeyInfoFromRecord renders a secret-store API-key record as its public view.
func apiKeyInfoFromRecord(rec *secretsif.SecretMetadata) APIKeyInfo {
	return APIKeyInfo{
		ID:          rec.Metadata["id"],
		Name:        rec.Description,
		Permissions: parsePermissions(rec.Metadata["permissions"]),
		CreatedAt:   rec.CreatedAt,
		ExpiresAt:   rec.ExpiresAt,
		TenantID:    rec.TenantID,
		RoleID:      rec.Metadata[metadataKeyRoleID],
	}
}

// apiKeyInfoFromCache renders a cached API key as its public view (never the key itself).
func apiKeyInfoFromCache(key *APIKey) APIKeyInfo {
	return APIKeyInfo{
		ID:          key.ID,
		Name:        key.Name,
		Permissions: key.Permissions,
		CreatedAt:   key.CreatedAt,
		ExpiresAt:   key.ExpiresAt,
		TenantID:    key.TenantID,
		RoleID:      key.RoleID,
	}
}

// deleteAPIKeyRecord deletes an API key's durable record, addressing it by explicit
// tenant when the store supports it (Issue #4574).
func (s *Server) deleteAPIKeyRecord(ctx context.Context, tenantID, keyHash string) error {
	if acc, ok := s.secretStore.(secretsif.TenantSecretAccessor); ok {
		return acc.DeleteTenantSecret(ctx, tenantID, keyHash)
	}
	return s.secretStore.DeleteSecret(ctx, keyRecordRef(tenantID, keyHash))
}

// keyRecordRef is the secret-store path of an API key's durable record. It is a
// lookup path, not the credential itself. Used only for a store that does not offer
// secretsif.TenantSecretAccessor; such a store resolves the combined reference itself.
func keyRecordRef(tenantID, keyHash string) string {
	return tenantID + "/" + keyHash
}

// apiKeyNow is the clock API-key re-validation reads (Issue #4574).
func (s *Server) apiKeyNow() time.Time {
	if s.apiKeyClock != nil {
		return s.apiKeyClock()
	}
	return time.Now()
}

// M-AUTH-1: Helper functions for API key management

// hashAPIKey creates a SHA-256 hash of an API key for secure storage
func hashAPIKey(key string) string {
	hash := sha256.Sum256([]byte(key))
	return hex.EncodeToString(hash[:])
}

// serializePermissions converts permissions slice to comma-separated string
func serializePermissions(permissions []string) string {
	return strings.Join(permissions, ",")
}

// parsePermissions converts comma-separated string to permissions slice
func parsePermissions(permissionsStr string) []string {
	if permissionsStr == "" {
		return []string{}
	}
	return strings.Split(permissionsStr, ",")
}
