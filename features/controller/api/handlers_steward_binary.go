// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	blob "github.com/cfgis/cfgms/pkg/storage/interfaces/blob"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// stewardBinaryVersionRe validates semantic version strings like v0.5.12 or v0.5.12-rc1.
var stewardBinaryVersionRe = regexp.MustCompile(`^v\d+\.\d+\.\d+(-[a-zA-Z0-9][a-zA-Z0-9.-]*)?$`)

// stewardBinaryPublishResponse is the JSON body returned by POST /api/v1/installer/steward-binaries/{version}/{platform}/{arch}.
type stewardBinaryPublishResponse struct {
	Version         string `json:"version"`
	Platform        string `json:"platform"`
	Arch            string `json:"arch"`
	Size            int64  `json:"size"`
	SHA256          string `json:"sha256"`
	PublishedBy     string `json:"published_by"`
	Publisher       string `json:"publisher"`
	SignatureDigest string `json:"signature_digest"`
}

// stewardBinaryTrust returns the trust store used for steward binary signature verification.
// Uses the server-level override when set (injected in tests); otherwise constructs a
// fresh store seeded with CFGMSPublisherIdentity.
func (s *Server) stewardBinaryTrust() trust.TrustStore {
	if s.stewardBinaryTrustStore != nil {
		return s.stewardBinaryTrustStore
	}
	store := trust.NewInMemoryTrustStore()
	_ = store.AddPublisher(trust.CFGMSPublisherIdentity())
	return store
}

// installerBlobTenant maps a caller's tenant restriction (callerTenantFilter: "" only
// for an explicitly root caller) to the steward-binary blob namespace. A root caller
// publishes to and reads from "default" — the fleet-wide namespace every steward's
// self-fetch falls back to after its own tenant (client_transport_upgrade.go), so it is
// a wire contract with deployed stewards, not an empty-tenant fallback (Issue #4665).
// Scoped callers use their own tenant.
func installerBlobTenant(callerTenantID string) string {
	if callerTenantID == "" {
		return "default"
	}
	return callerTenantID
}

// stewardBinaryBlobKey builds the BlobKey for a steward binary within the steward-binaries namespace.
// Name format: "{version}-{platform}-{arch}" (e.g. "v0.5.12-linux-amd64").
// The blob key Name must not contain "/" — the filesystem provider rejects path separators.
func stewardBinaryBlobKey(tenantID, version, platform, arch string) blob.BlobKey {
	return stewardBinaryKind.blobKey(tenantID, version, platform, arch)
}

func stewardBinaryDownloadCacheKey(tenantID, version, platform, arch string) string {
	return stewardBinaryKind.downloadCacheKey(tenantID, version, platform, arch)
}

// installerBlobTenantForCallerScope derives the steward-binary blob namespace from
// the caller's ctxkeys.TenantScope (Issue #4335): root maps to the fleet-wide
// "default" namespace (see installerBlobTenant), a tenant scope maps to its own
// path, and an unset scope is
// refused (ok=false) rather than silently falling back to "default" — closing the
// gap where a caller whose context lost its tenant scope could reach the same
// namespace a genuine root-scoped admin publishes into.
func (s *Server) installerBlobTenantForCallerScope(r *http.Request) (tenantID string, ok bool) {
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	switch {
	case scope.IsRoot(): //architecture:allow-root-scope -- steward binaries are published to the fleet-wide namespace
		return "default", true
	case scope.IsTenant() && scope.Path() != "":
		return scope.Path(), true
	default:
		return "", false
	}
}

// validateStewardBinaryCoordinates checks a release's version, platform and arch, writing
// the 400 response and returning false on the first invalid one. Publish and upgrade
// dispatch share it so both refuse the same coordinates with the same error codes.
func (s *Server) validateStewardBinaryCoordinates(w http.ResponseWriter, version, platform, arch string) bool {
	if !stewardBinaryVersionRe.MatchString(version) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Invalid version: "+logging.SanitizeLogValue(version)+"; must match ^v\\d+\\.\\d+\\.\\d+(-[a-zA-Z0-9][a-zA-Z0-9.-]*)?",
			"INVALID_VERSION")
		return false
	}
	if !validPlatforms[platform] {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Unknown platform: "+logging.SanitizeLogValue(platform)+"; valid values: windows, darwin, linux",
			"INVALID_PLATFORM")
		return false
	}
	if !validArchs[arch] {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Unknown arch: "+logging.SanitizeLogValue(arch)+"; valid values: amd64, arm64",
			"INVALID_ARCH")
		return false
	}
	return true
}

// publishSignatureParam returns the publisher signature from the query string or a
// multipart "signature" field, writing the 400 response when there is none.
func (s *Server) publishSignatureParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	sigBase64 := r.URL.Query().Get("signature")
	if sigBase64 == "" {
		// Also check multipart form field (used when binary is uploaded as multipart).
		// Keep a handler-local bound in addition to the global request-body middleware:
		// ParseMultipartForm may otherwise allocate before the later binary read.
		r.Body = http.MaxBytesReader(w, r.Body, maxBinaryRequestBodyBytes)
		// #nosec G120 -- both the global middleware and the immediately preceding
		// MaxBytesReader cap the request at 64 MiB; in-memory form parts cap at 32 MiB.
		if parseErr := r.ParseMultipartForm(32 << 20); parseErr == nil {
			sigBase64 = r.FormValue("signature")
		}
	}
	if sigBase64 == "" {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Signature required; provide ?signature=<base64> or a multipart 'signature' field",
			"SIGNATURE_REQUIRED")
		return "", false
	}
	return sigBase64, true
}

// readVerifiedPublish reads the publisher signature and the body of a publish request and
// verifies the signature over the kind's canonical (content hash, version, platform, arch)
// message, writing the 4xx/5xx response and returning false when any step fails. It returns
// the body, its hex SHA-256 and the raw signature bytes.
func (s *Server) readVerifiedPublish(w http.ResponseWriter, r *http.Request, k binaryArtifactKind, version, platform, arch string) (body []byte, contentHash string, sigBytes []byte, ok bool) {
	// Require a publisher signature — unsigned uploads are rejected.
	sigBase64, sigOK := s.publishSignatureParam(w, r)
	if !sigOK {
		return nil, "", nil, false
	}
	var err error

	// Signature is URL-safe base64 (no padding) so it survives query-param sanitization.
	sigBytes, err = base64.RawURLEncoding.DecodeString(sigBase64)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Invalid signature encoding; must be URL-safe base64 (no padding)",
			"INVALID_SIGNATURE_ENCODING")
		return nil, "", nil, false
	}

	// Buffer the binary body to compute SHA-256 for signature verification.
	body, err = io.ReadAll(r.Body)
	if err != nil {
		s.logger.Error("Failed to read request body", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to read request body", "READ_ERROR")
		return nil, "", nil, false
	}

	sum := sha256.Sum256(body)
	contentHash = hex.EncodeToString(sum[:])

	// Verify the publisher signature over the canonical (content hash, version,
	// platform, arch) message. Binding the release coordinates means a signature
	// issued for one version/platform/arch cannot be replayed to publish a
	// different one (Issue #2834). version/platform/arch are the route vars
	// validated above, so the stored signature always covers the key it lands under.
	sig := bundle.BundleSignature{
		Publisher: "cfgms",
		Algorithm: "ed25519",
		Signature: sigBytes,
	}
	if verifyErr := k.verify(
		contentHash, version, platform, arch, sig, s.stewardBinaryTrust()); verifyErr != nil {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Signature verification failed: "+verifyErr.Error(),
			"SIGNATURE_VERIFICATION_FAILED")
		return nil, "", nil, false
	}

	return body, contentHash, sigBytes, true
}

// handlePublishStewardBinary handles POST /api/v1/installer/steward-binaries/{version}/{platform}/{arch}.
// Verifies the Ed25519 publisher signature against CFGMSPublisherIdentity before storing the blob.
// Returns 400 if signature is absent or invalid, 409 if the binary already exists (use ?force=true to overwrite).
func (s *Server) handlePublishStewardBinary(w http.ResponseWriter, r *http.Request) {
	s.publishBinaryArtifact(w, r, stewardBinaryKind)
}

// publishBinaryArtifact is the publish handler of every binary artifact kind: the
// signature is verified over the kind's own canonical message, so a signature of one
// kind never publishes another.
func (s *Server) publishBinaryArtifact(w http.ResponseWriter, r *http.Request, k binaryArtifactKind) {
	if s.blobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Binary storage not available", "SERVICE_UNAVAILABLE")
		return
	}
	// Admin mTLS principals carry global scope with an empty tenant (middleware.go:173)
	// and publish into the global namespace; only a NON-admin caller with no tenant is a
	// genuine auth failure (Issue #1999, same pattern as #1990's authRunAccess).
	principal, callerTenantID, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}
	// The blob namespace is derived from ctxkeys.TenantScope, not the raw
	// ctxkeys.TenantID authRunAccess returns (Issue #4335): an unset scope must be
	// refused, not silently fall back to the same "default" namespace a genuine
	// root-scoped admin publishes into — that ambiguity would let a caller whose
	// context lost its tenant scope publish steward binaries into the shared
	// default namespace every genuine admin trusts.
	tenantID, tenantOK := s.installerBlobTenantForCallerScope(r)
	if !tenantOK {
		s.writeErrorResponse(w, http.StatusForbidden, "Tenant scope required", "FORBIDDEN")
		return
	}

	vars := mux.Vars(r)
	version := vars["version"]
	platform := vars["platform"]
	arch := vars["arch"]

	if !s.validateStewardBinaryCoordinates(w, version, platform, arch) {
		return
	}
	if s.refuseUnattendedRollout(w, r, principal, callerTenantID, k.publishGateRoute) {
		return
	}

	body, contentHash, sigBytes, verified := s.readVerifiedPublish(w, r, k, version, platform, arch)
	if !verified {
		return
	}

	key := k.blobKey(tenantID, version, platform, arch)
	force := r.URL.Query().Get("force") == "true"

	// Compute signature digest (SHA-256 of raw signature bytes) for the manifest.
	sigHashBytes := sha256.Sum256(sigBytes)
	sigDigest := hex.EncodeToString(sigHashBytes[:])

	// Operator identity from auth context.
	publishedBy, _ := r.Context().Value(ctxkeys.UserIDKey).(string)

	labels := map[string]string{
		"version":          version,
		"platform":         platform,
		"arch":             arch,
		"published_by":     publishedBy,
		"publisher":        "cfgms",
		"signature_digest": sigDigest,
		"signature":        base64.RawURLEncoding.EncodeToString(sigBytes),
		"publisher_tenant": tenantID,
	}
	meta := blob.BlobMeta{
		ContentType: "application/octet-stream",
		Labels:      labels,
	}

	if !s.storeBinaryBlob(w, r, k, key, body, meta, force, version, platform, arch) {
		return
	}
	s.publicDownloadCache.invalidate(k.downloadCacheKey(tenantID, version, platform, arch))

	if !s.autoApprovePublish(w, r, k, principal, tenantID, version, platform, arch, contentHash) {
		return
	}

	// Retrieve stored metadata — provider populates Checksum and Size during PutBlob.
	rc, storedMeta, err := s.blobStore.GetBlob(r.Context(), key)
	if err != nil {
		s.logger.Error("Failed to retrieve stored "+k.noun+" metadata",
			"error", logging.SanitizeLogValue(err.Error()),
			"version", logging.SanitizeLogValue(version),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to retrieve binary metadata", "METADATA_ERROR")
		return
	}
	_ = rc.Close()

	s.writeSuccessResponse(w, stewardBinaryPublishResponse{
		Version:         version,
		Platform:        platform,
		Arch:            arch,
		Size:            storedMeta.Size,
		SHA256:          storedMeta.Checksum,
		PublishedBy:     publishedBy,
		Publisher:       "cfgms",
		SignatureDigest: sigDigest,
	})
}

// autoApproveTestPublish records the approval of a just-published binary when test
// mode is active (Issue #1948: CFGMS_SEED_TEST_API_KEYS=1 +
// CFGMS_TEST_STEWARD_PUBLISHER_KEY set). Production binaries require a separate
// approval step; this path is never reachable in production. The approval is a
// record bound to the SHA-256 of the bytes just stored (Issue #6053). It writes the
// 500 response and returns false when the record cannot be written.
func (s *Server) autoApproveTestPublish(w http.ResponseWriter, r *http.Request, k binaryArtifactKind, tenantID, version, platform, arch, contentHash string) bool {
	if !s.testAutoApproveStewardBinaries {
		return true
	}
	_, err := s.approveBinaryArtifact(r.Context(), k, tenantID, version, platform, arch, contentHash, stewardBinaryTestApprover)
	if err == nil {
		return true
	}
	s.logger.Error("Failed to record test auto-approval of "+k.noun,
		"error", logging.SanitizeLogValue(err.Error()),
		"version", logging.SanitizeLogValue(version),
		"platform", logging.SanitizeLogValue(platform),
		"arch", logging.SanitizeLogValue(arch))
	s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to record approval", "APPROVAL_ERROR")
	return false
}

// storeBinaryBlob writes the published bytes under key. It writes the 409
// (DUPLICATE_BINARY, without force) or 500 response and returns false when the blob
// cannot be stored.
func (s *Server) storeBinaryBlob(w http.ResponseWriter, r *http.Request, k binaryArtifactKind, key blob.BlobKey, body []byte, meta blob.BlobMeta, force bool, version, platform, arch string) bool {
	// Issue #3895: force=true keeps the unconditional overwrite; the default path
	// uses PutBlobIfAbsent so the not-found check and the write are one atomic
	// operation at the storage layer. Two concurrent publishes without force can
	// no longer both pass a GetBlob pre-check and both PutBlob — the provider's
	// conditional-create primitive lets exactly one caller win.
	var putErr error
	if force {
		putErr = s.blobStore.PutBlob(r.Context(), key, bytes.NewReader(body), meta)
	} else {
		putErr = s.blobStore.PutBlobIfAbsent(r.Context(), key, bytes.NewReader(body), meta)
	}
	if putErr != nil {
		if errors.Is(putErr, blob.ErrBlobAlreadyExists) {
			s.writeErrorResponse(w, http.StatusConflict,
				k.title+" already exists for this version/platform/arch; use --force to overwrite",
				"DUPLICATE_BINARY")
			return false
		}
		s.logger.Error("Failed to store "+k.noun,
			"error", logging.SanitizeLogValue(putErr.Error()),
			"version", logging.SanitizeLogValue(version),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to store binary", "STORE_ERROR")
		return false
	}
	return true
}

// autoApprovePublish runs the two publish-time auto-approval paths in order: the
// test-mode flag, then the rollout credential. It writes the 500 response and
// returns false when either cannot record its approval.
func (s *Server) autoApprovePublish(w http.ResponseWriter, r *http.Request, k binaryArtifactKind, principal *Principal, tenantID, version, platform, arch, contentHash string) bool {
	return s.autoApproveTestPublish(w, r, k, tenantID, version, platform, arch, contentHash) &&
		s.autoApproveRolloutPublish(w, r, k, principal, tenantID, version, platform, arch, contentHash)
}

// autoApproveRolloutPublish approves the bytes just published when the publisher is
// the scoped rollout credential (Issue #6069). The credential is identified by its
// explicit key kind, never its permissions; any other principal is left unapproved.
// It runs only after the publish-time Ed25519 check against the baked publisher key
// passed, and contentHash is the hash that check verified. The refusal gate has
// already required the unattended-rollouts setting to be on, and the approval does
// not depend on the setting afterwards. The audit event is written first, then the
// record through approveStewardBinary, as in the approve route. It writes the 500
// response and returns false when either cannot be written; the blob then stays
// unapproved. With no approval store wired the publish succeeds unapproved.
func (s *Server) autoApproveRolloutPublish(w http.ResponseWriter, r *http.Request, k binaryArtifactKind, principal *Principal, tenantID, version, platform, arch, contentHash string) bool {
	if !isRolloutCredential(principal) {
		return true
	}
	if s.StewardBinaryApprovalStore() == nil {
		// Every handout path already fails closed without the store, so the binary
		// stays unapproved; no event is written for an approval that was not made.
		s.logger.Warn(k.title+" approval store unavailable; rollout credential publish left unapproved",
			"version", logging.SanitizeLogValue(version),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		return true
	}
	err := s.recordBinaryApprovalAudit(r, k, k.auditAutoApproved, principal, tenantID, version, platform, arch, contentHash)
	if err == nil {
		_, err = s.approveBinaryArtifact(r.Context(), k, tenantID, version, platform, arch, contentHash,
			stewardBinaryUnattendedApproverPrefix+principal.ID)
	}
	if err == nil {
		return true
	}
	s.logger.Error("Failed to record auto-approval of "+k.noun,
		"error", logging.SanitizeLogValue(err.Error()),
		"version", logging.SanitizeLogValue(version),
		"platform", logging.SanitizeLogValue(platform),
		"arch", logging.SanitizeLogValue(arch))
	s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to record approval", "APPROVAL_ERROR")
	return false
}

// stewardBinaryApproveRequest is the body of the approve route: the SHA-256 of the
// bytes the approver reviewed.
type stewardBinaryApproveRequest struct {
	SHA256 string `json:"sha256"`
}

// stewardBinaryApproveResponse is the JSON body returned by the approve route.
// ApprovedBy and ApprovedAt are those of the first approval of these bytes.
type stewardBinaryApproveResponse struct {
	Version    string    `json:"version"`
	Platform   string    `json:"platform"`
	Arch       string    `json:"arch"`
	SHA256     string    `json:"sha256"`
	ApprovedBy string    `json:"approved_by"`
	ApprovedAt time.Time `json:"approved_at"`
	Created    bool      `json:"created"`
}

// errStewardBinaryApprovalRead marks a failed approval read on the self-fetch path.
var errStewardBinaryApprovalRead = errors.New("steward binary approval read failed")

// stewardBinaryApproveMaxBody bounds the approve request body.
const stewardBinaryApproveMaxBody = 4 << 10

// auditActionStewardBinaryApprove is the audit action of the approve route.
const auditActionStewardBinaryApprove = "steward_binary.approve"

// auditActionStewardBinaryAutoApproved is the audit action of the approval the publish
// handler records for a binary published by the rollout credential (Issue #6069).
const auditActionStewardBinaryAutoApproved = "steward_binary_auto_approved"

// stewardBinaryUnattendedApproverPrefix prefixes the approved_by of an auto-approval,
// so it can never be mistaken for a human principal id.
const stewardBinaryUnattendedApproverPrefix = "unattended:"

// sha256HexRe matches a lowercase hex SHA-256.
var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// decodeStewardBinaryApproveRequest reads exactly one JSON object with a hex
// SHA-256 and no unknown fields, writing the 400 response when it is rejected.
func (s *Server) decodeStewardBinaryApproveRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req stewardBinaryApproveRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, stewardBinaryApproveMaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return "", false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return "", false
	}
	sum := strings.ToLower(strings.TrimSpace(req.SHA256))
	if !sha256HexRe.MatchString(sum) {
		s.writeErrorResponse(w, http.StatusBadRequest, "sha256 must be a 64-character hex SHA-256", "INVALID_REQUEST")
		return "", false
	}
	return sum, true
}

// recordBinaryApprovalAudit records the approval event naming the
// principal, version, platform, arch and blob SHA-256. It returns the error: the
// caller must not record the approval without the event.
func (s *Server) recordBinaryApprovalAudit(r *http.Request, k binaryArtifactKind, action string, principal *Principal, blobTenant, version, platform, arch, sum string) error {
	if s.auditManager == nil {
		return errors.New("audit manager not configured")
	}
	b := audit.NewEventBuilder().
		Tenant(blobTenant).
		Type(business.AuditEventConfiguration).
		Action(action).
		User(principal.ID, principalAuditUserType(principal)).
		Resource(k.auditResource, version+"-"+platform+"-"+arch, "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityHigh).
		Detail("principal", logging.SanitizeLogValue(principal.ID)).
		Detail("version", logging.SanitizeLogValue(version)).
		Detail("platform", logging.SanitizeLogValue(platform)).
		Detail("arch", logging.SanitizeLogValue(arch)).
		Detail("sha256", sum)
	auditCtx, cancel := detachedAuditContext(r.Context())
	defer cancel()
	return s.auditManager.RecordEvent(auditCtx, b)
}

// storedStewardBinarySHA256 returns the hex SHA-256 recomputed from the stored
// bytes of the blob at key; BlobMeta.Checksum is not trusted. A missing blob is
// reported as an error wrapping blob.ErrBlobNotFound.
func (s *Server) storedStewardBinarySHA256(ctx context.Context, key blob.BlobKey) (string, error) {
	rc, _, err := s.blobStore.GetBlob(ctx, key)
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// approveStewardBinaryCaller checks the approve route has its stores and returns the
// authenticated principal and the blob tenant of the caller's scope, writing the
// refusal when it cannot.
func (s *Server) approveStewardBinaryCaller(w http.ResponseWriter, r *http.Request, k binaryArtifactKind) (*Principal, string, bool) {
	if s.blobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Binary storage not available", "SERVICE_UNAVAILABLE")
		return nil, "", false
	}
	if s.StewardBinaryApprovalStore() == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, k.title+" approval not available", "APPROVAL_UNAVAILABLE")
		return nil, "", false
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return nil, "", false
	}
	tenantID, tenantOK := s.installerBlobTenantForCallerScope(r)
	if !tenantOK {
		s.writeErrorResponse(w, http.StatusForbidden, "Tenant scope required", "FORBIDDEN")
		return nil, "", false
	}
	return principal, tenantID, true
}

// handleApproveStewardBinary handles
// POST /api/v1/installer/steward-binaries/{version}/{platform}/{arch}/approve.
//
// The approval is a durable record bound to the SHA-256 of the stored bytes. The
// body carries the hash the approver reviewed; the controller recomputes the hash
// of the stored blob and refuses a mismatch, so an approval can never cover bytes
// the approver did not see. Approving the same bytes again keeps the first record.
func (s *Server) handleApproveStewardBinary(w http.ResponseWriter, r *http.Request) {
	s.approveBinaryArtifactRoute(w, r, stewardBinaryKind)
}

// approveBinaryArtifactRoute is the approve handler of every binary artifact kind. The
// approval is recorded under the kind, so it never covers the other kind.
func (s *Server) approveBinaryArtifactRoute(w http.ResponseWriter, r *http.Request, k binaryArtifactKind) {
	principal, tenantID, ok := s.approveStewardBinaryCaller(w, r, k)
	if !ok {
		return
	}
	vars := mux.Vars(r)
	version, platform, arch := vars["version"], vars["platform"], vars["arch"]
	if !s.validateStewardBinaryCoordinates(w, version, platform, arch) {
		return
	}
	want, ok := s.decodeStewardBinaryApproveRequest(w, r)
	if !ok {
		return
	}

	got, err := s.storedStewardBinarySHA256(r.Context(), k.blobKey(tenantID, version, platform, arch))
	if err != nil {
		if errors.Is(err, blob.ErrBlobNotFound) {
			s.writeErrorResponse(w, http.StatusNotFound, k.title+" not found", "BINARY_NOT_FOUND")
			return
		}
		s.logger.Error("Failed to read "+k.noun+" for approval", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to read binary", "GET_ERROR")
		return
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		s.writeErrorResponse(w, http.StatusConflict, "sha256 does not match the stored binary", "HASH_MISMATCH")
		return
	}

	if err := s.recordBinaryApprovalAudit(r, k, k.auditApprove, principal, tenantID, version, platform, arch, got); err != nil {
		s.logger.Error(k.title+" approval refused: audit event not recorded", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Audit trail unavailable; nothing was changed", "AUDIT_UNAVAILABLE")
		return
	}
	rec, created, err := s.putBinaryApproval(r.Context(), k, tenantID, version, platform, arch, got, principal.ID)
	if err != nil {
		s.logger.Error("Failed to record "+k.noun+" approval", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to record approval", "APPROVAL_ERROR")
		return
	}
	s.writeSuccessResponse(w, stewardBinaryApproveResponse{
		Version: version, Platform: platform, Arch: arch, SHA256: rec.SHA256,
		ApprovedBy: rec.ApprovedBy, ApprovedAt: rec.ApprovedAt, Created: created,
	})
}

// binaryReadTenant checks the read route has its blob store and an authorized caller and
// returns the blob tenant of the caller's scope, writing the refusal when it cannot.
func (s *Server) binaryReadTenant(w http.ResponseWriter, r *http.Request) (string, bool) {
	if s.blobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Binary storage not available", "SERVICE_UNAVAILABLE")
		return "", false
	}
	// Admin mTLS principals carry global scope with an empty tenant (middleware.go:173)
	// and read from the global namespace; only a NON-admin caller with no tenant is a
	// genuine auth failure (Issue #1999, same pattern as #1990's authRunAccess).
	_, _, ok := s.authRunAccess(w, r)
	if !ok {
		return "", false
	}
	// Derived from ctxkeys.TenantScope, not the raw callerTenantID (Issue #4335) —
	// see installerBlobTenantForCallerScope's doc comment.
	tenantID, tenantOK := s.installerBlobTenantForCallerScope(r)
	if !tenantOK {
		s.writeErrorResponse(w, http.StatusForbidden, "Tenant scope required", "FORBIDDEN")
		return "", false
	}

	return tenantID, true
}

// handleGetStewardBinary handles GET /api/v1/installer/steward-binaries/{version}/{platform}/{arch}.
// Returns the raw binary stream. Returns 404 when the binary is absent for this tenant.
func (s *Server) handleGetStewardBinary(w http.ResponseWriter, r *http.Request) {
	s.getBinaryArtifact(w, r, stewardBinaryKind)
}

// getBinaryArtifact is the read handler of every binary artifact kind.
func (s *Server) getBinaryArtifact(w http.ResponseWriter, r *http.Request, k binaryArtifactKind) {
	tenantID, ok := s.binaryReadTenant(w, r)
	if !ok {
		return
	}

	vars := mux.Vars(r)
	version := vars["version"]
	platform := vars["platform"]
	arch := vars["arch"]

	if !s.validateStewardBinaryCoordinates(w, version, platform, arch) {
		return
	}

	key := k.blobKey(tenantID, version, platform, arch)
	rc, meta, err := s.blobStore.GetBlob(r.Context(), key)
	if err != nil {
		if errors.Is(err, blob.ErrBlobNotFound) {
			s.writeErrorResponse(w, http.StatusNotFound, k.title+" not found", "BINARY_NOT_FOUND")
			return
		}
		s.logger.Error("Failed to get "+k.noun,
			"error", logging.SanitizeLogValue(err.Error()),
			"version", logging.SanitizeLogValue(version),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to get binary", "GET_ERROR")
		return
	}
	defer func() {
		if cerr := rc.Close(); cerr != nil {
			s.logger.Warn("failed to close "+k.noun+" reader", "error", logging.SanitizeLogValue(cerr.Error()))
		}
	}()

	contentType := meta.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	if meta.Checksum != "" {
		w.Header().Set("X-CFGMS-SHA256", meta.Checksum)
	}
	w.WriteHeader(http.StatusOK)
	if _, copyErr := io.Copy(w, rc); copyErr != nil {
		s.logger.Warn("Failed to stream "+k.noun+" to client", "error", logging.SanitizeLogValue(copyErr.Error()))
	}
}

// handleGetStewardBinaryPublic handles GET /api/v1/public/steward-binaries/{version}/{platform}/{arch}?tenant=<tenantID>.
// No authentication is required — the binary's Ed25519 signature authenticates the content
// at the steward side. The required tenant parameter identifies which namespace to serve from.
// Stewards of older releases self-fetch from it, and a steward of this release falls back
// to it when handleGetStewardBinaryAuthenticated's route answers 404 under every tenant.
// (Issue #1948)
//
// Intentionally pre-authentication: there is no caller identity to scope by
// (unauthenticated steward download path, upgrade flow), and the binary's
// Ed25519 signature is what authenticates the content, not a tenant check. The
// ?tenant= query param picks a namespace to serve from, not a caller identity
// to authorize.
//
//architecture:allow-unscoped-tenant-read -- pre-authentication download path, no caller identity (Issue #4335)
func (s *Server) handleGetStewardBinaryPublic(w http.ResponseWriter, r *http.Request) {
	s.serveApprovedBinary(w, r, stewardBinaryKind)
}

// serveApprovedBinary serves the approved binary of kind k named by the route
// variables and the tenant query parameter. The anonymous and the steward-authenticated
// download routes both end here.
func (s *Server) serveApprovedBinary(w http.ResponseWriter, r *http.Request, k binaryArtifactKind) {
	if s.blobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Binary storage not available", "SERVICE_UNAVAILABLE")
		return
	}

	tenantID := r.URL.Query().Get("tenant")
	if tenantID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "tenant query parameter required", "MISSING_TENANT")
		return
	}

	vars := mux.Vars(r)
	version := vars["version"]
	platform := vars["platform"]
	arch := vars["arch"]

	if !s.validateStewardBinaryCoordinates(w, version, platform, arch) {
		return
	}

	asset, release, err := s.publicDownloadCache.getOrBuildHeld(
		r.Context(),
		k.downloadCacheKey(tenantID, version, platform, arch),
		func() (*publicDownloadAsset, error) {
			return s.buildPublicBinary(r, k, tenantID, version, platform, arch)
		},
	)
	if err != nil {
		s.writeBinaryDownloadError(w, k, err, version, platform, arch)
		return
	}
	defer release()
	servePublicDownload(w, r, k.downloadFilePrefix+platform+"-"+arch, asset)
}

// writeBinaryDownloadError maps a failure to build the download asset to its response.
func (s *Server) writeBinaryDownloadError(w http.ResponseWriter, k binaryArtifactKind, err error, version, platform, arch string) {
	switch {
	case errors.Is(err, blob.ErrBlobNotFound):
		s.writeErrorResponse(w, http.StatusNotFound, k.title+" not found", "BINARY_NOT_FOUND")
	case errors.Is(err, errPublicDownloadTooLarge):
		s.writeErrorResponse(w, http.StatusRequestEntityTooLarge, k.title+" too large", "BINARY_TOO_LARGE")
	case errors.Is(err, errStewardBinaryApprovalUnavailable), errors.Is(err, errStewardBinaryApprovalRead):
		s.writeBinaryApprovalUnavailable(w, k, err)
	default:
		s.logger.Error("Failed to get "+k.noun,
			"error", logging.SanitizeLogValue(err.Error()),
			"version", logging.SanitizeLogValue(version),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to get binary", "GET_ERROR")
	}
}

// stewardBinaryDownloadMaxPerSteward is how many authenticated downloads one steward may
// have in flight at once.
const stewardBinaryDownloadMaxPerSteward = 1

// stewardBinaryDownloadRetryAfterSeconds is the Retry-After a refused download carries.
const stewardBinaryDownloadRetryAfterSeconds = 1

// stewardBinaryDownloadWriteTimeout equals the steward's upgrade download client timeout;
// it replaces the server-wide write timeout for the authenticated download route.
const stewardBinaryDownloadWriteTimeout = 5 * time.Minute

// stewardBinaryDownloadLimiter bounds authenticated steward binary downloads in flight,
// per steward and per controller node.
type stewardBinaryDownloadLimiter struct {
	mu            sync.Mutex
	maxPerSteward int
	maxTotal      int
	perSteward    map[string]int
	total         int
}

func newStewardBinaryDownloadLimiter(maxPerSteward, maxTotal int) *stewardBinaryDownloadLimiter {
	return &stewardBinaryDownloadLimiter{
		maxPerSteward: maxPerSteward,
		maxTotal:      maxTotal,
		perSteward:    make(map[string]int),
	}
}

// acquire counts one download for stewardID and returns its release function, or nil when
// the steward or the node is at its limit. The release function may be called repeatedly.
func (l *stewardBinaryDownloadLimiter) acquire(stewardID string) (release func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.perSteward[stewardID] >= l.maxPerSteward || l.total >= l.maxTotal {
		return nil
	}
	l.perSteward[stewardID]++
	l.total++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.total--
			if l.perSteward[stewardID] <= 1 {
				delete(l.perSteward, stewardID)
			} else {
				l.perSteward[stewardID]--
			}
		})
	}
}

// handleGetStewardBinaryAuthenticated handles GET /api/v1/public/steward-binaries-authenticated/{version}/{platform}/{arch}?tenant=<tenantID>.
// It sits on the base router because a steward certificate carries no admin marker and so
// never reaches the authenticated subrouter. Any enrolled, non-revoked, non-terminal steward
// may read any approved binary in any namespace, the same exposure as the anonymous route.
//
//architecture:allow-unscoped-tenant-read -- caller is an authenticated steward and the query-selected namespace holds only publisher-signed, approved binaries
func (s *Server) handleGetStewardBinaryAuthenticated(w http.ResponseWriter, r *http.Request) {
	s.serveAuthenticatedBinary(w, r, stewardBinaryKind)
}

// serveAuthenticatedBinary authenticates the steward by its mTLS certificate, applies the
// shared per-steward download limit and serves the approved binary of kind k.
func (s *Server) serveAuthenticatedBinary(w http.ResponseWriter, r *http.Request, k binaryArtifactKind) {
	if _, err := s.stewardTenantFromPeerCertificate(r); err != nil {
		s.writeErrorResponse(w, http.StatusForbidden,
			"A registered steward mTLS certificate is required", "FORBIDDEN")
		return
	}
	if s.certManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Certificate manager not available", "SERVICE_UNAVAILABLE")
		return
	}

	stewardID := r.TLS.PeerCertificates[0].Subject.CommonName
	release := s.stewardBinaryDownloads.acquire(stewardID)
	if release == nil {
		w.Header().Set("Retry-After", strconv.Itoa(stewardBinaryDownloadRetryAfterSeconds))
		w.Header().Set("Cache-Control", "no-store")
		s.writeErrorResponse(w, http.StatusTooManyRequests, "Too many "+k.noun+" downloads in flight", "DOWNLOAD_BUDGET_EXCEEDED")
		return
	}
	defer release()

	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(stewardBinaryDownloadWriteTimeout)); err != nil {
		s.logger.Warn("Could not extend the write deadline for a "+k.noun+" download",
			"error", logging.SanitizeLogValue(err.Error()))
	}
	s.serveApprovedBinary(w, r, k)
}

func (s *Server) buildPublicBinary(
	r *http.Request,
	k binaryArtifactKind,
	tenantID, version, platform, arch string,
) (*publicDownloadAsset, error) {
	key := k.blobKey(tenantID, version, platform, arch)
	rc, meta, err := s.blobStore.GetBlob(r.Context(), key)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rc.Close(); cerr != nil {
			s.logger.Warn("failed to close "+k.noun+" reader (public)", "error", logging.SanitizeLogValue(cerr.Error()))
		}
	}()
	if meta.Size > maxBinaryRequestBodyBytes {
		return nil, errPublicDownloadTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(rc, maxBinaryRequestBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBinaryRequestBodyBytes {
		return nil, errPublicDownloadTooLarge
	}

	// Serve only bytes an approval record covers: the SHA-256 is recomputed from
	// what was read, not taken from BlobMeta. An unapproved binary is reported as
	// absent so nothing is cached for it (Issue #6053).
	if err := s.requireApprovedPublicBinary(r.Context(), k, tenantID, version, platform, arch, body); err != nil {
		return nil, err
	}
	return newPublicStewardBinaryAsset(body, &meta), nil
}

// requireApprovedPublicBinary returns nil only when an approval record covers the
// SHA-256 of body. An unapproved binary is blob.ErrBlobNotFound; a failed or
// unavailable approval read is an error the handler answers with 503.
func (s *Server) requireApprovedPublicBinary(ctx context.Context, k binaryArtifactKind, tenantID, version, platform, arch string, body []byte) error {
	sum := sha256.Sum256(body)
	approved, err := s.binaryApproved(ctx, k, tenantID, version, platform, arch, hex.EncodeToString(sum[:]))
	if err != nil {
		if errors.Is(err, errStewardBinaryApprovalUnavailable) {
			return err
		}
		return fmt.Errorf("%w: %v", errStewardBinaryApprovalRead, err)
	}
	if !approved {
		return blob.ErrBlobNotFound
	}
	return nil
}

// newPublicStewardBinaryAsset builds the anonymous download asset for body.
func newPublicStewardBinaryAsset(body []byte, meta *blob.BlobMeta) *publicDownloadAsset {
	contentType := meta.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	asset := newPublicDownloadAsset(
		body,
		contentType,
		"",
		"public, max-age=300, must-revalidate",
	)
	asset.headers = make(map[string]string, 3)
	if meta.Checksum != "" {
		asset.headers["X-CFGMS-SHA256"] = meta.Checksum
	}
	// Read these labels individually. The same map contains operator and internal
	// tenant identifiers that must never cross this anonymous trust boundary.
	if sig := meta.Labels["signature"]; sig != "" {
		asset.headers["X-CFGMS-Signature"] = sig
	}
	if pub := meta.Labels["publisher"]; pub != "" {
		asset.headers["X-CFGMS-Publisher"] = pub
	}
	return asset
}
