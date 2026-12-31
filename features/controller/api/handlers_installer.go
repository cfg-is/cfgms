// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/initialization"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	blob "github.com/cfgis/cfgms/pkg/storage/interfaces/blob"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/version"
)

// installerFloorNamespace holds the append-only floor records that stop an older
// signed installer from replacing a newer one. It is deliberately not "installers":
// handleListInstallerArtifacts lists that namespace and parses each name.
const installerFloorNamespace = "installer-floor"

// errInstallerVersionNotNewer is returned by acceptInstallerVersion when the upload
// is older than the floor, or equals it with a different content hash.
var errInstallerVersionNotNewer = errors.New("installer version is not newer than the accepted floor")

// installerFloorPrefix is the Name prefix shared by all floor records for one
// tenant, platform and arch.
func installerFloorPrefix(platform, arch string) string {
	return platform + "-" + arch + "@"
}

// acceptInstallerVersion applies the rollback floor for tenantID, platform and arch.
// canonicalVersion is the canonical (leading "v") version already covered by a
// verified signature. It returns nil when the upload may be stored,
// errInstallerVersionNotNewer when it must be refused, or another error when the
// floor store could not be consulted (the caller fails closed).
//
// The BlobStore has no compare-and-set, so the floor is a set of append-only
// records, one per accepted version, and the floor is their maximum. Step 2 uses
// PutBlobIfAbsent so two concurrent different installers at one version cannot both
// pass. Accepted residual: two concurrent uploads of different higher versions can
// both pass step 1 and the artifact is last-writer-wins, but the floor is still the
// maximum record, so it never moves backwards.
func (s *Server) acceptInstallerVersion(ctx context.Context, tenantID, platform, arch, canonicalVersion, contentHash string) error {
	prefix := installerFloorPrefix(platform, arch)
	records, err := s.blobStore.ListBlobs(ctx, blob.BlobKey{
		TenantID:  tenantID,
		Namespace: installerFloorNamespace,
		Name:      prefix,
	})
	if err != nil {
		return fmt.Errorf("list installer floor: %w", err)
	}
	for _, rec := range records {
		recVersion, found := strings.CutPrefix(rec.Key.Name, prefix)
		if !found {
			continue
		}
		cmp, cmpErr := version.CompareSemantic(canonicalVersion, recVersion)
		if cmpErr != nil {
			// A record this handler wrote is always semantic; an unparsable one is
			// store corruption, so fail closed rather than ignore the floor.
			return fmt.Errorf("compare installer floor record: %w", cmpErr)
		}
		if cmp < 0 {
			return errInstallerVersionNotNewer
		}
	}
	return s.recordInstallerFloor(ctx, tenantID, prefix, canonicalVersion, contentHash)
}

// recordInstallerFloor is step 2 of acceptInstallerVersion: it writes the floor
// record for canonicalVersion with PutBlobIfAbsent. When a record already exists it
// returns nil only if that record holds the same content hash (an idempotent
// re-upload), and errInstallerVersionNotNewer otherwise.
func (s *Server) recordInstallerFloor(ctx context.Context, tenantID, prefix, canonicalVersion, contentHash string) error {
	floorKey := blob.BlobKey{
		TenantID:  tenantID,
		Namespace: installerFloorNamespace,
		Name:      prefix + canonicalVersion,
	}
	floorMeta := blob.BlobMeta{
		ContentType: "text/plain",
		Labels:      map[string]string{"content_hash": contentHash},
	}
	putErr := s.blobStore.PutBlobIfAbsent(ctx, floorKey, strings.NewReader(contentHash), floorMeta)
	if putErr == nil {
		return nil
	}
	if !errors.Is(putErr, blob.ErrBlobAlreadyExists) {
		return fmt.Errorf("record installer floor: %w", putErr)
	}
	recorded, readErr := s.readInstallerFloorRecord(ctx, floorKey)
	if readErr != nil {
		return fmt.Errorf("read installer floor record: %w", readErr)
	}
	if recorded != contentHash {
		return errInstallerVersionNotNewer
	}
	return nil
}

// Bounds for readInstallerFloorRecord's wait on a record another upload is still
// writing.
const (
	installerFloorReadAttempts = 100
	installerFloorReadBackoff  = 5 * time.Millisecond
)

// readInstallerFloorRecord returns the content hash stored in the floor record at
// key. PutBlobIfAbsent claims a key before its data is fully in place, so a reader
// that lost the claim race can briefly see a partial record; it retries for a
// bounded time and then fails closed with the last error.
func (s *Server) readInstallerFloorRecord(ctx context.Context, key blob.BlobKey) (string, error) {
	var lastErr error
	for attempt := 0; attempt < installerFloorReadAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(installerFloorReadBackoff):
			}
		}
		rc, _, err := s.blobStore.GetBlob(ctx, key)
		if err != nil {
			lastErr = err
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, 1024))
		_ = rc.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		return string(data), nil
	}
	return "", lastErr
}

// validPlatforms is the allow-list of supported installer platforms (Issue #1702).
var validPlatforms = map[string]bool{
	"windows": true,
	"darwin":  true,
	"linux":   true,
}

// validArchs is the allow-list of supported installer architectures (Issue #1702).
var validArchs = map[string]bool{
	"amd64": true,
	"arm64": true,
}

// installerUploadResponse is the JSON body returned by PUT /api/v1/installer/artifacts/{platform}/{arch}.
type installerUploadResponse struct {
	Platform string `json:"platform"`
	Arch     string `json:"arch"`
	Size     int64  `json:"size"`
	Checksum string `json:"checksum"`
}

// installerArtifactInfo is one element in the list/get response for installer artifact endpoints.
type installerArtifactInfo struct {
	Platform    string `json:"platform"`
	Arch        string `json:"arch"`
	Size        int64  `json:"size"`
	Checksum    string `json:"checksum"`
	ContentType string `json:"content_type"`
	Publisher   string `json:"publisher,omitempty"`
}

// handleUploadInstallerArtifact handles PUT /api/v1/installer/artifacts/{platform}/{arch}.
// Stores the request body as an installer artifact in the BlobStore under
// Namespace "installers", Name "<platform>-<arch>". Returns 200 with the
// computed size and SHA-256 checksum on success. The request must carry a
// publisher signature (?signature=, URL-safe base64) over the installer message;
// unsigned or wrongly signed bodies are refused, audited and never stored. So is an
// upload whose resolved tenant (installerTenant) is not the root tenant.
func (s *Server) handleUploadInstallerArtifact(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	if s.blobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Installer storage not available", "SERVICE_UNAVAILABLE")
		return
	}
	tenantID, ok := s.installerTenant(w, r)
	if !ok {
		return
	}

	vars := mux.Vars(r)
	platform := vars["platform"]
	arch := vars["arch"]

	if !s.validInstallerTarget(w, platform, arch) {
		return
	}

	key := blob.BlobKey{
		TenantID:  tenantID,
		Namespace: "installers",
		Name:      platform + "-" + arch,
	}

	// Every refusal below audits a failure and stores nothing: a taken-over admin
	// session must not be able to replace the installer new endpoints run with
	// administrator rights without a publisher signature.
	refuse := func(ref *installerRefusal) {
		s.emitInstallerAudit(r, principal, tenantID, "installer.artifact.uploaded", platform, arch, "", business.AuditResultFailure)
		s.writeErrorResponse(w, ref.status, ref.message, ref.code)
	}

	canonVersion, sigBytes, ref := s.admitInstallerUpload(r, tenantID)
	if ref != nil {
		refuse(ref)
		return
	}

	content, ref := s.readInstallerUploadBody(w, r, platform, arch)
	if ref != nil {
		refuse(ref)
		return
	}
	sum := sha256.Sum256(content)
	contentHash := hex.EncodeToString(sum[:])

	if ref := s.authorizeInstallerUpload(r.Context(), tenantID, platform, arch, canonVersion, contentHash, sigBytes); ref != nil {
		refuse(ref)
		return
	}
	sigDigest := sha256.Sum256(sigBytes)

	meta := blob.BlobMeta{
		ContentType: "application/octet-stream",
		Labels: map[string]string{
			"signature":        base64.RawURLEncoding.EncodeToString(sigBytes),
			"publisher":        "cfgms",
			"version":          canonVersion,
			"signature_digest": hex.EncodeToString(sigDigest[:]),
		},
	}
	if err := s.blobStore.PutBlob(r.Context(), key, bytes.NewReader(content), meta); err != nil {
		s.logger.Error("Failed to store installer artifact",
			"error", logging.SanitizeLogValue(err.Error()),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		refuse(&installerRefusal{http.StatusInternalServerError, "Failed to store artifact", "STORE_ERROR"})
		return
	}
	// Audit immediately: a stored artifact must always have an audit record,
	// independent of the metadata re-read below.
	s.emitInstallerAudit(r, principal, tenantID, "installer.artifact.uploaded", platform, arch, contentHash, business.AuditResultSuccess)
	s.invalidateRootInstallerDownload(r.Context(), tenantID, platform, arch)

	// Retrieve stored metadata (size + checksum computed by provider during PutBlob).
	rc, storedMeta, err := s.blobStore.GetBlob(r.Context(), key)
	if err != nil {
		s.logger.Error("Failed to retrieve stored artifact metadata",
			"error", logging.SanitizeLogValue(err.Error()),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to retrieve artifact metadata", "METADATA_ERROR")
		return
	}
	// Close without reading content — the metadata sidecar is populated by PutBlob.
	_ = rc.Close()

	s.writeSuccessResponse(w, installerUploadResponse{
		Platform: platform,
		Arch:     arch,
		Size:     storedMeta.Size,
		Checksum: storedMeta.Checksum,
	})
}

// installerRefusal is the HTTP status, message and error code of a refused
// installer upload. handleUploadInstallerArtifact audits every refusal.
type installerRefusal struct {
	status  int
	message string
	code    string
}

// validInstallerTarget writes a 400 and returns false when platform or arch is not
// on the installer allow-lists.
func (s *Server) validInstallerTarget(w http.ResponseWriter, platform, arch string) bool {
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

// admitInstallerUpload judges an upload for tenantID before the handler reads its body. It
// refuses every tenant but the root tenant, the only one whose artifacts
// buildInstallPackage serves, and every upload while no root tenant resolves. Otherwise it
// returns what parseInstallerUploadQuery reads from the query.
func (s *Server) admitInstallerUpload(r *http.Request, tenantID string) (string, []byte, *installerRefusal) {
	switch s.rootTenantID(r.Context()) {
	case "":
		return "", nil, &installerRefusal{http.StatusServiceUnavailable, "root tenant unavailable", "ROOT_TENANT_UNAVAILABLE"}
	case tenantID:
		return parseInstallerUploadQuery(r.URL.Query())
	default:
		return "", nil, &installerRefusal{http.StatusForbidden,
			"Only the provider's root tenant publishes installers", "INSTALLER_UPLOAD_ROOT_ONLY"}
	}
}

// parseInstallerUploadQuery reads the signature and version query params of an
// installer upload. It returns the canonical (leading "v") version and the decoded
// signature, or the refusal for a missing or malformed param.
func parseInstallerUploadQuery(q url.Values) (string, []byte, *installerRefusal) {
	sigBase64 := q.Get("signature")
	if sigBase64 == "" {
		return "", nil, &installerRefusal{http.StatusBadRequest,
			"Signature required; provide ?signature=<base64> (see scripts/sign-steward-binary --installer)",
			"SIGNATURE_REQUIRED"}
	}
	rawVersion := q.Get("version")
	if rawVersion == "" {
		return "", nil, &installerRefusal{http.StatusBadRequest,
			"Version required; provide ?version=<semver> (see scripts/sign-steward-binary --installer)",
			"VERSION_REQUIRED"}
	}
	// Build metadata compares equal to the bare version, which would let one
	// release coordinate carry many installers; refuse it outright.
	if strings.Contains(rawVersion, "+") || !version.IsSemantic(rawVersion) {
		return "", nil, &installerRefusal{http.StatusBadRequest,
			"Invalid version; must be a semantic version such as v1.2.3 without build metadata",
			"INVALID_VERSION"}
	}
	canonVersion := rawVersion
	if !strings.HasPrefix(canonVersion, "v") {
		canonVersion = "v" + canonVersion
	}

	// Signature is URL-safe base64 (no padding) so it survives query-param sanitization.
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigBase64)
	if err != nil {
		return "", nil, &installerRefusal{http.StatusBadRequest,
			"Invalid signature encoding; must be URL-safe base64 (no padding)",
			"SIGNATURE_VERIFICATION_FAILED"}
	}
	return canonVersion, sigBytes, nil
}

// readInstallerUploadBody buffers the bounded upload body: the signature covers its
// SHA-256, which must be known before anything is stored.
func (s *Server) readInstallerUploadBody(w http.ResponseWriter, r *http.Request, platform, arch string) ([]byte, *installerRefusal) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBinaryRequestBodyBytes)
	content, err := io.ReadAll(r.Body)
	if err == nil {
		return content, nil
	}
	s.logger.Error("Failed to read installer artifact body",
		"error", logging.SanitizeLogValue(err.Error()),
		"platform", logging.SanitizeLogValue(platform),
		"arch", logging.SanitizeLogValue(arch))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, &installerRefusal{http.StatusRequestEntityTooLarge, "Installer artifact too large", "ARTIFACT_TOO_LARGE"}
	}
	return nil, &installerRefusal{http.StatusBadRequest, "Failed to read request body", "READ_ERROR"}
}

// authorizeInstallerUpload verifies the publisher signature over contentHash,
// canonVersion, platform and arch, then applies the rollback floor. It returns nil
// when the upload may be stored, or the refusal otherwise.
func (s *Server) authorizeInstallerUpload(ctx context.Context, tenantID, platform, arch, canonVersion, contentHash string, sigBytes []byte) *installerRefusal {
	sig := bundle.BundleSignature{Publisher: "cfgms", Algorithm: "ed25519", Signature: sigBytes}
	if verifyErr := trust.VerifyInstallerSignature(contentHash, canonVersion, platform, arch, sig, s.stewardBinaryTrust()); verifyErr != nil {
		s.logger.Warn("Installer artifact signature verification failed",
			"error", logging.SanitizeLogValue(verifyErr.Error()),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		return &installerRefusal{http.StatusBadRequest, "Signature verification failed", "SIGNATURE_VERIFICATION_FAILED"}
	}

	floorErr := s.acceptInstallerVersion(ctx, tenantID, platform, arch, canonVersion, contentHash)
	if floorErr == nil {
		return nil
	}
	if errors.Is(floorErr, errInstallerVersionNotNewer) {
		s.logger.Warn("Installer upload refused: version is not newer than the accepted floor",
			"version", logging.SanitizeLogValue(canonVersion),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		return &installerRefusal{http.StatusConflict,
			"Installer version is not newer than the newest accepted version; re-sign under a higher version",
			"INSTALLER_VERSION_NOT_NEWER"}
	}
	s.logger.Error("Failed to apply installer version floor",
		"error", logging.SanitizeLogValue(floorErr.Error()),
		"platform", logging.SanitizeLogValue(platform),
		"arch", logging.SanitizeLogValue(arch))
	return &installerRefusal{http.StatusInternalServerError, "Failed to store artifact", "STORE_ERROR"}
}

// handleListInstallerArtifacts handles GET /api/v1/installer/artifacts.
// Returns the list of installer artifacts for the authenticated tenant.
func (s *Server) handleListInstallerArtifacts(w http.ResponseWriter, r *http.Request) {
	if s.blobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Installer storage not available", "SERVICE_UNAVAILABLE")
		return
	}
	tenantID, ok := s.installerTenant(w, r)
	if !ok {
		return
	}

	blobs, err := s.blobStore.ListBlobs(r.Context(), blob.BlobKey{
		TenantID:  tenantID,
		Namespace: "installers",
	})
	if err != nil {
		s.logger.Error("Failed to list installer artifacts", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list artifacts", "LIST_ERROR")
		return
	}

	artifacts := make([]installerArtifactInfo, 0, len(blobs))
	for _, b := range blobs {
		platform, arch, ok := parseInstallerName(b.Key.Name)
		if !ok {
			continue
		}
		artifacts = append(artifacts, installerArtifactInfo{
			Platform:    platform,
			Arch:        arch,
			Size:        b.Meta.Size,
			Checksum:    b.Meta.Checksum,
			ContentType: b.Meta.ContentType,
			Publisher:   b.Meta.Labels["publisher"],
		})
	}

	s.writeSuccessResponse(w, artifacts)
}

// handleGetInstallerArtifact handles GET /api/v1/installer/artifacts/{platform}/{arch}.
// Returns the metadata for a single installer artifact. Returns 404 when absent.
func (s *Server) handleGetInstallerArtifact(w http.ResponseWriter, r *http.Request) {
	if s.blobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Installer storage not available", "SERVICE_UNAVAILABLE")
		return
	}
	tenantID, ok := s.installerTenant(w, r)
	if !ok {
		return
	}

	vars := mux.Vars(r)
	platform := vars["platform"]
	arch := vars["arch"]

	if !s.validInstallerTarget(w, platform, arch) {
		return
	}

	key := blob.BlobKey{
		TenantID:  tenantID,
		Namespace: "installers",
		Name:      platform + "-" + arch,
	}

	rc, meta, err := s.blobStore.GetBlob(r.Context(), key)
	if err != nil {
		if errors.Is(err, blob.ErrBlobNotFound) {
			s.writeErrorResponse(w, http.StatusNotFound, "Artifact not found", "ARTIFACT_NOT_FOUND")
			return
		}
		s.logger.Error("Failed to get installer artifact",
			"error", logging.SanitizeLogValue(err.Error()),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to get artifact", "GET_ERROR")
		return
	}
	// Metadata is read from the sidecar; close the content reader without streaming it.
	_ = rc.Close()

	s.writeSuccessResponse(w, installerArtifactInfo{
		Platform:    platform,
		Arch:        arch,
		Size:        meta.Size,
		Checksum:    meta.Checksum,
		ContentType: meta.ContentType,
		Publisher:   meta.Labels["publisher"],
	})
}

// handleDeleteInstallerArtifact handles DELETE /api/v1/installer/artifacts/{platform}/{arch}.
// Removes the installer artifact. Returns 204 on success (including when it did not exist).
func (s *Server) handleDeleteInstallerArtifact(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	if s.blobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Installer storage not available", "SERVICE_UNAVAILABLE")
		return
	}
	tenantID, ok := s.installerTenant(w, r)
	if !ok {
		return
	}

	vars := mux.Vars(r)
	platform := vars["platform"]
	arch := vars["arch"]

	if !s.validInstallerTarget(w, platform, arch) {
		return
	}

	key := blob.BlobKey{
		TenantID:  tenantID,
		Namespace: "installers",
		Name:      platform + "-" + arch,
	}

	// Delete only the artifact. The installer-floor records must never be deleted:
	// they are what refuses an older signed installer after the artifact is gone.
	if err := s.blobStore.DeleteBlob(r.Context(), key); err != nil {
		s.logger.Error("Failed to delete installer artifact",
			"error", logging.SanitizeLogValue(err.Error()),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		s.emitInstallerAudit(r, principal, tenantID, "installer.artifact.deleted", platform, arch, "", business.AuditResultFailure)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to delete artifact", "DELETE_ERROR")
		return
	}
	s.invalidateRootInstallerDownload(r.Context(), tenantID, platform, arch)

	s.emitInstallerAudit(r, principal, tenantID, "installer.artifact.deleted", platform, arch, "", business.AuditResultSuccess)

	w.WriteHeader(http.StatusNoContent)
}

// invalidateRootInstallerDownload drops the cached public download of an installer
// when the changed artifact belongs to the root tenant, the only tenant whose
// artifacts are served publicly.
func (s *Server) invalidateRootInstallerDownload(ctx context.Context, tenantID, platform, arch string) {
	if tenantID == s.rootTenantID(ctx) {
		s.publicDownloadCache.invalidate(installerDownloadCacheKey(platform, arch))
	}
}

// emitInstallerAudit records an installer artifact change naming the authenticated
// principal. checksum is the stored SHA-256 for uploads and empty for deletes.
func (s *Server) emitInstallerAudit(r *http.Request, principal *Principal, tenantID, action, platform, arch, checksum string, result business.AuditResult) {
	details := map[string]interface{}{
		"tenant_id": tenantID,
		"platform":  platform,
		"arch":      arch,
	}
	if checksum != "" {
		details["checksum"] = checksum
	}
	s.emitOperatorAudit(r, principal, tenantID, business.AuditEventConfiguration,
		action, "installer_artifact", platform+"-"+arch,
		result, business.AuditSeverityHigh, details)
}

// parseInstallerName splits a blob name like "windows-amd64" into ("windows", "amd64", true).
// Returns ("", "", false) for names that do not match a known platform-arch combination.
func parseInstallerName(name string) (platform, arch string, ok bool) {
	for p := range validPlatforms {
		for a := range validArchs {
			if name == p+"-"+a {
				return p, a, true
			}
		}
	}
	return "", "", false
}

// installerTenant resolves the tenant an installer-artifact request operates on
// (Issue #4634). A tenant-scoped caller uses its own tenant. A root-scoped caller
// uses the deployment's root tenant — whose artifacts are the ones the public
// download serves — or a tenant it selects with ?tenant=, subject to the ADR-025
// crossing. It writes the response and returns false when the tenant is refused
// or cannot be resolved.
//
// None of those answers is a 401: the caller is authenticated, and the web
// console treats a plain 401 as an expired session, so answering a
// tenant-resolution problem with one sent a root admin round an endless
// re-login loop on the Installer page.
func (s *Server) installerTenant(w http.ResponseWriter, r *http.Request) (string, bool) {
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if scope.IsRoot() { //architecture:allow-root-scope -- root selects the tenant explicitly and the selection passes the ADR-025 crossing, or it is the root tenant itself
		if selected := r.URL.Query().Get("tenant"); selected != "" {
			// The stored tenant ID, not the request value, becomes the blob key.
			return s.selectAuthorizedTenant(w, r, selected)
		}
		if tenantID := s.rootTenantID(r.Context()); tenantID != "" {
			return tenantID, true
		}
		s.writeErrorResponse(w, http.StatusBadRequest,
			"tenant is required: no root tenant could be resolved, pass ?tenant=<id>", "TENANT_REQUIRED")
		return "", false
	}
	if tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string); tenantID != "" {
		return tenantID, true
	}
	s.writeErrorResponse(w, http.StatusForbidden, "Tenant scope required", "TENANT_SCOPE_REQUIRED")
	return "", false
}

func installerDownloadCacheKey(platform, arch string) string {
	return "installer/" + platform + "/" + arch
}

// caIsPrivate reports whether the root certificate of the controller CA is available and
// self-signed. The cert manager returns the root also when the CA itself is an imported
// intermediate. The controller CA issues the controller's certificate in every
// deployment, so false never means that endpoints trust the controller already: it
// means that the root certificate cannot be read. An install package built then has no
// CA files.
func (s *Server) caIsPrivate() bool {
	if s.certManager == nil {
		s.logger.Warn("cert manager not available; skipping CA bundle in install package")
		return false
	}
	caCertPEM, err := s.certManager.GetCACertificate()
	if err != nil {
		s.logger.Warn("failed to read CA certificate from cert manager; skipping CA bundle", "error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	block, _ := pem.Decode(caCertPEM)
	if block == nil {
		s.logger.Warn("CA certificate PEM is invalid; skipping CA bundle")
		return false
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		s.logger.Warn("failed to parse CA certificate; skipping CA bundle", "error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	// A self-signed certificate has identical raw issuer and subject bytes.
	return bytes.Equal(caCert.RawIssuer, caCert.RawSubject)
}

// handleDownloadInstallPackage handles GET /api/v1/installer/download/{platform}/{arch}.
// Assembles a tar.gz with the uploaded steward binary, a README and, when caIsPrivate
// reports true, the controller CA certificate and its SHA-256 fingerprint. The package
// is not a complete install bundle: it has no launcher, which "cfgms-steward install"
// needs beside the steward binary, and no stdlib modules. The README says so. No
// authentication required — the download URL is the distribution mechanism (Issue #1704).
func (s *Server) handleDownloadInstallPackage(w http.ResponseWriter, r *http.Request) {
	if s.blobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Installer storage not available", "SERVICE_UNAVAILABLE")
		return
	}

	vars := mux.Vars(r)
	platform := vars["platform"]
	arch := vars["arch"]

	if !s.validInstallerTarget(w, platform, arch) {
		return
	}

	archiveName := fmt.Sprintf("cfgms-steward-%s-%s.tar.gz", platform, arch)
	asset, err := s.publicDownloadCache.getOrBuild(
		r.Context(),
		installerDownloadCacheKey(platform, arch),
		func() (*publicDownloadAsset, error) {
			return s.buildInstallPackage(r, platform, arch, archiveName)
		},
	)
	if err != nil {
		switch {
		case errors.Is(err, blob.ErrBlobNotFound):
			s.writeErrorResponse(w, http.StatusNotFound, "Installer artifact not found", "ARTIFACT_NOT_FOUND")
		case errors.Is(err, errPublicDownloadTooLarge):
			s.writeErrorResponse(w, http.StatusRequestEntityTooLarge, "Installer artifact too large", "ARTIFACT_TOO_LARGE")
		default:
			s.logger.Error("Failed to build installer artifact for public download",
				"error", logging.SanitizeLogValue(err.Error()),
				"platform", logging.SanitizeLogValue(platform),
				"arch", logging.SanitizeLogValue(arch))
			s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to build install package", "BUILD_ERROR")
		}
		return
	}
	servePublicDownload(w, r, archiveName, asset)
}

// errInstallerUnverified marks a stored installer whose publisher signature is
// missing or does not verify; the download path refuses to serve it.
var errInstallerUnverified = errors.New("installer artifact signature not verified")

// packageFile is one file of the install package.
type packageFile struct {
	path string
	data []byte
}

// buildInstallPackage assembles the install package of one platform and arch.
func (s *Server) buildInstallPackage(
	r *http.Request,
	platform, arch, archiveName string,
) (*publicDownloadAsset, error) {
	artifactBytes, labels, err := s.readRootInstaller(r.Context(), platform, arch)
	if err != nil {
		return nil, err
	}

	// Fail closed: re-verify the publisher signature over the bytes about to be
	// served, so an artifact altered or re-labelled at rest is never distributed.
	if verifyErr := s.verifyStoredInstaller(artifactBytes, labels, platform, arch); verifyErr != nil {
		return nil, verifyErr
	}

	caFiles, err := s.installPackageCAFiles()
	if err != nil {
		return nil, err
	}

	files := []packageFile{{"installer/" + platform + "-" + arch + "/" + installerFilename(platform, arch), artifactBytes}}
	files = append(files, caFiles...)
	files = append(files, packageFile{"installer/README.txt", []byte(readmeText(platform, arch, len(caFiles) > 0))})

	archive, err := tarGzFiles(files)
	if err != nil {
		return nil, err
	}
	return newPublicDownloadAsset(
		archive,
		"application/gzip",
		fmt.Sprintf(`attachment; filename="%s"`, archiveName),
		"public, max-age=300, must-revalidate",
	), nil
}

// readRootInstaller reads the root tenant's stored installer for platform and arch and
// returns its bytes and labels.
func (s *Server) readRootInstaller(ctx context.Context, platform, arch string) ([]byte, map[string]string, error) {
	// Public downloads serve the root tenant's artifacts, resolved by position
	// (Issue #4634), not a tenant literally named "root". No root, no package.
	rootTenantID := s.rootTenantID(ctx)
	if rootTenantID == "" {
		return nil, nil, blob.ErrBlobNotFound
	}
	key := blob.BlobKey{
		TenantID:  rootTenantID,
		Namespace: "installers",
		Name:      platform + "-" + arch,
	}
	rc, meta, err := s.blobStore.GetBlob(ctx, key)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if cerr := rc.Close(); cerr != nil {
			s.logger.Warn("failed to close installer artifact reader", "error", logging.SanitizeLogValue(cerr.Error()))
		}
	}()
	if meta.Size > maxBinaryRequestBodyBytes {
		return nil, nil, errPublicDownloadTooLarge
	}
	artifactBytes, err := io.ReadAll(io.LimitReader(rc, maxBinaryRequestBodyBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read installer artifact: %w", err)
	}
	if int64(len(artifactBytes)) > maxBinaryRequestBodyBytes {
		return nil, nil, errPublicDownloadTooLarge
	}
	return artifactBytes, meta.Labels, nil
}

// installPackageCAFiles returns the controller CA certificate and its fingerprint as
// package files, or none when caIsPrivate reports false.
func (s *Server) installPackageCAFiles() ([]packageFile, error) {
	if !s.caIsPrivate() {
		return nil, nil
	}
	caCertPEM, err := s.certManager.GetCACertificate()
	if err != nil {
		return nil, fmt.Errorf("read private CA: %w", err)
	}
	if s.cfg.Certificate == nil || s.cfg.Certificate.CAPath == "" {
		return nil, errors.New("private CA path is not configured")
	}
	marker, err := initialization.ReadInitMarker(s.cfg.Certificate.CAPath)
	if err != nil {
		return nil, fmt.Errorf("read CA fingerprint: %w", err)
	}
	return []packageFile{
		{"installer/ca.crt", caCertPEM},
		{"installer/ca.fingerprint", []byte(marker.CAFingerprint)},
	}, nil
}

// tarGzFiles returns a gzip-compressed tar archive of files, in the given order.
func tarGzFiles(files []packageFile) ([]byte, error) {
	var buf bytes.Buffer
	gzWriter := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzWriter)
	for _, file := range files {
		if err := addTarFile(tw, file.path, file.data); err != nil {
			return nil, fmt.Errorf("write %s to installer archive: %w", file.path, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close installer tar: %w", err)
	}
	if err := gzWriter.Close(); err != nil {
		return nil, fmt.Errorf("close installer gzip: %w", err)
	}
	return buf.Bytes(), nil
}

// verifyStoredInstaller re-verifies the publisher signature recorded in a stored
// installer's labels over artifactBytes and the recorded version. It returns
// errInstallerUnverified when the signature or version label is missing or the
// signature does not verify.
func (s *Server) verifyStoredInstaller(artifactBytes []byte, labels map[string]string, platform, arch string) error {
	sigBytes, decErr := base64.RawURLEncoding.DecodeString(labels["signature"])
	if decErr != nil || len(sigBytes) == 0 {
		return errInstallerUnverified
	}
	sum := sha256.Sum256(artifactBytes)
	sig := bundle.BundleSignature{Publisher: "cfgms", Algorithm: "ed25519", Signature: sigBytes}
	storedVersion := labels["version"]
	if storedVersion == "" {
		s.logger.Error("Stored installer artifact has no version label; it must be re-signed with a version and re-uploaded",
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		return errInstallerUnverified
	}
	if verifyErr := trust.VerifyInstallerSignature(hex.EncodeToString(sum[:]), storedVersion, platform, arch, sig, s.stewardBinaryTrust()); verifyErr != nil {
		s.logger.Error("Stored installer artifact failed signature verification; if it predates version-bound signatures it must be re-signed with a version and re-uploaded; refusing to serve",
			"error", logging.SanitizeLogValue(verifyErr.Error()),
			"platform", logging.SanitizeLogValue(platform),
			"arch", logging.SanitizeLogValue(arch))
		return errInstallerUnverified
	}
	return nil
}

// installerFilename returns the filename for the installer binary within the package archive.
func installerFilename(platform, arch string) string {
	if platform == "windows" {
		return "cfgms-steward-" + arch + ".exe"
	}
	return "cfgms-steward-" + arch
}

// launcherFilename returns the file name of the launcher that "cfgms-steward install"
// looks for in the directory of the steward binary.
func launcherFilename(platform string) string {
	if platform == "windows" {
		return "cfgms-steward-launcher.exe"
	}
	return "cfgms-steward-launcher"
}

// readmeText returns the README of the install package: what the package holds, what it
// does not hold, and the steps of an install. hasCA says whether the package carries the
// controller CA files. The download is public, so the text names no host and no token.
func readmeText(platform, arch string, hasCA bool) string {
	binary := installerFilename(platform, arch)
	launcher := launcherFilename(platform)

	caFiles := "  ca.crt, ca.fingerprint\n" +
		"      the controller CA certificate and its SHA-256 fingerprint\n"
	caMissing := ""
	if !hasCA {
		caFiles = ""
		caMissing = "  - the controller CA certificate and its SHA-256 fingerprint. Get both from the\n" +
			"    administrator of the controller and save them beside this file as ca.crt and\n" +
			"    ca.fingerprint.\n"
	}

	return "CFGMS steward install package (" + platform + "/" + arch + ")\n" +
		"\n" +
		"This package holds:\n" +
		"  " + platform + "-" + arch + "/" + binary + "\n" +
		"      the steward binary\n" +
		caFiles +
		"\n" +
		"This package does not hold:\n" +
		"  - the launcher, " + launcher + ". The install stops without it. It is\n" +
		"    built from cmd/cfgms-steward-launcher in the CFGMS source. The archives that\n" +
		"    scripts/release/build-reproducible.sh writes hold it.\n" +
		"  - the module bundles (modules/), which are in the same archives.\n" +
		caMissing +
		"\n" +
		"To install:\n" +
		readmeSteps(platform, arch, binary, launcher)
}

// readmeSteps returns the numbered install steps of readmeText.
func readmeSteps(platform, arch, binary, launcher string) string {
	if platform == "windows" {
		return "1. Extract this package into a directory that only administrators can write.\n" +
			"2. Put " + launcher + " into " + platform + "-" + arch + "\\, beside\n" +
			"   " + binary + ".\n" +
			"3. Write the registration token to a file that SYSTEM or Administrators own and\n" +
			"   that grants access to those two only.\n" +
			readmeFingerprintStep +
			"5. In an elevated PowerShell, in " + platform + "-" + arch + "\\, run:\n" +
			"   $fp = Get-Content ..\\ca.fingerprint\n" +
			"   if ($fp) {\n" +
			"     .\\" + binary + " install --regtoken-file <token-file> `\n" +
			"       --controller-url https://<controller>:9080 `\n" +
			"       --controller-ca ..\\ca.crt --fingerprint \"$fp\"\n" +
			"   } else { Write-Error \"Nothing was installed: ca.fingerprint is missing or empty.\" }\n" +
			"6. Delete the token file.\n" +
			readmeModules(`C:\Program Files\CFGMS\modules`)
	}

	serviceUser := ""
	if platform == "linux" {
		serviceUser = "   Create the OS user of the steward log directory, if the host does not have it:\n" +
			"   sudo useradd --system --no-create-home --shell /usr/sbin/nologin cfgms\n"
	}
	return "1. Extract this package into a directory that no other user can write.\n" +
		"2. Put " + launcher + " into " + platform + "-" + arch + "/, beside " + binary + ",\n" +
		"   and make both executable: chmod +x " + binary + " " + launcher + "\n" +
		serviceUser +
		"3. Write the registration token to a file that root owns, with mode 0600.\n" +
		readmeFingerprintStep +
		"5. In " + platform + "-" + arch + "/, run:\n" +
		"   FP=$(grep . ../ca.fingerprint) && sudo ./" + binary + " install \\\n" +
		"     --regtoken-file <token-file> --controller-url https://<controller>:9080 \\\n" +
		"     --controller-ca ../ca.crt --fingerprint \"$FP\"\n" +
		"6. Delete the token file.\n" +
		readmeModules("/usr/local/lib/cfgms/modules")
}

// readmeFingerprintStep is the same on every platform. The two CA files come from one
// download, so only a value from elsewhere shows that the certificate is the right one.
const readmeFingerprintStep = "4. Compare ca.fingerprint with the CA fingerprint that the administrator of the\n" +
	"   controller gives you. Do not install when they differ.\n"

// readmeModules says where the module bundles go: "cfgms-steward install" does not copy
// them, and the steward refuses a tree that others can write (CheckProtectedTree).
func readmeModules(dir string) string {
	return "\nThe install does not copy the module bundles. To use them, copy the directories in\n" +
		"modules/ to " + dir + ", which only administrators may write.\n"
}

// addTarFile writes a single file entry to a tar archive.
func addTarFile(tw *tar.Writer, path string, content []byte) error {
	if err := tw.WriteHeader(&tar.Header{
		Name: path,
		Mode: 0644,
		Size: int64(len(content)),
		// Generated packages must be byte-stable so validators, range retries,
		// and the response cache all refer to one representation.
		ModTime: time.Unix(0, 0).UTC(),
	}); err != nil {
		return err
	}
	_, err := tw.Write(content)
	return err
}
