// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// Config-store namespaces owned by ContentApprovalStore (ADR-036 section 2).
// ContentApprovalStore is the only product code that names them, and no route
// addresses them (TestContentApprovalNamespaces_OnlyStoreWrites); git sync refuses a
// binding into any of them (pkg/gitsync reservedNamespacePrefixes). That does not
// make the config store itself refuse another writer, so the approval and
// publication reads accept only an entry carrying the store's own Source tag
// (readOwnEntry). The publication namespace holds the script publication records
// (ScriptPublication).
const (
	contentApprovalNamespace     = "content-approval"
	contentApprovalModeNamespace = "content-library-mode"
	contentPublicationNamespace  = "content-publication"
)

// Source tags the store writes its entries with. An approval or a publication record
// is read only when it carries the store's tag: an entry another writer put in the
// namespace is no record.
const (
	contentApprovalSource    = "content-approval"
	contentPublicationSource = "content-publication"
)

// ApprovalMode is the approval mode of one content library.
type ApprovalMode string

const (
	// ApprovalModeSigned requires a publisher signature. It is the default.
	ApprovalModeSigned ApprovalMode = "signed"
	// ApprovalModeApprove requires an approval bound to the approval hash.
	ApprovalModeApprove ApprovalMode = "approve"
	// ApprovalModeComment accepts content with a recorded comment only.
	ApprovalModeComment ApprovalMode = "comment"
)

// Valid reports whether m is exactly one of the three modes. The empty value is
// not valid here; use Effective for an in-memory value that may be unset.
func (m ApprovalMode) Valid() bool {
	switch m {
	case ApprovalModeSigned, ApprovalModeApprove, ApprovalModeComment:
		return true
	}
	return false
}

// Effective reads the empty value as signed and returns every other value
// unchanged. It never turns an unrecognised value into a weaker mode.
func (m ApprovalMode) Effective() ApprovalMode {
	if m == "" {
		return ApprovalModeSigned
	}
	return m
}

// LibraryKind is the kind of content a library holds. There is one library per
// tenant per kind.
type LibraryKind string

const (
	LibraryKindScript   LibraryKind = "script"
	LibraryKindWorkflow LibraryKind = "workflow"
)

// Valid reports whether k is a known library kind.
func (k LibraryKind) Valid() bool {
	return k == LibraryKindScript || k == LibraryKindWorkflow
}

// ApprovalMethod records how an approval came to exist.
type ApprovalMethod string

const (
	ApprovalMethodApproveTap      ApprovalMethod = "approve-tap"
	ApprovalMethodSignature       ApprovalMethod = "signature"
	ApprovalMethodWorkflowPublish ApprovalMethod = "workflow-publish"
)

// Valid reports whether m is a known approval method.
func (m ApprovalMethod) Valid() bool {
	switch m {
	case ApprovalMethodApproveTap, ApprovalMethodSignature, ApprovalMethodWorkflowPublish:
		return true
	}
	return false
}

// ContentApproval is an approval of one content version, bound to its approval
// hash. TenantID is the OWNER tenant of the content, and ContentHash holds the
// approval hash (ScriptApprovalHash / WorkflowApprovalHash), which covers the
// owner tenant, so a record cannot satisfy a lookup that resolved to another
// owner. An approval never carries to another version or hash.
type ContentApproval struct {
	TenantID    string         `json:"tenant_id"`
	Kind        LibraryKind    `json:"kind"`
	ContentID   string         `json:"content_id"`
	Version     string         `json:"version"`
	ContentHash string         `json:"content_hash"`
	ApprovedBy  string         `json:"approved_by"`
	ApprovedAt  time.Time      `json:"approved_at"`
	Method      ApprovalMethod `json:"method"`
}

// libraryModeRecord is the stored form of a library's mode. PreviousMode keeps
// the value replaced by the latest SetMode for audit.
type libraryModeRecord struct {
	TenantID     string       `json:"tenant_id"`
	Kind         LibraryKind  `json:"kind"`
	Mode         ApprovalMode `json:"mode"`
	PreviousMode ApprovalMode `json:"previous_mode,omitempty"`
	SetBy        string       `json:"set_by"`
	SetAt        time.Time    `json:"set_at"`
}

// WorkflowApprovalHash returns the hash an approval of a workflow is bound to.
// It shares the encoding of ScriptApprovalHash; the owner tenant is part of it.
func WorkflowApprovalHash(ownerTenant, name, version, canonicalHash string) string {
	return script.ApprovalDigest("cfgms/content-approval/workflow/v1", ownerTenant, name, version, canonicalHash)
}

// ContentApprovalStore persists library approval modes and content approvals
// over a durable config store.
type ContentApprovalStore struct {
	store cfgconfig.ConfigStore
	now   func() time.Time
}

// NewContentApprovalStore builds a store over cs, which must be a durable
// provider.
func NewContentApprovalStore(cs cfgconfig.ConfigStore) (*ContentApprovalStore, error) {
	if cs == nil {
		return nil, errors.New("content approval store: config store is required")
	}
	return &ContentApprovalStore{store: cs, now: func() time.Time { return time.Now().UTC() }}, nil
}

func modeKey(tenantID string, kind LibraryKind) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: contentApprovalModeNamespace, Name: string(kind)}
}

// approvalName derives a storage-safe, collision-free name from the lookup
// tuple, so the record for one (id, version, hash) is found by key.
func approvalName(kind LibraryKind, id, version, hash string) string {
	sum := sha256.Sum256([]byte(strconv.Itoa(len(id)) + ":" + id + "\x00" + strconv.Itoa(len(version)) + ":" + version + "\x00" + hash))
	return string(kind) + "-" + hex.EncodeToString(sum[:])
}

func approvalKey(tenantID string, kind LibraryKind, id, version, hash string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: contentApprovalNamespace, Name: approvalName(kind, id, version, hash)}
}

// GetMode returns the approval mode of the tenant's library of the given kind.
// A library with no record is signed. The mode is not inherited from a parent
// tenant. A store read error, or a stored value that is not one of the three
// modes, is returned as an error and never as a default.
func (s *ContentApprovalStore) GetMode(ctx context.Context, tenantID string, kind LibraryKind) (ApprovalMode, error) {
	if tenantID == "" {
		return "", errors.New("content approval store: tenant is required")
	}
	if !kind.Valid() {
		return "", fmt.Errorf("content approval store: unknown library kind %q", string(kind))
	}
	entry, err := s.readOwnEntry(ctx, modeKey(tenantID, kind), contentApprovalSource, "library mode")
	if err != nil {
		return "", err
	}
	if entry == nil {
		// None, or one the store did not write (another source): the default mode.
		return ApprovalModeSigned, nil
	}
	var rec libraryModeRecord
	if err := json.Unmarshal(entry.Data, &rec); err != nil {
		return "", fmt.Errorf("content approval store: decode library mode: %w", err)
	}
	if !rec.Mode.Valid() {
		return "", fmt.Errorf("content approval store: stored library mode %q is not valid", string(rec.Mode))
	}
	return rec.Mode, nil
}

// SetMode sets the approval mode of the tenant's library. It is the only writer
// of the mode namespace and keeps the replaced value for audit.
func (s *ContentApprovalStore) SetMode(ctx context.Context, tenantID string, kind LibraryKind, mode ApprovalMode, actor string) error {
	if tenantID == "" || actor == "" {
		return errors.New("content approval store: tenant and actor are required")
	}
	if !kind.Valid() {
		return fmt.Errorf("content approval store: unknown library kind %q", string(kind))
	}
	if !mode.Valid() {
		return fmt.Errorf("content approval store: invalid approval mode %q", string(mode))
	}
	// The previous value is audit data only; a corrupt or unreadable previous
	// record must not block an operator from repairing the mode.
	previous, prevErr := s.GetMode(ctx, tenantID, kind)
	if prevErr != nil {
		previous = ""
	}
	rec := libraryModeRecord{
		TenantID: tenantID, Kind: kind, Mode: mode, PreviousMode: previous,
		SetBy: actor, SetAt: s.now(),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("content approval store: encode library mode: %w", err)
	}
	return s.write(ctx, modeKey(tenantID, kind), data, actor, rec.SetAt, contentApprovalSource)
}

// PutApproval records an approval when none is stored for its (owner, kind, id,
// version, hash): a stored record is kept as it is. It is PlanApproval with every record
// counting, then StoreApprovalIfUnchanged; nothing is audited.
func (s *ContentApprovalStore) PutApproval(ctx context.Context, a ContentApproval) error {
	plan, err := s.PlanApproval(ctx, a, func(context.Context, *ContentApproval) (bool, error) { return true, nil })
	if err != nil || plan.Kept {
		return err
	}
	if err := s.StoreApprovalIfUnchanged(ctx, plan); err != nil && !errors.Is(err, errApprovalChanged) {
		return err
	}
	return nil
}

// ApprovalPlan is what an approve decided against what was stored when it read it
// (PlanApproval). Stored is the record to store, or with Kept the stored record that
// still counts and is kept (nothing to write). Replaced is the stored record Stored
// replaces (nil when none). The version is the stored entry's version when it was read
// (0 when none): StoreApprovalIfUnchanged writes only while it is still that.
type ApprovalPlan struct {
	Stored   *ContentApproval
	Replaced *ContentApproval
	Kept     bool
	version  int64
}

// Refusals of PlanApproval. Nothing is written.
var (
	// errApprovalWouldNotCount: the new approval would not count (stands).
	errApprovalWouldNotCount = errors.New("content approval store: the new approval would not count")
	// errApprovalSameApprover: the stored approval no longer counts and the new one is
	// by the same person; another person must renew it.
	errApprovalSameApprover = errors.New("content approval store: an approval that no longer counts is renewed by another person")
)

// errApprovalChanged is StoreApprovalIfUnchanged's refusal: what is stored is no longer
// what the plan was decided on. Nothing is written.
var errApprovalChanged = errors.New("content approval store: the stored approval changed before the write")

// PlanApproval decides an approve of a against what is stored for its (owner, kind, id,
// version, hash), and writes nothing. An approval that would not count (stands) is
// refused with errApprovalWouldNotCount before the stored approval is read. Then:
//   - none stored: a is to be stored;
//   - a stored record that stands is kept (Kept): a second approver never replaces an
//     approval that still counts;
//   - a stored record that no longer stands is to be replaced by a, unless a is by the
//     same person (errApprovalSameApprover).
//
// a's ApprovedAt is the store's time when zero. The caller audits the plan and then
// writes it with StoreApprovalIfUnchanged, which writes only while the stored record is
// still the one the plan was decided on.
func (s *ContentApprovalStore) PlanApproval(ctx context.Context, a ContentApproval,
	stands func(context.Context, *ContentApproval) (bool, error)) (ApprovalPlan, error) {
	if err := a.validate(); err != nil {
		return ApprovalPlan{}, err
	}
	if a.ApprovedAt.IsZero() {
		a.ApprovedAt = s.now()
	}
	if ok, err := stands(ctx, &a); err != nil {
		return ApprovalPlan{}, fmt.Errorf("content approval store: decide the new approval: %w", err)
	} else if !ok {
		return ApprovalPlan{}, errApprovalWouldNotCount
	}
	prior, version, err := s.storedApproval(ctx, &a)
	if err != nil {
		return ApprovalPlan{}, err
	}
	plan := ApprovalPlan{Stored: &a, Replaced: prior, version: version}
	if prior == nil {
		return plan, nil
	}
	ok, err := stands(ctx, prior)
	if err != nil {
		return ApprovalPlan{}, fmt.Errorf("content approval store: decide the stored approval: %w", err)
	}
	if ok {
		return ApprovalPlan{Stored: prior, Kept: true, version: plan.version}, nil
	}
	if prior.ApprovedBy == a.ApprovedBy {
		return ApprovalPlan{}, errApprovalSameApprover
	}
	return plan, nil
}

// storedApproval is the record stored for a's (owner, kind, id, version, hash) (nil when
// none) and its entry's version.
func (s *ContentApprovalStore) storedApproval(ctx context.Context, a *ContentApproval) (*ContentApproval, int64, error) {
	entry, err := s.store.GetConfig(ctx, approvalKey(a.TenantID, a.Kind, a.ContentID, a.Version, a.ContentHash))
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		entry, err = nil, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("content approval store: read approval: %w", err)
	}
	prior, err := a.lookup().storedRecord(entry)
	if err != nil {
		return nil, 0, err
	}
	return prior, entryVersion(entry), nil
}

// StoreApprovalIfUnchanged writes plan's record in one conditional write: only while the
// entry stored is still the one plan was decided on (its version, and the record it
// holds). Otherwise it is errApprovalChanged and nothing is written; the decision is
// never made again here. On a compare-and-swap store a lost swap re-reads once more only
// to find the entry changed. A kept plan writes nothing.
func (s *ContentApprovalStore) StoreApprovalIfUnchanged(ctx context.Context, plan ApprovalPlan) error {
	if plan.Kept || plan.Stored == nil {
		return nil
	}
	a := plan.Stored
	data, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("content approval store: encode approval: %w", err)
	}
	l := a.lookup()
	key := approvalKey(a.TenantID, a.Kind, a.ContentID, a.Version, a.ContentHash)
	return cfgconfig.AtomicUpdate(ctx, s.store, key, func(current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
		if entryVersion(current) != plan.version {
			return nil, errApprovalChanged
		}
		rec, err := l.storedRecord(current)
		if err != nil {
			return nil, err
		}
		if !sameApproval(rec, plan.Replaced) {
			return nil, errApprovalChanged
		}
		return storeEntry(key, data, a.ApprovedBy, a.ApprovedAt, contentApprovalSource), nil
	})
}

// entryVersion is e's version, 0 for no entry.
func entryVersion(e *cfgconfig.ConfigEntry) int64 {
	if e == nil {
		return 0
	}
	return e.Version
}

// sameApproval reports whether a and b are the same stored record.
func sameApproval(a, b *ContentApproval) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.TenantID == b.TenantID && a.Kind == b.Kind && a.ContentID == b.ContentID && a.Version == b.Version &&
		a.ContentHash == b.ContentHash && a.ApprovedBy == b.ApprovedBy && a.ApprovedAt.Equal(b.ApprovedAt) && a.Method == b.Method
}

// lookup is the tuple a is stored under.
func (a *ContentApproval) lookup() approvalLookup {
	return approvalLookup{tenant: a.TenantID, id: a.ContentID, version: a.Version, hash: a.ContentHash, kind: a.Kind}
}

// validate refuses an approval missing a part of its tuple or its approver, or with an
// unknown kind or method.
func (a *ContentApproval) validate() error {
	switch {
	case a.TenantID == "", a.ContentID == "", a.Version == "", a.ContentHash == "", a.ApprovedBy == "":
		return errors.New("content approval store: tenant, content id, version, hash and approver are required")
	case !a.Kind.Valid():
		// The record holds the approver's principal ID; an error of it never quotes its
		// fields, so it may be logged (approvalLogFields).
		return errors.New("content approval store: unknown library kind")
	case !a.Method.Valid():
		return errors.New("content approval store: unknown approval method")
	}
	return nil
}

// storedRecord is the approval record entry holds for this tuple, read as GetApproval
// reads it: nil for no entry, an entry another source wrote, or a record that does not
// carry exactly this tuple.
func (l approvalLookup) storedRecord(entry *cfgconfig.ConfigEntry) (*ContentApproval, error) {
	if entry == nil || entry.Source != contentApprovalSource {
		return nil, nil
	}
	a, err := decodeApproval(entry)
	if err != nil || !l.matches(a) {
		return nil, err
	}
	return a, nil
}

// DeleteApproval withdraws the approval for the owner tenant, kind, id, version
// and approval hash. It reports whether a record existed; withdrawing an absent
// approval changes nothing. The read and the delete are one step under the same per-key
// lock or compare-and-swap as the approval writes (cfgconfig.AtomicDelete), so a
// withdrawal never interleaves with an approval write; one that lands after an approve
// decided makes that approve's write fail (StoreApprovalIfUnchanged).
func (s *ContentApprovalStore) DeleteApproval(ctx context.Context, ownerTenant string, kind LibraryKind, id, version, hash string) (bool, error) {
	l := approvalLookup{tenant: ownerTenant, id: id, version: version, hash: hash, kind: kind}
	if !l.complete() {
		return false, nil
	}
	err := cfgconfig.AtomicDelete(ctx, s.store, approvalKey(ownerTenant, kind, id, version, hash), func(current *cfgconfig.ConfigEntry) error {
		rec, err := l.storedRecord(current)
		if err != nil {
			return err
		}
		if rec == nil {
			return cfgconfig.ErrConfigNotFound
		}
		return nil
	})
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("content approval store: delete approval: %w", err)
	}
	return true, nil
}

// approvalLookup is the tuple an approval lookup must match exactly.
type approvalLookup struct {
	tenant, id, version, hash string
	kind                      LibraryKind
}

// complete reports whether every element of the tuple is set and the kind is
// known. An incomplete lookup matches nothing.
func (l approvalLookup) complete() bool {
	return l.tenant != "" && l.id != "" && l.version != "" && l.hash != "" && l.kind.Valid()
}

// matches reports whether the decoded record carries exactly this tuple.
func (l approvalLookup) matches(a *ContentApproval) bool {
	return a.TenantID == l.tenant && a.Kind == l.kind && a.ContentID == l.id &&
		a.Version == l.version && a.ContentHash == l.hash
}

// GetApproval returns the approval for the owner tenant, kind, id, version and
// approval hash. It returns (nil, nil) unless all of them match and the store wrote
// the entry (contentApprovalSource).
func (s *ContentApprovalStore) GetApproval(ctx context.Context, ownerTenant string, kind LibraryKind, id, version, hash string) (*ContentApproval, error) {
	l := approvalLookup{tenant: ownerTenant, id: id, version: version, hash: hash, kind: kind}
	if !l.complete() {
		return nil, nil
	}
	entry, err := s.readOwnEntry(ctx, approvalKey(ownerTenant, kind, id, version, hash), contentApprovalSource, "approval")
	if entry == nil || err != nil {
		return nil, err
	}
	a, err := decodeApproval(entry)
	if err != nil {
		return nil, err
	}
	// The key already pins the tuple; re-check the decoded record so a
	// misfiled or tampered entry can never satisfy a lookup.
	if !l.matches(a) {
		return nil, nil
	}
	return a, nil
}

// ListApprovals lists the owner tenant's approvals of one kind, oldest first.
func (s *ContentApprovalStore) ListApprovals(ctx context.Context, ownerTenant string, kind LibraryKind) ([]*ContentApproval, error) {
	if ownerTenant == "" || !kind.Valid() {
		return nil, errors.New("content approval store: tenant and a valid kind are required")
	}
	entries, err := s.store.ListConfigs(ctx, &cfgconfig.ConfigFilter{TenantID: ownerTenant, Namespace: contentApprovalNamespace})
	if err != nil {
		return nil, fmt.Errorf("content approval store: list approvals: %w", err)
	}
	out := make([]*ContentApproval, 0, len(entries))
	for _, e := range entries {
		a, err := decodeApproval(e)
		if err != nil {
			return nil, err
		}
		if a.TenantID == ownerTenant && a.Kind == kind {
			out = append(out, a)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ApprovedAt.Before(out[j].ApprovedAt) })
	return out, nil
}

func decodeApproval(e *cfgconfig.ConfigEntry) (*ContentApproval, error) {
	var a ContentApproval
	if err := json.Unmarshal(e.Data, &a); err != nil {
		return nil, fmt.Errorf("content approval store: decode approval: %w", err)
	}
	return &a, nil
}

func (s *ContentApprovalStore) write(ctx context.Context, key *cfgconfig.ConfigKey, data []byte, actor string, at time.Time, source string) error {
	return s.store.StoreConfig(ctx, storeEntry(key, data, actor, at, source))
}

// storeEntry is the config entry the store writes data in under key.
func storeEntry(key *cfgconfig.ConfigKey, data []byte, actor string, at time.Time, source string) *cfgconfig.ConfigEntry {
	return &cfgconfig.ConfigEntry{
		Key:       key,
		Data:      data,
		Format:    cfgconfig.ConfigFormatJSON,
		Checksum:  fmt.Sprintf("%x", sha256.Sum256(data)),
		UpdatedAt: at,
		UpdatedBy: actor,
		Source:    source,
	}
}

// ScriptPublication records that a person published one script version with a tap
// (POST /scripts, POST /scripts/{id}/versions; Epic #6900): the owner tenant whose
// library holds it, the script id and version, the ScriptApprovalHash of the version
// as published, and the account that published it and when. It is what makes the
// version runnable now (Server.scriptVersionPublished) while the account exists or,
// once deleted, its deleted-account record does, whatever its state or permissions
// now, until that person's set-up is revoked (Server.personRecordStands). A version
// written to the library any other way (git sync) has none. A record bound to another
// approval hash says nothing about the version as it is now.
type ScriptPublication struct {
	TenantID     string    `json:"tenant_id"`
	ScriptID     string    `json:"script_id"`
	Version      string    `json:"version"`
	ApprovalHash string    `json:"approval_hash"`
	PublishedBy  string    `json:"published_by"`
	PublishedAt  time.Time `json:"published_at"`
}

func publicationKey(tenantID, id, version, hash string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: contentPublicationNamespace,
		Name: approvalName(LibraryKindScript, id, version, hash)}
}

// PutScriptPublication records a person's publish of a script version. A later
// publish of the same version and hash replaces the record: the latest person who
// published it is the one re-checked.
func (s *ContentApprovalStore) PutScriptPublication(ctx context.Context, p ScriptPublication) error {
	if p.TenantID == "" || p.ScriptID == "" || p.Version == "" || p.ApprovalHash == "" || p.PublishedBy == "" {
		return errors.New("content approval store: tenant, script id, version, hash and publisher are required")
	}
	if p.PublishedAt.IsZero() {
		p.PublishedAt = s.now()
	}
	data, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("content approval store: encode publication: %w", err)
	}
	return s.write(ctx, publicationKey(p.TenantID, p.ScriptID, p.Version, p.ApprovalHash), data, p.PublishedBy,
		p.PublishedAt, contentPublicationSource)
}

// readOwnEntry reads the entry at key when the store wrote it with source; nil (and
// no error) when there is none or another source wrote it. what names the record in
// a read error.
func (s *ContentApprovalStore) readOwnEntry(ctx context.Context, key *cfgconfig.ConfigKey, source, what string) (*cfgconfig.ConfigEntry, error) {
	entry, err := s.store.GetConfig(ctx, key)
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("content approval store: read %s: %w", what, err)
	}
	if entry == nil || entry.Source != source {
		return nil, nil
	}
	return entry, nil
}

// names reports whether the record carries exactly this tuple and names a publisher.
func (p *ScriptPublication) names(ownerTenant, id, version, hash string) bool {
	return p.TenantID == ownerTenant && p.ScriptID == id && p.Version == version && p.ApprovalHash == hash && p.PublishedBy != ""
}

// GetScriptPublication returns the publication record of the script version id at
// version in ownerTenant bound to approval hash hash, or (nil, nil) when there is none.
// An entry the store did not write (another source), or whose record does not carry
// exactly this tuple, is none.
func (s *ContentApprovalStore) GetScriptPublication(ctx context.Context, ownerTenant, id, version, hash string) (*ScriptPublication, error) {
	if ownerTenant == "" || id == "" || version == "" || hash == "" {
		return nil, nil
	}
	entry, err := s.readOwnEntry(ctx, publicationKey(ownerTenant, id, version, hash), contentPublicationSource, "publication")
	if entry == nil || err != nil {
		return nil, err
	}
	var p ScriptPublication
	if err := json.Unmarshal(entry.Data, &p); err != nil {
		return nil, fmt.Errorf("content approval store: decode publication: %w", err)
	}
	if !p.names(ownerTenant, id, version, hash) {
		return nil, nil
	}
	return &p, nil
}

// GetTappedScriptApproval returns the approval of the script version id at version in
// ownerTenant bound to approval hash hash when a person approved it with a tap
// (ApprovalMethodApproveTap) and the store wrote it, else (nil, nil).
func (s *ContentApprovalStore) GetTappedScriptApproval(ctx context.Context, ownerTenant, id, version, hash string) (*ContentApproval, error) {
	l := approvalLookup{tenant: ownerTenant, id: id, version: version, hash: hash, kind: LibraryKindScript}
	if !l.complete() {
		return nil, nil
	}
	entry, err := s.readOwnEntry(ctx, approvalKey(ownerTenant, LibraryKindScript, id, version, hash), contentApprovalSource, "approval")
	if entry == nil || err != nil {
		return nil, err
	}
	a, err := decodeApproval(entry)
	if err != nil {
		return nil, err
	}
	if !l.matches(a) || a.Method != ApprovalMethodApproveTap || a.ApprovedBy == "" {
		return nil, nil
	}
	return a, nil
}
