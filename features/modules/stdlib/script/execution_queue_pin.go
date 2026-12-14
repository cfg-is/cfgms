// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// Reserved QueuedExecution.Metadata keys. They carry the evaluated pin and the
// persisted run guard through the durable queue store. Only QueueExecution writes
// them, from values set by WithPin, WithPinNoAPIAccess and WithGuard; raw Metadata
// that already holds any pin_* or guard_* key is rejected.
const (
	MetaPinOwnerTenant  = "pin_owner_tenant"
	MetaPinVersion      = "pin_version"
	MetaPinApprovalHash = "pin_approval_hash"
	MetaGuardRunID      = "guard_run_id"
	MetaGuardGrantID    = "guard_grant_id"
	// MetaPinAPIAccess is stored, with the value true, for an unguarded pin made
	// by WithPin. A stored pin without it refuses API access: one made by
	// WithPinNoAPIAccess, a guarded one, and every entry pinned before the key
	// existed.
	MetaPinAPIAccess = "pin_api_access"

	// maxQueueMetadataEntries bounds caller Metadata before it is copied.
	maxQueueMetadataEntries = 1024

	reservedPinPrefix   = "pin_"
	reservedGuardPrefix = "guard_"
)

var (
	// ErrReservedMetadataKey reports caller-supplied Metadata that holds a
	// reserved pin_* or guard_* key.
	ErrReservedMetadataKey = errors.New("metadata carries a reserved pin_ or guard_ key")
	// ErrMetadataTooLarge reports caller-supplied Metadata with more than
	// maxQueueMetadataEntries entries.
	ErrMetadataTooLarge = errors.New("metadata has too many entries")
	// ErrPinMismatch reports that a pinned execution no longer resolves to the
	// object that was evaluated.
	ErrPinMismatch = errors.New("pinned script differs from the evaluated script")
	// ErrGuardFailed reports that the run guard no longer holds; the command is cancelled.
	ErrGuardFailed = errors.New("execution guard failed")
	// ErrAPIScopeNotGrantable reports an execution that refuses API access (a
	// guarded one, or one whose pin carries no API access) whose script requires
	// an API scope.
	ErrAPIScopeNotGrantable = errors.New("pinned script requires an API scope")
	// ErrStoredScriptDamaged reports a library entry that cannot be decoded or
	// whose content does not match its stored hash.
	ErrStoredScriptDamaged = errors.New("stored script is damaged")

	// errScopeLookupFailed marks an ErrAPIScopeNotGrantable that came from a failed
	// privilege lookup, not from a scope the script really requires. It still fails
	// closed, but it may clear on the next attempt.
	errScopeLookupFailed = errors.New("privilege lookup failed")
)

// Operator-facing reasons for a pinned execution that can never be delivered. They
// are a closed set of fixed texts: a prepare error is never copied into a record,
// because it can carry store details.
const (
	notDeliveredPrefix = "not delivered: "

	ReasonPinMismatch = notDeliveredPrefix + "the pinned script version is no longer in the library or was changed"
	ReasonScopeDenied = notDeliveredPrefix + "the script requires an API scope this run may not use"

	retryNotDeliveredPrefix = "retry not delivered: an earlier attempt ran on the device and failed; "
)

// PrepareFailure classifies an error from PrepareExecutionForDevice of a pinned
// execution. final is true, with the operator-facing reason, only for a failure
// that cannot clear by itself: the pinned version is missing, changed or damaged
// (ErrPinMismatch), or the script definitely requires an API scope the execution
// may not carry. Every other error, including a failed privilege lookup and a
// library read error, returns ("", false): it may clear, so the entry is retried.
func PrepareFailure(err error) (reason string, final bool) {
	switch {
	case errors.Is(err, ErrPinMismatch):
		return ReasonPinMismatch, true
	case errors.Is(err, ErrAPIScopeNotGrantable) && !errors.Is(err, errScopeLookupFailed):
		return ReasonScopeDenied, true
	}
	return "", false
}

// RetryNotDeliveredText is the job text for the retry of an idempotent run that
// can no longer be prepared: the first attempt ran on the device, so the text must
// not say that nothing was sent. reason is a reason from PrepareFailure.
func RetryNotDeliveredText(reason string) string {
	return retryNotDeliveredPrefix + strings.TrimPrefix(reason, notDeliveredPrefix)
}

// GuardResolver checks that the run a queued command belongs to is live and its
// grant is neither revoked nor expired. A non-nil error fails the guard.
type GuardResolver func(ctx context.Context, runID, grantID string) error

// PrivilegeScopeLookup returns the API permissions the pinned version vs, held in
// ownerTenant's library, may use now (beyond what every version may). Prepare
// consults it only for an execution that refuses API access; a non-empty answer
// refuses it and an error fails closed.
type PrivilegeScopeLookup func(ctx context.Context, ownerTenant string, vs *VersionedScript) ([]string, error)

type executionPin struct {
	ownerTenant, version, approvalHash string
	apiAccess                          bool
}

type executionGuard struct{ runID, grantID string }

// WithPin pins the execution to the owner library object that was evaluated.
// QueueExecution persists it; prepare resolves exactly that owner and version
// and refuses when the recomputed approval hash differs. The pin carries API
// access: unless the execution is also guarded, it may run a script that requires
// an API scope.
func (e *QueuedExecution) WithPin(ownerTenant, version, approvalHash string) *QueuedExecution {
	e.pin = &executionPin{ownerTenant: ownerTenant, version: version, approvalHash: approvalHash, apiAccess: true}
	return e
}

// Pinned reports whether the execution is pinned to a library version.
func (e *QueuedExecution) Pinned() bool { return e.pin != nil }

// dedupKey is the de-duplication key QueueExecution stores as the entry's
// ParamHash. An unpinned execution keeps ComputeParamHash, so entries already
// stored still match. A pinned one also covers the pin's owner tenant, version and
// approval hash, so two runs pinned to different versions or content are separate
// executions.
func (e *QueuedExecution) dedupKey(scriptRef, deviceID string) string {
	base := ComputeParamHash(scriptRef, deviceID, e.Parameters, e.Kind, e.Action)
	if e.pin == nil {
		return base
	}
	return ApprovalDigest("cfgms/queue-dedup/pinned/v1", base, e.pin.ownerTenant, e.pin.version, e.pin.approvalHash)
}

// WithPinNoAPIAccess is WithPin without API access: prepare refuses a script that
// requires an API scope with ErrAPIScopeNotGrantable, as it does for a guarded
// execution.
func (e *QueuedExecution) WithPinNoAPIAccess(ownerTenant, version, approvalHash string) *QueuedExecution {
	e.WithPin(ownerTenant, version, approvalHash)
	e.pin.apiAccess = false
	return e
}

// refusesAPIAccess reports whether prepare must refuse a script that requires an
// API scope. Only an unguarded pin that carries API access, and an execution with
// no pin at all, are not refused.
func (e *QueuedExecution) refusesAPIAccess() bool {
	return e.guard != nil || (e.pin != nil && !e.pin.apiAccess)
}

// WithGuard attaches a persisted run guard reference. The queue evaluates it at
// dequeue and again before dispatch through the registered GuardResolver.
func (e *QueuedExecution) WithGuard(runID, grantID string) *QueuedExecution {
	e.guard = &executionGuard{runID: runID, grantID: grantID}
	return e
}

func isReservedKey(k string) bool {
	return strings.HasPrefix(k, reservedPinPrefix) || strings.HasPrefix(k, reservedGuardPrefix)
}

func hasReservedKey(m map[string]interface{}) bool {
	for k := range m {
		if isReservedKey(k) {
			return true
		}
	}
	return false
}

// RetryCopy returns a copy of the execution to queue again under executionID. The
// copy keeps the pin and the guard, so a retry delivers the same library version
// under the same guard checks. It drops the reserved Metadata keys, which
// QueueExecution writes again, and the queue times, so the retry gets a new expiry.
func (e *QueuedExecution) RetryCopy(executionID string) *QueuedExecution {
	c := *e
	c.ExecutionID = executionID
	c.QueuedAt, c.ExpiresAt, c.State = time.Time{}, time.Time{}, ""
	c.Parameters = maps.Clone(e.Parameters)
	c.Environment = maps.Clone(e.Environment)
	c.Action = e.Action.clone()
	c.Metadata = make(map[string]interface{}, len(e.Metadata))
	for k, v := range e.Metadata {
		if !isReservedKey(k) {
			c.Metadata[k] = v
		}
	}
	return &c
}

func (a *StewardActionSpec) clone() *StewardActionSpec {
	if a == nil {
		return nil
	}
	c := *a
	c.Parameters = maps.Clone(a.Parameters)
	return &c
}

// metadataWithReserved returns a copy of Metadata plus the reserved keys derived
// from the pin and guard fields. Caller-set reserved keys are rejected.
func (e *QueuedExecution) metadataWithReserved() (map[string]interface{}, error) {
	if hasReservedKey(e.Metadata) {
		return nil, ErrReservedMetadataKey
	}
	if e.pin == nil && e.guard == nil {
		return e.Metadata, nil
	}
	if len(e.Metadata) > maxQueueMetadataEntries {
		return nil, fmt.Errorf("%w: limit is %d", ErrMetadataTooLarge, maxQueueMetadataEntries)
	}
	m := make(map[string]interface{}, len(e.Metadata))
	for k, v := range e.Metadata {
		m[k] = v
	}
	if err := e.pin.putReserved(m); err != nil {
		return nil, err
	}
	if err := e.guard.putReserved(m); err != nil {
		return nil, err
	}
	if e.guard != nil {
		delete(m, MetaPinAPIAccess)
	}
	return m, nil
}

// putReserved writes the pin's reserved keys into m. A nil pin writes nothing;
// an incomplete pin is rejected.
func (p *executionPin) putReserved(m map[string]interface{}) error {
	if p == nil {
		return nil
	}
	if p.ownerTenant == "" || p.version == "" || p.approvalHash == "" {
		return fmt.Errorf("%w: pin needs owner tenant, version and approval hash", ErrPinMismatch)
	}
	m[MetaPinOwnerTenant] = p.ownerTenant
	m[MetaPinVersion] = p.version
	m[MetaPinApprovalHash] = p.approvalHash
	if p.apiAccess {
		m[MetaPinAPIAccess] = true
	}
	return nil
}

// putReserved writes the guard's reserved keys into m. A nil guard writes
// nothing; an incomplete guard is rejected.
func (g *executionGuard) putReserved(m map[string]interface{}) error {
	if g == nil {
		return nil
	}
	if g.runID == "" || g.grantID == "" {
		return fmt.Errorf("%w: guard needs run id and grant id", ErrGuardFailed)
	}
	m[MetaGuardRunID] = g.runID
	m[MetaGuardGrantID] = g.grantID
	return nil
}

// reservedFromMetadata rebuilds the pin and guard from a stored entry. Any
// reserved key present makes the matching struct present, even if incomplete,
// so a damaged entry still fails closed instead of running unpinned.
func reservedFromMetadata(m map[string]interface{}) (*executionPin, *executionGuard) {
	str := func(k string) string { s, _ := m[k].(string); return s }
	var pin *executionPin
	var guard *executionGuard
	for k := range m {
		switch {
		case strings.HasPrefix(k, reservedPinPrefix):
			apiAccess, _ := m[MetaPinAPIAccess].(bool)
			pin = &executionPin{
				ownerTenant: str(MetaPinOwnerTenant), version: str(MetaPinVersion),
				approvalHash: str(MetaPinApprovalHash), apiAccess: apiAccess,
			}
		case strings.HasPrefix(k, reservedGuardPrefix):
			guard = &executionGuard{str(MetaGuardRunID), str(MetaGuardGrantID)}
		}
	}
	return pin, guard
}

// SetGuardResolver registers the resolver that evaluates guard references. A
// command that carries a guard reference while none is registered is cancelled.
func (q *ExecutionQueue) SetGuardResolver(r GuardResolver) {
	q.guardMu.Lock()
	q.guardResolver = r
	q.guardMu.Unlock()
}

// SetPrivilegeScopeLookup registers the lookup prepare uses to read the current
// API permissions of the pinned version of an execution that refuses API access.
func (q *ExecutionQueue) SetPrivilegeScopeLookup(l PrivilegeScopeLookup) {
	q.guardMu.Lock()
	q.scopeLookup = l
	q.guardMu.Unlock()
}

// checkGuard evaluates the guard reference, if any. It fails closed.
func (q *ExecutionQueue) checkGuard(ctx context.Context, e *QueuedExecution) error {
	if e.guard == nil {
		return nil
	}
	q.guardMu.RLock()
	resolver := q.guardResolver
	q.guardMu.RUnlock()
	if resolver == nil {
		return fmt.Errorf("%w: no guard resolver is registered", ErrGuardFailed)
	}
	if e.guard.runID == "" || e.guard.grantID == "" {
		return fmt.Errorf("%w: incomplete guard reference", ErrGuardFailed)
	}
	if err := resolver(ctx, e.guard.runID, e.guard.grantID); err != nil {
		return fmt.Errorf("%w: %s", ErrGuardFailed, err.Error())
	}
	return nil
}

// cancelGuarded cancels a command whose guard failed and records the reason in
// the durable execution tracker when one is set.
func (q *ExecutionQueue) cancelGuarded(deviceID string, e *QueuedExecution, reason error) {
	_ = q.CancelExecution(deviceID, e.ExecutionID) //nolint:errcheck // the entry may already be terminal
	if q.tracker == nil {
		return
	}
	ref := e.ScriptRef
	if ref == "" {
		ref = e.ScriptID
	}
	_ = q.tracker.Record(context.Background(), &ExecutionRecord{ //nolint:errcheck // audit side-channel
		ExecutionID: e.ExecutionID,
		DeviceID:    deviceID,
		ScriptRef:   ref,
		Shell:       string(e.Shell),
		State:       string(QueueStateCancelled),
		Stderr:      reason.Error(),
		QueuedAt:    e.QueuedAt,
		CompletedAt: time.Now(),
	})
}

// resolvePinned reads the pinned owner's exact version once and verifies it
// against the evaluated approval hash. An execution that refuses API access must
// also pass the no-API-scope rule.
func (q *ExecutionQueue) resolvePinned(ctx context.Context, runTenant, scriptRef string, e *QueuedExecution) (*VersionedScript, error) {
	p := e.pin
	if p.ownerTenant == "" || p.version == "" || p.approvalHash == "" {
		return nil, fmt.Errorf("%w: incomplete pin", ErrPinMismatch)
	}
	resolver, ok := q.scriptRepo.(TenantScriptResolver)
	if !ok {
		return nil, fmt.Errorf("%w: library is not tenant-resolved", ErrPinMismatch)
	}
	vs, err := readPinnedVersion(resolver, p, scriptRef)
	if err != nil {
		return nil, err
	}
	if err := p.verify(vs); err != nil {
		return nil, err
	}
	if e.refusesAPIAccess() {
		if err := q.checkPinnedScope(ctx, p.ownerTenant, vs, e); err != nil {
			return nil, err
		}
	}
	return vs, nil
}

// readPinnedVersion reads the pinned object. A version that is not in the library
// or whose stored record is damaged is an ErrPinMismatch (the cause stays
// wrapped); any other read error is returned as it is, as it may clear.
func readPinnedVersion(resolver TenantScriptResolver, p *executionPin, scriptRef string) (*VersionedScript, error) {
	vs, err := resolver.GetForTenant(p.ownerTenant, scriptRef, p.version)
	if err == nil {
		return vs, nil
	}
	if errors.Is(err, cfgconfig.ErrConfigNotFound) || errors.Is(err, ErrStoredScriptDamaged) {
		return nil, fmt.Errorf("%w: pinned version is missing or damaged: failed to resolve pinned script %q: %w", ErrPinMismatch, scriptRef, err)
	}
	return nil, fmt.Errorf("failed to resolve pinned script %q: %w", scriptRef, err)
}

// verify checks that the resolved object is exactly the pinned version and that
// its recomputed approval hash matches the evaluated one.
func (p *executionPin) verify(vs *VersionedScript) error {
	if vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil || vs.Metadata.Version.String() != p.version {
		return fmt.Errorf("%w: version differs", ErrPinMismatch)
	}
	if ScriptApprovalHash(p.ownerTenant, vs) != p.approvalHash {
		return fmt.Errorf("%w: approval hash differs", ErrPinMismatch)
	}
	return nil
}

// checkPinnedScope refuses an execution whose script requires an API scope, either
// in the queued Metadata or in the current permission list of the pinned version.
// A failed lookup fails closed.
func (q *ExecutionQueue) checkPinnedScope(ctx context.Context, ownerTenant string, vs *VersionedScript, e *QueuedExecution) error {
	if !emptyScope(e.Metadata["required_api_scope"]) {
		return ErrAPIScopeNotGrantable
	}
	q.guardMu.RLock()
	lookup := q.scopeLookup
	q.guardMu.RUnlock()
	if lookup == nil {
		return nil
	}
	scope, err := lookup(ctx, ownerTenant, vs)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrAPIScopeNotGrantable, errScopeLookupFailed)
	}
	if len(scope) > 0 {
		return ErrAPIScopeNotGrantable
	}
	return nil
}

// tenantForExecution returns tenantID, or the run's Metadata["tenant_id"] when
// tenantID is empty.
func tenantForExecution(tenantID string, e *QueuedExecution) string {
	if tenantID != "" {
		return tenantID
	}
	t, _ := e.Metadata["tenant_id"].(string)
	return t
}

func emptyScope(v interface{}) bool {
	switch s := v.(type) {
	case nil:
		return true
	case []string:
		return len(s) == 0
	case []interface{}:
		return len(s) == 0
	case string:
		return s == ""
	}
	return false
}
