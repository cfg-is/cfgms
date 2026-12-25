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

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// Reserved QueuedExecution.Metadata keys. They carry the evaluated pin and the
// persisted run guard through the durable queue store. Only QueueExecution writes
// them, from values set by WithPin, WithPinNoAPIAccess,
// WithPinStepScope and WithGuard; raw Metadata that already holds any pin_* or
// guard_* key is rejected.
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
	// MetaPinAPIScope is stored for a pin whose API scope is decided at dispatch
	// from the pinned content's permission lists: "script" (stored entries only; no constructor remains) or
	// "step" (WithPinStepScope). A controller that predates the key (N-1) reads such
	// an entry as a pin without API access and never gives it a relay. During a
	// mixed-version window an N-1 node that dispatches a grant run or a workflow
	// script step whose script version's list holds a permission beyond the basic
	// set therefore fails it for good (not_delivered, ReasonScopeDenied); one whose
	// list holds none runs without a relay.
	MetaPinAPIScope = "pin_api_scope"
	// The pinned workflow version of a "step" pin (WithPinStepScope): all four are
	// stored, or none when the step's workflow version names no list.
	MetaPinWorkflowOwner       = "pin_wf_owner"
	MetaPinWorkflowID          = "pin_wf_id"
	MetaPinWorkflowVersion     = "pin_wf_version"
	MetaPinWorkflowContentHash = "pin_wf_content_hash"

	pinAPIScopeScript = "script"
	pinAPIScopeStep   = "step"

	// maxQueueMetadataEntries bounds caller Metadata before it is copied.
	maxQueueMetadataEntries = 1024

	reservedPinPrefix   = "pin_"
	reservedGuardPrefix = "guard_"

	// MetaRunOrigin is the reserved key that stores the run origin set by
	// WithOrigin (business.EncodeRunOrigin, Epic #6900). Raw Metadata that holds it
	// is rejected, so an origin is never taken from a caller's values.
	MetaRunOrigin = "run_origin"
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

	// ErrAPIScopeUnavailable reports that the API scope of a pinned execution
	// could not be decided now: no APIScopeLookup is registered or it failed to
	// read a permission list. It may clear, so the entry stays queued.
	ErrAPIScopeUnavailable = errors.New("the API scope of the pinned content could not be read")
	// ErrAPIScopeRecordDamaged reports a stored record the API scope is decided
	// from that is damaged: a permission list record, or the queue entry's own
	// scope keys. It never clears, so the entry fails for good.
	ErrAPIScopeRecordDamaged = errors.New("a record the API scope is decided from is damaged")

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
	// ReasonScopeDamaged is the reason of ErrAPIScopeRecordDamaged.
	ReasonScopeDamaged = notDeliveredPrefix + "a stored permission list of the pinned content is damaged"

	// ReasonPersonRunUnsigned is the reason of a person's run now of a library
	// script (an entry with an operator principal) whose entry carries no readable
	// signature of that person, for an unlocked steward: such an entry, a retry copy
	// included, is never sent. For a locked steward the capability is checked first:
	// a first attempt ends locked_run_unsupported when the steward cannot run a library
	// script while locked, and locked_run_unsigned when it can; a retry copy ends failed
	// with the retry text ("retry not sent: an earlier attempt ran ...") and no result
	// code.
	ReasonPersonRunUnsigned = notDeliveredPrefix +
		"a person's run is sent only with that person's signature over it, and this one carries none; start the run again"

	retryNotDeliveredPrefix = "retry not delivered: an earlier attempt ran on the device and failed; "
)

// PrepareFailure classifies an error from PrepareExecutionForDevice of a pinned
// execution. final is true, with the operator-facing reason, only for a failure
// that cannot clear by itself: the pinned version is missing, changed or damaged
// (ErrPinMismatch), or the script definitely requires an API scope the execution
// may not carry, or a record its API scope is decided from is damaged
// (ErrAPIScopeRecordDamaged). Every other error, including a failed privilege
// lookup, an API scope that could not be read (ErrAPIScopeUnavailable) and a
// library read error, returns ("", false): it may clear, so the entry is retried.
func PrepareFailure(err error) (reason string, final bool) {
	switch {
	case errors.Is(err, ErrPinMismatch):
		return ReasonPinMismatch, true
	case errors.Is(err, ErrAPIScopeRecordDamaged):
		return ReasonScopeDamaged, true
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

// ContentScopeWorkflow names the pinned workflow version a script step runs in:
// version Version of workflow ID held in OwnerTenant's library, whose canonical
// content hash is ContentHash. Its permission list bounds the step's API scope.
type ContentScopeWorkflow struct {
	OwnerTenant string
	ID          string
	Version     string
	ContentHash string
}

func (w *ContentScopeWorkflow) complete() bool {
	return w != nil && w.OwnerTenant != "" && w.ID != "" && w.Version != "" && w.ContentHash != ""
}

// APIScopeRequest is what an APIScopeLookup decides the API scope of: the pinned
// script version Script held in ScriptOwner's library and, for a workflow script
// step (Step true), the pinned workflow version Workflow. A step whose Workflow is
// nil runs in a workflow version that names no permission list. A request that is
// not a step (an entry stored by an older controller) has no workflow version
// whose list was checked: the lookup gives it the script basic set only.
type APIScopeRequest struct {
	ScriptOwner string
	Script      *VersionedScript
	Step        bool
	Workflow    *ContentScopeWorkflow
}

// APIScopeLookup returns the API permissions a pinned execution's relay grant
// holds, read from the stored permission lists now. Prepare calls it at every
// dispatch of an execution pinned by WithPinStepScope or stored with the script scope, and
// of one pinned by WithPin whose Metadata names a required_api_scope. An error
// that wraps ErrAPIScopeRecordDamaged fails the execution for good; any other
// error leaves it queued.
type APIScopeLookup func(ctx context.Context, req APIScopeRequest) ([]string, error)

// pinScope says how a pinned execution's API scope is decided at dispatch.
type pinScope int

const (
	// pinScopeNone: no API access (WithPinNoAPIAccess, a guarded WithPin, and an
	// entry pinned before any scope key existed).
	pinScopeNone pinScope = iota
	// pinScopeQueued: WithPin. The required_api_scope its Metadata names when it
	// is queued, narrowed at dispatch to what the lookup decides for a request that
	// is not a step (the script basic set only).
	pinScopeQueued
	// pinScopeScript: read from stored entries only; no constructor queues it. Not a
	// step: decided at dispatch as a request that is not a step (the script basic set only).
	pinScopeScript
	// pinScopeStep: WithPinStepScope. Decided at dispatch from the script version's
	// list and the workflow version's list.
	pinScopeStep
)

func (s pinScope) fromContent() bool { return s == pinScopeScript || s == pinScopeStep }

type executionPin struct {
	ownerTenant, version, approvalHash string
	scope                              pinScope
	workflow                           *ContentScopeWorkflow
	// damaged marks a stored pin whose scope keys are not a set QueueExecution
	// writes. Prepare fails it for good.
	damaged bool
}

type executionGuard struct{ runID, grantID string }

// WithPin pins the execution to the owner library object that was evaluated.
// QueueExecution persists it; prepare resolves exactly that owner and version
// and refuses when the recomputed approval hash differs. The pin carries API
// access: unless the execution is also guarded, it may run a script that requires
// an API scope.
func (e *QueuedExecution) WithPin(ownerTenant, version, approvalHash string) *QueuedExecution {
	e.pin = &executionPin{ownerTenant: ownerTenant, version: version, approvalHash: approvalHash, scope: pinScopeQueued}
	return e
}

// WithPinStepScope is WithPin for a workflow script step: the scope is
// decided from the pinned script version's list and the list of workflow, the
// pinned workflow version the step runs in (nil when that version names no list).
func (e *QueuedExecution) WithPinStepScope(ownerTenant, version, approvalHash string, workflow *ContentScopeWorkflow) *QueuedExecution {
	e.WithPin(ownerTenant, version, approvalHash)
	e.pin.scope = pinScopeStep
	if workflow != nil {
		w := *workflow
		e.pin.workflow = &w
	}
	return e
}

// Pinned reports whether the execution is pinned to a library version.
func (e *QueuedExecution) Pinned() bool { return e.pin != nil }

// dedupKey is the de-duplication key QueueExecution stores as the entry's
// ParamHash. An unpinned library script or steward action keeps ComputeParamHash,
// so entries already stored still match. An inline command (inlineCommandText)
// also covers its shell and text: only the same text in the same shell with the
// same parameters for the device is a duplicate. An inline command queued by an
// older controller keeps its old key, so one identical command after an upgrade
// is not folded into it. A pinned execution also covers the pin's owner tenant,
// version and approval hash, so two runs pinned to different versions or content
// are separate executions.
//
// An execution that records an origin also covers the origin's identity (kind, ID,
// tenant, owner, permission, set-up time and, for a trigger run now, who ran it),
// so a person's run now is never dropped as a duplicate of a schedule's queued
// entry for the same content: revoking the schedule cancels its entry only, and
// only a person's run reaches a locked-down steward. The run's start time is not
// part of it, so repeat fires of one set-up, and repeat runs now by one person,
// still de-duplicate. An execution without an origin keeps the key it always had.
//
// An execution that carries a person's run signature (MetaPersonRunSignature) also
// covers that signature's nonce. The nonce is single-use, so each signed run is its
// own execution: a person's new signed run is never dropped as a duplicate of an
// earlier entry for the same script, parameters and person that is still queued
// unsigned, with an expired signature or with another signature, and it is the run
// a locked steward is sent. An execution without a readable signature, a retry copy
// included (RetryCopy drops the signature), keeps the key it had before.
func (e *QueuedExecution) dedupKey(scriptRef, deviceID string) string {
	key := e.contentDedupKey(scriptRef, deviceID)
	if e.origin != nil {
		key = ApprovalDigest("cfgms/queue-dedup/with-origin/v1", append([]string{key}, originDedupFields(e.origin)...)...)
	}
	if sig, signed := e.PersonRunSignature(); signed {
		key = ApprovalDigest("cfgms/queue-dedup/person-run/v1", key, sig.Nonce)
	}
	return key
}

// originDedupFields lists the identity fields of an origin, and of the origin
// behind it (By), for the de-duplication key. StartedAt is left out on purpose.
func originDedupFields(o *business.RunOrigin) []string {
	fields := []string{o.Kind, o.ID, o.Tenant, o.Owner, o.Permission, o.AuthorizedAt.UTC().Format(time.RFC3339Nano)}
	if o.By == nil {
		return append(fields, "by:none")
	}
	return append(append(fields, "by:some"), originDedupFields(o.By)...)
}

// contentDedupKey is the part of the key that covers the script, device,
// parameters and pin, and for an inline command its shell and text.
func (e *QueuedExecution) contentDedupKey(scriptRef, deviceID string) string {
	base := ComputeParamHash(scriptRef, deviceID, e.Parameters, e.Kind, e.Action)
	if e.pin == nil {
		if text, inline := e.inlineCommandText(); inline {
			// Two different inline commands for one device are separate
			// executions; only the digest of the text is stored.
			return ApprovalDigest("cfgms/queue-dedup/inline/v1", base, string(e.Shell), text)
		}
		return base
	}
	if e.pin.scope.fromContent() {
		// Runs of one script version under different scope rules or workflow
		// versions are separate executions: each relay grant is its own.
		var wf ContentScopeWorkflow
		if e.pin.workflow != nil {
			wf = *e.pin.workflow
		}
		return ApprovalDigest("cfgms/queue-dedup/pinned-scoped/v1", base, e.pin.ownerTenant, e.pin.version,
			e.pin.approvalHash, e.pin.scopeValue(), wf.OwnerTenant, wf.ID, wf.Version, wf.ContentHash)
	}
	return ApprovalDigest("cfgms/queue-dedup/pinned/v1", base, e.pin.ownerTenant, e.pin.version, e.pin.approvalHash)
}

// inlineCommandText returns the text of an inline command: an unpinned
// execution that is neither a steward action nor a library script and whose
// Metadata holds a string inline_script_content.
func (e *QueuedExecution) inlineCommandText() (string, bool) {
	if e.pin != nil || IsStewardAction(e.Kind) || e.isLibraryScript() {
		return "", false
	}
	text, ok := e.Metadata["inline_script_content"].(string)
	return text, ok
}

// WithPinNoAPIAccess is WithPin without API access: prepare refuses a script that
// requires an API scope with ErrAPIScopeNotGrantable, as it does for a guarded
// execution.
func (e *QueuedExecution) WithPinNoAPIAccess(ownerTenant, version, approvalHash string) *QueuedExecution {
	e.WithPin(ownerTenant, version, approvalHash)
	e.pin.scope = pinScopeNone
	return e
}

// refusesAPIAccess reports whether prepare must refuse a script that requires an
// API scope. A pin whose scope is decided from its content is never refused; of
// the others, only an unguarded pin that carries API access, and an execution
// with no pin at all, are not refused.
func (e *QueuedExecution) refusesAPIAccess() bool {
	if e.pin != nil && e.pin.scope.fromContent() {
		return false
	}
	return e.guard != nil || (e.pin != nil && e.pin.scope == pinScopeNone)
}

// WithGuard attaches a persisted run guard reference. The queue evaluates it at
// dequeue and again before dispatch through the registered GuardResolver.
func (e *QueuedExecution) WithGuard(runID, grantID string) *QueuedExecution {
	e.guard = &executionGuard{runID: runID, grantID: grantID}
	return e
}

func isReservedKey(k string) bool {
	return strings.HasPrefix(k, reservedPinPrefix) || strings.HasPrefix(k, reservedGuardPrefix) || k == MetaRunOrigin
}

// WithOrigin records the origin of the run the execution belongs to (Epic #6900).
// QueueExecution stores it under MetaRunOrigin; the dispatcher checks it is still live
// before the entry is sent, and the relay grant created at dispatch carries it. An
// origin that is not known is not recorded. A person's run signature the origin
// carries is not recorded here: the run step records it on its own key
// (MetaPersonRunSignature), so a relay grant never carries it.
func (e *QueuedExecution) WithOrigin(o business.RunOrigin) *QueuedExecution {
	if o.Known() {
		o.RunSignature = nil
		e.origin = &o
	}
	return e
}

// RunOrigin returns the run origin the entry records and whether it records one. A
// stored origin that cannot be read is recorded but not known (never live).
func (e *QueuedExecution) RunOrigin() (business.RunOrigin, bool) {
	if e.origin == nil {
		return business.RunOrigin{}, false
	}
	return *e.origin, true
}

// hasReserved reports whether the entry carries a pin, a guard or an origin: what
// QueueExecution stores under reserved Metadata keys.
func (e *QueuedExecution) hasReserved() bool {
	return e.pin != nil || e.guard != nil || e.origin != nil
}

// putOrigin writes the recorded origin, if any, under MetaRunOrigin.
func (e *QueuedExecution) putOrigin(m map[string]interface{}) {
	if e.origin != nil {
		m[MetaRunOrigin] = business.EncodeRunOrigin(*e.origin)
	}
}

// originFromMetadata reads the origin a stored entry records: nil when the reserved
// key is absent, the zero origin when its value cannot be read.
func originFromMetadata(m map[string]interface{}) *business.RunOrigin {
	v, present := m[MetaRunOrigin]
	if !present {
		return nil
	}
	s, _ := v.(string)
	o := business.DecodeRunOrigin(s)
	return &o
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
// It drops the person's run signature (MetaPersonRunSignature): a person signs one
// run, and its single-use nonce is spent on the attempt that ran, so a retry never
// presents it again. It keeps the operator principal (MetaOperatorPrincipal), which
// still marks the copy as a person's run: the dispatcher never re-queues a person's
// run, and a copy that reaches it anyway is never sent as an unsigned run: to an
// unlocked steward it ends with ReasonPersonRunUnsigned, and to a locked steward it
// ends failed with the retry text ("retry not sent: an earlier attempt ran ...") and
// no result code, as every retry the locked-run checks refuse does.
// Other Metadata is copied as stored, a required_api_scope included: the dispatcher
// never takes a grant scope from it (an unpinned execution gets none), so a retry
// of an old unpinned entry carries the key without effect.
// The copy of an entry read back from the queue is the retry of a queued step:
// QueueExecution queues it again even when it names a library script.
func (e *QueuedExecution) RetryCopy(executionID string) *QueuedExecution {
	c := *e
	c.stored, c.retryOfStored = false, e.stored
	c.ExecutionID = executionID
	c.QueuedAt, c.ExpiresAt, c.State = time.Time{}, time.Time{}, ""
	c.Parameters = maps.Clone(e.Parameters)
	c.Environment = maps.Clone(e.Environment)
	c.Action = e.Action.clone()
	c.Metadata = make(map[string]interface{}, len(e.Metadata))
	for k, v := range e.Metadata {
		if !isReservedKey(k) && k != MetaPersonRunSignature {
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
	if !e.hasReserved() {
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
	e.putOrigin(m)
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
	switch p.scope {
	case pinScopeQueued:
		m[MetaPinAPIAccess] = true
	case pinScopeScript, pinScopeStep:
		m[MetaPinAPIScope] = p.scopeValue()
	}
	if p.workflow != nil {
		if !p.workflow.complete() {
			return fmt.Errorf("%w: a step pin's workflow version needs owner tenant, id, version and content hash", ErrPinMismatch)
		}
		m[MetaPinWorkflowOwner] = p.workflow.OwnerTenant
		m[MetaPinWorkflowID] = p.workflow.ID
		m[MetaPinWorkflowVersion] = p.workflow.Version
		m[MetaPinWorkflowContentHash] = p.workflow.ContentHash
	}
	return nil
}

// scopeValue is the stored MetaPinAPIScope value of a content-scoped pin.
func (p *executionPin) scopeValue() string {
	switch p.scope {
	case pinScopeScript:
		return pinAPIScopeScript
	case pinScopeStep:
		return pinAPIScopeStep
	}
	return ""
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
		case strings.HasPrefix(k, reservedPinPrefix) && pin == nil:
			pin = pinFromMetadata(m, str)
		case strings.HasPrefix(k, reservedGuardPrefix):
			guard = &executionGuard{str(MetaGuardRunID), str(MetaGuardGrantID)}
		}
	}
	return pin, guard
}

// pinFromMetadata rebuilds a stored pin. A scope key set QueueExecution never
// writes (an unknown scope value, API access together with a content scope,
// workflow keys on a pin that is not a step pin, or an incomplete workflow)
// makes it damaged.
func pinFromMetadata(m map[string]interface{}, str func(string) string) *executionPin {
	p := &executionPin{ownerTenant: str(MetaPinOwnerTenant), version: str(MetaPinVersion), approvalHash: str(MetaPinApprovalHash)}
	scope, ok := pinScopeFromMetadata(m)
	p.scope, p.damaged = scope, !ok
	wf, present, complete := pinWorkflowFromMetadata(m, str)
	if present {
		p.workflow = wf
		if p.scope != pinScopeStep || !complete {
			p.damaged = true
		}
	}
	return p
}

// pinScopeFromMetadata reads a stored pin's scope; ok is false for a set of scope
// keys QueueExecution never writes.
func pinScopeFromMetadata(m map[string]interface{}) (pinScope, bool) {
	apiAccess, _ := m[MetaPinAPIAccess].(bool)
	scopeVal, hasScope := m[MetaPinAPIScope]
	switch {
	case !hasScope && apiAccess:
		return pinScopeQueued, true
	case !hasScope:
		return pinScopeNone, true
	case apiAccess:
		return pinScopeNone, false
	case scopeVal == pinAPIScopeScript:
		return pinScopeScript, true
	case scopeVal == pinAPIScopeStep:
		return pinScopeStep, true
	}
	return pinScopeNone, false
}

// pinWorkflowFromMetadata reads a stored step pin's workflow version: present when
// any of its keys is stored, complete when all four are non-empty.
func pinWorkflowFromMetadata(m map[string]interface{}, str func(string) string) (wf *ContentScopeWorkflow, present, complete bool) {
	keys := []string{MetaPinWorkflowOwner, MetaPinWorkflowID, MetaPinWorkflowVersion, MetaPinWorkflowContentHash}
	stored := 0
	for _, k := range keys {
		if _, ok := m[k]; ok {
			stored++
		}
	}
	if stored == 0 {
		return nil, false, false
	}
	wf = &ContentScopeWorkflow{OwnerTenant: str(MetaPinWorkflowOwner), ID: str(MetaPinWorkflowID),
		Version: str(MetaPinWorkflowVersion), ContentHash: str(MetaPinWorkflowContentHash)}
	return wf, true, stored == len(keys) && wf.complete()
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

// SetAPIScopeLookup registers the lookup prepare uses to decide the API scope of
// a pinned execution from the stored permission lists at dispatch. Without one,
// such an execution stays queued (ErrAPIScopeUnavailable).
func (q *ExecutionQueue) SetAPIScopeLookup(l APIScopeLookup) {
	q.guardMu.Lock()
	q.apiScopeLookup = l
	q.guardMu.Unlock()
}

// APIScopeLookupSet reports whether an APIScopeLookup is registered. Exposed so
// startup wiring can be tested.
func (q *ExecutionQueue) APIScopeLookupSet() bool {
	q.guardMu.RLock()
	defer q.guardMu.RUnlock()
	return q.apiScopeLookup != nil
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
	q.CancelWithReason(deviceID, e, reason.Error())
}

// ReasonOriginRevoked is the text of a command cancelled before it was sent because
// the origin of its run was revoked (Epic #6900). It is the same for every revocation:
// the specific reason is logged, never shown to a reader of the run.
const ReasonOriginRevoked = notDeliveredPrefix + "the run's origin was revoked"

// CancelWithReason cancels the command e of deviceID and records reason in the durable
// execution tracker when one is set. It reports whether the entry is gone: cancelled
// now, or already gone; any other cancel failure leaves it in the queue.
func (q *ExecutionQueue) CancelWithReason(deviceID string, e *QueuedExecution, reason string) bool {
	err := q.CancelExecution(deviceID, e.ExecutionID)
	gone := err == nil || errors.Is(err, business.ErrExecutionQueueEntryNotFound)
	if q.tracker == nil {
		return gone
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
		Stderr:      reason,
		QueuedAt:    e.QueuedAt,
		CompletedAt: time.Now(),
	})
	return gone
}

// resolvePinned reads the pinned owner's exact version once and verifies it
// against the evaluated approval hash.
func (q *ExecutionQueue) resolvePinned(scriptRef string, e *QueuedExecution) (*VersionedScript, error) {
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
	return vs, nil
}

// decideAPIScope returns the API scope the relay grant of the pinned execution e,
// whose script resolved to vs, holds when it is dispatched now. It is never nil.
//
//   - WithPinStepScope: what the APIScopeLookup reads from the pinned content's
//     permission lists now.
//   - the script scope (stored entries only): what the APIScopeLookup decides for a
//     request that is not a step, the script basic set only.
//   - WithPin: the required_api_scope named when it was queued, narrowed to what
//     the APIScopeLookup decides for a request that is not a step (the script basic
//     set only); none when it names none.
//   - A pin without API access: none, and a script that requires an API scope is
//     refused (checkPinnedScope).
func (q *ExecutionQueue) decideAPIScope(ctx context.Context, e *QueuedExecution, vs *VersionedScript) ([]string, error) {
	p := e.pin
	if p.damaged {
		return nil, fmt.Errorf("%w: the queued entry's API scope keys", ErrAPIScopeRecordDamaged)
	}
	if p.scope.fromContent() {
		return q.lookupAPIScope(ctx, APIScopeRequest{ScriptOwner: p.ownerTenant, Script: vs, Step: p.scope == pinScopeStep, Workflow: p.workflow})
	}
	if e.refusesAPIAccess() {
		if err := q.checkPinnedScope(ctx, p.ownerTenant, vs, e); err != nil {
			return nil, err
		}
		return []string{}, nil
	}
	queued := MetaStringSlice(e.Metadata, "required_api_scope")
	if len(queued) == 0 {
		return []string{}, nil
	}
	current, err := q.lookupAPIScope(ctx, APIScopeRequest{ScriptOwner: p.ownerTenant, Script: vs})
	if err != nil {
		return nil, err
	}
	return intersectScope(queued, current), nil
}

// lookupAPIScope asks the registered APIScopeLookup. A missing lookup and a
// failed read are ErrAPIScopeUnavailable unless the lookup reported a damaged
// record.
func (q *ExecutionQueue) lookupAPIScope(ctx context.Context, req APIScopeRequest) ([]string, error) {
	q.guardMu.RLock()
	lookup := q.apiScopeLookup
	q.guardMu.RUnlock()
	if lookup == nil {
		return nil, fmt.Errorf("%w: no API scope lookup is registered", ErrAPIScopeUnavailable)
	}
	scope, err := lookup(ctx, req)
	if errors.Is(err, ErrAPIScopeRecordDamaged) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAPIScopeUnavailable, err)
	}
	return intersectScope(scope, scope), nil
}

// intersectScope returns the entries of a that b holds, in a's order, without
// duplicates or empty entries. It is never nil.
func intersectScope(a, b []string) []string {
	in := make(map[string]bool, len(b))
	for _, s := range b {
		in[s] = true
	}
	out := make([]string, 0, len(a))
	seen := make(map[string]bool, len(a))
	for _, s := range a {
		if s != "" && in[s] && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// MetaStringSlice reads a string list from execution metadata. A durable queue
// store returns it through a JSON round trip as []interface{}; non-string and
// empty entries are dropped. Any other value is nil.
func MetaStringSlice(meta map[string]interface{}, key string) []string {
	switch s := meta[key].(type) {
	case []string:
		return s
	case []interface{}:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok && str != "" {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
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
