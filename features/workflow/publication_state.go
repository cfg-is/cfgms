// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/cache"
)

// Reasons a published version does not verify now, as PublicationState.Reason names
// them. They describe a refusal; they never decide one: every start refuses a version
// whose Publication, or a version it binds, does not verify, whatever the reason.
const (
	// PublicationReasonNotPublished: the version carries no Publication.
	PublicationReasonNotPublished = "not_published"
	// PublicationReasonCallsNotBound: the Publication does not bind exactly the
	// workflows the version calls, for example because it was published before
	// publications signed the workflows they call (ErrPublicationCallsNotBound).
	PublicationReasonCallsNotBound = "calls_not_bound"
	// PublicationReasonCalledNotVerified: a version the Publication binds, at some depth,
	// is not stored, is not the content bound, or its own Publication does not verify.
	PublicationReasonCalledNotVerified = "called_not_verified"
	// PublicationReasonCalledBindingsHashMissing: a binding of a called version that
	// itself calls workflows carries no bindings hash, so it cannot match that version's
	// own bindings (the binding was signed before publications signed it).
	PublicationReasonCalledBindingsHashMissing = "called_bindings_hash_missing"
	// PublicationReasonCalledBindingsChanged: a called version's own bindings are not
	// the ones bound: it was published again, binding other versions, after its caller.
	PublicationReasonCalledBindingsChanged = "called_bindings_changed"
	// PublicationReasonCallsOverLimit: the bound workflows nest deeper than 8, call each
	// other in a cycle or bind more than 64 versions in all.
	PublicationReasonCallsOverLimit = "calls_over_limit"
	// PublicationReasonRevoked: an administrator revoked what the signer set up
	// (ErrPublicationRevoked).
	PublicationReasonRevoked = "revoked"
	// PublicationReasonNotVerified: the Publication does not verify for another reason
	// (its signing passkey removed or no longer permitted, its signer deleted with no
	// record kept, the content changed under it).
	PublicationReasonNotVerified = "not_verified"
	// PublicationReasonUnavailable: whether it verifies could not be checked now (a
	// record or store read failed, or it could not be decided whether the signing
	// credential is permitted).
	PublicationReasonUnavailable = "unavailable"
	// PublicationReasonPinnedContentChanged: a trigger's pinned version verifies, but it
	// is not the content the trigger pinned: it was changed and published again since.
	PublicationReasonPinnedContentChanged = "pinned_content_changed"
)

// CalledVersion names a workflow and, when one is bound, the version bound.
type CalledVersion struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// PublicationState says whether a published version's Publication verifies now, its
// bound versions at every depth included, and when it does not, why (Reason), the called
// workflow the reason is about (Called) and the workflows to publish, in this order,
// before the version itself is published again (PublishFirst). Message says the same in
// one sentence. A state without names (WithoutNames) has neither Called nor PublishFirst,
// and its Message names no workflow.
type PublicationState struct {
	Verifies     bool            `json:"verifies"`
	Reason       string          `json:"reason,omitempty"`
	Called       *CalledVersion  `json:"called,omitempty"`
	PublishFirst []CalledVersion `json:"publish_first,omitempty"`
	Message      string          `json:"message,omitempty"`
}

// verifiedState is the state of a Publication that verifies.
func verifiedState() *PublicationState { return &PublicationState{Verifies: true} }

// newFailedState is the state of reason with the names given, its Message set.
func newFailedState(reason string, called *CalledVersion, first []CalledVersion) *PublicationState {
	s := &PublicationState{Reason: reason, Called: called, PublishFirst: first}
	s.Message = s.describe(true)
	return s
}

// PinnedContentChangedState is the state of a trigger's pinned version that verifies but
// is not the content the trigger pinned.
func PinnedContentChangedState() *PublicationState {
	return newFailedState(PublicationReasonPinnedContentChanged, nil, nil)
}

// UnavailablePublicationState is the state of a Publication whose check could not be
// made now.
func UnavailablePublicationState() *PublicationState {
	return newFailedState(PublicationReasonUnavailable, nil, nil)
}

// NotPublishedState is the state of a version that carries no Publication, with the
// workflows it calls that have no published version that verifies now (first).
func NotPublishedState(first []CalledVersion) *PublicationState {
	return newFailedState(PublicationReasonNotPublished, nil, first)
}

// WithoutNames is s for a caller that may not see the workflows of the tenant that holds
// the version (a caller acting in another tenant, or a run whose authority may not list
// that tenant's workflows): the same Verifies and Reason, except that revoked reads
// not_verified; no Called or PublishFirst; and a Message that names no workflow.
func (s *PublicationState) WithoutNames() *PublicationState {
	if s == nil {
		return nil
	}
	out := &PublicationState{Verifies: s.Verifies, Reason: s.Reason}
	if s.Reason == PublicationReasonRevoked {
		// Whether an administrator revoked what the signer set up is the holding tenant's
		// own matter: another tenant is told only that the publication does not verify.
		out.Reason = PublicationReasonNotVerified
	}
	if !s.Verifies {
		out.Message = out.describe(false)
	}
	return out
}

// describe is the one sentence of s; named is false for a state without names.
func (s *PublicationState) describe(named bool) string {
	var what string
	switch s.Reason {
	case PublicationReasonNotPublished:
		what = "This version is not published."
	case PublicationReasonCallsNotBound:
		what = "This version's publication does not bind the workflows it calls (for example, it was published before publications signed the workflows they call)."
	case PublicationReasonCalledNotVerified:
		what = "A workflow called by this version, directly or through other workflows, at the version bound" + s.calledAt(named) +
			", is no longer stored, is not the content bound, or its own publication does not verify now."
	case PublicationReasonCalledBindingsHashMissing:
		what = "A workflow called by this version, directly or through other workflows" + s.calledAt(named) +
			", itself calls workflows, and its binding was signed without the hash of what it calls (signed before publications signed that hash)."
	case PublicationReasonCalledBindingsChanged:
		what = "A workflow called by this version, directly or through other workflows" + s.calledAt(named) +
			", was published again since, and now binds the workflows it calls differently."
	case PublicationReasonCallsOverLimit:
		return "The workflows this version calls nest deeper than 8, call each other in a cycle or bind more than 64 versions in all. Change them, then publish them again from the bottom up."
	case PublicationReasonRevoked:
		return "An administrator revoked what this version's signer set up, so its publication no longer counts. A person who may publish must publish it again."
	case PublicationReasonUnavailable:
		return "Whether this version's publication verifies could not be checked now. Try again shortly."
	case PublicationReasonPinnedContentChanged:
		return "The pinned version was changed and published again since the trigger pinned it. Set the trigger's version again to pin its content now."
	default:
		return "This version's publication no longer verifies (for example, its signing passkey was removed or is no longer permitted, or its signer was deleted with no record kept). A person who may publish must publish it again."
	}
	return what + " " + s.whatToPublish(named)
}

// calledAt is " (name version v)" for a named state with Called, else "".
func (s *PublicationState) calledAt(named bool) string {
	if !named || s.Called == nil {
		return ""
	}
	if s.Called.Version == "" {
		return " (" + s.Called.Name + ")"
	}
	return " (" + s.Called.Name + " version " + s.Called.Version + ")"
}

// whatToPublish says what to publish, bottom up: the PublishFirst workflows, then this
// version. For not_published and calls_not_bound, PublishFirst are the called workflows
// with no published version that verifies now, in no order among themselves; otherwise
// they are an order.
func (s *PublicationState) whatToPublish(named bool) string {
	last := "publish this version again."
	if s.Reason == PublicationReasonNotPublished {
		last = "publish this version."
	}
	switch {
	case !named:
		return "Publish the workflows it calls first, from the bottom up, where they need it; then " + last
	case len(s.PublishFirst) == 0:
		return "P" + last[1:]
	}
	names := make([]string, 0, len(s.PublishFirst))
	for _, c := range s.PublishFirst {
		if c.Version == "" {
			names = append(names, c.Name)
		} else {
			names = append(names, c.Name+" (bound at "+c.Version+")")
		}
	}
	unordered := s.Reason == PublicationReasonNotPublished || s.Reason == PublicationReasonCallsNotBound
	return publishFirstSentence(names, unordered) + " then " + last
}

// publishFirstSentence names what to publish first, up to and including the ";" or ","
// before what follows. unordered names each have no published version that verifies
// now; otherwise names are in the order to publish them.
func publishFirstSentence(names []string, unordered bool) string {
	switch {
	case unordered && len(names) == 1:
		return "Publish " + names[0] + " first (it has no published version that verifies now),"
	case unordered:
		return "Publish " + strings.Join(names, ", ") + " first (each has no published version that verifies now),"
	case len(names) == 1:
		return "Publish " + names[0] + " first;"
	}
	return "Publish " + strings.Join(names, ", then ") + " first, in that order;"
}

// PublicationStateOf is the state of vw's Publication now, in tenantID, the tenant that
// holds vw: nil for a version with no Publication; else the state of lookup.Verify on vw
// and, when that passes, of VerifyBoundWorkflows (DescribePublicationFailure).
func PublicationStateOf(ctx context.Context, tenantID string, vw *VersionedWorkflow, lookup WorkflowBindingLookup) *PublicationState {
	if vw == nil || vw.Publication == nil {
		return nil
	}
	if lookup.Verify == nil {
		return UnavailablePublicationState()
	}
	err := lookup.Verify(ctx, tenantID, vw)
	if err == nil {
		err = VerifyBoundWorkflows(ctx, tenantID, vw, lookup)
	}
	if err == nil {
		return verifiedState()
	}
	return DescribePublicationFailure(ctx, tenantID, vw, lookup, err)
}

// DescribePublicationFailure is the state of err, the failure of VerifyPublication or of
// VerifyBoundWorkflows on vw in tenantID: a *BoundWorkflowError names the called
// workflow at fault and what to publish first; ErrPublicationCallsNotBound names the
// workflows vw calls that have no published version that verifies now
// (UnpublishedCalls); a revocation is revoked, a check that could not be made
// unavailable, anything else not_verified.
func DescribePublicationFailure(ctx context.Context, tenantID string, vw *VersionedWorkflow, lookup WorkflowBindingLookup, err error) *PublicationState {
	var bound *BoundWorkflowError
	switch {
	case errors.As(err, &bound):
		return bound.state()
	case errors.Is(err, ErrBoundWorkflowsUnavailable), errors.Is(err, ErrPublicationCheckUnavailable):
		return UnavailablePublicationState()
	case errors.Is(err, ErrPublicationCallsNotBound):
		first, uerr := UnpublishedCalls(ctx, tenantID, vw, lookup)
		if uerr != nil {
			return UnavailablePublicationState()
		}
		return newFailedState(PublicationReasonCallsNotBound, nil, first)
	case errors.Is(err, ErrPublicationRevoked):
		return newFailedState(PublicationReasonRevoked, nil, nil)
	}
	return newFailedState(PublicationReasonNotVerified, nil, nil)
}

// state is the PublicationState of e. Called is the binding at fault. PublishFirst is,
// bottom up, that called version when it must be published first
// (called_not_verified), then each version on Path below the calling version, which
// holds the binding at fault or a binding that leads to it: each must be published again
// once what it calls is.
func (e *BoundWorkflowError) state() *PublicationState {
	if e.Reason == PublicationReasonUnavailable {
		// A called version's publication could not be checked: nothing was found wrong.
		return UnavailablePublicationState()
	}
	called := &CalledVersion{Name: e.Binding.Name, Version: e.Binding.Version}
	var first []CalledVersion
	if e.Reason == PublicationReasonCalledNotVerified {
		first = append(first, *called)
	}
	for _, b := range slices.Backward(e.Path) {
		first = append(first, CalledVersion{Name: b.Name, Version: b.Version})
	}
	return newFailedState(e.Reason, called, first)
}

// UnpublishedCalls is the workflows vw calls, sorted by name, of which tenantID's
// workflow store holds no version that is not deprecated and whose Publication verifies
// now through lookup.Verify: the ones a publication of vw cannot bind until they are
// published (ResolveWorkflowBindings). Of each name it checks at most the newest
// MaxCheckedCallVersions versions, and leaves out a name with older versions none of the
// checked ones verifies (noVerifyingVersion). It is nil when vw's calls cannot be bound at all
// (a call by workflow_path, more than MaxBoundWorkflowCalls names): publishing a called
// workflow does not help there. A store read that fails is returned.
func UnpublishedCalls(ctx context.Context, tenantID string, vw *VersionedWorkflow, lookup WorkflowBindingLookup) ([]CalledVersion, error) {
	names := bindableCallNames(vw)
	if len(names) == 0 {
		return nil, nil
	}
	if lookup.ConfigStore == nil || lookup.Verify == nil || tenantID == "" {
		return nil, fmt.Errorf("%w: no workflow store is available", ErrBoundWorkflowsUnavailable)
	}
	store := NewWorkflowStore(lookup.ConfigStore, tenantID)
	var out []CalledVersion
	for _, name := range names {
		unpublished, err := noVerifyingVersion(ctx, store, name, lookup.Verify)
		if err != nil {
			return nil, err
		}
		if unpublished {
			out = append(out, CalledVersion{Name: name})
		}
	}
	return out, nil
}

// MaxCheckedCallVersions is how many versions of one called workflow, newest first,
// UnpublishedCalls checks for one that verifies.
const MaxCheckedCallVersions = 16

// noVerifyingVersion reports whether store holds no version of name that is not
// deprecated and whose Publication verifies now (the versions a publication could bind,
// resolveWorkflowBinding). It checks at most the newest MaxCheckedCallVersions versions:
// when none of those verifies and older ones exist, it is not known, and it answers
// false, so a workflow is never named to publish when an older version may still be
// bound. A store read that fails, and a version whose Publication could not be checked
// (ErrPublicationCheckUnavailable), are returned wrapping ErrBoundWorkflowsUnavailable.
func noVerifyingVersion(ctx context.Context, store *WorkflowStore, name string, verify CalledVersionVerifier) (bool, error) {
	versions, err := store.ListWorkflowVersions(ctx, name) // highest semantic version first
	if err != nil {
		return false, fmt.Errorf("%w: read versions of called workflow %q: %v", ErrBoundWorkflowsUnavailable, name, err)
	}
	for i, v := range versions {
		if i == MaxCheckedCallVersions {
			return false, nil
		}
		if v == nil || v.Name != name || v.Deprecated || v.Publication == nil {
			continue
		}
		err := verify(ctx, store.TenantID(), v)
		switch {
		case err == nil:
			return false, nil
		case errors.Is(err, ErrPublicationCheckUnavailable):
			return false, fmt.Errorf("%w: workflow %q version %s: %w", ErrBoundWorkflowsUnavailable, name, v.SemanticVersion.String(), err)
		}
	}
	return true, nil
}

// bindableCallNames is the distinct names vw calls, sorted, or nil when vw is nil, calls
// none, or its calls cannot be bound at all (a call by workflow_path, more than
// MaxBoundWorkflowCalls names).
func bindableCallNames(vw *VersionedWorkflow) []string {
	if vw == nil {
		return nil
	}
	names, err := calledWorkflowNames(vw.Workflow)
	if err != nil || len(names) > MaxBoundWorkflowCalls {
		return nil
	}
	return names
}

// UnboundCallsState is the state of vw when it calls other workflows its Publication
// does not bind (a version with no Publication, or one published before publications
// signed the workflows they call): not_published or calls_not_bound, naming the called
// workflows to publish first (UnpublishedCalls). A store read that fails is unavailable.
func UnboundCallsState(ctx context.Context, tenantID string, vw *VersionedWorkflow, lookup WorkflowBindingLookup) *PublicationState {
	first, err := UnpublishedCalls(ctx, tenantID, vw, lookup)
	if err != nil {
		return UnavailablePublicationState()
	}
	if vw == nil || vw.Publication == nil {
		return NotPublishedState(first)
	}
	return newFailedState(PublicationReasonCallsNotBound, nil, first)
}

// PublicationStateTTL is how long KeptPublicationState keeps a state.
const PublicationStateTTL = 30 * time.Second

// maxCachedPublicationStates bounds NewPublicationStateStore.
const maxCachedPublicationStates = 2048

// NewPublicationStateStore returns an empty central cache (pkg/cache) for
// KeptPublicationState: at most 2048 states, the least recently used leaving first.
func NewPublicationStateStore() *cache.Cache {
	return cache.NewCache(cache.CacheConfig{
		Name:            "workflow-publication-states",
		MaxRuntimeItems: maxCachedPublicationStates,
		DefaultTTL:      PublicationStateTTL,
		EvictionPolicy:  cache.EvictionLRU,
	})
}

// KeptPublicationState is the state compute returns for vw, held by tenantID, kept in
// states for PublicationStateTTL so that listing the same versions again does not verify
// them again. It is keyed by kind (what compute computes) and vw's identity: its name,
// version, current canonical content hash and its Publication's signing time, credential
// and signature; a version changed in place, or published again, is a new key. A state it
// answers may be up to PublicationStateTTL old: it is for display only (the workflow and
// trigger lists, and the detail a refusal adds to say why), and never decides a start:
// every start check verifies the version and the versions it binds again. A state that
// is nil or unavailable, and the state of a vw whose hash cannot be computed, are not
// kept; with nil states every state is computed.
func KeptPublicationState(states *cache.Cache, kind, tenantID string, vw *VersionedWorkflow, compute func() *PublicationState) *PublicationState {
	if states == nil || vw == nil {
		return compute()
	}
	key, ok := publicationStateKey(kind, tenantID, vw)
	if !ok {
		return compute()
	}
	if v, hit := states.Get(key); hit {
		state, _ := v.(*PublicationState)
		return state
	}
	state := compute()
	if state != nil && state.Reason != PublicationReasonUnavailable {
		// A check that could not be made is tried again on the next read.
		_ = states.Set(key, state, PublicationStateTTL)
	}
	return state
}

// publicationStateKey is the cache key of vw's state of kind in tenantID.
func publicationStateKey(kind, tenantID string, vw *VersionedWorkflow) (string, bool) {
	hash, err := CanonicalWorkflowHash(vw)
	if err != nil {
		return "", false
	}
	parts := []string{kind, tenantID, vw.Name, vw.SemanticVersion.String(), hash}
	if p := vw.Publication; p != nil {
		parts = append(parts, p.SignedAt.UTC().Format(time.RFC3339Nano), p.CredentialID, p.Signature)
	}
	h := sha256.New()
	for _, part := range parts {
		h.Write([]byte(strconv.Quote(part)))
	}
	return hex.EncodeToString(h.Sum(nil)), true
}
