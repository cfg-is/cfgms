// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// ErrWorkflowNotFound is returned when no tenant in the chain holds the workflow,
// or the nearest holder lacks the requested version.
var ErrWorkflowNotFound = errors.New("workflow not found in the tenant chain")

// ErrWorkflowVersionRequired is returned when an inherited lookup has no version.
var ErrWorkflowVersionRequired = errors.New("workflow version is required")

func validWorkflowSegment(v string) bool {
	return v != "" && !strings.ContainsAny(v, `/\`) && !strings.Contains(v, "..")
}

// ErrWorkflowNameAmbiguous is matched (errors.Is) by an AmbiguousWorkflowError.
var ErrWorkflowNameAmbiguous = errors.New("workflow name is held by more than one tenant in the chain")

// AmbiguousWorkflowError is returned by ResolveLatestInherited when more than one
// tenant of the chain holds the name and the caller named no origin. Holders lists
// those tenants, nearest first.
type AmbiguousWorkflowError struct {
	Holders []string
}

func (e *AmbiguousWorkflowError) Error() string {
	return ErrWorkflowNameAmbiguous.Error() + ": " + strings.Join(e.Holders, ", ")
}

// Is makes errors.Is(err, ErrWorkflowNameAmbiguous) true.
func (e *AmbiguousWorkflowError) Is(target error) bool { return target == ErrWorkflowNameAmbiguous }

// ResolveInherited finds an exact workflow version in the first tenant of chain
// (nearest first, as built by tenant.LibraryChain) that holds the name, and
// reports the tenant that owns the stored object. The name decides: if the
// nearest holder lacks the requested version the call returns
// ErrWorkflowNotFound and never falls through to an ancestor. The version is
// required; there is no "latest".
func ResolveInherited(ctx context.Context, configStore cfgconfig.ConfigStore, chain []string, name, version string) (*VersionedWorkflow, string, error) {
	sv, err := validateInheritedLookup(configStore, chain, name, version)
	if err != nil {
		return nil, "", err
	}
	var found *InheritedWorkflow
	err = walkChain(ctx, chain, func(tenantID string) (bool, error) {
		wf, owner, held, err := resolveInTenant(ctx, configStore, tenantID, name, sv)
		if err != nil || !held {
			return err != nil, err
		}
		found = &InheritedWorkflow{Workflow: wf, OwnerTenant: owner}
		return true, nil
	})
	return foundOrNotFound(found, err)
}

// ResolveLatestInherited resolves name along chain (nearest first, as built by
// tenant.LibraryChain) to the latest version of one holder (the latest
// non-deprecated one, as WorkflowStore.GetLatestWorkflow picks; a tenant holding
// only deprecated versions is a holder too) and the tenant that owns the stored
// object. origin, when set, names the holder: it must be a tenant of the chain and
// hold the name, else ErrWorkflowNotFound. Without origin exactly one tenant of the
// chain may hold the name: none is ErrWorkflowNotFound, more than one is an
// *AmbiguousWorkflowError naming every holder. Nothing outside the chain is read.
func ResolveLatestInherited(ctx context.Context, configStore cfgconfig.ConfigStore, chain []string, name, origin string) (*VersionedWorkflow, string, error) {
	found, err := ResolveLatestInChain(ctx, configStore, nil, LookupChain{Own: chain}, name, origin)
	if err != nil {
		return nil, "", err
	}
	return found.Workflow, found.OwnerTenant, nil
}

// LookupChain is the chain a workflow name resolves along for one request. Own are the
// tenants that hold a name by storing any version of it, nearest first (as built by
// tenant.LibraryChain). Shared are tenants above them, nearest first, that hold a name
// only through a share record (WorkflowShareStore), and hold exactly the pinned version:
// never their latest, never another version, nothing they did not share.
type LookupChain struct {
	Own    []string
	Shared []string
}

// tenants is every tenant of the chain, nearest first: Own, then Shared.
func (c LookupChain) tenants() []string {
	return append(append(make([]string, 0, len(c.Own)+len(c.Shared)), c.Own...), c.Shared...)
}

// HoldsByShare reports whether tenantID is a tenant of the chain that holds names only
// through share records.
func (c LookupChain) HoldsByShare(tenantID string) bool {
	return slices.Contains(c.Shared, tenantID)
}

// ResolveLatestInChain resolves name along chain to one holder: for an Own tenant its
// latest version (as ResolveLatestInherited), for a Shared tenant the version its share
// record pins, with the record (InheritedWorkflow.Share). origin, when set, names the
// holder: it must be a tenant of the chain and hold the name, else ErrWorkflowNotFound.
// Without origin exactly one tenant of the chain may hold the name: none is
// ErrWorkflowNotFound, more than one an *AmbiguousWorkflowError naming every holder,
// nearest first. shares may be nil only when chain.Shared is empty. Nothing outside the
// chain is read.
func ResolveLatestInChain(ctx context.Context, configStore cfgconfig.ConfigStore, shares *WorkflowShareStore, chain LookupChain, name, origin string) (*InheritedWorkflow, error) {
	if err := validateLookupChain(configStore, shares, chain); err != nil {
		return nil, err
	}
	if !validWorkflowSegment(name) {
		return nil, fmt.Errorf("invalid workflow name")
	}
	tenants := chain.tenants()
	if origin != "" {
		if !slices.Contains(tenants, origin) {
			return nil, ErrWorkflowNotFound
		}
		tenants = []string{origin}
	}
	holders, err := chainHolders(ctx, configStore, shares, chain, tenants, name)
	if err != nil {
		return nil, err
	}
	return onlyHolder(holders)
}

// chainHolders walks tenants, a part of chain, and returns every one that holds name,
// nearest first.
func chainHolders(ctx context.Context, configStore cfgconfig.ConfigStore, shares *WorkflowShareStore, chain LookupChain, tenants []string, name string) ([]InheritedWorkflow, error) {
	var holders []InheritedWorkflow
	err := walkChain(ctx, tenants, func(tenantID string) (bool, error) {
		held, ok, err := holderInTenant(ctx, configStore, shares, chain, tenantID, name)
		if err == nil && ok {
			holders = append(holders, held)
		}
		return err != nil, err
	})
	return holders, err
}

// onlyHolder returns the single holder, ErrWorkflowNotFound for none, or an
// *AmbiguousWorkflowError naming every holder.
func onlyHolder(holders []InheritedWorkflow) (*InheritedWorkflow, error) {
	switch len(holders) {
	case 0:
		return nil, ErrWorkflowNotFound
	case 1:
		return &holders[0], nil
	}
	ambiguous := &AmbiguousWorkflowError{}
	for _, h := range holders {
		ambiguous.Holders = append(ambiguous.Holders, h.OwnerTenant)
	}
	return nil, ambiguous
}

// holderInTenant looks name up in one tenant of chain, by the rule of its part of the
// chain. ok reports whether the tenant holds the name.
func holderInTenant(ctx context.Context, configStore cfgconfig.ConfigStore, shares *WorkflowShareStore, chain LookupChain, tenantID, name string) (InheritedWorkflow, bool, error) {
	if chain.HoldsByShare(tenantID) {
		return resolveSharedInTenant(ctx, configStore, shares, tenantID, name)
	}
	wf, owner, held, err := resolveLatestInTenant(ctx, configStore, tenantID, name)
	if err != nil || !held {
		return InheritedWorkflow{}, false, err
	}
	return InheritedWorkflow{Workflow: wf, OwnerTenant: owner}, true, nil
}

// InheritedWorkflow is one holder of a workflow name in a chain: the version the
// tenant's store reports (or, for a tenant that holds the name through a share record,
// the pinned version), that tenant, and the share record when it is held that way.
type InheritedWorkflow struct {
	Workflow    *VersionedWorkflow
	OwnerTenant string
	Share       *WorkflowShare
}

// ListInherited lists every workflow of every tenant of chain (nearest first): per
// tenant, the latest version of each name it holds (the version
// WorkflowStore.ListWorkflows reports) with that tenant as owner. A name held by
// several tenants of the chain is listed once per holder.
func ListInherited(ctx context.Context, configStore cfgconfig.ConfigStore, chain []string) ([]InheritedWorkflow, error) {
	return ListInChain(ctx, configStore, nil, LookupChain{Own: chain})
}

// ListInChain lists what every tenant of chain holds, nearest first: for an Own tenant
// the latest version of each name it stores (as ListInherited), for a Shared tenant the
// pinned version of each name it shares, with the record. A share whose pinned version
// is no longer stored lists nothing. shares may be nil only when chain.Shared is empty.
func ListInChain(ctx context.Context, configStore cfgconfig.ConfigStore, shares *WorkflowShareStore, chain LookupChain) ([]InheritedWorkflow, error) {
	if err := validateLookupChain(configStore, shares, chain); err != nil {
		return nil, err
	}
	var out []InheritedWorkflow
	err := walkChain(ctx, chain.tenants(), func(tenantID string) (bool, error) {
		held, err := listInTenant(ctx, configStore, shares, chain, tenantID)
		out = append(out, held...)
		return err != nil, err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// listInTenant lists what one tenant of chain holds, by the rule of its part of the chain.
func listInTenant(ctx context.Context, configStore cfgconfig.ConfigStore, shares *WorkflowShareStore, chain LookupChain, tenantID string) ([]InheritedWorkflow, error) {
	var out []InheritedWorkflow
	if !chain.HoldsByShare(tenantID) {
		held, err := NewWorkflowStore(configStore, tenantID).ListWorkflows(ctx)
		for _, vw := range held {
			out = append(out, InheritedWorkflow{Workflow: vw, OwnerTenant: tenantID})
		}
		return out, err
	}
	records, err := shares.List(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, share := range records {
		if held, ok := sharedVersion(ctx, configStore, shares, share); ok {
			out = append(out, held)
		}
	}
	return out, nil
}

// resolveSharedInTenant looks name up in a tenant that holds names only through share
// records: the version its record pins, or not held when it has no readable record or
// no longer stores that version.
func resolveSharedInTenant(ctx context.Context, configStore cfgconfig.ConfigStore, shares *WorkflowShareStore, tenantID, name string) (InheritedWorkflow, bool, error) {
	share, err := shares.Get(ctx, tenantID, name)
	if errors.Is(err, ErrWorkflowShareNotFound) {
		return InheritedWorkflow{}, false, nil
	}
	if err != nil {
		return InheritedWorkflow{}, false, err
	}
	held, ok := sharedVersion(ctx, configStore, shares, share)
	return held, ok, nil
}

// sharedVersion loads the version share pins from its owner tenant's store. ok is false
// when the share holds nothing: that version is no longer stored, carries no Publication,
// or carries a Publication over other content than was shared (an overwrite). A version
// that cannot be loaded is skipped and logged for this share only, so one bad entry never
// fails a whole list or resolution.
func sharedVersion(ctx context.Context, configStore cfgconfig.ConfigStore, shares *WorkflowShareStore, share *WorkflowShare) (InheritedWorkflow, bool) {
	sv, err := ParseSemanticVersion(share.Version)
	if err != nil {
		return InheritedWorkflow{}, false
	}
	wf, err := NewWorkflowStore(configStore, share.OwnerTenant).GetWorkflow(ctx, share.Name, *sv)
	if err == nil && (wf.Publication == nil || wf.Publication.ContentHash != share.ContentHash) {
		return InheritedWorkflow{}, false
	}
	var owner string
	if err == nil {
		owner, err = workflowOwner(ctx, configStore, share.OwnerTenant, share.Name, *sv)
	}
	if err != nil {
		if !isConfigNotFound(err) {
			shares.logger.Warn("Skipping a shared workflow version that cannot be loaded",
				"tenant_id", logging.SanitizeLogValue(share.OwnerTenant),
				"name", logging.SanitizeLogValue(share.Name),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return InheritedWorkflow{}, false
	}
	return InheritedWorkflow{Workflow: wf, OwnerTenant: owner, Share: share}, true
}

// walkChain is the one walk over a lookup chain: it visits each tenant nearest first
// until visit asks to stop or fails, and stops early when ctx ends.
func walkChain(ctx context.Context, chain []string, visit func(tenantID string) (stop bool, err error)) error {
	for _, tenantID := range chain {
		if err := ctx.Err(); err != nil {
			return err
		}
		stop, err := visit(tenantID)
		if err != nil || stop {
			return err
		}
	}
	return nil
}

// foundOrNotFound returns found's workflow and owner, err when set, or
// ErrWorkflowNotFound when nothing was found.
func foundOrNotFound(found *InheritedWorkflow, err error) (*VersionedWorkflow, string, error) {
	switch {
	case err != nil:
		return nil, "", err
	case found == nil:
		return nil, "", ErrWorkflowNotFound
	}
	return found.Workflow, found.OwnerTenant, nil
}

// validateChain checks the store and every tenant id of a lookup chain.
func validateChain(configStore cfgconfig.ConfigStore, chain []string) error {
	if configStore == nil {
		return fmt.Errorf("config store is required")
	}
	if len(chain) == 0 {
		return fmt.Errorf("tenant chain is required")
	}
	for _, id := range chain {
		if !validWorkflowSegment(id) {
			return fmt.Errorf("invalid tenant id in tenant chain")
		}
	}
	return nil
}

// validateLookupChain checks the stores and every tenant id of a lookup chain. A chain
// needs at least one tenant, and a Shared part needs a share store.
func validateLookupChain(configStore cfgconfig.ConfigStore, shares *WorkflowShareStore, chain LookupChain) error {
	if len(chain.Shared) > 0 && shares == nil {
		return fmt.Errorf("share store is required")
	}
	return validateChain(configStore, chain.tenants())
}

// validateChainLookup checks the chain and the workflow name of a lookup.
func validateChainLookup(configStore cfgconfig.ConfigStore, chain []string, name string) error {
	if err := validateChain(configStore, chain); err != nil {
		return err
	}
	if !validWorkflowSegment(name) {
		return fmt.Errorf("invalid workflow name")
	}
	return nil
}

// validateInheritedLookup checks the inputs of ResolveInherited and parses the
// required exact version.
func validateInheritedLookup(configStore cfgconfig.ConfigStore, chain []string, name, version string) (SemanticVersion, error) {
	if err := validateChainLookup(configStore, chain, name); err != nil {
		return SemanticVersion{}, err
	}
	if version == "" {
		return SemanticVersion{}, ErrWorkflowVersionRequired
	}
	sv, err := ParseSemanticVersion(version)
	if err != nil {
		return SemanticVersion{}, fmt.Errorf("invalid workflow version")
	}
	return *sv, nil
}

// resolveLatestInTenant looks up the latest version of the workflow in a single
// tenant. held reports whether the tenant holds any version of the name.
func resolveLatestInTenant(ctx context.Context, configStore cfgconfig.ConfigStore, tenantID, name string) (*VersionedWorkflow, string, bool, error) {
	if IsScriptRunName(name) {
		return nil, "", false, nil
	}
	store := NewWorkflowStore(configStore, tenantID)
	versions, err := store.ListWorkflowVersions(ctx, name)
	if err != nil || len(versions) == 0 {
		return nil, "", false, err
	}
	wf, err := store.GetLatestWorkflow(ctx, name)
	if err != nil {
		return nil, "", true, err
	}
	owner, err := workflowOwner(ctx, configStore, tenantID, name, wf.SemanticVersion)
	if err != nil {
		return nil, "", true, err
	}
	return wf, owner, true, nil
}

// resolveInTenant looks the workflow up in a single tenant. held reports
// whether the tenant holds any version of the name; when it does, the result
// (workflow or error) is final and the caller must not fall through to an
// ancestor.
func resolveInTenant(ctx context.Context, configStore cfgconfig.ConfigStore, tenantID, name string, sv SemanticVersion) (*VersionedWorkflow, string, bool, error) {
	if IsScriptRunName(name) {
		return nil, "", false, nil
	}
	store := NewWorkflowStore(configStore, tenantID)
	versions, err := store.ListWorkflowVersions(ctx, name)
	if err != nil {
		return nil, "", false, err
	}
	if len(versions) == 0 {
		return nil, "", false, nil
	}
	wf, err := store.GetWorkflow(ctx, name, sv)
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return nil, "", true, ErrWorkflowNotFound
	}
	if err != nil {
		return nil, "", true, err
	}
	owner, err := workflowOwner(ctx, configStore, tenantID, name, sv)
	if err != nil {
		return nil, "", true, err
	}
	return wf, owner, true, nil
}

// workflowOwner reads the owner tenant back from the stored entry's key rather
// than assuming it from the chain position.
func workflowOwner(ctx context.Context, configStore cfgconfig.ConfigStore, tenantID, name string, v SemanticVersion) (string, error) {
	entry, err := configStore.GetConfig(ctx, &cfgconfig.ConfigKey{
		TenantID: tenantID, Namespace: WorkflowNamespace, Name: name, Scope: v.String(),
	})
	if err != nil {
		return "", err
	}
	if entry.Key == nil || entry.Key.TenantID == "" {
		return "", fmt.Errorf("workflow object has no owner tenant")
	}
	return entry.Key.TenantID, nil
}
