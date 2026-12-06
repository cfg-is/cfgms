// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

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
	if err := validateChainLookup(configStore, chain, name); err != nil {
		return nil, "", err
	}
	if origin != "" {
		if !slices.Contains(chain, origin) {
			return nil, "", ErrWorkflowNotFound
		}
		chain = []string{origin}
	}
	var holders []InheritedWorkflow
	err := walkChain(ctx, chain, func(tenantID string) (bool, error) {
		wf, owner, held, err := resolveLatestInTenant(ctx, configStore, tenantID, name)
		if err == nil && held {
			holders = append(holders, InheritedWorkflow{Workflow: wf, OwnerTenant: owner})
		}
		return err != nil, err
	})
	if err != nil || len(holders) <= 1 {
		var found *InheritedWorkflow
		if len(holders) == 1 {
			found = &holders[0]
		}
		return foundOrNotFound(found, err)
	}
	ambiguous := &AmbiguousWorkflowError{}
	for _, h := range holders {
		ambiguous.Holders = append(ambiguous.Holders, h.OwnerTenant)
	}
	return nil, "", ambiguous
}

// InheritedWorkflow is one holder of a workflow name in a chain: the version the
// tenant's store reports and that tenant.
type InheritedWorkflow struct {
	Workflow    *VersionedWorkflow
	OwnerTenant string
}

// ListInherited lists every workflow of every tenant of chain (nearest first): per
// tenant, the latest version of each name it holds (the version
// WorkflowStore.ListWorkflows reports) with that tenant as owner. A name held by
// several tenants of the chain is listed once per holder.
func ListInherited(ctx context.Context, configStore cfgconfig.ConfigStore, chain []string) ([]InheritedWorkflow, error) {
	if err := validateChain(configStore, chain); err != nil {
		return nil, err
	}
	var out []InheritedWorkflow
	err := walkChain(ctx, chain, func(tenantID string) (bool, error) {
		held, err := NewWorkflowStore(configStore, tenantID).ListWorkflows(ctx)
		for _, vw := range held {
			out = append(out, InheritedWorkflow{Workflow: vw, OwnerTenant: tenantID})
		}
		return err != nil, err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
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
