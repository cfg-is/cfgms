// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package service provides Epic 6 compliant configuration service using ConfigStore interface
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"

	common "github.com/cfgis/cfgms/api/proto/common"
	controller "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/config/rollback"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	clusterregistry "github.com/cfgis/cfgms/features/controller/clusterregistry"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	"github.com/cfgis/cfgms/features/workflow/modules/m365/moduleset"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/config"
	configroutingiface "github.com/cfgis/cfgms/pkg/configrouting/interfaces"
	controllerrouter "github.com/cfgis/cfgms/pkg/configrouting/providers/controller"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsiface "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// ValidationFailedError is returned by SetConfiguration when the supplied
// configuration fails pre-storage validation. The Errors slice contains only
// config-derived validation failures (e.g. INVALID_RESOURCE_NAME) — infrastructure
// errors such as TENANT_LOOKUP_ERROR are stripped before the error is constructed
// and logged separately, so this type is safe to forward to the API caller.
type ValidationFailedError struct {
	Errors []config.ValidationError
}

func (e *ValidationFailedError) Error() string {
	if len(e.Errors) == 0 {
		return "configuration validation failed"
	}
	msgs := make([]string, len(e.Errors))
	for i, ve := range e.Errors {
		msgs[i] = fmt.Sprintf("%s: %s", ve.Field, ve.Message)
	}
	return "configuration validation failed: " + strings.Join(msgs, "; ")
}

// clusterRegistryAdapter adapts *ControllerService to the clusterMembership interface
// expected by pkg/config.InheritanceResolver. It builds a fresh Registry snapshot on
// each MemberClusters call from the controller's live in-memory steward state, which
// reflects the DNA fragments last published by each steward's DNARefreshLoop ticker
// (default 30 min — eventually consistent by design; see Issue #2425 Out of Scope).
type clusterRegistryAdapter struct {
	controllerSvc *ControllerService
	configStore   cfgconfig.ConfigStore // the store the resolver reads cluster-policies from
}

// MemberClusters returns the sorted cluster names that stewardID belongs to,
// derived from the cluster-wide steward DNA fragments. Cluster membership is
// scoped to the queried steward's own tenant so that same-named clusters in
// different tenants cannot pollute each other's member lists (BuildRegistry
// contract: "Tenant scoping must be applied by the caller").
//
// Bug fix (Issue #3495): previously node-local (GetAllStewards), so a steward
// whose cluster-tagged fragment was only observed by a peer controller node was
// invisible here. Now uses ListFleetStewards so peer-node fragments are included.
func (a *clusterRegistryAdapter) MemberClusters(stewardID string) []string {
	// Use the fleet-wide source so peer-attached stewards with cluster
	// membership fragments are included. Pass a system-internal context
	// (unscoped, ctxkeys.WithSystem — Issue #4665) and apply exact-tenant
	// filtering manually to preserve the prior exact-match
	// scoping behaviour (ListFleetStewards applies subtree scoping, which
	// would be a wider change than intended for MemberClusters). ListFleetStewards
	// reads durable storage directly on every call (ADR-031 Decision 3, Issue
	// #3764), so there is no populate-lag window to degrade around.
	return MemberClustersAmong(stewardID, a.controllerSvc.ListFleetStewards(ctxkeys.WithSystem(context.Background())))
}

// MemberClustersChecked is MemberClusters for config resolution
// (pkg/config.InheritanceResolver prefers it): when a durable fleet source, or
// stewardID's own DNA, cannot be read (ListFleetStewardsCheckedFor) it returns
// an error instead of a membership built from what could be read, so the
// resolution fails instead of dropping the cluster layer (which could leave
// the steward with "no configuration"). So it does for a steward with no registry entry on
// this node of which no DNA attributes are stored, when its tenant has cluster policies: a
// node that has the entry may know the membership.
func (a *clusterRegistryAdapter) MemberClustersChecked(ctx context.Context, stewardID string) ([]string, error) {
	recordOnly := !a.controllerSvc.hasEntry(stewardID) // before the list is built, so an entry it holds is in the list
	stewards, err := a.controllerSvc.ListFleetStewardsCheckedFor(ctxkeys.WithSystem(ctx), stewardID)
	if err != nil {
		return nil, fmt.Errorf("cluster membership: %w", err)
	}
	own := slices.IndexFunc(stewards, func(s *StewardInfo) bool { return s.ID == stewardID })
	if own >= 0 {
		if err := a.setMembershipDNA(ctx, stewards[own], recordOnly); err != nil {
			return nil, fmt.Errorf("cluster membership: %w", err)
		}
	}
	return MemberClustersAmong(stewardID, stewards), nil
}

// setMembershipDNA gives own, a steward of a fleet list, the DNA that decides its clusters.
// For a steward with an entry on this node that is the current DNA: the list holds the one
// of the entry. For a recordOnly one the list holds the stored DNA already; it is
// errStewardDNAUnknown when that has no attributes and the tenant has cluster policies.
func (a *clusterRegistryAdapter) setMembershipDNA(ctx context.Context, own *StewardInfo, recordOnly bool) error {
	if !recordOnly {
		dna, err := a.controllerSvc.currentDNA(ctx, own)
		if err != nil {
			return err
		}
		own.DNA = dna
		return nil
	}
	if dnaHasAttributes(own.DNA) {
		return nil
	}
	policies, err := a.configStore.ListConfigs(ctx, &cfgconfig.ConfigFilter{
		TenantID:  own.TenantID,
		Namespace: "cluster-policies",
	})
	// The store of a git-sourced tenant reports a repository without the directory so.
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("list cluster-policies: %w", err)
	}
	if len(policies) > 0 {
		return errStewardDNAUnknown
	}
	return nil
}

// MemberClustersAmong returns the sorted cluster names stewardID belongs to among
// stewards, a fleet list, scoped to stewardID's own tenant (exact match). That tenant is
// read from stewardID's entry in the same list: the registry entry of this node can hold
// another one after a move made through a peer node, which would leave the steward out of
// its own member list.
func MemberClustersAmong(stewardID string, stewards []*StewardInfo) []string {
	own := slices.IndexFunc(stewards, func(s *StewardInfo) bool { return s.ID == stewardID })
	if own < 0 {
		return nil
	}
	tenantID := stewards[own].TenantID
	fleetData := make([]fleet.StewardData, 0, len(stewards))
	for _, s := range stewards {
		if s.TenantID != tenantID {
			continue
		}
		var frags []*common.Fragment
		if s.DNA != nil {
			frags = s.DNA.Fragments
		}
		fleetData = append(fleetData, fleet.StewardData{
			ID:           s.ID,
			TenantID:     s.TenantID,
			DNAFragments: frags,
		})
	}
	reg := clusterregistry.BuildRegistry(fleetData)
	return reg.MemberClusters(stewardID)
}

// storedRoleConfig is the JSON shape written by handlers_roles.go (features/controller/api).
// Duplicated here without importing the api package to break the service→api→service cycle.
type storedRoleConfig struct {
	Name     string                     `json:"name"`
	Selector string                     `json:"selector"`
	Fragment stewardtypes.StewardConfig `json:"fragment"`
}

// singleStewardProvider is a fleet.StewardProvider wrapping exactly one StewardData.
// Used by roleConfigAdapter to check filter matches via the canonical fleet.MemoryQuery
// (which calls the unexported matchesFilter) — one matcher, two consumers (Issue #2546).
type singleStewardProvider struct{ s fleet.StewardData }

func (p *singleStewardProvider) GetAllStewards() []fleet.StewardData {
	return []fleet.StewardData{p.s}
}

// ErrRoleSelectorOtherTenant reports a role selector whose tenant path names a tenant
// other than the role's own.
var ErrRoleSelectorOtherTenant = errors.New("role selector names a tenant other than the role's tenant")

// ParseRoleSelector parses the selector of a role config stored in roleTenantID. A role
// reaches stewards of its own tenant only, so a selector with a tenant path applies only
// when the last path segment is that tenant; any other path returns
// ErrRoleSelectorOtherTenant, whether or not the rest of the selector parses.
func ParseRoleSelector(expr, roleTenantID string) (fleet.Filter, error) {
	filter, tenantPath, err := selector.Parse(expr)
	if tenantPath != "" {
		named := tenantPath[strings.LastIndex(tenantPath, "/")+1:]
		if named == "" || named != roleTenantID {
			return fleet.Filter{}, ErrRoleSelectorOtherTenant
		}
	}
	return filter, err
}

// ErrRoleSelectorTenantPath reports a new role selector that carries a tenant path.
var ErrRoleSelectorTenantPath = errors.New("a role config selector takes no tenant path: a role applies to stewards of its own tenant only")

// ParseNewRoleSelector parses the selector of a role config that is about to be written.
// A tenant path, the role's own tenant included, is ErrRoleSelectorTenantPath, whether or
// not the rest of the selector parses. ParseRoleSelector judges a selector that is stored.
func ParseNewRoleSelector(expr string) (fleet.Filter, error) {
	filter, tenantPath, err := selector.Parse(expr)
	if tenantPath != "" {
		return fleet.Filter{}, ErrRoleSelectorTenantPath
	}
	return filter, err
}

// errStewardTenantChanged is returned when a steward's recorded tenant is no longer the
// one its configuration is being resolved for.
var errStewardTenantChanged = errors.New("the steward's tenant changed while its configuration was resolved")

// cascadeTenantKey is the context key of the tenant resolveCascade resolves for.
type cascadeTenantKey struct{}

// resolveCascade resolves the tenant cascade of a steward. The role layer reads the
// steward's tenant again, so tenantID goes along in the context: when a move completed in
// between, the role layer fails the resolution instead of adding the roles of one tenant
// to the configuration of another.
func (s *ConfigurationServiceV2) resolveCascade(ctx context.Context, tenantID, stewardID string) (*config.EffectiveConfiguration, error) {
	return s.inheritanceResolver.ResolveConfiguration(context.WithValue(ctx, cascadeTenantKey{}, tenantID), tenantID, stewardID)
}

// roleConfigNamespace is the config store namespace of role configs.
const roleConfigNamespace = "role-policies"

// roleConfigAdapter adapts the controller's config store and steward state to the
// roleConfigProvider interface expected by pkg/config.InheritanceResolver.
// It lists all role-policies for the steward's tenant, parses each selector, and
// returns the fragments whose selector matches the steward's current DNA + tags.
type roleConfigAdapter struct {
	controllerSvc *ControllerService
	configStore   cfgconfig.ConfigStore
	logger        logging.Logger
}

// MatchingRoleFragments returns the role config fragments whose selectors match
// stewardID's current DNA + controller-stored tags, sorted alphabetically by role name.
// The roles are those of the steward's recorded tenant; when it cannot be read, or is no
// longer the one the configuration is resolved for, the result is an error and no role
// (roleSteward). It is an error too when this node does not know the DNA or the tags that
// decide whether a role applies (selectorApplies).
// DNA currency: os/arch/runtime_os are eventually-consistent (steward-reported, refreshed
// on DNARefreshLoop; default 30 min); tags are always-current (controller store, updated
// on each tag admin call). Dynamic-attribute correctness is tracked by epic #2520 — do
// not block on it.
func (a *roleConfigAdapter) MatchingRoleFragments(ctx context.Context, stewardID string) ([]config.RoleFragment, error) {
	info, err := a.roleSteward(ctx, stewardID)
	if err != nil || info == nil {
		return nil, err
	}

	entries, err := a.configStore.ListConfigs(ctx, &cfgconfig.ConfigFilter{
		TenantID:  info.TenantID,
		Namespace: roleConfigNamespace,
	})
	if err != nil {
		return nil, fmt.Errorf("role adapter: list role-policies for tenant %s: %w",
			logging.SanitizeLogValue(info.TenantID), err)
	}
	if len(entries) == 0 {
		return nil, nil // nothing to select, so the steward's DNA and tags are not needed
	}

	q, err := a.controllerSvc.stewardSelectorQuery(ctx, info)
	if err != nil {
		return nil, fmt.Errorf("role adapter: %w", err)
	}

	var matched []config.RoleFragment
	for _, entry := range entries {
		rc, filter, ok := a.parseRoleEntry(entry, info.TenantID)
		if !ok {
			continue
		}
		applies, err := a.controllerSvc.selectorApplies(ctx, q, info, filter)
		if err != nil {
			return nil, fmt.Errorf("role adapter: role %s: %w", logging.SanitizeLogValue(rc.Name), err)
		}
		if applies {
			matched = append(matched, config.RoleFragment{
				Name:   rc.Name,
				Config: rc.Fragment,
			})
		}
	}

	// Sort alphabetically by role name for deterministic merge order; later name
	// overrides earlier for the same resource name (same upsert semantics as other layers).
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].Name < matched[j].Name
	})

	return matched, nil
}

// errStewardTagsUnknown is returned when a role selects by tag and this node cannot know the
// tags of the steward, because it has no tag store (stewardTagsKnown): without the role the
// configuration is incomplete, and it can look as if the steward had none.
var errStewardTagsUnknown = errors.New("the role selects by tag and the tags of the steward are not known on this node")

// errStewardDNAUnknown is returned when a layer of the configuration depends on the DNA of a
// steward with no registry entry on this node and no DNA attributes of it are stored. The node
// that has the entry may hold DNA that was not stored, so this is not a steward without
// attributes.
var errStewardDNAUnknown = errors.New("no DNA attributes are stored for a steward that has no registry entry on this node")

// dependsOnDNA reports whether the steward's DNA decides if filter matches the steward of q:
// its id: terms do not exclude the steward and it has another term. A tag: term is one,
// because the DNA can hold tags too.
func dependsOnDNA(ctx context.Context, q *fleet.MemoryQuery, filter fleet.Filter) bool {
	byID := fleet.Filter{IDs: filter.IDs}
	count, _ := q.Count(ctx, byID)
	return count > 0 && !reflect.DeepEqual(filter, byID)
}

// dependsOnTags reports whether the steward's tags decide if filter matches the steward of q:
// it has a tag: term, or a dna.tags: term, which is compared with the same merged tags
// (MergeControllerTags), and its other terms match.
func dependsOnTags(ctx context.Context, q *fleet.MemoryQuery, filter fleet.Filter) bool {
	if _, dnaTags := filter.DNAAttributes["tags"]; !dnaTags && len(filter.Tags) == 0 {
		return false
	}
	filter.Tags = nil
	filter.DNAAttributes = maps.Clone(filter.DNAAttributes)
	delete(filter.DNAAttributes, "tags")
	count, _ := q.Count(ctx, filter)
	return count > 0
}

// selectorApplies reports whether filter, the selector of a role, matches info, for which q
// was built (stewardSelectorQuery). It is an error when this node does not know the DNA or
// the tags that decide it.
func (s *ControllerService) selectorApplies(ctx context.Context, q *fleet.MemoryQuery, info *StewardInfo, filter fleet.Filter) (bool, error) {
	if info.recordOnly && !dnaHasAttributes(info.DNA) && dependsOnDNA(ctx, q, filter) {
		return false, errStewardDNAUnknown
	}
	if !s.stewardTagsKnown(info) && dependsOnTags(ctx, q, filter) {
		return false, errStewardTagsUnknown
	}
	count, _ := q.Count(ctx, filter)
	return count > 0, nil
}

// parseRoleEntry parses a stored role config of tenantID and its selector. ok is false, and
// the reason is logged, for a role that cannot apply: a malformed entry, an unparseable
// selector or a selector that names another tenant.
func (a *roleConfigAdapter) parseRoleEntry(entry *cfgconfig.ConfigEntry, tenantID string) (rc storedRoleConfig, filter fleet.Filter, ok bool) {
	if err := json.Unmarshal(entry.Data, &rc); err != nil {
		a.logger.Warn("role adapter: skipping malformed role config entry",
			"name", logging.SanitizeLogValue(entry.Key.Name),
			"error", logging.SanitizeLogValue(err.Error()))
		return rc, filter, false
	}
	filter, err := ParseRoleSelector(rc.Selector, tenantID)
	if errors.Is(err, ErrRoleSelectorOtherTenant) {
		a.logger.Warn("role adapter: skipping role config whose selector names another tenant",
			"name", logging.SanitizeLogValue(entry.Key.Name))
		return rc, filter, false
	}
	if err != nil {
		a.logger.Warn("role adapter: skipping role config with unparseable selector",
			"name", logging.SanitizeLogValue(rc.Name),
			"error", logging.SanitizeLogValue(err.Error()))
		return rc, filter, false
	}
	return rc, filter, true
}

// roleSteward returns stewardID with its recorded tenant, from its entry on this node or
// its durable record (configurationSteward), or nil when it has neither. It returns an
// error when that tenant cannot be read, or is not the one the configuration is being
// resolved for (resolveCascade).
func (a *roleConfigAdapter) roleSteward(ctx context.Context, stewardID string) (*StewardInfo, error) {
	info, exists, err := a.controllerSvc.configurationSteward(ctx, stewardID)
	if err != nil {
		return nil, fmt.Errorf("role adapter: %w", err)
	}
	if !exists {
		return nil, nil
	}
	if resolved, ok := ctx.Value(cascadeTenantKey{}).(string); ok && resolved != info.TenantID {
		return nil, fmt.Errorf("role adapter: %w", errStewardTenantChanged)
	}
	return info, nil
}

// stewardSelectorQuery builds the single-steward fleet query a role selector is
// evaluated against: attrs come from the steward's DNA fragments (currentDNA), with
// "platform" and "arch" derived from the reported "os" and "cpu_arch" so
// platform: and arch: terms work, and the controller-stored tags merged in so
// tag: selector terms work. It is the one place a steward's selector-visible
// attributes are assembled, shared by roleConfigAdapter and
// StewardMatchesSelector so both evaluate a selector the same way. A tag store that cannot
// be read, or stored DNA that is needed and cannot be read, is an error, never "no tags"
// or "no attributes": a selector evaluated without them would leave a role out of the
// steward's config.
func (s *ControllerService) stewardSelectorQuery(ctx context.Context, info *StewardInfo) (*fleet.MemoryQuery, error) {
	dna, err := s.currentDNA(ctx, info)
	if err != nil {
		return nil, err
	}
	info.DNA = dna // the caller's copy: it sees which DNA the selector is evaluated against
	var attrs map[string]string
	if dna != nil {
		attrs = sdna.WithPlatformArch(FlattenDNAFragments(dna.GetFragments()))
	} else {
		attrs = make(map[string]string)
	}
	if ts := s.TagStore(); ts != nil {
		tags, err := ts.Get(ctx, info.ID)
		if err != nil {
			return nil, fmt.Errorf("read controller tags: %w", err)
		}
		attrs = MergeControllerTags(attrs, tags)
	}
	return fleet.NewMemoryQuery(&singleStewardProvider{s: fleet.StewardData{
		ID:            info.ID,
		TenantID:      info.TenantID,
		DNAAttributes: attrs,
	}}), nil
}

// currentDNA returns the DNA that decides which layers of the configuration apply to info.
//
// For a steward that has a control connection to this node that is the DNA of its registry
// entry. For any other one it is the stored DNA: the entry can hold the DNA of an earlier
// time, because every node loads all stewards when it starts (LoadFromStorage), an entry
// stays when its steward leaves, and the DNA that a steward syncs through another node goes
// to the store only. When no DNA of it is stored, the entry answers. Right after a steward
// connects, its entry can still be an old one, until a heartbeat whose root differs requests
// a full sync. The registry entry is not changed, except for one marked dnaUnread
// (rereadUnreadDNA). Stored DNA that cannot be read is an error, never replaced by an older
// answer.
func (s *ControllerService) currentDNA(ctx context.Context, info *StewardInfo) (*common.DNA, error) {
	if info.dnaUnread {
		return s.rereadUnreadDNA(ctx, info.ID)
	}
	if s.ownedConnection(info.ID) != nil {
		return info.DNA, nil
	}
	stored := s.storedDNAOfOne(ctx, info.ID)
	if stored.Unreadable {
		return nil, fmt.Errorf("stored DNA of the steward cannot be read: %w", errFleetSourcesUnreadable)
	}
	if stored.DNA == nil {
		return info.DNA, nil
	}
	return stored.DNA, nil
}

// StewardMatchesSelector reports whether a role of tenantID with one of selectorExprs
// applies to stewardID. It uses the same evaluation as
// roleConfigAdapter.MatchingRoleFragments: the steward's current DNA and
// controller-stored tags decide (stewardSelectorQuery), and a role applies only to
// stewards whose recorded tenant is its own. A steward with no entry on this node, for
// example because it is attached to another node, is evaluated from its durable record
// (configurationSteward); one with neither matches nothing. A selector that names another
// tenant matches no steward.
//
// When no selector matches and one could not be decided, that is an error: the selector
// cannot be parsed, or this node does not know the DNA or the tags that decide it
// (selectorApplies). It is an error too when the steward's record, recorded tenant, stored
// DNA or tags cannot be read.
func (s *ControllerService) StewardMatchesSelector(ctx context.Context, tenantID, stewardID string, selectorExprs ...string) (bool, error) {
	info, exists, err := s.configurationSteward(ctx, stewardID)
	if err != nil {
		return false, err
	}
	if !exists || info.TenantID != tenantID {
		return false, nil
	}
	q, err := s.stewardSelectorQuery(ctx, info)
	if err != nil {
		return false, err
	}
	var undecided error
	for _, expr := range selectorExprs {
		filter, err := ParseRoleSelector(expr, tenantID)
		if errors.Is(err, ErrRoleSelectorOtherTenant) {
			continue
		}
		if err != nil {
			undecided = errors.Join(undecided, fmt.Errorf("parse selector: %w", err))
			continue
		}
		applies, err := s.selectorApplies(ctx, q, info, filter)
		if applies {
			return true, nil
		}
		undecided = errors.Join(undecided, err)
	}
	return false, undecided
}

// MergeControllerTags returns a copy of attrs with ctrlTags merged into the "tags" key.
// DNA-reported tags come first; controller-stored tags follow; duplicates are dropped.
// Never mutates the input map — attrs may alias FlattenDNAFragments output (fresh map per call).
func MergeControllerTags(attrs map[string]string, ctrlTags []string) map[string]string {
	if len(ctrlTags) == 0 {
		return attrs
	}
	merged := make(map[string]string, len(attrs)+1)
	for k, v := range attrs {
		merged[k] = v
	}
	seen := make(map[string]struct{})
	var all []string
	for _, t := range strings.Split(merged["tags"], ",") {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; !dup {
			seen[t] = struct{}{}
			all = append(all, t)
		}
	}
	for _, t := range ctrlTags {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; !dup {
			seen[t] = struct{}{}
			all = append(all, t)
		}
	}
	merged["tags"] = strings.Join(all, ",")
	return merged
}

// ConfigServiceOption configures optional dependencies for NewConfigurationServiceV2.
type ConfigServiceOption func(*configServiceOptions)

type configServiceOptions struct {
	gitSecretStore secretsiface.SecretStore
	gitWorkDir     string
}

// WithGitRouter enables git-sourced tenant config routing (Issue #4408). secretStore
// supplies git credentials at transport time; gitWorkDir is the base directory for
// cloned repositories. Without this option the constructed router only ever serves
// the controller store — storeForSource returns the controller store whenever
// either dependency is absent — so SyncTenantWithRemote silently no-ops for every
// tenant, which is the pre-Issue-#4408 (and still default) behavior.
func WithGitRouter(secretStore secretsiface.SecretStore, gitWorkDir string) ConfigServiceOption {
	return func(o *configServiceOptions) {
		o.gitSecretStore = secretStore
		o.gitWorkDir = gitWorkDir
	}
}

// FanoutCallback is invoked inside SetConfiguration after a successful ConfigStore write.
// tenantID matches the authenticated tenant that issued the write; cfgID is the steward
// config identifier. The callback must not block — hand off expensive work to a goroutine.
type FanoutCallback func(ctx context.Context, tenantID string, cfgID string)

// ConfigurationServiceV2 implements Epic 6 compliant Configuration service
// This replaces the in-memory storage with persistent ConfigStore
type ConfigurationServiceV2 struct {
	logger              logging.Logger
	configManager       *config.Manager
	rollbackManager     rollback.RollbackManager
	inheritanceResolver *config.InheritanceResolver
	validationManager   *config.ValidationManager
	controllerSvc       *ControllerService
	storageManager      *interfaces.StorageManager
	fanoutCallback      FanoutCallback
	callbackMu          sync.RWMutex
	routerCloser        func() // stops the router's background cache goroutine
	router              configroutingiface.ConfigSourceRouter

	domainRegistry *DirectoryDomainRegistry
	releaseMu      sync.RWMutex
	releaseHandler DirectoryDomainReleaseHandler
}

// NewConfigurationServiceV2 creates a new Epic 6 compliant Configuration service.
// A ConfigSourceRouter wrapping the storage manager's config and tenant stores is
// constructed here and injected into the InheritanceResolver so that SnapshotSources
// is called once per cascade (atomic source resolution, per story #1393).
// When controllerSvc is non-nil, cluster-policies cascade is enabled via a
// clusterRegistryAdapter that derives membership from the live in-memory fleet state
// (eventually consistent; see Issue #2425).
// Pass WithGitRouter to construct a git-capable router (Issue #4408) — required for
// configrouting.SyncService's periodic polling to reach a real git remote; without it
// the router only ever serves the controller store.
func NewConfigurationServiceV2(logger logging.Logger, storageManager *interfaces.StorageManager, controllerSvc *ControllerService, opts ...ConfigServiceOption) *ConfigurationServiceV2 {
	var options configServiceOptions
	for _, opt := range opts {
		opt(&options)
	}

	var router configroutingiface.ConfigSourceRouter
	if options.gitSecretStore != nil && options.gitWorkDir != "" {
		router = controllerrouter.NewControllerRouterWithGit(
			storageManager.GetConfigStore(),
			storageManager.GetTenantStore(),
			options.gitSecretStore,
			options.gitWorkDir,
			logger,
		)
	} else {
		router = controllerrouter.NewControllerRouter(
			storageManager.GetConfigStore(),
			storageManager.GetTenantStore(),
		)
	}

	var ir *config.InheritanceResolver
	if controllerSvc != nil {
		ir = config.NewInheritanceResolverWithRoles(
			router,
			storageManager.GetTenantStore(),
			&clusterRegistryAdapter{controllerSvc: controllerSvc, configStore: router},
			&roleConfigAdapter{
				controllerSvc: controllerSvc,
				configStore:   storageManager.GetConfigStore(),
				logger:        logger,
			},
		)
	} else {
		ir = config.NewInheritanceResolver(router, storageManager.GetTenantStore())
	}
	// The launcher declaration is written only by the launcher rollout routes, into the
	// raw config store (ADR-013 Amendment 1, point 4). Resolve it from there for every
	// tenant, including one whose other settings come from a git source, and never from
	// a git file, a cluster-policies document or a role fragment.
	ir = ir.WithLauncherDeclarationStore(storageManager.GetConfigStore())

	svc := &ConfigurationServiceV2{
		logger:              logger,
		configManager:       config.NewManagerWithStorageManager(storageManager),
		inheritanceResolver: ir,
		validationManager:   config.NewValidationManager(storageManager.GetConfigStore(), storageManager.GetTenantStore()),
		controllerSvc:       controllerSvc,
		storageManager:      storageManager,
		router:              router,
		domainRegistry:      NewDirectoryDomainRegistry(storageManager.GetConfigStore()),
	}
	if c, ok := router.(interface{ Close() }); ok {
		svc.routerCloser = c.Close
	}
	return svc
}

// ConfigSourceRouter returns the router backing this service, for wiring into
// configrouting.SyncService's periodic git-tenant polling (Issue #4408). The
// returned router is git-capable only when NewConfigurationServiceV2 was built
// with WithGitRouter.
func (s *ConfigurationServiceV2) ConfigSourceRouter() configroutingiface.ConfigSourceRouter {
	return s.router
}

// Close stops the router's background cache cleanup goroutine. Safe to call multiple times.
func (s *ConfigurationServiceV2) Close() {
	if s.routerCloser != nil {
		s.routerCloser()
	}
}

// SetRollbackManager wires the canonical rollback manager into the service.
func (s *ConfigurationServiceV2) SetRollbackManager(m rollback.RollbackManager) {
	s.rollbackManager = m
}

// SetAuditManager wires the controller's durable audit sink into the
// inheritance resolver, so a security-posture downgrade refused during
// cascade resolution (module_trust or script_signing — Issue #4324) is
// recorded via pkg/audit.Manager.RecordEvent. Optional: without it, refusals
// are still enforced and logged, just not durably audited (matches
// InheritanceResolver.WithAuditManager's nil-safe contract).
func (s *ConfigurationServiceV2) SetAuditManager(m *audit.Manager) {
	if s.inheritanceResolver != nil {
		s.inheritanceResolver.WithAuditManager(m)
	}
}

// RegisterFanoutCallback registers a callback that is invoked once, synchronously,
// after every successful ConfigStore write in SetConfiguration. The callback is
// unreachable from any other code path. Pass nil to deregister.
func (s *ConfigurationServiceV2) RegisterFanoutCallback(fn FanoutCallback) {
	s.callbackMu.Lock()
	defer s.callbackMu.Unlock()
	s.fanoutCallback = fn
}

// NoConfigurationMessage is the Status message GetConfiguration answers, with
// common.Status_NOT_FOUND, for a known steward that has no configuration at any
// level. It is a normal state, not a fault. GetConfiguration also answers
// NOT_FOUND with "Steward not found" for an unknown steward; callers compare
// against this message to tell the two apart.
const NoConfigurationMessage = "No configuration found for steward"

// GetConfiguration retrieves configuration for a specific steward using ConfigStore
func (s *ConfigurationServiceV2) GetConfiguration(ctx context.Context, req *controller.ConfigRequest) (*controller.ConfigResponse, error) {
	resp, _, err := s.GetConfigurationWithTenant(ctx, req)
	return resp, err
}

// GetConfigurationWithTenant is GetConfiguration and also returns the tenant whose
// configuration it resolved, "" when the response carries none.
func (s *ConfigurationServiceV2) GetConfigurationWithTenant(ctx context.Context, req *controller.ConfigRequest) (resp *controller.ConfigResponse, tenantID string, err error) {
	sanitizedModules := make([]string, len(req.Modules))
	for i, m := range req.Modules {
		sanitizedModules[i] = logging.SanitizeLogValue(m)
	}
	s.logger.Debug("Configuration request received", "steward_id", logging.SanitizeLogValue(req.StewardId), "modules", sanitizedModules)

	ctx, tenantID, refusal, err := s.configurationTenant(ctx, req.StewardId)
	if err != nil {
		return nil, "", err
	}
	if refusal != nil {
		return refusal, "", nil
	}

	effective, err := s.resolveEffective(ctx, tenantID, req.StewardId)
	if err != nil {
		// A storage fault is not "absent": serving a device-only config would
		// silently skip the tenant, cluster and role layers.
		s.logger.Error("Failed to resolve configuration fallback",
			"steward_id", logging.SanitizeLogValue(req.StewardId),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, "", fmt.Errorf("resolve configuration fallback: %w", err)
	}
	if effective == nil {
		s.logger.Debug(NoConfigurationMessage, "steward_id", logging.SanitizeLogValue(req.StewardId))
		return refusedConfig(common.Status_NOT_FOUND, NoConfigurationMessage), "", nil
	}

	// Filter configuration by requested modules if specified
	filteredConfig := s.filterConfigByModules(effective.Config, req.Modules)
	// Controller-kind resources are converged by the controller and never
	// delivered: a steward has no executor for them.
	filteredConfig = dropControllerKindResources(filteredConfig)

	// Convert Go struct to protobuf
	protoConfig, err := stewardtypes.ToProto(filteredConfig)
	if err != nil {
		s.logger.Error("Failed to convert configuration to protobuf", "steward_id", logging.SanitizeLogValue(req.StewardId), "error", err)
		return &controller.ConfigResponse{
			Status: &common.Status{
				Code:    common.Status_ERROR,
				Message: "Failed to serialize configuration",
			},
		}, "", nil
	}

	// Get version information from storage
	history, err := s.configManager.GetConfigurationHistory(ctx, tenantID, req.StewardId, 1)
	version := "unknown"
	if err == nil && len(history) > 0 {
		version = fmt.Sprintf("v%d", history[0].Version)
	}

	s.logger.Debug("Configuration retrieved successfully", "steward_id", logging.SanitizeLogValue(req.StewardId), "version", version)

	return &controller.ConfigResponse{
		Status: &common.Status{
			Code:    common.Status_OK,
			Message: "Configuration retrieved successfully",
		},
		Config:  &controller.SignedConfig{Config: protoConfig}, // Unsigned, QUIC handler will sign
		Version: version,
	}, tenantID, nil
}

// configurationTenant returns the tenant whose configuration GetConfiguration resolves
// for stewardID and the context to resolve it under (configurationReadContext), or the
// response that refuses the request. Per-steward config lives under the steward's own
// tenant, so the steward's recorded tenant decides, not the ctx tenant, which the
// mTLS-authenticated data-plane sync path does not set (Issue #1572). When the recorded
// tenant cannot be read it returns an error, so that a steward is not given the
// configuration of a tenant it may have left.
func (s *ConfigurationServiceV2) configurationTenant(ctx context.Context, stewardID string) (readCtx context.Context, tenantID string, refusal *controller.ConfigResponse, err error) {
	if s.controllerSvc == nil {
		// No substituted tenant: with neither a known steward nor a context tenant
		// there is nothing to resolve the configuration under.
		tenantID, _ = extractTenantID(ctx)
		if tenantID == "" {
			return ctx, "", refusedConfig(common.Status_NOT_FOUND, "Steward not found"), nil
		}
		return ctx, tenantID, nil, nil
	}

	stewardInfo, exists, err := s.controllerSvc.configurationSteward(ctx, stewardID)
	if err != nil {
		return ctx, "", nil, err
	}
	if !exists {
		s.logger.Warn("Configuration request from unknown steward", "steward_id", logging.SanitizeLogValue(stewardID))
		return ctx, "", refusedConfig(common.Status_NOT_FOUND, "Steward not found"), nil
	}

	// Cross-tenant guard: a caller presenting an explicit, non-empty tenant
	// context must be allowed to read the steward's tenant. The data-plane sync
	// path (steward authenticated by its mTLS CN) carries no tenant context and
	// is trusted to resolve to the steward's own tenant. (Issue #1572)
	readCtx, reqTenant, denied := s.configurationReadContext(ctx, stewardInfo.TenantID)
	if denied {
		s.logger.Warn("Configuration request cross-tenant access denied",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"steward_tenant", logging.SanitizeLogValue(stewardInfo.TenantID),
			"request_tenant", logging.SanitizeLogValue(reqTenant))
		return ctx, "", refusedConfig(common.Status_UNAUTHORIZED, "Cross-tenant access denied"), nil
	}
	if stewardInfo.TenantID == "" {
		return ctx, "", refusedConfig(common.Status_NOT_FOUND, "Steward not found"), nil
	}
	return readCtx, stewardInfo.TenantID, nil, nil
}

// refusedConfig is the GetConfiguration response that carries a status and no
// configuration.
func refusedConfig(code common.Status_Code, message string) *controller.ConfigResponse {
	return &controller.ConfigResponse{Status: &common.Status{Code: code, Message: message}}
}

// resolveEffective resolves the full tenant-cascade-merged effective config the
// controller serves to a steward (MSP→Client→Group→cluster→role→Device, child
// resources overriding parent resources of the same name — Issue #1722). It is the
// one effective-config function: GetConfiguration serves its result to the steward,
// and the directory verifier reads the same result to decide what that steward
// declares. (nil, nil) means no configuration exists at any level; any error is a
// genuine fault and must fail the caller closed.
func (s *ConfigurationServiceV2) resolveEffective(ctx context.Context, tenantID, stewardID string) (*config.EffectiveConfiguration, error) {
	effective, err := s.resolveCascade(ctx, tenantID, stewardID)
	if err != nil {
		// ResolveConfiguration walks the steward's tenant ancestor chain, which
		// requires the tenant to exist as a full tenant-hierarchy record. A
		// steward can be registered under a tenant that exists only as an
		// identifier — created from a registration token, never promoted to a
		// TenantData record — and such a tenant has no ancestor chain to walk.
		// Fall back to delivering the device-level config directly so SyncConfig
		// still serves the steward; the full cascade still applies whenever the
		// tenant hierarchy is known. (Issue #1722)
		effective, err = s.resolveDeviceLevelFallback(ctx, tenantID, stewardID, err)
		if err != nil {
			return nil, err
		}
		if effective == nil {
			return nil, nil
		}
	}
	if len(effective.Sources) == 0 {
		return nil, nil
	}
	return effective, nil
}

// StewardEffectiveDeclaredDomains returns the directory domains declared in the
// effective configuration delivered to stewardID, which is registered under
// tenantID. It reads through resolveEffective, the same function that serves the
// steward its configuration. When tenantID is not the steward's recorded tenant, or that
// cannot be read, it returns an error: the caller may hold a tenant the steward has left.
func (s *ConfigurationServiceV2) StewardEffectiveDeclaredDomains(ctx context.Context, tenantID, stewardID string) ([]string, error) {
	if s.controllerSvc != nil {
		info, known, err := s.controllerSvc.stewardInfoChecked(ctx, stewardID)
		if err != nil {
			return nil, err
		}
		if known && info.TenantID != tenantID {
			return nil, errStewardTenantChanged
		}
	}
	effective, err := s.resolveEffective(ctx, tenantID, stewardID)
	if err != nil || effective == nil {
		return nil, err
	}
	return DeclaredDirectoryDomains(effective.Config), nil
}

// resolveDeviceLevelFallback returns the steward's device-level configuration as an
// EffectiveConfiguration when the full tenant cascade cannot be resolved because the
// steward's tenant has no tenant-hierarchy record. cascadeErr is the error the full
// cascade returned. When the tenant does exist as a full record, the cascade error is
// a genuine fault that must not be masked: it is returned, wrapped, so the caller
// fails closed instead of reporting "no configuration". It returns (nil, nil) —
// leaving the caller to report NOT_FOUND — only when no device-level config is stored
// for a steward whose tenant has no hierarchy record. Only
// business.ErrTenantDoesNotExist means "no hierarchy record"; any other GetTenant
// error, or a device-level read error other than cfgconfig.ErrConfigNotFound, is
// returned so the caller fails closed. (Issues #1722, #5225, #7034)
func (s *ConfigurationServiceV2) resolveDeviceLevelFallback(ctx context.Context, tenantID, stewardID string, cascadeErr error) (*config.EffectiveConfiguration, error) {
	_, err := s.storageManager.GetTenantStore().GetTenant(ctx, tenantID)
	if err == nil {
		// The tenant exists as a full record, so the cascade failure is a real
		// error — do not paper over it with a device-only fallback, and do not
		// report it as "no configuration".
		return nil, fmt.Errorf("resolve configuration cascade: %w", cascadeErr)
	}
	if !errors.Is(err, business.ErrTenantDoesNotExist) {
		return nil, fmt.Errorf("read tenant record: %w", err)
	}

	deviceCfg, err := s.configManager.GetConfiguration(ctx, tenantID, stewardID)
	if err != nil {
		if errors.Is(err, cfgconfig.ErrConfigNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("read device configuration: %w", err)
	}

	return &config.EffectiveConfiguration{
		StewardID: stewardID,
		TenantID:  tenantID,
		Config:    deviceCfg,
		Sources: map[string]*config.InheritanceSource{
			"steward.config": {
				Level:    int(config.LevelDevice),
				TenantID: tenantID,
				Source:   "Device Configuration (tenant has no hierarchy record)",
			},
		},
		GeneratedAt: time.Now(),
	}, nil
}

// SetConfiguration stores a configuration for a specific steward using ConfigStore
func (s *ConfigurationServiceV2) SetConfiguration(ctx context.Context, tenantID, stewardID string, config *stewardtypes.StewardConfig) error {
	// Validate configuration before storing
	validationResult := s.validateConfiguration(ctx, tenantID, stewardID, config)
	if !validationResult.Valid {
		// Separate config-derived errors (safe to return) from infrastructure errors.
		// TENANT_LOOKUP_ERROR wraps a raw storage backend message that must not be
		// forwarded to the caller; it is logged here instead.
		vfe := &ValidationFailedError{}
		for _, e := range validationResult.Errors {
			if e.Code == "TENANT_LOOKUP_ERROR" {
				s.logger.Error("Infrastructure error during configuration validation",
					"tenant_id", logging.SanitizeLogValue(tenantID),
					"steward_id", logging.SanitizeLogValue(stewardID),
					"code", e.Code)
				continue
			}
			vfe.Errors = append(vfe.Errors, e)
		}
		if len(vfe.Errors) > 0 {
			return vfe
		}
		return fmt.Errorf("configuration validation failed: infrastructure error")
	}

	// Log validation warnings
	for _, warning := range validationResult.Warnings {
		s.logger.Warn("Configuration validation warning",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"field", logging.SanitizeLogValue(warning.Field),
			"message", logging.SanitizeLogValue(warning.Message))
	}

	// Register the directory domains this device cfg declares, and note the ones
	// it stops declaring. A domain claimed here is undone if the store fails.
	prevDomains, err := s.previousDeclaredDomains(ctx, tenantID, stewardID)
	if err != nil {
		return err
	}
	claim, err := s.claimDirectoryDomains(ctx, tenantID, stewardID, config)
	if err != nil {
		return err
	}

	// Store configuration. The read and the write are one atomic update so the
	// launcher declaration stored at this level is judged and carried forward against
	// what is stored at the moment of the write (ErrLauncherDeclarationManaged).
	requested := launcherDeclarationOf(config)
	inherited := s.effectiveLauncherDeclaration(ctx, tenantID, stewardID, requested)
	if err := s.configManager.UpdateConfiguration(ctx, tenantID, stewardID, config, func(current *cfgconfig.ConfigEntry) error {
		return carryLauncherDeclaration(current, config, requested, inherited)
	}); err != nil {
		s.undoClaim(ctx, claim)
		return fmt.Errorf("failed to store configuration: %w", err)
	}
	s.releaseDirectoryDomains(ctx, tenantID, stewardID, domainsRemoved(prevDomains, config))

	s.logger.Info("Configuration stored successfully",
		"tenant_id", logging.SanitizeLogValue(tenantID),
		"steward_id", logging.SanitizeLogValue(stewardID))

	s.callbackMu.RLock()
	cb := s.fanoutCallback
	s.callbackMu.RUnlock()
	if cb != nil {
		cb(ctx, tenantID, stewardID)
	}

	return nil
}

// GetEffectiveConfiguration returns the effective configuration with inheritance metadata.
//
// stewardID may be empty: the result is then the cascade of tenantID alone, e.g. for
// GET /api/v1/tenants/{id}/reboot-window. When stewardID names a steward with an entry on
// this node or a durable record, its recorded tenant decides (Issues #1572, #4346) and
// tenantID is not used; when that tenant cannot be read, an error is returned. For a
// steward with neither, tenantID is the tenant to resolve.
//
// In each case the caller must be allowed to read the tenant that is resolved: its own or,
// with a tenant scope, a descendant of it, and the read resolves under the scope of that
// tenant (configurationReadContext). The TenantID of the result names it.
func (s *ConfigurationServiceV2) GetEffectiveConfiguration(ctx context.Context, tenantID, stewardID string) (*config.EffectiveConfiguration, error) {
	if stewardID != "" && s.controllerSvc != nil {
		stewardInfo, exists, err := s.controllerSvc.configurationSteward(ctx, stewardID)
		if err != nil {
			return nil, err
		}
		if exists {
			tenantID = stewardInfo.TenantID
		}
	}
	readCtx, reqTenant, denied := s.configurationReadContext(ctx, tenantID)
	if denied {
		s.logger.Warn("Effective configuration request cross-tenant access denied",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"request_tenant", logging.SanitizeLogValue(reqTenant))
		if stewardID == "" {
			return nil, fmt.Errorf("cross-tenant access denied for tenant %s", logging.SanitizeLogValue(tenantID))
		}
		return nil, fmt.Errorf("cross-tenant access denied for steward %s", logging.SanitizeLogValue(stewardID))
	}
	return s.resolveCascade(readCtx, tenantID, stewardID)
}

// GetConfigStore returns the underlying config store for direct namespace access
// (e.g., reading cluster-policies or role-policies entries by key).
func (s *ConfigurationServiceV2) GetConfigStore() cfgconfig.ConfigStore {
	return s.storageManager.GetConfigStore()
}

// GetClusterDeclaredResources returns the resource configs stored in the
// cluster-policies/<clusterName> document for the given tenant. These are the
// resources declared to exist in the cluster (the "declared" side of the
// reconciliation comparison against the actual cluster registry).
//
// Returns nil resources (no error) when no cluster-policies document exists for
// the cluster — the caller treats this as an empty declared set, meaning
// only dead-owner and split-brain conditions can be detected (not create-coverage
// gaps). Only cfgconfig.ErrConfigNotFound means "absent"; any other store read
// error and any parse failure is returned (wrapped) so a storage fault is not
// mistaken for a cluster with no declared resources. (Issue #5225)
func (s *ConfigurationServiceV2) GetClusterDeclaredResources(ctx context.Context, tenantID, clusterName string) ([]stewardtypes.ResourceConfig, error) {
	key := &cfgconfig.ConfigKey{
		TenantID:  tenantID,
		Namespace: "cluster-policies",
		Name:      clusterName,
	}
	entry, err := s.storageManager.GetConfigStore().GetConfig(ctx, key)
	if err != nil {
		if errors.Is(err, cfgconfig.ErrConfigNotFound) {
			return nil, nil // not found is non-fatal; no declared resources
		}
		return nil, fmt.Errorf("reading cluster-policies/%s: %w", clusterName, err)
	}
	var cfg stewardtypes.StewardConfig
	if err := yaml.Unmarshal(entry.Data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing cluster-policies/%s: %w", clusterName, err)
	}
	return cfg.Resources, nil
}

// RollbackConfiguration performs configuration rollback via the canonical rollback manager.
func (s *ConfigurationServiceV2) RollbackConfiguration(ctx context.Context, request *config.RollbackRequest) (*config.RollbackResponse, error) {
	if s.rollbackManager == nil {
		return nil, fmt.Errorf("rollback manager not initialized")
	}

	s.logger.Info("Configuration rollback requested",
		"steward_id", logging.SanitizeLogValue(request.StewardID),
		"target_version", request.TargetVersion,
		"reason", logging.SanitizeLogValue(request.Reason))

	translated := s.translateRollbackRequest(request)
	op, err := s.rollbackManager.ExecuteRollback(ctx, translated)
	if err != nil {
		s.logger.Error("Configuration rollback failed",
			"steward_id", logging.SanitizeLogValue(request.StewardID),
			"target_version", request.TargetVersion,
			"error", err)
		return &config.RollbackResponse{
			Success:  false,
			Errors:   []string{err.Error()},
			Warnings: []string{},
		}, err
	}

	var errors []string
	if op.Result != nil {
		for _, f := range op.Result.Failures {
			errors = append(errors, f.Error)
		}
	}

	response := &config.RollbackResponse{
		RollbackID: op.ID,
		Success:    op.Status == rollback.RollbackStatusCompleted,
		Errors:     errors,
		Warnings:   []string{},
	}

	if response.Success {
		s.logger.Info("Configuration rollback successful",
			"steward_id", logging.SanitizeLogValue(request.StewardID),
			"rollback_id", op.ID)
	}

	return response, nil
}

// translateRollbackRequest maps a config.RollbackRequest to the canonical rollback.RollbackRequest.
// RollbackTo uses fmt.Sprintf("v%d", ...) — the git-backed rollback manager resolves version refs.
func (s *ConfigurationServiceV2) translateRollbackRequest(req *config.RollbackRequest) rollback.RollbackRequest {
	return rollback.RollbackRequest{
		TargetID:   req.StewardID,
		TargetType: rollback.TargetTypeSteward,
		RollbackTo: fmt.Sprintf("v%d", req.TargetVersion),
		Reason:     req.Reason,
		DryRun:     req.ValidateOnly,
		Options: rollback.RollbackOptions{
			SkipValidation: req.SkipValidation,
		},
	}
}

// ListConfigurations lists all configurations for a tenant
func (s *ConfigurationServiceV2) ListConfigurations(ctx context.Context, tenantID string) ([]*config.ConfigurationSummary, error) {
	return s.configManager.ListConfigurations(ctx, tenantID)
}

// DeleteConfiguration removes a stored steward configuration
func (s *ConfigurationServiceV2) DeleteConfiguration(ctx context.Context, tenantID, stewardID string) error {
	prevDomains, err := s.previousDeclaredDomains(ctx, tenantID, stewardID)
	if err != nil {
		return err
	}
	// A document that declares a launcher is not deleted: that would drop the
	// declaration outside the launcher rollout API (halt the rollout first). The check
	// and the delete are one atomic step, and a read failure deletes nothing.
	if err := s.configManager.DeleteConfigurationIf(ctx, tenantID, stewardID, refuseDeclaredLauncher); err != nil {
		return err
	}
	s.releaseDirectoryDomains(ctx, tenantID, stewardID, prevDomains)
	return nil
}

// GetConfigurationHistory retrieves version history for a configuration
func (s *ConfigurationServiceV2) GetConfigurationHistory(ctx context.Context, tenantID, stewardID string, limit int) ([]*config.ConfigurationVersion, error) {
	return s.configManager.GetConfigurationHistory(ctx, tenantID, stewardID, limit)
}

// validateBatchConfigurations validates every batch entry and then applies the
// launcher declaration rule to each (carryBatchLauncherDeclarations).
func (s *ConfigurationServiceV2) validateBatchConfigurations(ctx context.Context, configs []*config.BatchConfigurationEntry) error {
	for _, entry := range configs {
		validationResult := s.validateConfiguration(ctx, entry.TenantID, entry.StewardID, entry.Config)
		if !validationResult.Valid {
			var errorMessages []string
			for _, err := range validationResult.Errors {
				errorMessages = append(errorMessages, fmt.Sprintf("%s: %s", err.Field, err.Message))
			}
			return fmt.Errorf("validation failed for steward %s: %v", entry.StewardID, errorMessages)
		}
	}
	return s.carryBatchLauncherDeclarations(ctx, configs)
}

// carryBatchLauncherDeclarations applies the launcher declaration rule of
// SetConfiguration to every batch entry: no entry may set, change or drop a stored
// declaration. The batch store has no atomic read-modify-write, so each stored document
// is read just before the batch is written.
func (s *ConfigurationServiceV2) carryBatchLauncherDeclarations(ctx context.Context, configs []*config.BatchConfigurationEntry) error {
	for _, entry := range configs {
		current, err := s.storageManager.GetConfigStore().GetConfig(ctx,
			&cfgconfig.ConfigKey{TenantID: entry.TenantID, Namespace: "stewards", Name: entry.StewardID})
		if err != nil && !errors.Is(err, cfgconfig.ErrConfigNotFound) {
			return fmt.Errorf("failed to read configuration for steward %s: %w", entry.StewardID, err)
		}
		if err := carryLauncherDeclaration(current, entry.Config, launcherDeclarationOf(entry.Config), launcherDeclaration{}); err != nil {
			return fmt.Errorf("steward %s: %w", entry.StewardID, err)
		}
	}
	return nil
}

// BatchSetConfigurations stores multiple configurations atomically
func (s *ConfigurationServiceV2) BatchSetConfigurations(ctx context.Context, configs []*config.BatchConfigurationEntry) error {
	// Validate all configurations first, then apply the launcher declaration rule.
	if err := s.validateBatchConfigurations(ctx, configs); err != nil {
		return err
	}

	// Register declared directory domains entry by entry; the first failure undoes
	// every claim this call made.
	prevDomains := make([][]string, len(configs))
	var claims []*domainClaim
	undoAll := func() {
		for _, c := range claims {
			s.undoClaim(ctx, c)
		}
	}
	for i, entry := range configs {
		prev, err := s.previousDeclaredDomains(ctx, entry.TenantID, entry.StewardID)
		if err != nil {
			undoAll()
			return err
		}
		prevDomains[i] = prev
		claim, err := s.claimDirectoryDomains(ctx, entry.TenantID, entry.StewardID, entry.Config)
		if err != nil {
			undoAll()
			var vfe *ValidationFailedError
			if errors.As(err, &vfe) {
				return fmt.Errorf("validation failed for steward %s: %w", entry.StewardID, vfe)
			}
			return err
		}
		claims = append(claims, claim)
	}

	// Store all configurations in batch
	if err := s.configManager.BatchStoreConfigurations(ctx, configs); err != nil {
		undoAll()
		return fmt.Errorf("failed to store configurations in batch: %w", err)
	}
	for i, entry := range configs {
		s.releaseDirectoryDomains(ctx, entry.TenantID, entry.StewardID, domainsRemoved(prevDomains[i], entry.Config))
	}

	s.logger.Info("Batch configuration storage completed", "count", len(configs))
	return nil
}

// ValidateConfig validates a configuration using comprehensive validation
func (s *ConfigurationServiceV2) ValidateConfig(ctx context.Context, req *controller.ConfigValidationRequest) (*controller.ConfigValidationResponse, error) {
	s.logger.Debug("Configuration validation request received", "version", logging.SanitizeLogValue(req.Version))

	// No substituted tenant: validation runs under the caller's tenant or not at all.
	tenantID, ok := extractTenantID(ctx)
	if !ok {
		return nil, grpcstatus.Error(codes.InvalidArgument, "tenant context required for configuration validation")
	}

	// Parse configuration
	var stewardConfig stewardtypes.StewardConfig
	if err := json.Unmarshal(req.Config, &stewardConfig); err != nil {
		s.logger.Error("Failed to parse configuration for validation", "error", err)
		return &controller.ConfigValidationResponse{
			Status: &common.Status{
				Code:    common.Status_ERROR,
				Message: "Invalid configuration format",
			},
			Errors: []*controller.ValidationError{
				{
					Field:   "config",
					Message: fmt.Sprintf("JSON parsing error: %v", err),
					Level:   controller.ValidationError_CRITICAL,
					Code:    "JSON_PARSING_ERROR",
				},
			},
		}, nil
	}

	stewardID := "validation" // For validation-only requests

	// Use comprehensive validation framework
	validationResult := s.validateConfiguration(ctx, tenantID, stewardID, &stewardConfig)

	// Convert validation result to proto format
	var validationErrors []*controller.ValidationError
	for _, issue := range validationResult.Errors {
		protoLevel := s.convertValidationLevel(issue.Level)
		validationErrors = append(validationErrors, &controller.ValidationError{
			Field:      issue.Field,
			Message:    issue.Message,
			Level:      protoLevel,
			Code:       issue.Code,
			Suggestion: issue.Suggestion,
		})
	}

	for _, warning := range validationResult.Warnings {
		protoLevel := s.convertValidationLevel(warning.Level)
		validationErrors = append(validationErrors, &controller.ValidationError{
			Field:      warning.Field,
			Message:    warning.Message,
			Level:      protoLevel,
			Code:       warning.Code,
			Suggestion: warning.Suggestion,
		})
	}

	// Determine response status
	var status *common.Status
	if !validationResult.Valid {
		status = &common.Status{
			Code:    common.Status_ERROR,
			Message: "Configuration has critical errors that prevent operation",
		}
	} else if len(validationResult.Warnings) > 0 {
		status = &common.Status{
			Code:    common.Status_OK,
			Message: fmt.Sprintf("Configuration is valid with %d warnings", len(validationResult.Warnings)),
		}
	} else {
		status = &common.Status{
			Code:    common.Status_OK,
			Message: "Configuration is fully valid",
		}
	}

	s.logger.Debug("Configuration validation completed",
		"version", logging.SanitizeLogValue(req.Version),
		"valid", validationResult.Valid,
		"errors", len(validationResult.Errors),
		"warnings", len(validationResult.Warnings))

	return &controller.ConfigValidationResponse{
		Status: status,
		Errors: validationErrors,
		Metadata: map[string]string{
			"validation_timestamp": time.Now().Format(time.RFC3339),
			"total_issues":         fmt.Sprintf("%d", len(validationResult.Errors)+len(validationResult.Warnings)),
			"storage_provider":     s.storageManager.GetProviderName(),
			"tenant_id":            tenantID,
		},
	}, nil
}

// Helper methods

// filterConfigByModules filters configuration to include only requested modules
func (s *ConfigurationServiceV2) filterConfigByModules(config *stewardtypes.StewardConfig, modules []string) *stewardtypes.StewardConfig {
	if len(modules) == 0 {
		return config
	}

	// Create a set of requested modules
	moduleSet := make(map[string]bool)
	for _, module := range modules {
		moduleSet[module] = true
	}

	// Filter resources
	filteredConfig := *config
	filteredConfig.Resources = nil

	for _, resource := range config.Resources {
		if moduleSet[resource.Module] {
			filteredConfig.Resources = append(filteredConfig.Resources, resource)
		}
	}

	return &filteredConfig
}

// dropControllerKindResources returns config without the resources whose module
// runs on the controller (executors: [controller], e.g. the m365-entra-* modules).
// The input is not modified; it is returned as is when nothing is dropped.
func dropControllerKindResources(cfg *stewardtypes.StewardConfig) *stewardtypes.StewardConfig {
	if cfg == nil {
		return cfg
	}
	kept := make([]stewardtypes.ResourceConfig, 0, len(cfg.Resources))
	for _, r := range cfg.Resources {
		if moduleset.Contains(r.Module) {
			continue
		}
		kept = append(kept, r)
	}
	if len(kept) == len(cfg.Resources) {
		return cfg
	}
	out := *cfg
	out.Resources = kept
	return &out
}

// convertValidationLevel converts internal validation level to proto level
func (s *ConfigurationServiceV2) convertValidationLevel(level string) controller.ValidationError_Level {
	switch level {
	case "info":
		return controller.ValidationError_INFO
	case "warning":
		return controller.ValidationError_WARNING
	case "error":
		return controller.ValidationError_ERROR
	case "critical":
		return controller.ValidationError_CRITICAL
	default:
		return controller.ValidationError_ERROR
	}
}

// GetStorageStats returns storage statistics
func (s *ConfigurationServiceV2) GetStorageStats(ctx context.Context) (*cfgconfig.ConfigStats, error) {
	return s.configManager.GetConfigurationStats(ctx)
}

// tenantGuardDenies reports whether the caller in ctx may not act on a steward in
// stewardTenant (Issue #4665): a root-scoped or system-internal context (the
// data-plane sync path carries no caller) may; a tenant caller only in its own
// tenant; a context with no usable scope never. reqTenant names the caller's
// tenant for logging.
func tenantGuardDenies(ctx context.Context, stewardTenant string) (reqTenant string, denied bool) {
	tenant, unrestricted, ok := ctxkeys.TenantRestriction(ctx)
	switch {
	case !ok:
		return "(no tenant scope)", true
	case unrestricted:
		return "", false
	default:
		return tenant, tenant != stewardTenant
	}
}

// configurationReadContext decides whether the caller in ctx may read the configuration of
// stewardTenant, or of a steward in it, and returns the context to resolve it under. It is
// tenantGuardDenies, wider for reads only: a caller whose tenant scope is an ancestor of
// stewardTenant may read too (ADR-025, Decision 1). The config router refuses a tenant
// scope the documents of its descendants, so that caller's read resolves under the scope
// of stewardTenant. reqTenant names the caller's tenant for logging.
func (s *ConfigurationServiceV2) configurationReadContext(ctx context.Context, stewardTenant string) (readCtx context.Context, reqTenant string, denied bool) {
	reqTenant, denied = tenantGuardDenies(ctx, stewardTenant)
	if !denied || !s.ancestorScopeMayRead(ctx, stewardTenant) {
		return ctx, reqTenant, denied
	}
	return context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope(stewardTenant)), reqTenant, false
}

// ancestorScopeMayRead reports whether ctx carries the scope of a tenant above
// stewardTenant whose access extends to its descendants. The root tenant's does not
// (ADR-025, Decision 1), nor does one under an exact-tenant lock that excludes
// stewardTenant. A context with only a bare ctxkeys.TenantID never qualifies, and a failed
// tenant lookup refuses.
func (s *ConfigurationServiceV2) ancestorScopeMayRead(ctx context.Context, stewardTenant string) bool {
	scope, _ := ctx.Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if !scope.IsTenant() || scope.Path() == "" || ctxkeys.ExactTenantLockExcludes(ctx, stewardTenant) {
		return false
	}
	tenants := s.storageManager.GetTenantStore()
	caller, err := tenants.GetTenant(ctx, scope.Path())
	if err != nil {
		s.logger.Warn("Caller tenant lookup failed; denying",
			"request_tenant", logging.SanitizeLogValue(scope.Path()),
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	return caller.ParentID != "" &&
		tenantSubtreeContains(ctx, tenants.IsTenantAncestor, s.logger, scope.Path(), stewardTenant)
}
