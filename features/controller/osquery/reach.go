// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"fmt"
	"slices"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// RoleReach is what one role of an account brings to its questions.
type RoleReach struct {
	// TenantID is the tenant that owns the role. A system role has no owner.
	TenantID string
	// System marks a system role: it reaches as far as the account's own tenant.
	System bool
	// Set is the query set of the role as it is stored, nil when it does not exist. Of its
	// openings it has only those that a steward accepts now.
	Set *business.QuerySet
	// QueryLimit is the number of questions a minute.
	QueryLimit int32
}

// Covers reports whether tenantID is owner or a tenant below it.
type Covers func(owner, tenantID string) (bool, error)

// Grant is what an account may ask of the devices of one tenant. The lists are sorted
// and have no repeats. The zero value grants nothing.
type Grant struct {
	FactKinds []string
	// Tables are the tables of all the sets.
	Tables []string
	// RawTables are the tables a raw query may read: those of the sets that allow raw
	// queries. Without one, no raw query is allowed. A table that is risky on every
	// platform is in it only with an opening.
	RawTables []string
	// Openings has, for each table of RawTables that was opened, the opening for one of
	// those sets. The tenant of that set is the tenant of the devices or above it.
	Openings []GrantedOpening
}

// OwnSet is the own query set that an account names, apart from its roles.
type OwnSet struct {
	// Set is the set as it is stored, nil when it does not exist or the account may
	// not have it. Of its openings it has only those that a steward accepts now.
	Set *business.QuerySet
}

// Reach is what an account may ask, from its roles and its own set. The zero value
// reaches nothing.
type Reach struct {
	accountTenant string
	roles         []RoleReach
	own           *OwnSet
}

// NewReach returns the reach of an account of accountTenant with the roles and its own
// set, nil for none. Each set is cut to what it grants now (Effective).
func NewReach(accountTenant string, roles []RoleReach, own *OwnSet) Reach {
	reach := Reach{accountTenant: accountTenant, roles: slices.Clone(roles)}
	for i, role := range reach.roles {
		if role.Set != nil {
			reach.roles[i].Set = Effective(role.Set)
		}
	}
	if own != nil {
		reach.own = &OwnSet{}
		if own.Set != nil {
			reach.own.Set = Effective(own.Set)
		}
	}
	return reach
}

// countingSets is the rule of which query sets count in one tenant, from the roles of
// the account that reach the tenant. Without an own set, the sets of those roles count.
// With an own set, that set counts alone, in place of the sets of the roles, in a
// tenant that at least one role reaches. It counts in no other tenant, and an own set
// that is not usable grants nothing: the sets of the roles never stand in for it.
func countingSets(own *OwnSet, reaching []RoleReach) []*business.QuerySet {
	var sets []*business.QuerySet
	switch {
	case own == nil:
		for _, role := range reaching {
			if role.Set != nil {
				sets = append(sets, role.Set)
			}
		}
	case len(reaching) > 0 && own.Set != nil:
		sets = append(sets, own.Set)
	}
	return sets
}

// QueryLimit returns the highest limit of the roles, 0 without a role. It does not
// depend on the tenant of a device or on the set of the role.
func (r Reach) QueryLimit() int32 {
	var limit int32
	for _, role := range r.roles {
		limit = max(limit, role.QueryLimit)
	}
	return limit
}

// For returns what the account may ask of the devices of deviceTenant: the sets that
// countingSets names for the roles that reach this tenant, added up. The tenant must be
// covered by the tenant of the account and by that of the role. When covers fails,
// nothing is granted.
func (r Reach) For(deviceTenant string, covers Covers) (Grant, error) {
	reaching, err := r.reaching(deviceTenant, covers)
	if err != nil {
		return Grant{}, err
	}
	var grant Grant
	for _, set := range countingSets(r.own, reaching) {
		if set, err = openingsInTenant(set, deviceTenant, covers); err != nil {
			return Grant{}, err
		}
		grant.add(set)
	}
	return Grant{
		FactKinds: sortedSet(grant.FactKinds), Tables: sortedSet(grant.Tables), RawTables: sortedSet(grant.RawTables),
		Openings: oneForEachTable(grant.Openings),
	}, nil
}

// openingsInTenant returns set without its openings when the tenant that owns it is not
// above deviceTenant. A steward cannot know whether it is, so it is decided here before an
// opening is sent.
func openingsInTenant(set *business.QuerySet, deviceTenant string, covers Covers) (*business.QuerySet, error) {
	if len(set.Openings) == 0 {
		return set, nil
	}
	covered, err := covers(set.TenantID, deviceTenant)
	if err != nil {
		return nil, fmt.Errorf("failed to check the tenant of a query set: %w", err)
	}
	if covered {
		return set, nil
	}
	unopened := *set
	unopened.Openings = nil
	return Effective(&unopened), nil
}

// reaching returns the roles of the account that reach the devices of deviceTenant.
func (r Reach) reaching(deviceTenant string, covers Covers) ([]RoleReach, error) {
	inAccount, err := covers(r.accountTenant, deviceTenant)
	if err != nil {
		return nil, fmt.Errorf("failed to check the tenant of the account: %w", err)
	}
	if !inAccount {
		return nil, nil
	}
	var reaching []RoleReach
	for _, role := range r.roles {
		if !role.System {
			reaches, err := covers(role.TenantID, deviceTenant)
			if err != nil {
				return nil, fmt.Errorf("failed to check the tenant of a role: %w", err)
			}
			if !reaches {
				continue
			}
		}
		reaching = append(reaching, role)
	}
	return reaching, nil
}

func (g *Grant) add(set *business.QuerySet) {
	g.FactKinds = append(g.FactKinds, set.FactKinds...)
	g.Tables = append(g.Tables, set.Tables...)
	if set.AllowRaw {
		g.RawTables = append(g.RawTables, set.Tables...)
		g.Openings = append(g.Openings, openingsOf(set)...)
	}
}
