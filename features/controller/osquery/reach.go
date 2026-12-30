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
	// Set is the query set of the role as it is stored, nil when it does not exist.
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
	// queries. Without one, no raw query is allowed.
	RawTables []string
}

// Reach is what the roles of an account let it ask. The zero value reaches nothing.
type Reach struct {
	accountTenant string
	roles         []RoleReach
}

// NewReach returns the reach of an account of accountTenant with the roles. Each set is
// cut to what it grants now (Effective).
func NewReach(accountTenant string, roles []RoleReach) Reach {
	reach := Reach{accountTenant: accountTenant, roles: slices.Clone(roles)}
	for i, role := range reach.roles {
		if role.Set != nil {
			reach.roles[i].Set = Effective(role.Set)
		}
	}
	return reach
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

// For returns what the account may ask of the devices of deviceTenant: the sets of the
// roles that reach this tenant, added up. The tenant must be covered by the tenant of
// the account and by that of the role. When covers fails, nothing is granted.
func (r Reach) For(deviceTenant string, covers Covers) (Grant, error) {
	var grant Grant
	inAccount, err := covers(r.accountTenant, deviceTenant)
	if err != nil {
		return Grant{}, fmt.Errorf("failed to check the tenant of the account: %w", err)
	}
	if !inAccount {
		return Grant{}, nil
	}
	for _, role := range r.roles {
		if role.Set == nil {
			continue
		}
		if !role.System {
			reaches, err := covers(role.TenantID, deviceTenant)
			if err != nil {
				return Grant{}, fmt.Errorf("failed to check the tenant of a role: %w", err)
			}
			if !reaches {
				continue
			}
		}
		grant.add(role.Set)
	}
	return Grant{sortedSet(grant.FactKinds), sortedSet(grant.Tables), sortedSet(grant.RawTables)}, nil
}

func (g *Grant) add(set *business.QuerySet) {
	g.FactKinds = append(g.FactKinds, set.FactKinds...)
	g.Tables = append(g.Tables, set.Tables...)
	if set.AllowRaw {
		g.RawTables = append(g.RawTables, set.Tables...)
	}
}
