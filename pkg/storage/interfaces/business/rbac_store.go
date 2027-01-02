// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package business defines business-data storage contracts for CFGMS
package business

import (
	"context"

	"github.com/cfgis/cfgms/api/proto/common"
)

// RBACStore defines storage interface for RBAC data persistence
// All RBAC modules use this interface - storage provider is chosen by controller
type RBACStore interface {
	// Permission management
	StorePermission(ctx context.Context, permission *common.Permission) error
	GetPermission(ctx context.Context, id string) (*common.Permission, error)
	ListPermissions(ctx context.Context, resourceType string) ([]*common.Permission, error)
	UpdatePermission(ctx context.Context, permission *common.Permission) error
	DeletePermission(ctx context.Context, id string) error

	// Role management
	StoreRole(ctx context.Context, role *common.Role) error
	GetRole(ctx context.Context, id string) (*common.Role, error)
	ListRoles(ctx context.Context, tenantID string) ([]*common.Role, error)
	UpdateRole(ctx context.Context, role *common.Role) error
	DeleteRole(ctx context.Context, id string) error
	// SetRoleQuerySet changes the query set of a role from previous to next and
	// nothing else, so it cannot overwrite a change of the role made at the same
	// time. next must not be empty. When the stored set is not previous it writes
	// nothing and returns ErrRoleQuerySetChanged.
	SetRoleQuerySet(ctx context.Context, roleID, previous, next string) error
	// SetRoleQueryLimit changes the query limit of a role from previous to next and
	// nothing else. next must pass ValidQueryLimit. When the stored limit is not
	// previous it writes nothing and returns ErrRoleQueryLimitChanged.
	SetRoleQueryLimit(ctx context.Context, roleID string, previous, next int32) error
	// UpdateRoleAndQuerySet is UpdateRole for a role that names a new query set.
	// It writes the whole role in one step, and only when the stored set is
	// previous; otherwise it returns ErrRoleQuerySetChanged.
	UpdateRoleAndQuerySet(ctx context.Context, role *common.Role, previous string) error

	// Query set management. StoreQuerySet creates the set when its Version is 1
	// and otherwise replaces the stored set of the same ID and tenant that has a
	// lower version; else it returns ErrQuerySetVersionConflict. A change writes
	// the version it read plus one, so of two changes from one version only the
	// first succeeds. A name that another set of the tenant has, ignoring letter
	// case, is ErrQuerySetNameTaken. GetQuerySet and DeleteQuerySet return ErrQuerySetNotFound. ListQuerySets returns the sets
	// owned by tenantID, or every set when tenantID is empty.
	//
	// A role stores the ID of its set (Role.query_set_id). StoreRole and
	// UpdateRole keep the stored ID when the role given names none, and
	// StoreBulkRoles, which only writes default roles, never changes it.
	//
	// The limit of a role (Role.query_limit) follows the same rules: a new role
	// that names none (0) is stored with DefaultQueryLimit, StoreRole, UpdateRole
	// and UpdateRoleAndQuerySet keep the stored limit for a role that names none,
	// and StoreBulkRoles never changes the limit of a stored role. A write of a
	// limit that CheckNamedQueryLimit refuses fails.
	//
	// A create in a tenant that holds MaxQuerySetsPerTenant sets is
	// ErrQuerySetLimit; the count and the write are one step, so concurrent creates
	// cannot pass it.
	StoreQuerySet(ctx context.Context, set *QuerySet) error
	GetQuerySet(ctx context.Context, id string) (*QuerySet, error)
	ListQuerySets(ctx context.Context, tenantID string) ([]*QuerySet, error)
	DeleteQuerySet(ctx context.Context, id string) error

	// Subject management
	//
	// A subject stores the ID of its own query set (Subject.query_set_id), empty
	// for none. A write that inserts a subject (StoreSubject, UpdateSubject,
	// StoreBulkSubjects) takes the value given. A write on a stored subject keeps
	// the stored value: only SetSubjectQuerySet changes it.
	StoreSubject(ctx context.Context, subject *common.Subject) error
	GetSubject(ctx context.Context, id string) (*common.Subject, error)
	ListSubjects(ctx context.Context, tenantID string, subjectType common.SubjectType) ([]*common.Subject, error)
	UpdateSubject(ctx context.Context, subject *common.Subject) error
	DeleteSubject(ctx context.Context, id string) error
	// SetSubjectQuerySet changes the own query set of a subject from previous to
	// next and nothing else. next is empty to take the set away. tenantID is the
	// tenant that the change was authorized for. When the stored subject is in
	// another tenant or its set is not previous, it writes nothing and returns
	// ErrSubjectQuerySetChanged. A subject that does not exist is a not-found error.
	SetSubjectQuerySet(ctx context.Context, subjectID, tenantID, previous, next string) error

	// Role assignment management
	StoreRoleAssignment(ctx context.Context, assignment *common.RoleAssignment) error
	GetRoleAssignment(ctx context.Context, id string) (*common.RoleAssignment, error)
	ListRoleAssignments(ctx context.Context, subjectID, roleID, tenantID string) ([]*common.RoleAssignment, error)
	DeleteRoleAssignment(ctx context.Context, subjectID, roleID, tenantID string) error

	// Bulk operations for initial setup
	StoreBulkPermissions(ctx context.Context, permissions []*common.Permission) error
	StoreBulkRoles(ctx context.Context, roles []*common.Role) error
	StoreBulkSubjects(ctx context.Context, subjects []*common.Subject) error

	// Query operations
	GetSubjectRoles(ctx context.Context, subjectID, tenantID string) ([]*common.Role, error)
	GetRolePermissions(ctx context.Context, roleID string) ([]*common.Permission, error)
	GetSubjectAssignments(ctx context.Context, subjectID, tenantID string) ([]*common.RoleAssignment, error)

	// Initialize and cleanup
	Initialize(ctx context.Context) error
	Close() error
}
