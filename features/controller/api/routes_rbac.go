// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"net/http"

	"github.com/gorilla/mux"
)

//duplication:justified features/controller/api/server.go -- the route table is one line for each route, and names the permission of each
func init() { RegisterRoutes(registerRBACRoutes) }

func registerRBACRoutes(s *Server, api *mux.Router) {
	// RBAC management endpoints
	rbac := api.PathPrefix("/rbac").Subrouter()

	// Permissions
	rbac.Handle("/permissions", s.requirePermission("rbac", "list-permissions")(http.HandlerFunc(s.handleListPermissions))).Methods("GET")
	rbac.Handle("/permissions/{id}", s.requirePermission("rbac", "read-permission")(http.HandlerFunc(s.handleGetPermission))).Methods("GET")

	// Roles
	rbac.Handle("/roles", s.requirePermission("rbac", "list-roles")(http.HandlerFunc(s.handleListRoles))).Methods("GET")
	rbac.Handle("/roles", s.requirePermission("rbac", "create-role")(http.HandlerFunc(s.handleCreateRole))).Methods("POST")
	rbac.Handle("/roles/{id}", s.requirePermission("rbac", "read-role")(http.HandlerFunc(s.handleGetRole))).Methods("GET")
	rbac.Handle("/roles/{id}", s.requirePermission("rbac", "update-role")(http.HandlerFunc(s.handleUpdateRole))).Methods("PUT")
	rbac.Handle("/roles/{id}", s.requirePermission("rbac", "delete-role")(http.HandlerFunc(s.handleDeleteRole))).Methods("DELETE")

	// The query set of a role, changed alone. It takes the permission, and so the
	// presence tap, of a role update.
	rbac.Handle("/roles/{id}/query-set", s.requirePermission("rbac", "update-role")(http.HandlerFunc(s.handleSetRoleQuerySet))).Methods("PUT")
	rbac.Handle("/roles/{id}/query-limit", s.requirePermission("rbac", "update-role")(http.HandlerFunc(s.handleSetRoleQueryLimit))).Methods("PUT")

	// Query sets
	rbac.Handle("/query-sets", s.requirePermission("rbac", "list-query-sets")(http.HandlerFunc(s.handleListQuerySets))).Methods("GET")
	rbac.Handle("/query-sets", s.requirePermission("rbac", "create-query-set")(http.HandlerFunc(s.handleCreateQuerySet))).Methods("POST")
	rbac.Handle("/query-sets/kinds", s.requirePermission("rbac", "list-query-sets")(http.HandlerFunc(s.handleListQueryFactKinds))).Methods("GET")
	rbac.Handle("/query-sets/{id}", s.requirePermission("rbac", "read-query-set")(http.HandlerFunc(s.handleGetQuerySet))).Methods("GET")
	rbac.Handle("/query-sets/{id}", s.requirePermission("rbac", "update-query-set")(http.HandlerFunc(s.handleUpdateQuerySet))).Methods("PUT")
	rbac.Handle("/query-sets/{id}", s.requirePermission("rbac", "delete-query-set")(http.HandlerFunc(s.handleDeleteQuerySet))).Methods("DELETE")

	// Opening a risky osquery table for a query set: a passkey ceremony, whose assertion
	// is the presence tap.
	rbac.Handle("/query-sets/{id}/tables/{table}/open/begin", s.requirePermission("rbac", "open-risky-table")(http.HandlerFunc(s.handleOpenTableBegin))).Methods("POST")
	rbac.Handle("/query-sets/{id}/tables/{table}/open/finish", s.requirePermission("rbac", "open-risky-table")(http.HandlerFunc(s.handleOpenTableFinish))).Methods("POST")

	// The own query set of an account. A change takes the permission, and so the
	// presence tap, of a change of the set of a role: who may decide what a role can
	// ask may decide it for an account.
	rbac.Handle("/subjects/{id}/query-set", s.requirePermission("rbac", "list-subject-roles")(http.HandlerFunc(s.handleGetSubjectQuerySet))).Methods("GET")
	rbac.Handle("/subjects/{id}/query-set", s.requirePermission("rbac", "update-role")(http.HandlerFunc(s.handleSetSubjectQuerySet))).Methods("PUT")

	// Subject role bindings
	rbac.Handle("/subjects/{id}/roles", s.requirePermission("rbac", "list-subject-roles")(http.HandlerFunc(s.handleGetSubjectRoles))).Methods("GET")
	rbac.Handle("/subjects/{id}/roles", s.requirePermission("rbac", "assign-role")(http.HandlerFunc(s.handleAssignSubjectRole))).Methods("POST")
	rbac.Handle("/subjects/{id}/roles/{role_id}", s.requirePermission("rbac", "revoke-role")(http.HandlerFunc(s.handleRevokeSubjectRole))).Methods("DELETE")
}
