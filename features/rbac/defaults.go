// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package rbac

import (
	"github.com/cfgis/cfgms/api/proto/common"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Default system permissions aligned with CFGMS architecture
var DefaultPermissions = []*common.Permission{
	// Steward Management Permissions
	{
		Id:           "steward.register",
		Name:         "Register Steward",
		Description:  "Allow steward to register with the controller",
		ResourceType: "steward",
		Actions:      []string{"create"},
	},
	{
		Id:           "steward.heartbeat",
		Name:         "Send Heartbeat",
		Description:  "Allow steward to send heartbeat to controller",
		ResourceType: "steward",
		Actions:      []string{"update"},
	},
	{
		Id:           "steward.dna.sync",
		Name:         "Sync DNA",
		Description:  "Allow steward to sync DNA with controller",
		ResourceType: "steward",
		Actions:      []string{"create", "update"},
	},
	{
		Id:           "steward.read",
		Name:         "Read Steward",
		Description:  "Read steward information and status",
		ResourceType: "steward",
		Actions:      []string{"read"},
	},
	{
		Id:           "steward.manage",
		Name:         "Manage Steward",
		Description:  "Full management of steward instances",
		ResourceType: "steward",
		Actions:      []string{"create", "read", "update", "delete"},
	},
	{
		Id:           "steward.decommission",
		Name:         "Decommission Steward",
		Description:  "Permanently decommission a steward from the fleet (tombstones the record; requires mTLS)",
		ResourceType: "steward",
		Actions:      []string{"delete"},
	},
	{
		Id:           "steward.rotate-credentials",
		Name:         "Rotate Steward Credentials",
		Description:  "Revoke a steward's client certificates and archive it so the next refresh needs approval (ADR-034 §5)",
		ResourceType: "steward",
		Actions:      []string{"rotate-credentials"},
	},
	{
		Id:           "steward.move-identity",
		Name:         "Move Steward Identity",
		Description:  "Move a steward identity to a queued copy on another machine and revoke the previous certificates (ADR-034 §5)",
		ResourceType: "steward",
		Actions:      []string{"move-identity"},
	},
	{
		Id:           "steward.tamper-restore",
		Name:         "Restore Tampered Steward",
		Description:  "Return a tampered steward to trusted once it no longer reports a fault",
		ResourceType: "steward",
		Actions:      []string{"tamper-restore"},
	},
	{
		Id:           "steward.tamper-ban",
		Name:         "Ban Tampered Steward",
		Description:  "Revoke the identity of a tampered steward so it is refused from then on",
		ResourceType: "steward",
		Actions:      []string{"tamper-ban"},
	},
	{
		Id:           "steward.tamper-repair",
		Name:         "Repair Tampered Steward",
		Description:  "Repair and restore a tampered steward, approving any local data it would lose",
		ResourceType: "steward",
		Actions:      []string{"tamper-repair"},
	},

	// Configuration Management Permissions
	{
		Id:           "config.read",
		Name:         "Read Configuration",
		Description:  "Read configuration data",
		ResourceType: "configuration",
		Actions:      []string{"read"},
	},
	{
		Id:           "config.validate",
		Name:         "Validate Configuration",
		Description:  "Validate configuration data",
		ResourceType: "configuration",
		Actions:      []string{"read"},
	},
	{
		Id:           "config.create",
		Name:         "Create Configuration",
		Description:  "Create new configuration data",
		ResourceType: "configuration",
		Actions:      []string{"create"},
	},
	{
		Id:           "config.update",
		Name:         "Update Configuration",
		Description:  "Update existing configuration data",
		ResourceType: "configuration",
		Actions:      []string{"update"},
	},
	{
		Id:           "config.delete",
		Name:         "Delete Configuration",
		Description:  "Delete configuration data",
		ResourceType: "configuration",
		Actions:      []string{"delete"},
	},
	{
		Id:           "config.status.report",
		Name:         "Report Configuration Status",
		Description:  "Report configuration execution status",
		ResourceType: "configuration",
		Actions:      []string{"create", "update"},
	},
	{
		Id:           "steward.event.log",
		Name:         "Emit Steward Event Log",
		Description:  "Allow steward to stream event log entries to the controller; grants emit-only access with no read capability",
		ResourceType: "steward",
		Actions:      []string{"create"},
	},

	// Tenant Management Permissions
	{
		Id:           "tenant.read",
		Name:         "Read Tenant",
		Description:  "Read tenant information",
		ResourceType: "tenant",
		Actions:      []string{"read"},
	},
	{
		Id:           "tenant.create",
		Name:         "Create Tenant",
		Description:  "Create new tenant",
		ResourceType: "tenant",
		Actions:      []string{"create"},
	},
	{
		Id:           "tenant.manage",
		Name:         "Manage Tenant",
		Description:  "Full tenant management",
		ResourceType: "tenant",
		Actions:      []string{"create", "read", "update", "delete"},
	},
	{
		Id:           "tenant.delete",
		Name:         "Request Tenant Deletion",
		Description:  "Request deletion of a fully-suspended tenant subtree and cancel an in-flight deletion request (ADR-027 Decisions 3-4)",
		ResourceType: "tenant",
		Actions:      []string{"delete"},
	},
	{
		Id:           "tenant.approve-delete",
		Name:         "Approve Tenant Deletion",
		Description:  "Dual-control approval of a tenant deletion after the hold period elapses (ADR-027 Decision 4); requires user-presence proof",
		ResourceType: "tenant",
		Actions:      []string{"delete"},
	},

	// Notification settings (Issue #4710)
	{
		Id:           "notification.configure",
		Name:         "Configure Email Delivery",
		Description:  "Read email delivery settings, set the SMTP credential and send a test message (controller-wide, root-scoped, AssuranceStrong)",
		ResourceType: "notification",
		Actions:      []string{"configure"},
	},

	// RBAC Management Permissions
	{
		Id:           "rbac.role.read",
		Name:         "Read Roles",
		Description:  "Read role information",
		ResourceType: "rbac",
		Actions:      []string{"read"},
	},
	{
		Id:           "rbac.role.manage",
		Name:         "Manage Roles",
		Description:  "Create, update, and delete roles",
		ResourceType: "rbac",
		Actions:      []string{"create", "read", "update", "delete"},
	},
	{
		Id:           "rbac.permission.read",
		Name:         "Read Permissions",
		Description:  "Read permission information",
		ResourceType: "rbac",
		Actions:      []string{"read"},
	},
	{
		Id:           "rbac.assignment.manage",
		Name:         "Manage Role Assignments",
		Description:  "Assign and revoke roles",
		ResourceType: "rbac",
		Actions:      []string{"create", "read", "update", "delete"},
	},

	// Module Management Permissions
	{
		Id:           "module.execute",
		Name:         "Execute Module",
		Description:  "Execute configuration modules",
		ResourceType: "module",
		Actions:      []string{"execute"},
	},
	{
		Id:           "module.read",
		Name:         "Read Module",
		Description:  "Read module information and status",
		ResourceType: "module",
		Actions:      []string{"read"},
	},

	// Terminal Management Permissions
	{
		Id:           "terminal.session.create",
		Name:         "Create Terminal Session",
		Description:  "Create new terminal sessions",
		ResourceType: "terminal",
		Actions:      []string{"create"},
	},
	{
		Id:           "terminal.session.read",
		Name:         "Read Terminal Sessions",
		Description:  "View terminal session information and status",
		ResourceType: "terminal",
		Actions:      []string{"read"},
	},
	{
		Id:           "terminal.session.terminate",
		Name:         "Terminate Terminal Sessions",
		Description:  "Terminate active terminal sessions",
		ResourceType: "terminal",
		Actions:      []string{"delete"},
	},
	{
		Id:           "terminal.session.monitor",
		Name:         "Monitor Terminal Sessions",
		Description:  "Real-time monitoring of terminal sessions",
		ResourceType: "terminal",
		Actions:      []string{"read"},
	},
	{
		Id:           "terminal.recording.read",
		Name:         "Read Terminal Recordings",
		Description:  "Access terminal session recordings",
		ResourceType: "terminal",
		Actions:      []string{"read"},
	},
	{
		Id:           "terminal.admin",
		Name:         "Terminal Administration",
		Description:  "Full terminal system administration",
		ResourceType: "terminal",
		Actions:      []string{"create", "read", "update", "delete", "execute"},
	},

	// System Administration Permissions
	{
		Id:           "system.admin",
		Name:         "System Administration",
		Description:  "Full system administration access",
		ResourceType: "system",
		Actions:      []string{"create", "read", "update", "delete", "execute"},
	},

	// Emergency Access Permissions
	// emergency.break-glass authorises break-glass emergency access on system resources only.
	// Must never be granted to non-emergency roles.
	{
		Id:           "emergency.break-glass",
		Name:         "Emergency Break-Glass Access",
		Description:  "Authorises emergency break-glass access on system resources only. Must never be granted to non-emergency roles.",
		ResourceType: "system",
		Actions:      []string{"emergency.access"},
	},

	// ADR-025 Decision 2(b): tenant.crossing-break-glass authorises a root-scoped
	// SaaS-operator principal (Amendment 1 A1.3) to cross the root<->MSP boundary
	// (Decision 1) into a specific MSP tenant it does not otherwise have access to.
	// Deliberately a separate permission from emergency.break-glass above — that one
	// is scoped to system resources only and must never be extended to reach a
	// tenant's own configuration or data.
	{
		Id:           "tenant.crossing-break-glass",
		Name:         "Tenant-Crossing Break-Glass Access",
		Description:  "Authorises a justified, time-boxed break-glass elevation across the ADR-025 root<->MSP tenant boundary. Must never be granted to non-emergency roles.",
		ResourceType: "tenant",
		Actions:      []string{"crossing.break-glass"},
	},
	{
		Id:           "tenant.crossing-approve-break-glass",
		Name:         "Tenant-Crossing Break-Glass Approval",
		Description:  "Authorises approving another root-scoped operator's pending break-glass invocation across the ADR-025 root<->MSP tenant boundary.",
		ResourceType: "tenant",
		Actions:      []string{"crossing.approve-break-glass"},
	},

	// Reboot Window Permissions (ADR-026 decision 3: distinct from config.update)
	{
		Id:           "reboot_window.read",
		Name:         "Read Reboot Window",
		Description:  "Read reboot_window configuration and the resolved next occurrence for a tenant or steward",
		ResourceType: "reboot_window",
		Actions:      []string{"read"},
	},
	{
		Id:           "reboot_window.override",
		Name:         "Override Reboot Window",
		Description:  "Create or update reboot_window configuration at tenant or device level; intentionally distinct from config.update (ADR-026 decision 3)",
		ResourceType: "reboot_window",
		Actions:      []string{"create", "update"},
	},

	// Rollback Permissions
	{
		Id:           "rollback.emergency",
		Name:         "Emergency Rollback",
		Description:  "Perform emergency configuration rollback without the normal approval flow",
		ResourceType: "rollback",
		Actions:      []string{"emergency"},
	},
	{
		Id:           "rollback.msp",
		Name:         "MSP-Level Rollback",
		Description:  "Perform configuration rollback at MSP scope",
		ResourceType: "rollback",
		Actions:      []string{"rollback"},
	},
}

// Default system roles that combine permissions logically
var DefaultRoles = []*common.Role{
	// System Roles (tenant_id empty for system-wide)
	{
		Id:          "system.admin",
		Name:        "System Administrator",
		Description: "Full system administration privileges",
		PermissionIds: []string{
			"system.admin",
			"tenant.manage",
			"rbac.role.manage",
			"rbac.permission.read",
			"rbac.assignment.manage",
		},
		IsSystemRole: true,
		QuerySetId:   business.DefaultQuerySetID,
		QueryLimit:   business.DefaultQueryLimit,
		TenantId:     "", // System-wide role
	},
	{
		Id:          "steward.service",
		Name:        "Steward Service Account",
		Description: "Permissions for steward instances to operate",
		PermissionIds: []string{
			"steward.register",
			"steward.heartbeat",
			"steward.dna.sync",
			"config.read",
			"config.validate",
			"config.status.report",
			"steward.event.log",
			"module.execute",
		},
		IsSystemRole: true,
		QuerySetId:   business.DefaultQuerySetID,
		QueryLimit:   business.DefaultQueryLimit,
		TenantId:     "", // System-wide role
	},
	{
		Id:          "agent.dev",
		Name:        "Agent Developer",
		Description: "Least-privilege read-only role for dev agent containers bound to agent-test sub-tenants; includes config.validate but no write or admin permissions",
		PermissionIds: []string{
			"steward.read",
			"config.read",
			"module.read",
			"tenant.read",
			"config.validate",
		},
		IsSystemRole: true,
		QuerySetId:   business.DefaultQuerySetID,
		QueryLimit:   business.DefaultQueryLimit,
		TenantId:     "", // System-wide; assignment is scoped to a tenant via RoleAssignment.TenantId
	},

	// Tenant Roles (will be created per tenant)
	{
		Id:          "tenant.admin",
		Name:        "Tenant Administrator",
		Description: "Full administration within tenant scope",
		PermissionIds: []string{
			"steward.read",
			"steward.manage",
			"config.create",
			"config.read",
			"config.update",
			"config.delete",
			"config.validate",
			"module.read",
			"rbac.role.read",
			"rbac.assignment.manage",
			"tenant.read",
			"terminal.session.create",
			"terminal.session.read",
			"terminal.session.terminate",
			"terminal.session.monitor",
			"terminal.recording.read",
			"terminal.admin",
		},
		IsSystemRole: false, // Tenant-specific role template
		QuerySetId:   business.DefaultQuerySetID,
		QueryLimit:   business.DefaultQueryLimit,
	},
	{
		Id:          "tenant.operator",
		Name:        "Tenant Operator",
		Description: "Operations and monitoring within tenant scope",
		PermissionIds: []string{
			"steward.read",
			"config.read",
			"config.validate",
			"config.status.report",
			"module.read",
			"tenant.read",
			"terminal.session.create",
			"terminal.session.read",
			"terminal.session.monitor",
			"terminal.recording.read",
		},
		IsSystemRole: false, // Tenant-specific role template
		QuerySetId:   business.DefaultQuerySetID,
		QueryLimit:   business.DefaultQueryLimit,
	},
	{
		Id:          "tenant.viewer",
		Name:        "Tenant Viewer",
		Description: "Read-only access within tenant scope",
		PermissionIds: []string{
			"steward.read",
			"config.read",
			"module.read",
			"tenant.read",
			"rbac.role.read",
			"terminal.session.read",
			"terminal.recording.read",
		},
		IsSystemRole: false, // Tenant-specific role template
		QuerySetId:   business.DefaultQuerySetID,
		QueryLimit:   business.DefaultQueryLimit,
	},
	{
		Id:          "tenant.agent",
		Name:        "Tenant Agent",
		Description: "Read-only access within tenant scope for an agent account, with a question limit for machine speed",
		PermissionIds: []string{
			"steward.read",
			"config.read",
			"module.read",
			"tenant.read",
		},
		IsSystemRole: false, // Tenant-specific role template
		QuerySetId:   business.AgentDefaultQuerySetID,
		QueryLimit:   business.AgentQueryLimit,
	},
}

// GetSystemRoles returns roles that are system-wide
func GetSystemRoles() []*common.Role {
	var systemRoles []*common.Role
	for _, role := range DefaultRoles {
		if role.IsSystemRole {
			systemRoles = append(systemRoles, role)
		}
	}
	return systemRoles
}

// GetTenantRoleTemplates returns role templates for tenant-specific roles
func GetTenantRoleTemplates() []*common.Role {
	var tenantRoles []*common.Role
	for _, role := range DefaultRoles {
		if !role.IsSystemRole {
			tenantRoles = append(tenantRoles, role)
		}
	}
	return tenantRoles
}

// CreateTenantRole creates a tenant-specific role from a template
func CreateTenantRole(template *common.Role, tenantID string) *common.Role {
	return &common.Role{
		Id:            tenantID + "." + template.Id,
		Name:          template.Name,
		Description:   template.Description,
		PermissionIds: template.PermissionIds,
		IsSystemRole:  false,
		TenantId:      tenantID,
		QuerySetId:    template.QuerySetId,
		QueryLimit:    template.QueryLimit,
	}
}
