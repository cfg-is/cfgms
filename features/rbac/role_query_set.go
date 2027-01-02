// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package rbac

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// roleReloadTimeout bounds the reload of a role or a subject after its query set or
// limit was changed.
const roleReloadTimeout = 10 * time.Second

// SetRoleQuerySet changes the query set of a role from previous to next and nothing
// else. Unlike UpdateRole it writes no other field, so a permission change made at the
// same time, on this node or another, is kept. When the role does not hold previous it
// returns business.ErrRoleQuerySetChanged.
//
// An error means that nothing was changed. The reload of this node's memory after the
// write does not depend on ctx, and its failure is only logged: a reader of the query
// set reads the store.
func (m *Manager) SetRoleQuerySet(ctx context.Context, roleID, previous, next string) error {
	return m.changeRole(ctx, roleID, "query set", func() error {
		return m.rbacStore.SetRoleQuerySet(ctx, roleID, previous, next)
	})
}

// SetRoleQueryLimit is SetRoleQuerySet for the query limit of a role. When the role
// does not have the limit previous it returns business.ErrRoleQueryLimitChanged.
func (m *Manager) SetRoleQueryLimit(ctx context.Context, roleID string, previous, next int32) error {
	return m.changeRole(ctx, roleID, "query limit", func() error {
		return m.rbacStore.SetRoleQueryLimit(ctx, roleID, previous, next)
	})
}

// changeRole makes a change of one field of a role in the store and then reloads the
// role into this node's memory. changed names the field in the log.
func (m *Manager) changeRole(ctx context.Context, roleID, changed string, change func() error) error {
	return m.changeStored(ctx, "role", roleID, changed, change, m.ReloadRole)
}

// SetSubjectQuerySet changes the own query set of a subject of tenantID from previous
// to next, empty for none, and nothing else. When the subject does not hold previous or
// is not in tenantID it returns business.ErrSubjectQuerySetChanged. An error means that nothing was
// changed, as for SetRoleQuerySet.
func (m *Manager) SetSubjectQuerySet(ctx context.Context, subjectID, tenantID, previous, next string) error {
	return m.changeStored(ctx, "subject", subjectID, "query set", func() error {
		return m.rbacStore.SetSubjectQuerySet(ctx, subjectID, tenantID, previous, next)
	}, m.ReloadSubject)
}

// changeStored makes a change of one field of a record in the store and then reloads
// the record into this node's memory. record and changed name them in the log.
func (m *Manager) changeStored(ctx context.Context, record, id, changed string,
	change func() error, reload func(context.Context, string) error) error {
	if m.rbacStore == nil {
		return errors.New("no RBAC store")
	}
	if err := change(); err != nil {
		return err
	}
	reloadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), roleReloadTimeout)
	defer cancel()
	if err := reload(reloadCtx, id); err != nil {
		slog.Warn("rbac: failed to reload a record after it was changed",
			"record", record,
			"changed", changed,
			"id", logging.SanitizeLogValue(id),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	return nil
}

// UpdateRoleAndQuerySet is UpdateRole for a role that names a new query set. The whole
// change is made only while the stored set is previous; otherwise the error is
// business.ErrRoleQuerySetChanged.
func (m *Manager) UpdateRoleAndQuerySet(ctx context.Context, role *common.Role, previous string) error {
	if m.rbacStore == nil {
		return errors.New("no RBAC store")
	}
	return m.updateRole(ctx, role, func() error { return m.rbacStore.UpdateRoleAndQuerySet(ctx, role, previous) })
}

// DeleteQuerySetsByTenant removes the custom query sets of a tenant. It goes on after a
// set that cannot be deleted, and returns the errors.
func (m *Manager) DeleteQuerySetsByTenant(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return errors.New("tenantID must not be empty")
	}
	if m.rbacStore == nil {
		return nil
	}
	ctx = ctxkeys.WithSystem(ctx)
	sets, err := m.rbacStore.ListQuerySets(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("failed to list query sets for tenant %s: %w", tenantID, err)
	}
	var failed error
	for _, set := range sets {
		if err := m.rbacStore.DeleteQuerySet(ctx, set.ID); err != nil && !errors.Is(err, business.ErrQuerySetNotFound) {
			failed = errors.Join(failed, fmt.Errorf("failed to delete query set %s: %w", set.ID, err))
		}
	}
	return failed
}
