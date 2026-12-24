// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// An account and its RBAC subject. Every account has a subject whose ID is the account
// ID, so that roles can be assigned to it. The account is the authority on the tenant;
// the subject follows it. Permissions of an account come from its own list, never from
// the subject's roles: hasPermission does not read them, and the subject is marked
// (rbac.MarkAccountSubject) so that the RBAC manager answers no permission for it.
package api

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// errAccountSubjectNoTenant refuses a subject with an empty tenant: a root-scope
// account's subject needs the deployment's root tenant to be resolved.
var errAccountSubjectNoTenant = errors.New("the account's tenant could not be resolved")

// ensureAccountSubject stores the RBAC subject of acct, or brings it in line with acct,
// and reports whether it created a subject that did not exist. It is idempotent and
// gives no role to anybody.
//
// A subject in another tenant (a reset can move an account) is removed with all its
// role assignments and stored again in the account's tenant: an assignment never
// follows an account into another tenant.
//
// The writes use a system context: the caller was authorized for the account by the
// route that changes it.
func (s *Server) ensureAccountSubject(ctx context.Context, acct *account) (bool, error) {
	if s.rbacManager == nil {
		return false, nil
	}
	tenantID := s.accountPrincipalTenant(ctx, acct)
	if tenantID == "" {
		return false, errAccountSubjectNoTenant
	}
	ctx = ctxkeys.WithSystem(ctx)
	if err := s.rbacManager.ReloadSubject(ctx, acct.ID); err != nil {
		return false, err
	}
	record := accountSubjectRecord(acct, tenantID)
	current, err := s.rbacManager.GetSubject(ctx, acct.ID)
	if err != nil {
		if err := s.rbacManager.CreateSubject(ctx, record); err != nil {
			return false, err
		}
		return true, nil
	}
	if current.TenantId != tenantID {
		return false, s.moveAccountSubject(ctx, acct, current.TenantId, record)
	}
	return false, s.renameAccountSubject(ctx, current, acct.Username)
}

// moveAccountSubject stores the subject in the account's tenant without the role
// assignments it held in the previous one, and records the removed roles.
func (s *Server) moveAccountSubject(ctx context.Context, acct *account, from string, record *common.Subject) error {
	held, err := s.rbacManager.GetRBACStore().ListRoleAssignments(ctx, record.Id, "", "")
	if err != nil {
		return fmt.Errorf("failed to read the role assignments of the previous tenant: %w", err)
	}
	if err := s.rbacManager.DeleteSubject(ctx, record.Id); err != nil {
		return fmt.Errorf("failed to remove the subject of the previous tenant: %w", err)
	}
	if len(held) > 0 {
		roleIDs := make([]string, 0, len(held))
		for _, a := range held {
			roleIDs = append(roleIDs, logging.SanitizeLogValue(a.RoleId))
		}
		s.emitAccountAudit(ctx, "account.roles_removed", from, auditActorID(ctx), acct.Username,
			map[string]interface{}{"role_ids": roleIDs, "from_tenant": from, "to_tenant": record.TenantId})
	}
	return s.rbacManager.CreateSubject(ctx, record)
}

// auditActorID is the ID of the request's principal. Work the controller does without a
// request (the start step) is recorded as the system user.
func auditActorID(ctx context.Context) string {
	if actor, _ := ctx.Value(principalContextKey).(*Principal); actor != nil {
		return actor.ID
	}
	return audit.SystemUserID
}

func accountSubjectRecord(acct *account, tenantID string) *common.Subject {
	subject := &common.Subject{
		Id:          acct.ID,
		Type:        common.SubjectType_SUBJECT_TYPE_USER,
		DisplayName: acct.Username,
		TenantId:    tenantID,
		IsActive:    true,
	}
	rbac.MarkAccountSubject(subject)
	return subject
}

// renameAccountSubject updates the display name and the account mark of a subject when
// they differ.
func (s *Server) renameAccountSubject(ctx context.Context, current *common.Subject, username string) error {
	if current.DisplayName == username && rbac.IsAccountSubject(current) {
		return nil
	}
	renamed, ok := proto.Clone(current).(*common.Subject)
	if !ok {
		return fmt.Errorf("failed to copy subject %s", current.Id)
	}
	renamed.DisplayName = username
	rbac.MarkAccountSubject(renamed)
	return s.rbacManager.UpdateSubject(ctx, renamed)
}

// removeAccountSubject removes the subject of an account and all its role assignments.
// An account without a subject is not an error.
func (s *Server) removeAccountSubject(ctx context.Context, accountID string) error {
	if s.rbacManager == nil {
		return nil
	}
	ctx = ctxkeys.WithSystem(ctx)
	if err := s.rbacManager.ReloadSubject(ctx, accountID); err != nil {
		return err
	}
	if _, err := s.rbacManager.GetSubject(ctx, accountID); err != nil {
		return nil // already gone
	}
	return s.rbacManager.DeleteSubject(ctx, accountID)
}

// persistAccountWithSubject is persistAccountCAS for a write that creates or re-creates
// an account record: the RBAC subject is stored first, so that no account exists without
// one. For a tenant move this also removes the old tenant's role assignments before the
// record is written: a failure after that leaves the account with fewer roles, never
// with a role that followed it into another tenant. existing is the account the request
// started from, nil for a new one. A subject that cannot be stored fails the write.
func (s *Server) persistAccountWithSubject(ctx context.Context, acct, existing *account, by string) (int, bool, error) {
	created, err := s.ensureAccountSubject(ctx, acct)
	if err != nil {
		s.undoAccountSubject(ctx, acct, existing, created)
		return 0, false, fmt.Errorf("failed to store the account's RBAC subject: %w", err)
	}
	version, swapped, err := s.persistAccountCAS(ctx, acct, by)
	if err != nil || !swapped {
		s.undoAccountSubject(ctx, acct, existing, created)
	}
	return version, swapped, err
}

// undoAccountSubject runs when the account write that followed ensureAccountSubject
// failed or lost its compare-and-swap. existing is the account the request
// started from, nil for a new one. A new account's subject, when this request created
// it, is removed. An existing account's subject follows the account as it is stored
// now; role assignments already removed for a tenant move stay removed. Failures are
// logged: the request has already failed.
func (s *Server) undoAccountSubject(ctx context.Context, acct, existing *account, created bool) {
	err := func() error {
		if existing == nil {
			if !created {
				return nil
			}
			return s.removeAccountSubject(ctx, acct.ID)
		}
		stored, err := s.loadAccountByIDFresh(ctx, existing.ID)
		if err != nil {
			return err
		}
		if stored == nil {
			return s.removeAccountSubject(ctx, existing.ID)
		}
		_, err = s.ensureAccountSubject(ctx, stored)
		return err
	}()
	if err != nil {
		s.logger.Error("Failed to restore the RBAC subject after a failed account write",
			"account_id", logging.SanitizeLogValue(acct.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// removeDeletedAccountSubject removes the subject of a deleted account and returns the
// details of the delete's audit event. A failure does not turn the finished delete into
// an error; it is logged and the details say so.
func (s *Server) removeDeletedAccountSubject(ctx context.Context, accountID string, details map[string]interface{}) map[string]interface{} {
	err := s.removeAccountSubject(ctx, accountID)
	if err == nil {
		return details
	}
	s.logger.Error("Account deleted; its RBAC subject and role assignments could not be removed",
		"account_id", logging.SanitizeLogValue(accountID),
		"error", logging.SanitizeLogValue(err.Error()))
	if details == nil {
		details = map[string]interface{}{}
	}
	details["rbac_subject_removal_failed"] = true
	return details
}

// subjectAccount is the account whose subject subjectID is, read from the durable store;
// nil when subjectID is not an account.
func (s *Server) subjectAccount(ctx context.Context, subjectID string) (*account, error) {
	if s.secretStore == nil {
		return nil, nil
	}
	return s.loadAccountByIDFresh(ctx, subjectID)
}

// refreshSubject brings subjectID up to date before a subject route serves it, and
// returns the account it then belongs to. acct is the account as the route read it,
// nil when there is none. An ID this node does not know and that is no account is left
// alone: there is nothing to read again. The subject of a deleted account is not served.
func (s *Server) refreshSubject(ctx context.Context, subjectID string, acct *account) (*account, error) {
	if s.rbacManager == nil {
		return acct, nil
	}
	if acct != nil {
		return s.settleAccountSubject(ctx, subjectID)
	}
	if _, err := s.rbacManager.GetSubject(ctx, subjectID); err != nil {
		return nil, nil
	}
	if err := s.rbacManager.ReloadSubject(ctx, subjectID); err != nil {
		return nil, err
	}
	if s.secretStore == nil {
		return nil, nil
	}
	deleted, err := s.deletedAccountByID(ctx, subjectID)
	if err != nil || deleted == nil {
		return nil, err
	}
	return nil, s.removeAccountSubject(ctx, subjectID)
}

// errAccountSubjectNotSettled refuses a subject that does not follow its account.
var errAccountSubjectNotSettled = errors.New("the subject is not in its account's tenant")

// settleAccountSubject brings the subject of accountID in line with the stored account
// and reads the account again after the write: an account that moved in the meantime is
// followed. It returns the account, nil when the store no longer holds it.
func (s *Server) settleAccountSubject(ctx context.Context, accountID string) (*account, error) {
	acct, err := s.loadAccountByIDFresh(ctx, accountID)
	for attempt := 0; attempt < 3 && err == nil && acct != nil; attempt++ {
		if _, err = s.ensureAccountSubject(ctx, acct); err != nil {
			return nil, err
		}
		var again *account
		again, err = s.loadAccountByIDFresh(ctx, accountID)
		if err == nil && (again == nil || s.accountPrincipalTenant(ctx, again) == s.accountPrincipalTenant(ctx, acct)) {
			return again, nil
		}
		acct = again
	}
	if err == nil && acct != nil {
		err = errAccountSubjectNotSettled
	}
	return nil, err
}

// settleAfterAccountWrite runs when an account write that may have moved the account is
// done. The write stands; a failure here is logged, and the subject routes and the start
// step repair it.
func (s *Server) settleAfterAccountWrite(ctx context.Context, accountID string) {
	if s.rbacManager == nil || s.secretStore == nil {
		return
	}
	if _, err := s.settleAccountSubject(ctx, accountID); err != nil {
		s.logger.Error("Failed to check the RBAC subject after an account write",
			"account_id", logging.SanitizeLogValue(accountID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// ensureStoredAccountSubjects brings the RBAC subjects in line with the stored accounts,
// disabled accounts and all tenants included: an account without a subject gets one, a
// subject in another tenant than its account is moved, and the subject a deleted account
// left behind is removed. It runs at controller start. It is safe when several nodes
// start together, gives no role to anybody, and one account that fails does not stop
// the others.
func (s *Server) ensureStoredAccountSubjects(ctx context.Context) {
	if s.secretStore == nil || s.rbacManager == nil || s.rbacManager.GetRBACStore() == nil {
		return
	}
	ctx = ctxkeys.WithSystem(ctx)
	// A second pass reads the accounts again after the writes of the first.
	for pass := 0; pass < 2; pass++ {
		written, failed, err := s.syncAccountSubjects(ctx)
		if err != nil {
			s.logger.Warn("Failed to list; RBAC subjects were not brought in line with the accounts",
				"error", logging.SanitizeLogValue(err.Error()))
			return
		}
		if written == 0 && failed == 0 {
			return
		}
		s.logger.Info("Brought RBAC subjects in line with accounts", "written", written, "failed", failed)
		if written == 0 {
			return
		}
	}
}

// syncAccountSubjects is one pass of the start step over one listing of the accounts
// and one of the subjects.
func (s *Server) syncAccountSubjects(ctx context.Context) (written, failed int, err error) {
	metas, err := s.listAccountSecrets(ctx)
	if err != nil {
		return 0, 0, err
	}
	all, err := s.rbacManager.GetRBACStore().ListSubjects(ctx, "", common.SubjectType_SUBJECT_TYPE_UNSPECIFIED)
	if err != nil {
		return 0, 0, err
	}
	subjects := make(map[string]*common.Subject, len(all))
	for _, subject := range all {
		subjects[subject.Id] = subject
	}
	count := func(id string, made bool, err error) {
		if err != nil {
			failed++
			s.logger.Warn("Failed to bring the RBAC subject of an account in line",
				"account_id", logging.SanitizeLogValue(id),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		if made {
			written++
		}
	}
	for _, meta := range metas {
		id := meta.Metadata["id"]
		made, err := s.syncListedAccountSubject(ctx, meta, subjects[id])
		count(id, made, err)
	}
	deleted, _, err := s.storedDeletedAccounts(ctx)
	if err != nil {
		return written, failed, err
	}
	for _, rec := range deleted {
		if subjects[rec.ID] != nil {
			err := s.removeAccountSubject(ctx, rec.ID)
			count(rec.ID, err == nil, err)
		}
	}
	return written, failed, nil
}

// syncListedAccountSubject handles one listed account, whose stored subject is subject
// (nil when it has none). The listing's metadata says enough to create a subject.
func (s *Server) syncListedAccountSubject(ctx context.Context, meta *secretsif.SecretMetadata, subject *common.Subject) (bool, error) {
	acct := &account{ID: meta.Metadata["id"], Username: meta.Metadata["username"],
		TenantID: meta.TenantID, RootScope: meta.Metadata["root_scope"] == "true"}
	tenantID := s.accountPrincipalTenant(ctx, acct)
	if tenantID == "" {
		return false, errAccountSubjectNoTenant
	}
	if subject != nil && subject.TenantId == tenantID && rbac.IsAccountSubject(subject) {
		return false, nil
	}
	if subject == nil && s.rbacManager.CreateSubject(ctx, accountSubjectRecord(acct, tenantID)) == nil {
		return true, nil
	}
	// A subject to move, or one another node just stored: decide on the account itself.
	_, err := s.settleAccountSubject(ctx, acct.ID)
	return err == nil, err
}
