// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package gitsync

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// DocumentGuard judges each document a sync stores or prunes under a key it
// guards against the entry stored under the same key at that moment. For such a
// key the syncer calls it inside cfgconfig.AtomicUpdate (or AtomicDelete), so a
// concurrent write to the same key is never lost between the guard's read and the
// sync's write. A key it does not guard is stored and pruned with plain
// StoreConfig and DeleteConfig, as without a guard, so a store that lacks the
// atomic capabilities still syncs those keys. Each method may run more than
// once for one document (a compare-and-swap retry) and must not modify its
// arguments.
//
// The controller wires one so git sync keeps the rules general config writes
// keep (for example, a launcher declaration is set only through its own routes).
type DocumentGuard interface {
	// Guards reports whether documents under key go through the guard.
	Guards(key *cfgconfig.ConfigKey) bool

	// PrepareStore returns the entry to store under key in place of current (nil
	// when nothing is stored). next is the repository document as the sync would
	// store it; the guard returns it as is, or an adjusted copy. An error refuses
	// the document: nothing is stored, the stored entry is kept (a later prune
	// leaves it alone too) and the error text is reported as the reason.
	PrepareStore(key *cfgconfig.ConfigKey, current, next *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error)

	// PreparePrune is called for current, the git-sync entry stored under key,
	// whose file was removed at the origin. It returns nil to delete current, or
	// the entry to store in its place. A replacement whose Source does not start with "git-sync:" is not pruned by
	// later syncs. An error keeps current as is and is reported as the reason.
	PreparePrune(key *cfgconfig.ConfigKey, current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error)
}

// WithDocumentGuard makes every store and prune of a sync under a key g guards
// go through g, each as one atomic read-modify-write of the entry. When unset
// (the default) documents are stored and pruned without a guard.
func WithDocumentGuard(g DocumentGuard) Option {
	return func(s *Syncer) {
		s.guard = g
	}
}

// RefusedEntry is a config file the last import of a scope did not apply
// because the document guard refused it.
type RefusedEntry struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// guardRefusal carries a DocumentGuard error out of an atomic update, so it is
// told apart from a store failure.
type guardRefusal struct{ err error }

func (r *guardRefusal) Error() string { return r.err.Error() }

var (
	// errPruneNotOwned aborts a prune whose entry is gone or no longer written by
	// git sync.
	errPruneNotOwned = errors.New("entry is no longer a git-sync entry")
	// errPruneDelete aborts the replacing update when the guard says delete.
	errPruneDelete = errors.New("guard admits the delete")
	// errPruneReplace aborts the delete when the guard says replace.
	errPruneReplace = errors.New("guard requires a replacement")
)

// pruneMaxAttempts bounds how often a prune alternates between the delete and
// the replacement when concurrent writes keep changing the guard's answer.
const pruneMaxAttempts = 8

// storeEntry stores entry, through the guard when it guards the entry's key. A refusal
// is returned as refusal with err nil; err is a store failure.
func (s *Syncer) storeEntry(ctx context.Context, entry *cfgconfig.ConfigEntry) (refusal, err error) {
	if !s.guarded(entry.Key) {
		return nil, s.store.StoreConfig(ctx, entry)
	}
	err = cfgconfig.AtomicUpdate(ctx, s.store, entry.Key, func(current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
		next := *entry
		out, gerr := s.guard.PrepareStore(entry.Key, current, &next)
		if gerr != nil {
			return nil, &guardRefusal{err: gerr}
		}
		return out, nil
	})
	return splitRefusal(err)
}

// guarded reports whether documents under key go through the guard.
func (s *Syncer) guarded(key *cfgconfig.ConfigKey) bool {
	return s.guard != nil && s.guard.Guards(key)
}

// splitRefusal separates a guard refusal from any other error.
func splitRefusal(err error) (refusal, other error) {
	var r *guardRefusal
	if errors.As(err, &r) {
		return r.err, nil
	}
	return nil, err
}

// ownedByGitSync reports whether current is an entry a sync may prune.
func ownedByGitSync(current *cfgconfig.ConfigEntry) bool {
	return current != nil && strings.HasPrefix(current.Source, gitSyncSourcePrefix)
}

// pruneAction is what pruneEntry did to an entry.
type pruneAction int

const (
	pruneNone pruneAction = iota
	pruneDeleted
	pruneReplaced
)

// pruneOutcome is the result of pruneEntry: what it did, and the guard's reason
// when the guard refused the prune (action is then pruneNone).
type pruneOutcome struct {
	action  pruneAction
	refusal error
}

// pruneEntry removes key, a git-sync entry whose file is gone from the origin.
// Unless the guard guards key it deletes the entry. Otherwise the guard's answer and the
// delete or replacement it calls for are one atomic step; an entry that is gone,
// or that another writer took over meanwhile, is left alone. The error is a
// store failure.
func (s *Syncer) pruneEntry(ctx context.Context, key *cfgconfig.ConfigKey) (pruneOutcome, error) {
	if !s.guarded(key) {
		return pruneOutcome{action: pruneDeleted}, s.store.DeleteConfig(ctx, key)
	}
	for attempt := 0; attempt < pruneMaxAttempts; attempt++ {
		err := cfgconfig.AtomicDelete(ctx, s.store, key, func(current *cfgconfig.ConfigEntry) error {
			replacement, err := s.pruneDecision(key, current)
			if err == nil && replacement != nil {
				return errPruneReplace
			}
			return err
		})
		if done, out, err := pruneStepResult(err, pruneDeleted, errPruneReplace); done {
			return out, err
		}
		err = cfgconfig.AtomicUpdate(ctx, s.store, key, func(current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
			replacement, err := s.pruneDecision(key, current)
			if err == nil && replacement == nil {
				return nil, errPruneDelete
			}
			return replacement, err
		})
		if done, out, err := pruneStepResult(err, pruneReplaced, errPruneDelete); done {
			return out, err
		}
	}
	return pruneOutcome{}, cfgconfig.ErrAtomicRetryExhausted
}

// pruneStepResult interprets the error of one atomic prune step that does
// action on success. done is false only when the step aborted with retry, the
// guard calling for the other step.
func pruneStepResult(err error, action pruneAction, retry error) (done bool, out pruneOutcome, failure error) {
	switch {
	case err == nil:
		return true, pruneOutcome{action: action}, nil
	case errors.Is(err, retry):
		return false, pruneOutcome{}, nil
	case errors.Is(err, errPruneNotOwned), errors.Is(err, cfgconfig.ErrConfigNotFound):
		return true, pruneOutcome{}, nil
	}
	refusal, other := splitRefusal(err)
	return true, pruneOutcome{refusal: refusal}, other
}

// pruneDecision asks the guard about current inside an atomic step: the entry to
// store in its place, or nil to delete it. An entry that is gone or no longer
// written by git sync is errPruneNotOwned; a guard error is a guardRefusal.
func (s *Syncer) pruneDecision(key *cfgconfig.ConfigKey, current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
	if !ownedByGitSync(current) {
		return nil, errPruneNotOwned
	}
	replacement, err := s.guard.PreparePrune(key, current)
	if err != nil {
		return nil, &guardRefusal{err: err}
	}
	return replacement, nil
}

// reportRefused logs, audits and records a document the guard refused.
func (s *Syncer) reportRefused(ctx context.Context, b ScopeBinding, name string, reason error, refused *[]RefusedEntry) {
	msg := logging.SanitizeLogValue(reason.Error())
	*refused = append(*refused, RefusedEntry{Name: name, Reason: msg})
	s.logger.Warn("gitsync: config document refused; the stored entry is kept",
		"tenant_path", logging.SanitizeLogValue(b.TenantPath),
		"namespace", logging.SanitizeLogValue(b.Namespace),
		"config_name", logging.SanitizeLogValue(name),
		"reason", msg)
	s.auditGuard(ctx, b, name, "git_sync_config_refused", business.AuditResultDenied, msg)
}

// auditGuard records one sync outcome for one entry (a prune, a refusal or a
// retained entry). A failure to record is logged, not returned: the store
// change already happened, and a retry would not repeat it.
func (s *Syncer) auditGuard(ctx context.Context, b ScopeBinding, name, action string, result business.AuditResult, reason string) {
	if s.auditManager == nil {
		return
	}
	builder := audit.NewEventBuilder().
		Tenant(b.TenantPath).
		Type(business.AuditEventConfiguration).
		Action(action).
		User(audit.SystemUserID, business.AuditUserTypeSystem).
		Resource("config", name, name).
		Result(result).
		Severity(business.AuditSeverityHigh).
		Detail("tenant_path", logging.SanitizeLogValue(b.TenantPath)).
		Detail("namespace", logging.SanitizeLogValue(b.Namespace)).
		Detail("config_name", logging.SanitizeLogValue(name)).
		Detail("origin_url", logging.SanitizeLogValue(b.OriginURL))
	if reason != "" {
		builder = builder.Detail("reason", reason)
	}
	if err := s.auditManager.RecordEvent(ctx, builder); err != nil {
		s.logger.Warn("gitsync: failed to record audit event",
			"tenant_path", logging.SanitizeLogValue(b.TenantPath),
			"namespace", logging.SanitizeLogValue(b.Namespace),
			"action", action,
			"error_category", "audit_failure")
	}
}

// refusedSummary is the LastError of a sync whose import refused documents, or ""
// when it refused none.
func refusedSummary(refused []RefusedEntry) string {
	if len(refused) == 0 {
		return ""
	}
	names := make([]string, 0, len(refused))
	for _, r := range refused {
		names = append(names, logging.SanitizeLogValue(r.Name))
	}
	return fmt.Sprintf("gitsync: %d config document(s) refused and kept at their stored content: %s",
		len(refused), strings.Join(names, ", "))
}

// syncOutcome is a scope's LastError after a sync that ended with err (nil on
// success) whose last import attempt refused refused: the error, with the
// refusals appended when there were any.
func syncOutcome(err error, refused []RefusedEntry) string {
	summary := refusedSummary(refused)
	switch {
	case err == nil:
		return summary
	case summary == "":
		return err.Error()
	}
	return err.Error() + "; " + summary
}

// configOpFailure wraps a store failure of op on one config entry.
func configOpFailure(op, name string, err error) error {
	return fmt.Errorf("gitsync: failed to %s config %s: %w", op, name, err)
}
