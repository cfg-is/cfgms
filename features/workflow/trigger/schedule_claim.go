// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"context"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// dueClaimer claims a schedule's due time for the node that fires it. Every node arms
// every schedule and only the holder of the scheduler lease fires, so a node that takes
// the lease holds due times an earlier holder already fired.
type dueClaimer interface {
	// ClaimDue claims every due time of the trigger from due up to now. It does not when
	// a node already claimed due: claimed is then false and through is the time that
	// claim reached. Nor when the trigger was deleted: through is then now.
	ClaimDue(ctx context.Context, triggerID string, due, now time.Time) (claimed bool, through time.Time, err error)
}

// ClaimDue claims in the shared trigger store (business.TriggerScheduleClaimer), whose
// claim is one atomic write, so two nodes never both claim a due time. With no store, or
// one without claims, the time is this node's.
func (tm *TriggerManagerImpl) ClaimDue(ctx context.Context, triggerID string, due, now time.Time) (bool, time.Time, error) {
	tm.mutex.RLock()
	store := tm.triggerStore
	tm.mutex.RUnlock()
	claims, ok := store.(business.TriggerScheduleClaimer)
	if !ok {
		return true, time.Time{}, nil
	}
	return claims.ClaimScheduleDue(ctx, triggerID, due, now)
}

// claimTimeout bounds one claim, which a lost lease does not end.
const claimTimeout = 10 * time.Second

// claimDue reports whether this node fires scheduled, which is due, at now. When another
// node already claimed the due time, scheduled moves on to the first one after that; one
// no node claimed is still fired, late. A claimed time is not fired again, also when the
// node that claimed it stopped before its fire ran or its fire was refused. A deleted
// trigger that this node still holds gets no claim: it does not fire, and scheduled moves
// on past now.
//
// When ctx is done (the lease was lost, or this node stops) nothing is claimed or fired:
// the due time stays for the node that holds the lease next. A claim that was begun is
// finished, so a due time is not left claimed and not fired. A store that cannot make the
// claim does not hold the fire back: a second fire is possible then, a lost one is not.
func (cs *CronScheduler) claimDue(ctx context.Context, scheduled *scheduledTrigger, now time.Time) bool {
	claimer, ok := cs.triggerManager.(dueClaimer)
	if !ok {
		return true
	}
	id := scheduled.trigger.ID
	for ctx.Err() == nil {
		claimCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), claimTimeout)
		claimed, through, err := claimer.ClaimDue(claimCtx, id, scheduled.due, now)
		cancel()
		if err != nil {
			cs.logger.WarnCtx(ctx, "Could not claim a schedule's due time; firing without the claim",
				"trigger_id", logging.RedactedID(id), "error", logging.SanitizeLogValue(err.Error()))
			return true
		}
		if claimed {
			return true
		}
		cs.logger.InfoCtx(ctx, "Due time not fired here: another node claimed it, or the trigger was deleted", "trigger_id", logging.RedactedID(id))
		if next := cs.advance(scheduled, through); next.IsZero() || next.After(now) {
			return false
		}
	}
	return false
}

// advance moves scheduled to its first due time after from and returns it. A schedule
// with none left is disabled on this node.
func (cs *CronScheduler) advance(scheduled *scheduledTrigger, from time.Time) time.Time {
	if from.Before(scheduled.since) {
		from = scheduled.since // no time from before this schedule was set
	}
	next := cs.nextDueAfter(scheduled.cronSchedule, scheduled.trigger.Schedule, from)
	cs.mutex.Lock()
	defer cs.mutex.Unlock()
	scheduled.due, scheduled.nextRun = next, next
	if next.IsZero() {
		scheduled.enabled = false
	}
	return next
}
