// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"net/http"

	"github.com/cfgis/cfgms/features/workflow"
)

// NamesWorkflowsFunc returns, for one answer to r, whether that answer may name the
// workflows that the versions of tenantID call.
type NamesWorkflowsFunc func(r *http.Request) func(tenantID string) bool

// SetNamesWorkflows wires the one rule for who sees called workflow names in the trigger
// answers: pinned_publication, last_fire (its publication and each run's error_detail,
// which names steps, often after the workflow they call), a refused run now and the error
// of one that did not start. Unset, every answer may name them.
func (api *APIHandler) SetNamesWorkflows(fn NamesWorkflowsFunc) { api.namesWorkflows = fn }

// namesFor is the decision of one answer to r.
func (api *APIHandler) namesFor(r *http.Request) func(tenantID string) bool {
	if api.namesWorkflows == nil {
		return func(string) bool { return true }
	}
	return api.namesWorkflows(r)
}

// visibleState is state, a publication state of a version held by tenantID, as an answer
// decided by named carries it: a copy without names when it may not name them. state,
// which may be stored or cached, is not changed.
func visibleState(named func(string) bool, tenantID string, state *workflow.PublicationState) *workflow.PublicationState {
	if state == nil || named(tenantID) {
		return state
	}
	return state.WithoutNames()
}

// answeredTrigger is t as answered to a caller: without the fire history, which only the
// executions route lists, and with last_fire as named allows. t is not changed.
func answeredTrigger(t *Trigger, named func(string) bool) *Trigger {
	c := *t
	c.RecentFires = nil
	if c.LastFire != nil && !named(c.TenantID) {
		last := *c.LastFire
		last.Publication = last.Publication.WithoutNames()
		last.Runs = withoutDetails(last.Runs)
		c.LastFire = &last
	}
	return &c
}

// answeredExecution is e, a run now, as answered to a caller: when the answer may not
// name called workflows, the error of a run that did not start is its reason code, since
// the start error's own text can name steps and workflows. e is not changed.
func answeredExecution(e *TriggerExecution, mayName bool) *TriggerExecution {
	if mayName || e.Error == "" {
		return e
	}
	c := *e
	c.Error = c.failureReason
	return &c
}
