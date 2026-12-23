// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"errors"
	"time"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
)

// publishStoppedCallersTimeout bounds what publish/begin spends on the callers the
// publish stops: the answer informs only, so it never keeps the publisher waiting.
const publishStoppedCallersTimeout = 5 * time.Second

// publishStoppedCallers is what publish/begin tells the publisher of vw about the
// published callers in tenantID that binding newBindings stops
// (workflow.CallersStoppedByPublish), each marked when an enabled trigger pins it. The
// list is never nil. It informs only: when the list or the marks cannot be computed, the
// second result is true and the publish goes on. When the computation is out of time
// (publishStoppedCallersTimeout) the list is empty.
func (s *Server) publishStoppedCallers(ctx context.Context, tenantID string, vw *workflow.VersionedWorkflow, newBindings []workflow.WorkflowBinding) ([]workflow.StoppedCaller, bool) {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, publishStoppedCallersTimeout)
	defer cancel()
	stopped, err := workflow.CallersStoppedByPublish(ctx, tenantID, vw, newBindings, workflow.WorkflowBindingLookup{
		ConfigStore: h.configStore,
		Verify:      memoVerifier(s.VerifyWorkflowPublication),
	})
	// The reason is a fixed word: the errors behind it are not logged, as they may
	// carry values read beside a signer's ids.
	reason := ""
	switch {
	case err != nil:
		reason = "callers_unavailable"
	case len(stopped) > 0 && h.markEnabledTriggers(ctx, tenantID, stopped) != nil:
		reason = "triggers_unavailable"
	}
	if ctx.Err() != nil {
		// A store need not notice the deadline: nothing computed past it is reported.
		stopped, reason = nil, "deadline"
	}
	if stopped == nil {
		stopped = []workflow.StoppedCaller{}
	}
	if reason != "" {
		s.logger.Warn("Workflow publish: could not tell which callers the publish stops",
			"tenant_id", logging.RedactedID(tenantID), "reason", reason)
	}
	return stopped, reason != ""
}

// markEnabledTriggers sets EnabledTrigger on each of stopped that an enabled trigger of
// tenantID pins at that version, however the trigger spells it. A trigger in error
// counts: this node could not register it, another node may still fire it.
func (h *WorkflowHandler) markEnabledTriggers(ctx context.Context, tenantID string, stopped []workflow.StoppedCaller) error {
	if h.triggerManager == nil {
		return errors.New("no trigger manager is available")
	}
	triggers, err := h.triggerManager.ListTriggers(context.WithValue(ctx, ctxkeys.TenantID, tenantID), nil)
	if err != nil {
		return err
	}
	pinned := make(map[workflow.CalledVersion]bool, len(triggers))
	for _, t := range triggers {
		if t.Status == trigger.TriggerStatusActive || t.Status == trigger.TriggerStatusError {
			pinned[pinnedVersionOf(t.WorkflowName, t.WorkflowVersion)] = true
		}
	}
	for i := range stopped {
		stopped[i].EnabledTrigger = pinned[pinnedVersionOf(stopped[i].Name, stopped[i].Version)]
	}
	return nil
}

// pinnedVersionOf names name at version, one spelling for each version; a version that
// does not parse keeps its own.
func pinnedVersionOf(name, version string) workflow.CalledVersion {
	if sv, err := workflow.ParseSemanticVersion(version); err == nil {
		version = sv.String()
	}
	return workflow.CalledVersion{Name: name, Version: version}
}
