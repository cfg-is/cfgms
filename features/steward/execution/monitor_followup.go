// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package execution

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/pkg/logging"
)

// followUpDelays are the times after a change event without Details at which its
// resource is read again. Such an event says that a resource changed and not what
// its state is, and the targeted reconcile reads so soon after it that the module can
// still give the state before the change, or one on the way to the final state:
// Hyper-V can report a virtual machine as starting after the event that it started.
// The reads are few, so a resource that never comes to rest is not polled.
//
// The first one normally ends before the module state of the event is sent
// (defaultModuleChangeWait in the client package).
var followUpDelays = [...]time.Duration{5 * time.Second, 20 * time.Second, 45 * time.Second}

// scheduleFollowUps plans the reads that follow an event at now. They replace the
// ones of an earlier event of the resource, so the last event counts.
func (s *ModuleDNASnapshot) scheduleFollowUps(resourceID string, now time.Time) {
	due := make([]time.Time, 0, len(followUpDelays))
	for _, delay := range followUpDelays {
		due = append(due, now.Add(delay))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.followUps[resourceID] = due
}

// nextFollowUp returns the resource whose follow-up read is due first, and that
// time. ok is false when none is planned.
func (s *ModuleDNASnapshot) nextFollowUp() (resourceID string, at time.Time, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, due := range s.followUps {
		if !ok || due[0].Before(at) {
			resourceID, at, ok = id, due[0], true
		}
	}
	return resourceID, at, ok
}

// takeFollowUps removes the reads of the resource that are due at now. One read
// covers them all, so an engine that is behind does not read more often to catch up.
func (s *ModuleDNASnapshot) takeFollowUps(resourceID string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	due := slices.DeleteFunc(s.followUps[resourceID], func(at time.Time) bool { return !at.After(now) })
	if len(due) == 0 {
		delete(s.followUps, resourceID)
		return
	}
	s.followUps[resourceID] = due
}

func (s *ModuleDNASnapshot) dropFollowUps(resourceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.followUps, resourceID)
}

// holds reports whether fields is the state last recorded for the resource.
func (s *ModuleDNASnapshot) holds(resourceID string, fields map[string]interface{}) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	recorded, ok := s.snap[resourceID]
	return ok && reflect.DeepEqual(recorded, fields)
}

// armFollowUp sets timer to the next follow-up read, or stops it when none is planned.
func (e *Executor) armFollowUp(timer *time.Timer) {
	if _, at, ok := e.moduleDNA.nextFollowUp(); ok {
		timer.Reset(time.Until(at))
		return
	}
	timer.Stop()
}

// runDueFollowUp does the follow-up read that is due first, unless events or first
// reads are waiting: those come before it. An engine that stops meanwhile leaves the
// read planned, for the next engine.
func (e *Executor) runDueFollowUp(ctx context.Context, stopCh <-chan struct{}, waiting int) {
	resourceID, at, ok := e.moduleDNA.nextFollowUp()
	now := time.Now()
	if waiting > 0 || !ok || at.After(now) {
		return
	}
	resource, ok := e.monitoredResource(resourceID)
	if stopped(ctx, stopCh) {
		return
	}
	if !ok {
		e.moduleDNA.dropFollowUps(resourceID)
		return
	}
	if e.followUp(ctx, stopCh, resourceID, resource) {
		e.moduleDNA.takeFollowUps(resourceID, now)
	}
}

// followUp reads a monitored resource. Only a state other than the recorded one leads
// to a targeted reconcile: a drift in a state that was handled is not reported again,
// and a change that failed in that state is not tried again.
//
// It returns false when the read must be done again: the engine stops, or a pass
// recorded a state during the read, and which of the two is newer is not known.
func (e *Executor) followUp(ctx context.Context, stopCh <-chan struct{}, resourceID string, resource config.ResourceConfig) (done bool) {
	bundle := bundleNameFromModuleRef(resource.Module)
	recorded := e.moduleDNA.lastRead(resourceID)
	state, err := e.readState(ctx, resource, bundle)
	if stopped(ctx, stopCh) || e.moduleDNA.lastRead(resourceID) != recorded {
		return false
	}
	if err != nil {
		e.logger.Warn("Read after a monitor event failed",
			"resource_id", logging.SanitizeLogValue(resourceID),
			"error", logging.SanitizeLogValue(err.Error()))
		return true
	}
	if state == nil || e.moduleDNA.holds(resourceID, state.AsMap()) {
		return true
	}
	if e.reconcileMonitored(ctx, stopCh, resourceID, false) {
		return true
	}
	if stopped(ctx, stopCh) {
		return false
	}
	// Declared absent, or failed too often: nothing else reads it here.
	e.cacheModuleDNAState(resourceID, bundle, state)
	e.moduleState.notify()
	return true
}

func stopped(ctx context.Context, stopCh <-chan struct{}) bool {
	select {
	case <-ctx.Done():
		return true
	case <-stopCh:
		return true
	default:
		return false
	}
}

// readState reads the state of a resource and changes nothing.
func (e *Executor) readState(ctx context.Context, resource config.ResourceConfig, bundle string) (modules.ConfigState, error) {
	var result ResourceResult
	module, ok := e.loadResourceModule(&result, resource, bundle)
	if !ok {
		return nil, errors.New(result.Error)
	}
	if _, ok := e.prepareDesiredState(&result, resource, module); !ok {
		return nil, errors.New(result.Error)
	}
	ctx, cancel := context.WithTimeout(ctx, e.moduleCallTimeout)
	defer cancel()
	return module.Get(ctx, e.getResourceIdentifier(resource))
}

func (e *Executor) monitoredResource(resourceID string) (config.ResourceConfig, bool) {
	e.monitorMu.Lock()
	defer e.monitorMu.Unlock()
	for _, entry := range e.monitorEntries {
		if entry.resourceID == resourceID {
			return entry.resource, true
		}
	}
	return config.ResourceConfig{}, false
}
