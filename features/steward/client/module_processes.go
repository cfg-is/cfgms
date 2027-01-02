// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package client

import (
	"context"
	"sync"
	"time"

	"github.com/cfgis/cfgms/features/steward/execution"
)

// The client has two owners of module processes: the config executor and the
// loader of the observe sweep. This file replaces a module in both and stops
// their processes when the client gives an owner up.

// applyEndLimit is the longest Disconnect waits for a config apply that still
// runs before it stops the module processes under it.
const applyEndLimit = 15 * time.Second

// moduleReplacer returns the install.Installer.Replace of executor: swap runs
// while neither executor, nor any other executor of the client, nor the observe
// loader runs a process of the module. Config applies run one at a time, so two
// replacements never wait for each other.
func (c *TransportClient) moduleReplacer(executor *execution.Executor) func(context.Context, string, func() error) error {
	return func(ctx context.Context, name string, swap func() error) error {
		executors, loader := c.moduleProcessOwners()
		if loader != nil {
			inner := swap
			swap = func() error { return loader.ReplaceModule(ctx, name, inner) }
		}
		for _, other := range executors {
			if other != executor {
				inner := swap
				swap = func() error { return other.ReplaceModule(ctx, name, inner) }
			}
		}
		return executor.ReplaceModule(ctx, name, swap)
	}
}

// moduleProcessOwners returns the config executor, the replaced executors that
// still have module processes, and the observe loader, which can be nil.
func (c *TransportClient) moduleProcessOwners() ([]*execution.Executor, ObserveModuleLoader) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	executors := make([]*execution.Executor, 0, len(c.retiredExecutors)+1)
	for executor := range c.retiredExecutors {
		executors = append(executors, executor)
	}
	if c.configExecutor != nil {
		executors = append(executors, c.configExecutor)
	}
	return executors, c.observeModuleLoader
}

// adoptExecutor makes executor the client's config executor, keeps emitter when
// the client has none yet, starts emitter, and stops the monitors of the executor it replaces and
// retires it. The modules in use by that one stay in use. executor tells the fact
// sender when module state may have changed.
//
// Taking over those modules waits for a module replacement of the outgoing
// executor to end, so it never runs under c.mu. It runs before the change, so
// that the new executor serves with the modules in use at that moment. A client
// that was disconnected by then takes no executor: the new one is closed.
func (c *TransportClient) adoptExecutor(executor *execution.Executor, emitter *EventEmitter) error {
	executor.SetModuleStateObserver(c.signalModuleChanged)

	var outgoing *execution.Executor
	for swapped := false; !swapped; {
		outgoing = c.GetConfigExecutor()
		if outgoing != nil {
			executor.TakeOverModuleUse(outgoing)
		}
		var err error
		swapped, err = c.swapExecutor(outgoing, executor, emitter)
		if err != nil {
			executor.Close(context.Background())
			return err
		}
	}

	// Stop any monitor engine running on the executor this call just replaced
	// (Issue #3876). Without this, a monitor engine started on outgoing (e.g. by
	// a prior syncConfigNow) is never told to stop: its fan-in and event-loop
	// goroutines keep running against outgoing's own retained monitorEntries —
	// invisible to and unstoppable by any config pushed to the NEW executor —
	// dispatching targeted reconciles from stale desired state forever, with no
	// recovery short of a steward service restart. StopMonitors is a no-op when
	// no engine is running, so this is safe to call unconditionally.
	if outgoing != nil {
		outgoing.StopMonitors()
	}
	if emitter != nil {
		// Start is idempotent — a no-op if setupCommandHandler already started this emitter.
		// Uses context.Background() so the reconnect loop outlives any single request context.
		// Disconnect() calls Close() to drain and stop.
		emitter.Start(context.Background())
	}
	return nil
}

// swapExecutor makes executor the config executor and retires outgoing, when
// outgoing still is the config executor. It reports whether it did. After
// Disconnect it does nothing and returns errClientDisconnected.
func (c *TransportClient) swapExecutor(outgoing, executor *execution.Executor, emitter *EventEmitter) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disconnected {
		return false, errClientDisconnected
	}
	if c.configExecutor != outgoing {
		return false, nil
	}
	c.configExecutor = executor
	if outgoing != nil {
		c.retireExecutorLocked(outgoing)
	}
	if emitter != nil && c.eventEmitter == nil {
		c.eventEmitter = emitter
	}
	return true, nil
}

// retireExecutorLocked stops the module processes of a replaced executor, in
// the background once the apply that may still run on it has ended. Until then
// Disconnect stops them.
//
// Callers must hold c.mu.
func (c *TransportClient) retireExecutorLocked(executor *execution.Executor) {
	if c.retiredExecutors == nil {
		c.retiredExecutors = make(map[*execution.Executor]struct{})
	}
	c.retiredExecutors[executor] = struct{}{}

	go c.guard(componentRetireExecutor, func() {
		c.awaitApplyEnd(context.Background())
		executor.Close(context.Background())

		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.retiredExecutors, executor)
	})
}

// awaitApplyEnd returns when no config apply runs, or when ctx ends. It does not
// keep configApplyMu, so it holds up no later apply.
func (c *TransportClient) awaitApplyEnd(ctx context.Context) {
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for !c.configApplyMu.TryLock() {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
		}
	}
	c.configApplyMu.Unlock()
}

// closeModuleProcesses stops the module processes of the client: those of the
// config executor, of replaced executors and of the observe loader. An apply that
// still runs may end first, within applyEndLimit and ctx. The processes stop at the
// same time; one that serves a call when ctx ends is killed.
func (c *TransportClient) closeModuleProcesses(ctx context.Context) {
	applyCtx, cancel := context.WithTimeout(ctx, applyEndLimit)
	defer cancel()
	c.awaitApplyEnd(applyCtx)

	executors, loader := c.moduleProcessOwners()
	var closed sync.WaitGroup
	closeOwner := func(owner interface{ Close(context.Context) }) {
		closed.Add(1)
		go c.guard(componentRetireExecutor, func() {
			defer closed.Done()
			owner.Close(ctx)
		})
	}
	if loader != nil {
		closeOwner(loader)
	}
	for _, executor := range executors {
		closeOwner(executor)
	}
	closed.Wait()
}
