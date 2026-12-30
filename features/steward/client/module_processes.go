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
// the client has none yet, and retires the executor it replaces, which it
// returns. The modules in use by that one stay in use.
func (c *TransportClient) adoptExecutor(executor *execution.Executor, emitter *EventEmitter) (outgoing *execution.Executor) {
	c.mu.Lock()
	defer c.mu.Unlock()
	outgoing = c.configExecutor
	c.configExecutor = executor
	if outgoing != nil {
		executor.TakeOverModuleUse(outgoing)
		c.retireExecutorLocked(outgoing)
	}
	if emitter != nil && c.eventEmitter == nil {
		c.eventEmitter = emitter
	}
	return outgoing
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
