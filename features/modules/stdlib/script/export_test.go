// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

// WithPinScriptScopeForTest builds an entry pinned with the script scope, which no
// product code queues any more (a library script runs only as a workflow step,
// Epic #6900) but which a stored entry can still carry and prepare still decides.
func (e *QueuedExecution) WithPinScriptScopeForTest(ownerTenant, version, approvalHash string) *QueuedExecution {
	e.WithPin(ownerTenant, version, approvalHash)
	e.pin.scope = pinScopeScript
	return e
}
