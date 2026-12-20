// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import "context"

// checkOutboundDestination is the one place the rule that bounds where a step may send
// a request lands. Every notify, http and webhook step of every run calls it with the
// URL it rendered, before the request is made (an api step names a provider operation,
// not a URL). Today it adds nothing to the HTTP client's own network rules (certificate
// verification, no private or loopback destinations unless the client allows them), so a
// grant-bound run, a scheduled run and a run now follow the same outbound rules. The
// pending decision about registered notify channels, templated URLs and destinations
// for outbound steps is made here and nowhere else; no step executor carries a rule of
// its own.
func (e *Engine) checkOutboundDestination(_ context.Context, _ Step, _ *WorkflowExecution, _ string) error {
	return nil
}
