// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import "context"

// checkOutboundDestination is the one place the rule that bounds where a step may send
// a request lands. Every notify, http and webhook step of every run, however it was
// started, calls it with the URL it rendered, before the request is made (an api step
// names a provider operation, not a URL). The step's raw URL must write its scheme,
// host and port literally, and the rendered URL must go to that same origin; see
// CheckOutboundDestination. The refusal names the rule and no URL. The HTTP client's
// own network rules (certificate verification, no private or loopback destinations
// unless the client allows them, same-origin redirects only) apply on top of it.
func (e *Engine) checkOutboundDestination(_ context.Context, step Step, _ *WorkflowExecution, renderedURL string) error {
	return CheckOutboundDestination(step, renderedURL)
}
