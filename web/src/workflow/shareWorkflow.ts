// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Share and unshare a published workflow version with the tenants below the
 * caller's own (Issue #6490).
 *
 *   PUT    /api/v1/workflows/{name}/share   body {"version": "x.y.z"}
 *   DELETE /api/v1/workflows/{name}/share
 *
 * Sharing takes a presence tap. The tap is the central step-up flow of
 * apiFetch (StepUpModal): a challenged request is replayed once the operator
 * has tapped, so nothing here builds a tap prompt. A refusal throws an Error
 * whose message is the sentence to show (workflowErrors.ts).
 */
import { apiFetch } from '../api/client.ts'
import { parseWorkflowShare, type WorkflowShare } from './useWorkflows.ts'
import { readApiError, workflowErrorMessage } from './workflowErrors.ts'

function sharePath(name: string): string {
  return `/api/v1/workflows/${encodeURIComponent(name)}/share`
}

export async function shareWorkflow(name: string, version: string): Promise<WorkflowShare> {
  const response = await apiFetch(sharePath(name), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ version }),
  })
  if (!response.ok) {
    throw new Error(workflowErrorMessage(await readApiError(response), `Share failed — ${response.status}`, 'share'))
  }
  const share = parseWorkflowShare(await response.json().catch(() => null))
  if (share === null) throw new Error('Share failed — unexpected response shape')
  return share
}

export async function unshareWorkflow(name: string): Promise<void> {
  const response = await apiFetch(sharePath(name), { method: 'DELETE' })
  if (!response.ok) {
    throw new Error(workflowErrorMessage(await readApiError(response), `Stop sharing failed — ${response.status}`, 'unshare'))
  }
}
