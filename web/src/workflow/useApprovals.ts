// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Workflow approvals hook (Issue #5450, Epic #5300). Wraps:
 *   GET  /api/v1/workflows/approvals                       → {approvals, total}, oldest first
 *   POST /api/v1/workflows/approvals/{approval_id}/decision → {decision, justification}
 *
 * The decision is a Strong-only step-up action handled transparently by the
 * apiFetch interceptor (elevation, no presence token).
 *
 * Security: every wire value is coerced through parseApproval and must be
 * rendered as JSX text only, never as HTML.
 */
import { useCallback, useEffect, useState } from 'react'
import { apiFetch, unwrapEnvelope } from '../api/client.ts'
import { knownErrorSentence, readApiError, workflowErrorMessage } from './workflowErrors.ts'

/** Client-side justification bound; far below the server's 16 KiB body cap. */
export const MAX_JUSTIFICATION_LENGTH = 4000

export type ApprovalDecision = 'approve' | 'reject'

export interface Approval {
  approval_id: string
  workflow_name: string
  execution_id: string
  step_id: string
  step_name: string
  message: string
  approver_permission: string
  requested_by: string
  status: string
  requested_at: string
  expires_at: string
}

export type DecisionResult = { ok: true } | { ok: false; error: string }

function str(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

export function parseApproval(value: unknown): Approval | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  const approval_id = str(r.approval_id)
  if (!approval_id) return null
  return {
    approval_id,
    workflow_name: str(r.workflow_name),
    execution_id: str(r.execution_id),
    step_id: str(r.step_id),
    step_name: str(r.step_name),
    message: str(r.message),
    approver_permission: str(r.approver_permission),
    requested_by: str(r.requested_by),
    status: str(r.status),
    requested_at: str(r.requested_at),
    expires_at: str(r.expires_at),
  }
}

/**
 * Accepts the body handleListApprovals emits, a raw {approvals, total} object
 * (null or missing approvals is an empty list), or a bare array.
 */
export function parseApprovalList(data: unknown): Approval[] {
  if (data === null || data === undefined) return []
  let items: unknown = data
  if (!Array.isArray(data) && typeof data === 'object') {
    items = (data as Record<string, unknown>).approvals
    if (items === null || items === undefined) return []
  }
  if (!Array.isArray(items)) throw new Error('unexpected response shape')
  const list: Approval[] = []
  for (const item of items) {
    const parsed = parseApproval(item)
    if (parsed !== null) list.push(parsed)
  }
  return list
}

/* SELF_APPROVAL and the tenant codes get their sentences; anything else the server's text. */
async function decisionFailure(response: Response): Promise<string> {
  const info = await readApiError(response)
  return knownErrorSentence(info, 'target') ?? (info.message || `Decision failed — ${response.status}`)
}

export interface UseApprovalsResult {
  approvals: Approval[]
  loading: boolean
  error: string | null
  retry: () => void
  decide: (id: string, decision: ApprovalDecision, justification: string) => Promise<DecisionResult>
}

interface FetchOutcome {
  key: string
  approvals?: Approval[]
  error?: string
}

/*
 * `tenant` names a tenant below the caller's own (?tenant=): the approvals of runs
 * the caller started there. Empty or absent is the caller's own tenant.
 */
export function useApprovals(tenant = ''): UseApprovalsResult {
  const query = tenant !== '' ? `?tenant=${encodeURIComponent(tenant)}` : ''
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome | null>(null)
  const retry = useCallback(() => setAttempt((n) => n + 1), [])
  const key = `workflow-approvals:${tenant}:${attempt}`

  useEffect(() => {
    let cancelled = false
    apiFetch(`/api/v1/workflows/approvals${query}`)
      .then(async (response) => {
        if (!response.ok) {
          throw new Error(
            workflowErrorMessage(await readApiError(response), `GET /api/v1/workflows/approvals — ${response.status}`),
          )
        }
        const parsed = parseApprovalList(unwrapEnvelope<unknown>(await response.json()))
        if (cancelled) return
        setOutcome({ key, approvals: parsed })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message
              ? cause.message
              : 'GET /api/v1/workflows/approvals — request failed',
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, query])

  const decide = useCallback(
    async (id: string, decision: ApprovalDecision, justification: string): Promise<DecisionResult> => {
      try {
        const response = await apiFetch(
          `/api/v1/workflows/approvals/${encodeURIComponent(id)}/decision${query}`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ decision, justification }),
          },
        )
        if (!response.ok) {
          return { ok: false, error: await decisionFailure(response) }
        }
        retry()
        return { ok: true }
      } catch (cause: unknown) {
        return {
          ok: false,
          error: cause instanceof Error && cause.message ? cause.message : 'Request failed',
        }
      }
    },
    [retry, query],
  )

  const current = outcome?.key === key ? outcome : null
  return {
    approvals: current?.approvals ?? [],
    loading: current === null,
    error: current?.error ?? null,
    retry,
    decide,
  }
}
