// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * RunApprovals — the approval a followed run is waiting for in a tenant below the
 * caller's (Issue #6490). Lists the approvals of that tenant (?tenant=) and shows the
 * one(s) of this execution with the same row as the approvals inbox. The operator who
 * started the run cannot approve it: the controller answers SELF_APPROVAL, shown as
 * "Someone else must decide this approval." This is not an inbox of other tenants.
 */
import ErrorCard from '../shell/ErrorCard.tsx'
import { ApprovalRow } from './ApprovalsView.tsx'
import { useApprovals, type Approval, type ApprovalDecision } from './useApprovals.ts'

export default function RunApprovals({ tenant, executionId }: { tenant: string; executionId: string }) {
  const { approvals, loading, error, retry, decide } = useApprovals(tenant)
  if (loading) return <span className="mut" role="status">Loading the approval…</span>
  if (error !== null) return <ErrorCard heading="Couldn&apos;t load the approval" detail={error} onRetry={retry} />
  const mine = approvals.filter((a) => a.execution_id === executionId)
  if (mine.length === 0) return <span className="mut" data-testid="run-approval-none">No approval is pending for this run.</span>

  async function onDecide(a: Approval, decision: ApprovalDecision, justification: string): Promise<string | null> {
    const result = await decide(a.approval_id, decision, justification)
    return result.ok ? null : result.error
  }
  return (
    <table className="tbl" aria-label="Approval for this run" data-testid="run-approval">
      <tbody>
        {mine.map((a) => (
          <ApprovalRow key={a.approval_id} approval={a} onDecide={(d, j) => onDecide(a, d, j)} />
        ))}
      </tbody>
    </table>
  )
}
