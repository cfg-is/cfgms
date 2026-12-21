// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Deleted accounts (Issue #6490).
 *
 * A deleted person's schedules and triggers keep running (except one outside the root
 * tenant whose owner was root-bound) and the workflow versions they published keep
 * verifying until an administrator revokes what that person set up. This section lists the
 * deleted accounts in the caller's scope (GET /api/v1/deleted-accounts) and offers, for
 * each, "Revoke what this person set up" with the same confirmation and outcome display as
 * the live-account revoke (POST /api/v1/deleted-accounts/{id}/revoke-set-up).
 *
 * Names and IDs come from the controller and render as text nodes only.
 */
import { useEffect, useState } from 'react'
import {
  listDeletedAccounts,
  revokeDeletedAccountSetUp,
  type DeletedAccountInfo,
  type DeletedAccountList,
  type SetUpRevocation,
} from './useAccounts.ts'
import { SetUpList, SetUpResultNotice } from './SetUpSection.tsx'

type ListState =
  | { kind: 'loading' }
  | { kind: 'loaded'; list: DeletedAccountList }
  | { kind: 'failed'; detail: string }

function errorText(cause: unknown, fallback: string): string {
  return cause instanceof Error && cause.message ? cause.message : fallback
}

export default function DeletedAccountsSection() {
  const [state, setState] = useState<ListState>({ kind: 'loading' })
  const [confirming, setConfirming] = useState<DeletedAccountInfo | null>(null)
  const [revoking, setRevoking] = useState(false)
  const [revokeError, setRevokeError] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ account: DeletedAccountInfo; result: SetUpRevocation } | null>(null)
  const [retrying, setRetrying] = useState(false)
  const [retryError, setRetryError] = useState<string | null>(null)

  // Bumped by Retry: the list loads again.
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let cancelled = false
    listDeletedAccounts().then(
      (list) => {
        if (!cancelled) setState({ kind: 'loaded', list })
      },
      (cause: unknown) => {
        if (!cancelled) setState({ kind: 'failed', detail: errorText(cause, 'Request failed') })
      },
    )
    return () => {
      cancelled = true
    }
  }, [reload])

  function handleReload() {
    setState({ kind: 'loading' })
    setReload((n) => n + 1)
  }

  async function handleConfirm() {
    if (!confirming) return
    const account = confirming
    setRevoking(true)
    setRevokeError(null)
    try {
      const result = await revokeDeletedAccountSetUp(account.id)
      setConfirming(null)
      setRetryError(null)
      setNotice({ account, result })
    } catch (cause: unknown) {
      setRevokeError(errorText(cause, 'Revoke failed'))
    } finally {
      setRevoking(false)
    }
  }

  async function handleRetry() {
    if (!notice) return
    const { account } = notice
    setRetrying(true)
    setRetryError(null)
    try {
      setNotice({ account, result: await revokeDeletedAccountSetUp(account.id) })
    } catch (cause: unknown) {
      setRetryError(errorText(cause, 'Revoke failed'))
    } finally {
      setRetrying(false)
    }
  }

  return (
    <section className="panel" data-testid="deleted-accounts">
      <div className="ptool">
        <p>
          A deleted person&apos;s schedules and triggers keep running, and the workflow versions they published keep
          verifying, until you revoke what that person set up.
        </p>
      </div>

      {notice !== null && (
        <SetUpResultNotice
          username={notice.account.username || notice.account.id}
          result={notice.result}
          fromDelete={false}
          retrying={retrying}
          retryError={retryError}
          onRetry={() => void handleRetry()}
          onDismiss={() => setNotice(null)}
        />
      )}

      {state.kind === 'loading' && (
        <p role="status" data-testid="deleted-accounts-loading">
          Loading deleted accounts…
        </p>
      )}
      {state.kind === 'failed' && (
        <div className="notice err" role="alert" data-testid="deleted-accounts-error">
          <h3>Couldn&apos;t load deleted accounts</h3>
          <span className="mono2 detail">{state.detail}</span>
          <button type="button" className="btn" onClick={handleReload} data-testid="deleted-accounts-reload-btn">
            Retry
          </button>
        </div>
      )}
      {state.kind === 'loaded' && state.list.skipped > 0 && (
        <p className="wf-form-error" role="alert" data-testid="deleted-accounts-skipped">
          {state.list.skipped} stored deleted-account record{state.list.skipped === 1 ? '' : 's'} could not be read
          and {state.list.skipped === 1 ? 'is' : 'are'} not listed.
        </p>
      )}
      {state.kind === 'loaded' && state.list.accounts.length === 0 && (
        <div className="notice empty" data-testid="deleted-accounts-empty">
          <h3>No deleted accounts</h3>
          <p>There are no deleted accounts you can see.</p>
        </div>
      )}
      {state.kind === 'loaded' && state.list.accounts.length > 0 && (
        <table className="tbl" data-testid="deleted-accounts-table">
          <thead>
            <tr>
              <th>Username</th>
              <th>Tenant</th>
              <th>Deleted</th>
              <th>Account ID</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {state.list.accounts.map((a) => (
              <tr key={a.id} data-testid="deleted-account-row">
                <td>{a.username || '—'}</td>
                <td>{a.rootScope ? `${a.tenantId || '—'} (root scope)` : a.tenantId || '—'}</td>
                <td>
                  <span className="mono2">{a.deletedAt ? new Date(a.deletedAt).toLocaleString() : '—'}</span>
                </td>
                <td>
                  <span className="mono2">{a.id}</span>
                </td>
                <td>
                  <button
                    type="button"
                    className="wf-btn-sm-secondary"
                    onClick={() => {
                      setRevokeError(null)
                      setConfirming(a)
                    }}
                    data-testid="deleted-account-revoke-set-up-btn"
                  >
                    Revoke what this person set up
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {confirming !== null && (
        <div
          className="wf-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="deleted-revoke-set-up-title"
          data-testid="deleted-revoke-set-up-overlay"
        >
          <div className="wf-modal">
            <h3 id="deleted-revoke-set-up-title">Revoke what this person set up?</h3>
            <p>
              This revokes every schedule and trigger the deleted account <b>{confirming.username || confirming.id}</b>{' '}
              owns, in every tenant, and every workflow version they published; the list below names only those in
              tenants you can see. A person must claim a revoked trigger to resume it, and publish a revoked workflow
              version again before it runs.
            </p>
            <SetUpList username={confirming.username} deletedId={confirming.id} />
            {revokeError !== null && (
              <p className="wf-form-error" data-testid="deleted-revoke-set-up-error">
                {revokeError}
              </p>
            )}
            <div className="wf-modal-actions">
              <button type="button" className="wf-btn-secondary" disabled={revoking} onClick={() => setConfirming(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="wf-btn-danger"
                disabled={revoking}
                onClick={() => void handleConfirm()}
                data-testid="deleted-revoke-set-up-confirm-btn"
              >
                {revoking ? 'Revoking…' : 'Revoke'}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  )
}
