// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * What an account set up (Issue #6490).
 *
 * SetUpChoice is the explicit, off-by-default choice in the confirm step of an account
 * change that takes access away (disable, permission removal, role removal, delete):
 * "Also revoke the schedules, triggers and workflow publications this person set up", with
 * the list of schedules and triggers the revocation would cover
 * (GET /api/v1/accounts/{username}/set-up). A revocation also revokes every workflow version
 * the person published; the list does not show those. A list that cannot be read never
 * blocks the change: the sentence says so and the choice stays available.
 *
 * SetUpResultNotice shows what the change revoked (the triggers, and whether the workflow
 * publications were revoked) and, when the controller says the revocation was incomplete,
 * names what failed with a "Retry revoke" action that calls the standalone route (for a
 * deleted account, POST /api/v1/deleted-accounts/{id}/revoke-set-up).
 *
 * Names and IDs come from the controller and render as text nodes only.
 */
import { useEffect, useState } from 'react'
import { getAccountSetUp, getDeletedAccountSetUp, type SetUpItem, type SetUpRevocation } from './useAccounts.ts'

export const SET_UP_CHOICE_LABEL = 'Also revoke the schedules, triggers and workflow publications this person set up'

type ListState =
  | { kind: 'loading' }
  | { kind: 'loaded'; items: SetUpItem[] }
  | { kind: 'failed' }

/**
 * The schedules and triggers a revoke would stop: of the live account username, or, with
 * deletedId, of that deleted account (GET /api/v1/deleted-accounts/{id}/set-up).
 */
export function SetUpList({ username, deletedId }: { username: string; deletedId?: string }) {
  const [state, setState] = useState<ListState>({ kind: 'loading' })
  useEffect(() => {
    let cancelled = false
    const load = deletedId !== undefined ? getDeletedAccountSetUp(deletedId) : getAccountSetUp(username)
    load.then(
      (items) => {
        if (!cancelled) setState({ kind: 'loaded', items })
      },
      () => {
        if (!cancelled) setState({ kind: 'failed' })
      },
    )
    return () => {
      cancelled = true
    }
  }, [username, deletedId])

  if (state.kind === 'loading') {
    return <p role="status" data-testid="set-up-loading">Loading what this person set up…</p>
  }
  if (state.kind === 'failed') {
    return (
      <p className="wf-form-error" role="alert" data-testid="set-up-list-error">
        The list of what this person set up could not be loaded. You can still choose to revoke it.
      </p>
    )
  }
  if (state.items.length === 0) {
    return <p data-testid="set-up-empty">This person owns no schedules or triggers you can see.</p>
  }
  return (
    <table data-testid="set-up-list">
      <thead>
        <tr>
          <th>Name</th>
          <th>Type</th>
          <th>Tenant</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        {state.items.map((i) => (
          <tr key={i.id} data-testid="set-up-item">
            <td>{i.name || i.id}</td>
            <td>{i.type || '—'}</td>
            <td>{i.tenantId || '—'}</td>
            <td>{i.stoppedReason ? `${i.status} (${i.stoppedReason})` : i.status || '—'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export function SetUpChoice({
  username,
  checked,
  onChange,
  disabled,
  forDelete,
}: {
  username: string
  checked: boolean
  onChange: (next: boolean) => void
  disabled?: boolean
  /** The choice is offered with an account delete: the sentence says what the delete leaves running. */
  forDelete?: boolean
}) {
  return (
    <div data-testid="set-up-choice">
      <label>
        <input
          type="checkbox"
          checked={checked}
          disabled={disabled}
          onChange={(e) => onChange(e.target.checked)}
          data-testid="set-up-choice-checkbox"
        />{' '}
        {SET_UP_CHOICE_LABEL}
      </label>
      {forDelete ? (
        <p data-testid="set-up-choice-delete-note">
          Without this, the workflow versions this person published keep verifying after the delete, and the
          schedules and triggers keep running except as the deleted-owner rule refuses them, until what this
          person set up is revoked from the Deleted accounts tab. With it, every workflow version they published
          stops verifying until a person who may publish publishes it again.
        </p>
      ) : (
        <p>
          Without this, the schedules and triggers keep running and the person stays their owner, and the
          workflow versions they published keep verifying. With it, every workflow version they published
          stops verifying until a person who may publish publishes it again.
        </p>
      )}
      <SetUpList username={username} />
    </div>
  )
}

export function setUpResultSentence(result: SetUpRevocation): string {
  if (result.unconfirmed) return 'The controller did not confirm the revocation.'
  const n = result.revoked.length
  const triggers = `Revoked ${n} schedule${n === 1 ? '' : 's'} and trigger${n === 1 ? '' : 's'}${n > 0 ? `: ${result.revoked.join(', ')}` : ''}.`
  return result.publicationsRevoked === true ? `${triggers} Revoked the workflow versions this person published.` : triggers
}

export function SetUpResultNotice({
  username,
  result,
  fromDelete,
  retrying,
  retryError,
  onRetry,
  onDismiss,
}: {
  username: string
  result: SetUpRevocation
  /**
   * The change was a delete: the account is gone, so the retry goes through its
   * deleted-account record, and until it succeeds the deleted-owner rule applies.
   */
  fromDelete: boolean
  retrying: boolean
  retryError: string | null
  onRetry: () => void
  onDismiss: () => void
}) {
  return (
    <div style={{ padding: '8px 14px' }} data-testid="set-up-result">
      <p role="status" data-testid="set-up-result-summary">
        {username}: {setUpResultSentence(result)}
      </p>
      {result.incomplete && (
        <p className="wf-form-error" role="alert" data-testid="set-up-incomplete">
          Not everything was revoked
          {result.failed.length > 0 ? `: ${result.failed.join(', ')} could not be revoked` : ''}.{' '}
          {result.publicationsRevoked === false && (
            <span data-testid="set-up-publications-not-revoked">
              The workflow versions this person published were not revoked.{' '}
            </span>
          )}
          {result.publicationsRevoked === undefined && (
            <span data-testid="set-up-publications-unknown">
              The controller did not say whether the workflow versions this person published were
              revoked; they may still verify.{' '}
            </span>
          )}
          {fromDelete && (
            <span data-testid="set-up-deleted-note">
              The account was deleted. Until the revoke is retried, the triggers that were not revoked
              keep running, except one outside the root tenant whose owner was root-bound (root-scope or
              in the root tenant): it is refused as owner_deleted fire after fire and stopped once it has
              been refused for at least five minutes.{' '}
            </span>
          )}
          Retry the revoke.{' '}
          <button
            type="button"
            className="wf-btn-sm-secondary"
            disabled={retrying}
            onClick={onRetry}
            data-testid="set-up-retry-btn"
          >
            {retrying ? 'Retrying…' : 'Retry revoke'}
          </button>
        </p>
      )}
      {retryError !== null && (
        <p className="wf-form-error" role="alert" data-testid="set-up-retry-error">
          {retryError}
        </p>
      )}
      <button type="button" className="wf-btn-sm-secondary" onClick={onDismiss} data-testid="set-up-dismiss-btn">
        Dismiss
      </button>
    </div>
  )
}
