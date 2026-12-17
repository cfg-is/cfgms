// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * ApprovedKeyPanel is shown after a create or a re-key that left the account holding
 * an approved, not yet registered agent key. No enrollment link exists for such an
 * account, so none is rendered.
 *
 * requestedFingerprint is the fingerprint the administrator was shown for the request
 * they submitted, or null when they submitted none (the account already held an
 * approved key). When the controller reports a different key than the one shown, the
 * panel says so and offers to revoke the approved key right there: the key the admin
 * compared with the agent host is not the key that was approved.
 */
export type ApprovedKeyOutcome = 'created' | 're-keyed'

export default function ApprovedKeyPanel({
  username,
  fingerprint,
  requestedFingerprint,
  outcome,
  revoking,
  onRevoke,
  onDismiss,
}: {
  username: string
  fingerprint: string
  requestedFingerprint: string | null
  outcome: ApprovedKeyOutcome
  revoking: boolean
  onRevoke: () => void
  onDismiss: () => void
}) {
  const mismatch = requestedFingerprint !== null && requestedFingerprint !== fingerprint
  return (
    <div className="wf-form-panel" data-testid="approved-key-panel">
      <div className="wf-form">
        {requestedFingerprint === null ? (
          <p data-testid="approved-key-pending">
            Account <b>{username}</b> already holds an approved key that its agent has not registered yet,
            fingerprint <b className="mono2" data-testid="approved-key-fingerprint">{fingerprint}</b>. No new
            key was approved.
          </p>
        ) : (
          <p>
            Account <b>{username}</b> {outcome === 're-keyed' ? 're-keyed: all passkeys removed, key approved' : 'created. Key approved'}
            , fingerprint{' '}
            <b className="mono2" data-testid="approved-key-fingerprint">{fingerprint}</b>.
          </p>
        )}
        {outcome === 're-keyed' && (
          // The controller turns the flag off only when it was on, and its answer does not
          // say which, so the note states the rule rather than claiming a change.
          <p data-testid="approved-key-flag-cleared">
            A re-key turns the account&apos;s software-authenticator flag off if it was on. The flag is needed only
            for the agent to register a CFGMS software authenticator: if {username} uses one, turn the flag on again
            in the account&apos;s row before the agent registers.
          </p>
        )}
        {mismatch && (
          <div className="wf-form-error" role="alert" data-testid="approved-key-mismatch">
            <p>
              The approved key differs from the key in the request shown before you {outcome === 're-keyed' ? 're-keyed' : 'created'} the
              account (fingerprint <b className="mono2">{requestedFingerprint}</b>). Do not let the agent register
              with it: revoke the approved key for {username} now and check the request with the agent host again.
            </p>
            <button
              type="button"
              className="wf-btn-danger"
              disabled={revoking}
              onClick={onRevoke}
              data-testid="approved-key-revoke-btn"
            >
              {revoking ? 'Revoking…' : 'Revoke approved key'}
            </button>
          </div>
        )}
        <p data-testid="approved-key-no-link">
          No enrollment link was issued: the agent registers with the approved key.
        </p>
        <div className="wf-form-actions">
          <button
            type="button"
            className="wf-btn-secondary"
            onClick={onDismiss}
            data-testid="approved-key-dismiss-btn"
          >
            Dismiss
          </button>
        </div>
      </div>
    </div>
  )
}
