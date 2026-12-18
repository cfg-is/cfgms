// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Re-key an agent account with an enrollment request (ADR-021 Amendment 14). The
 * admin pastes or loads the request the agent host emitted, compares the fingerprint
 * shown here with the one on the agent host, and confirms: PUT /api/v1/accounts/{u}
 * with reset_credentials and enrollment_request. The route needs a presence tap, which
 * the apiFetch interceptor runs exactly as for Edit and Reset passkey. No enrollment
 * link is minted; the controller approves the request's key.
 *
 * When the controller accepts the PUT but its answer cannot be confirmed
 * (AccountUpdateUncertainError) the dialog hands the error to onMaybeRekeyed and the
 * caller closes it: the account may have changed, so the admin re-opens the dialog only
 * after seeing the refreshed account, never retries blind from here.
 */
import { useRef, useState } from 'react'
import { useModalFocus } from '../shell/useModalFocus.ts'
import {
  AccountUpdateUncertainError,
  updateWebAccount,
  type WebAccountInfo,
} from './useAccounts.ts'
import { EnrollmentRequestField, useParsedEnrollmentRequest } from './EnrollmentRequestField.tsx'
import { isBlankEnrollmentRequest, type EnrollmentRequestInfo } from './enrollmentRequest.ts'

function describeScope(rootScope: boolean, tenantId: string | undefined): string {
  return rootScope ? 'root scope' : `tenant ${tenantId || '(none)'}`
}

export default function RekeyAccountDialog({
  account,
  onRekeyed,
  onMaybeRekeyed,
  onClose,
}: {
  account: WebAccountInfo
  /** submitted is the request the admin reviewed; fingerprint is the key the controller approved. */
  onRekeyed: (fingerprint: string, submitted: EnrollmentRequestInfo) => void
  /** The re-key may have happened but its result could not be confirmed; the caller closes the dialog. */
  onMaybeRekeyed: (cause: AccountUpdateUncertainError) => void
  onClose: () => void
}) {
  const [text, setText] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { request, error: requestError } = useParsedEnrollmentRequest(text)
  const accountMismatch = request !== null && request.account !== account.username
  const scopeMismatch =
    request !== null &&
    (account.root_scope === true
      ? !request.rootScope
      : request.rootScope || request.tenantId !== account.tenant_id)
  const modalRef = useRef<HTMLDivElement>(null)
  // Escape cancels like the Cancel button, which is disabled while the PUT is in flight.
  useModalFocus(modalRef, () => {
    if (!saving) onClose()
  })

  async function handleConfirm() {
    if (isBlankEnrollmentRequest(text) || request === null) {
      setError('Paste or load the agent enrollment request first.')
      return
    }
    if (accountMismatch) {
      setError('The request names a different account than the one being re-keyed.')
      return
    }
    if (scopeMismatch) {
      setError('The request names a different tenant than the account being re-keyed.')
      return
    }
    setSaving(true)
    setError(null)
    try {
      // Sent exactly as parsed, so the controller verifies the text whose fingerprint
      // the admin was shown.
      const result = await updateWebAccount(account.username, { resetCredentials: true, enrollmentRequest: text })
      onRekeyed(result.account.enrollment_key?.fingerprint ?? '', request)
    } catch (cause: unknown) {
      if (cause instanceof AccountUpdateUncertainError) {
        onMaybeRekeyed(cause)
        return
      }
      setError(cause instanceof Error && cause.message ? cause.message : 'Re-key failed')
      setSaving(false)
    }
  }

  return (
    <div
      className="wf-overlay"
      role="dialog"
      aria-modal="true"
      aria-labelledby="rekey-account-title"
      data-testid="rekey-dialog"
    >
      <div className="wf-modal" ref={modalRef}>
        <h3 id="rekey-account-title">Re-key with enrollment request</h3>
        <p data-testid="rekey-warning">
          This removes all passkeys for <b>{account.username}</b> and ends all its sessions, then approves the key
          in the agent&apos;s enrollment request. No enrollment link is issued.
        </p>
        <p>
          Re-key is for agent accounts. To reset a person&apos;s passkey, use Reset passkey instead.
        </p>
        <p>
          A re-key also turns the account&apos;s software-authenticator flag off if it was on. The flag is needed
          only for the agent to register a CFGMS software authenticator.
        </p>
        <div className="wf-form">
          <div className="wf-form-row">
            <EnrollmentRequestField
              value={text}
              onChange={setText}
              request={request}
              error={requestError}
              action="re-keying the account"
            >
              {accountMismatch && request && (
                <span className="wf-form-error" role="alert" data-testid="rekey-account-mismatch">
                  The request names {request.account}, not {account.username}.
                </span>
              )}
              {scopeMismatch && request && (
                <span className="wf-form-error" role="alert" data-testid="rekey-tenant-mismatch">
                  The request names {describeScope(request.rootScope, request.tenantId)}, but {account.username} is in{' '}
                  {describeScope(account.root_scope === true, account.tenant_id)}.
                </span>
              )}
            </EnrollmentRequestField>
          </div>
        </div>
        {error && (
          <span className="wf-form-error" role="alert" data-testid="rekey-error">
            {error}
          </span>
        )}
        <div className="wf-modal-actions">
          <button
            type="button"
            className="wf-btn-secondary"
            disabled={saving}
            onClick={onClose}
            data-testid="rekey-cancel-btn"
          >
            Cancel
          </button>
          <button
            type="button"
            className="wf-btn-danger"
            disabled={saving || request === null || accountMismatch || scopeMismatch}
            onClick={() => void handleConfirm()}
            data-testid="rekey-confirm-btn"
          >
            {saving ? 'Re-keying…' : 'Re-key account'}
          </button>
        </div>
      </div>
    </div>
  )
}

/**
 * RekeyUncertainNotice replaces the re-key dialog when the controller accepted the
 * re-key but its answer could not be confirmed. It stays until dismissed. When the
 * answer carried an enrollment link (never shown) the link is live until revoked, so
 * the notice offers to revoke it right there.
 */
export function RekeyUncertainNotice({
  username,
  error,
  onRevokeLink,
  onDismiss,
}: {
  username: string
  error: AccountUpdateUncertainError
  /** Resolves true when the link was revoked. */
  onRevokeLink: () => Promise<boolean>
  onDismiss: () => void
}) {
  const [revoking, setRevoking] = useState(false)
  const [revoked, setRevoked] = useState(false)
  const linkIssued = error.reason === 'link-issued'

  async function handleRevokeLink() {
    setRevoking(true)
    const ok = await onRevokeLink()
    setRevoking(false)
    if (ok) setRevoked(true)
  }

  return (
    <div className="wf-form-panel" role="alert" data-testid="rekey-uncertain-notice">
      <div className="wf-form">
        <p>
          Re-key of <b>{username}</b>: {error.message}
        </p>
        {linkIssued && revoked && (
          <p data-testid="rekey-uncertain-link-revoked">
            The enrollment link was revoked. Check {username} in the list before re-keying it again.
          </p>
        )}
        <div className="wf-form-actions">
          {linkIssued && !revoked && (
            <button
              type="button"
              className="wf-btn-danger"
              disabled={revoking}
              onClick={() => void handleRevokeLink()}
              data-testid="rekey-uncertain-revoke-link-btn"
            >
              {revoking ? 'Revoking…' : 'Revoke link'}
            </button>
          )}
          <button
            type="button"
            className="wf-btn-secondary"
            onClick={onDismiss}
            data-testid="rekey-uncertain-dismiss-btn"
          >
            Dismiss
          </button>
        </div>
      </div>
    </div>
  )
}
