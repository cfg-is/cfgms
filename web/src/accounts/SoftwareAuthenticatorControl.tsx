// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Software-authenticator flag control (ADR-021 Amendment 10), shown in the expanded
 * account row. The flag is the account half of the policy that lets an agent account
 * enrol a CFGMS software authenticator; it has no effect unless the account's tenant
 * is also listed in controller.cfg.
 *
 * The list response does not carry the flag, so the control reads the single account.
 * The PUT needs a presence tap (run by the apiFetch interceptor) in both directions;
 * enabling also needs a root-scope caller. The Enable button is offered to a
 * root-scope caller (or while the caller's scope is not yet known); Disable is offered
 * to everyone, because clearing the flag only narrows. The server always decides and
 * its refusal is shown as given.
 */
import { useEffect, useState } from 'react'
import { useAuth } from '../auth/AuthContext.tsx'
import { getWebAccount, setSoftwareAuthenticatorFlag } from './useAccounts.ts'

export default function SoftwareAuthenticatorControl({
  username,
  onChanged,
}: {
  username: string
  /** Called after the controller changed the flag, so the list can refresh (enabling revokes an outstanding link). */
  onChanged: () => void
}) {
  const { principal } = useAuth()
  const [enabled, setEnabled] = useState<boolean | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // Bumped by Retry to read the account again after a failed read.
  const [loadAttempt, setLoadAttempt] = useState(0)

  useEffect(() => {
    let cancelled = false
    getWebAccount(username).then(
      (account) => {
        if (cancelled) return
        setEnabled(account.allow_software_authenticator === true)
        setLoadError(null)
      },
      (cause: unknown) => {
        if (cancelled) return
        setLoadError(cause instanceof Error && cause.message ? cause.message : 'Read failed')
      },
    )
    return () => {
      cancelled = true
    }
  }, [username, loadAttempt])

  function retryLoad() {
    setLoadError(null)
    setLoadAttempt((n) => n + 1)
  }

  async function change(next: boolean) {
    setBusy(true)
    setError(null)
    try {
      setEnabled(await setSoftwareAuthenticatorFlag(username, next))
      onChanged()
    } catch (cause: unknown) {
      setError(cause instanceof Error && cause.message ? cause.message : 'Software authenticator change failed')
    } finally {
      setBusy(false)
    }
  }

  const rootKnownNotRoot = principal !== null && !principal.rootScope
  return (
    <div style={{ padding: '8px 12px' }} data-testid="software-authenticator-control" onClick={(e) => e.stopPropagation()}>
      <span className="wf-form-label">Software authenticator</span>{' '}
      {loadError !== null ? (
        <>
          <span className="wf-form-error" role="alert" data-testid="software-authenticator-load-error">
            {loadError}
          </span>{' '}
          <button
            type="button"
            className="wf-btn-sm-secondary"
            onClick={retryLoad}
            data-testid="software-authenticator-retry-btn"
          >
            Retry
          </button>
        </>
      ) : enabled === null ? (
        <span className="mut">Loading…</span>
      ) : (
        <>
          <span className="chip" data-testid="software-authenticator-state">
            {enabled ? 'Allowed' : 'Not allowed'}
          </span>{' '}
          {enabled ? (
            <button
              type="button"
              className="wf-btn-sm-secondary"
              disabled={busy}
              onClick={() => void change(false)}
              data-testid="software-authenticator-disable-btn"
            >
              {busy ? 'Turning off…' : 'Turn off'}
            </button>
          ) : (
            !rootKnownNotRoot && (
              <button
                type="button"
                className="wf-btn-sm-secondary"
                disabled={busy}
                onClick={() => void change(true)}
                data-testid="software-authenticator-enable-btn"
                title="Enabling needs a root-scope administrator and revokes any outstanding enrollment link"
              >
                {busy ? 'Turning on…' : 'Turn on'}
              </button>
            )
          )}
        </>
      )}
      <div className="mut" style={{ fontSize: 13 }}>
        Lets this account enrol a CFGMS software authenticator. It takes effect only when the account&apos;s tenant is
        also allowed in controller.cfg. Turning it on revokes any outstanding enrollment link.
      </div>
      {error !== null && (
        <span className="wf-form-error" role="alert" data-testid="software-authenticator-error">{error}</span>
      )}
    </div>
  )
}
