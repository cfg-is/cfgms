// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Launcher rollout (Epic #6896) — declare, halt or roll back the launcher
 * version for one steward or one tenant (by tenant ID). The approved-launcher list is not
 * exposed by useArtifacts, so the version is a validated text input. Server
 * values reach the DOM as JSX text only.
 */
import { useState } from 'react'
import {
  isValidLauncherVersion,
  useLauncherRollout,
  type LauncherTarget,
  type LauncherTargetKind,
} from './useLauncherRollout.ts'

type Pending = 'halt' | 'rollback' | null

export default function LauncherRolloutSection() {
  const { declaration, busy, error, note, load, rollOut, halt, rollBack, reset } = useLauncherRollout()
  const [kind, setKind] = useState<LauncherTargetKind>('steward')
  const [targetValue, setTargetValue] = useState('')
  const [version, setVersion] = useState('')
  const [pending, setPending] = useState<Pending>(null)

  const target: LauncherTarget = { kind, value: targetValue }
  const hasTarget = targetValue.trim() !== ''
  const versionOk = isValidLauncherVersion(version)
  const versionInvalid = version.trim() !== '' && !versionOk
  const declaredVersion = declaration?.declared ? declaration.version : null
  const noun = kind === 'steward' ? 'steward' : 'tenant ID'

  function changeTarget(next: () => void) {
    next()
    setPending(null)
    reset()
  }

  async function confirm() {
    const action = pending
    if (action === 'halt') await halt(target)
    else if (action === 'rollback') await rollBack(target, version)
    setPending(null)
  }

  return (
    <section className="panel" aria-labelledby="launcher-rollout-heading" data-testid="launcher-rollout-section">
      <h2 id="launcher-rollout-heading">Launcher rollout</h2>
      <p className="mut">
        Declare which launcher version one steward or one tenant group runs. You confirm a roll
        out with your passkey.
      </p>

      <div className="assembler-form">
        <label className="field-label">
          Target type
          <select
            className="wf-input"
            value={kind}
            onChange={(e) => changeTarget(() => setKind(e.target.value as LauncherTargetKind))}
            data-testid="launcher-target-kind"
          >
            <option value="steward">Steward</option>
            <option value="tenant">Group (tenant)</option>
          </select>
        </label>
        <label className="field-label">
          {kind === 'steward' ? 'Steward ID' : 'Tenant ID'}
          <input
            type="text"
            className="wf-input mono2"
            value={targetValue}
            onChange={(e) => changeTarget(() => setTargetValue(e.target.value))}
            placeholder={kind === 'steward' ? 'steward-1' : 'acme-corp'}
            data-testid="launcher-target"
          />
        </label>
        <div>
          <button
            type="button"
            className="wf-btn-sm"
            disabled={busy || !hasTarget}
            onClick={() => void load(target)}
            data-testid="launcher-load-btn"
          >
            Show declaration
          </button>
        </div>
      </div>

      {declaration !== null && (
        <p data-testid="launcher-declaration" role="status">
          {declaration.declared ? (
            <>
              Declared launcher <span className="mono2">{declaration.version}</span>
              {' — '}
              {declaration.allowDowngrade ? 'downgrade authorized' : 'downgrade not authorized'}
            </>
          ) : (
            'No launcher rollout declared'
          )}
        </p>
      )}

      <div className="assembler-form">
        <label className="field-label">
          Launcher version
          <input
            type="text"
            className="wf-input mono2"
            value={version}
            onChange={(e) => {
              setVersion(e.target.value)
              setPending(null)
            }}
            placeholder="v1.2.3"
            aria-invalid={versionInvalid}
            aria-describedby={versionInvalid ? 'launcher-version-error' : undefined}
            data-testid="launcher-version"
          />
        </label>
        {versionInvalid && (
          <span className="wf-form-error" id="launcher-version-error" data-testid="launcher-version-error">
            Use a version like v1.2.3
          </span>
        )}
        <div>
          <button
            type="button"
            className="wf-btn-sm"
            disabled={busy || !hasTarget || !versionOk}
            onClick={() => {
              setPending(null)
              void rollOut(target, version)
            }}
            data-testid="launcher-rollout-btn"
          >
            Roll out
          </button>{' '}
          {pending === null ? (
            <>
              <button
                type="button"
                className="wf-btn-sm"
                disabled={busy || !hasTarget}
                onClick={() => setPending('halt')}
                data-testid="launcher-halt-btn"
              >
                Halt
              </button>{' '}
              <button
                type="button"
                className="wf-btn-sm"
                disabled={busy || !hasTarget || !versionOk || declaredVersion === null}
                onClick={() => setPending('rollback')}
                data-testid="launcher-rollback-btn"
              >
                Roll back
              </button>
            </>
          ) : (
            <span data-testid="launcher-confirm-row">
              <span className="mut">
                {pending === 'halt' ? (
                  <>
                    Halt the launcher rollout for this {noun}? Stewards under it no longer place the declared
                    version, now or when they reconnect. A change a steward already placed finishes or rolls back
                    as usual, and stewards keep the launcher they run; a declaration at another level still
                    applies.{' '}
                  </>
                ) : (
                  <>
                    Roll back from <span className="mono2">{declaredVersion}</span> to{' '}
                    <span className="mono2">{version.trim()}</span>? This authorizes a launcher
                    downgrade for this {noun}.{' '}
                  </>
                )}
              </span>
              <button
                type="button"
                className="wf-btn-sm"
                disabled={busy}
                onClick={() => void confirm()}
                data-testid="launcher-confirm-btn"
              >
                Confirm
              </button>{' '}
              <button
                type="button"
                className="wf-btn-sm"
                disabled={busy}
                onClick={() => setPending(null)}
                data-testid="launcher-cancel-btn"
              >
                Cancel
              </button>
            </span>
          )}
        </div>
      </div>

      {error !== null && (
        <span className="wf-form-error" role="alert" data-testid="launcher-error">
          {error}
        </span>
      )}
      {note !== null && (
        <p className="mut" role="status" data-testid="launcher-note">{note}</p>
      )}
    </section>
  )
}
