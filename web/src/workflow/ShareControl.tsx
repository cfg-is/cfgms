// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * ShareControl — share the published version of the open workflow with the
 * tenants below, and stop sharing (Issue #6490). It sits next to PublishButton.
 *
 * - Published and not shared: "Share with tenants below".
 * - Shared: the pinned version, "Stop sharing" behind a confirm step, and, when
 *   the stored published version is not the pinned one, "Share this version"
 *   to move the pin.
 * - Neither published nor shared: nothing is rendered.
 *
 * The presence tap of sharing is the central step-up flow (apiFetch); nothing
 * is prompted here, and it exposes no pending state, so the busy label is neutral. A refusal renders its sentence (workflowErrors.ts).
 *
 * Security A9.1: the share record's version and signer come from the controller
 * and are rendered as JSX text only.
 */
import { useEffect, useRef, useState } from 'react'
import { shareWorkflow, unshareWorkflow } from './shareWorkflow.ts'
import type { WorkflowShare } from './useWorkflows.ts'

interface Props {
  name: string
  /** The stored version the open editor was loaded from. */
  version: string
  /** The stored version carries a publication. */
  published: boolean
  share: WorkflowShare | null
  /** The shared version was saved over after it was shared: the share no longer matches what is stored. */
  stale: boolean
  onChanged: (share: WorkflowShare | null) => void
}

export default function ShareControl({ name, version, published, share, stale, onChanged }: Props) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [confirmStop, setConfirmStop] = useState(false)
  const stopRef = useRef<HTMLButtonElement>(null)
  const cancelRef = useRef<HTMLButtonElement>(null)

  // The confirm dialog takes focus on Cancel (the safe choice), closes on Escape and
  // hands focus back to the button that opened it.
  useEffect(() => {
    if (!confirmStop) return
    cancelRef.current?.focus()
    function onKeyDown(e: KeyboardEvent) {
      if (e.key !== 'Escape') return
      setConfirmStop(false)
      stopRef.current?.focus()
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [confirmStop])

  if (!published && share === null) return null

  async function handleShare() {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      onChanged(await shareWorkflow(name, version))
    } catch (cause: unknown) {
      setError(cause instanceof Error && cause.message ? cause.message : 'Share failed')
    } finally {
      setBusy(false)
    }
  }

  async function handleStop() {
    setConfirmStop(false)
    stopRef.current?.focus()
    setBusy(true)
    setError(null)
    try {
      await unshareWorkflow(name)
      onChanged(null)
    } catch (cause: unknown) {
      setError(cause instanceof Error && cause.message ? cause.message : 'Stop sharing failed')
    } finally {
      setBusy(false)
    }
  }

  // A save replaces the stored version and drops its publication; the share keeps pointing at that
  // version, and a run through it is refused until the version is published and shared again.
  const isStale = share !== null && stale
  const canMovePin = published && share !== null && (share.version !== version || stale)
  return (
    <>
      {share !== null && (
        <span className="pill ok" data-testid="share-chip">
          <span className="dot" />
          Shared with tenants below · v{share.version}
        </span>
      )}
      {isStale && (
        <span className="wf-form-error" data-testid="share-republish">
          {published
            ? 'This version changed after it was shared, so runs through the share are refused. Share this version again.'
            : 'This version changed after it was shared, so runs through the share are refused. Publish it again, then share this version.'}
        </span>
      )}
      {error !== null && (
        <span className="wf-form-error" role="alert" data-testid="share-error">
          {error}
        </span>
      )}
      {(share === null || canMovePin) && (
        <button
          type="button"
          className="wf-btn-secondary"
          onClick={handleShare}
          disabled={busy}
          data-testid="builder-share"
        >
          {busy ? 'Working…' : share === null ? 'Share with tenants below' : 'Share this version'}
        </button>
      )}
      {share !== null && (
        <button
          type="button"
          className="wf-btn-secondary"
          ref={stopRef}
          onClick={() => setConfirmStop(true)}
          disabled={busy}
          data-testid="builder-unshare"
        >
          Stop sharing
        </button>
      )}
      {confirmStop && (
        <div className="wf-overlay" role="dialog" aria-modal="true" aria-labelledby="unshare-confirm-title">
          <div className="wf-modal">
            <h3 id="unshare-confirm-title">Stop sharing?</h3>
            <p>
              Tenants below can no longer see or start <b>{name}</b>. Runs already started continue, and the stored
              versions are not touched.
            </p>
            <div className="wf-modal-actions">
              <button
                type="button"
                className="wf-btn-secondary"
                ref={cancelRef}
                onClick={() => {
                  setConfirmStop(false)
                  stopRef.current?.focus()
                }}
              >
                Cancel
              </button>
              <button type="button" className="wf-btn-danger" onClick={handleStop} data-testid="unshare-confirm-btn">
                Stop sharing
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  )
}
