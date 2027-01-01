// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * PublishButton — publish the open workflow version with a passkey tap, and the
 * status chip that shows it published (Issue #5857, ADR-036 §4).
 *
 * Publish signs the version the controller has stored, so it is disabled with a
 * visible reason while the editor holds unsaved edits: what is signed is what is
 * stored. A dismissed passkey prompt sends nothing and shows no error.
 *
 * The publication signs the version and content hash of each workflow the version
 * calls, and for a called version that calls workflows the hash of its own workflow
 * bindings. Before the passkey prompt, a confirmation lists those called workflow
 * versions ("This also approves"); the prompt opens only when the publisher continues.
 * The same confirmation names the published workflows this publish stops until each is
 * published again, marking those with an enabled trigger, or says it could not be
 * checked.
 * Once published, the text next to the chip lists the called versions the publication signed.
 *
 * A publication that no longer verifies (publicationState.verifies false: what its
 * signer set up was revoked, a workflow it calls no longer holds at the version bound,
 * it was published before publications signed the workflows they call, ...) no longer
 * counts: the chip says so with the controller's reason, and Publish is enabled again
 * ("Publish again") so a person can publish that version again (Issue #6490). When
 * the check could not be made (reason unavailable), the chip stays and the button says
 * nothing new: the publication may still be valid.
 *
 * A publication that still counts and binds called workflows also offers "Publish again",
 * with the chip kept: publishing again binds the newest published version of each
 * workflow the version calls, which is what stops the callers of this one. A counting
 * publication that binds none offers nothing new, so Publish stays disabled.
 *
 * Security A9.1: the signer, time, called and stopped workflow names and versions and the
 * reason come from the controller and are rendered as JSX text only.
 */
import { useRef, useState } from 'react'
import { ControlHttpError, NoPasskeyError, SignCancelledError } from '../fleet/signAction.ts'
import { publishWorkflow, type PublicationInfo, type StoppedCallers, type WorkflowBindingInfo } from './publishWorkflow.ts'
import { publicationNote, type PublicationState } from './workflowErrors.ts'

interface Props {
  name: string
  /** The stored version the open editor was loaded from; '' when nothing is stored. */
  version: string
  isNew: boolean
  /** The editor differs from (or is still saving toward) the stored version. */
  unsaved: boolean
  publication: PublicationInfo | null
  /** Whether the stored publication verifies now, as the workflow list says; null when unknown. */
  publicationState?: PublicationState | null
  onPublished: (publication: PublicationInfo) => void
}

/*
 * The loaded publication no longer verifies, so it no longer counts. A check that
 * could not be made (reason unavailable) says nothing either way: publishing again
 * would rebind a publication that may still be valid, so it is not offered.
 */
function notCounting(p: Props): boolean {
  return (
    p.publication !== null &&
    p.publicationState != null &&
    !p.publicationState.verifies &&
    p.publicationState.reason !== 'unavailable'
  )
}

/* Whether the loaded publication counts could not be checked now. */
function unchecked(p: Props): boolean {
  return p.publication !== null && p.publicationState?.verifies === false && p.publicationState.reason === 'unavailable'
}

/* Whether the loaded publication counts and publishing again can change what it binds. */
function rebinds(p: Props): boolean {
  return p.publication !== null && !notCounting(p) && !unchecked(p) && p.publication.workflow_bindings.length > 0
}

/* Publishing is blocked: the loaded publication counts and there is nothing to bind anew. */
function held(p: Props): boolean {
  return p.publication !== null && !notCounting(p) && !rebinds(p)
}

function disabledReason(p: Props): string | null {
  if (held(p)) return null
  if (p.isNew || p.version === '') return 'Save the workflow before publishing it.'
  if (p.unsaved) return 'Save your changes before publishing — Publish signs the stored version, not the editor.'
  return null
}

function errorMessage(e: unknown): string {
  if (e instanceof NoPasskeyError) return 'Register a passkey before publishing.'
  if (e instanceof ControlHttpError) {
    if (e.status === 403) return 'You do not have permission to publish this workflow.'
    if (e.code === 'SCRIPT_REFERENCE_UNRESOLVED') {
      return 'Not published: a script step names a script version that is not in this tenant\'s script library, or names no version. Add that version to the library or change the step, then publish again.'
    }
    if (e.code === 'WORKFLOW_REFERENCE_UNRESOLVED') {
      return 'Not published: this workflow calls a workflow it cannot bind: one with no published version in this tenant that is not deprecated and still verifies, a script-run workflow name, one called by path or by no name, or more than 64 different workflows. Call each workflow by name, at most 64 of them, publish each workflow it calls first, then publish this one.'
    }
    if (e.code === 'WORKFLOW_REFERENCE_UNCHECKED') {
      return 'Not published: the controller could not check the publication of a workflow this one calls. Try again shortly, or publish that workflow again first.'
    }
    if (e.code === 'VERSION_CHANGED') {
      return 'Not published: the workflow, a library script it uses or a workflow it calls changed while you were publishing. Publish again to sign the current content.'
    }
    return `Publish failed — ${e.status}`
  }
  return 'Publish failed'
}

function signedAtLabel(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

interface Confirmation {
  calls: WorkflowBindingInfo[]
  stopped: StoppedCallers
}

/* What the publisher reads before the passkey prompt, and the answer. */
function ConfirmPublish({ calls, stopped, decide }: Confirmation & { decide: (proceed: boolean) => void }) {
  return (
    <div role="group" aria-label="Confirm publish" data-testid="publish-confirm">
      {calls.length > 0 && (
        <>
          <span>This also approves:</span>
          <ul data-testid="publish-confirm-calls">
            {calls.map((b) => (
              <li key={`${b.name}@${b.version}`}>{b.name} {b.version}</li>
            ))}
          </ul>
        </>
      )}
      <StoppedNotice {...stopped} />
      <button type="button" className="wf-btn-secondary" onClick={() => decide(true)} data-testid="publish-confirm-continue">
        Continue to passkey
      </button>
      <button type="button" className="wf-btn-secondary" onClick={() => decide(false)} data-testid="publish-confirm-cancel">
        Cancel
      </button>
    </div>
  )
}

function StoppedNotice({ callers, unavailable }: StoppedCallers) {
  if (callers.length === 0) {
    return unavailable ? <span>Which published workflows this publish stops could not be checked.</span> : null
  }
  return (
    <>
      <span>This publish stops these published workflows until each is published again, in this order:</span>
      <ul data-testid="publish-confirm-stopped">
        {callers.map((c) => (
          <li key={`${c.name}@${c.version}`}>
            {c.name} {c.version}{c.enabled_trigger ? ' (has an enabled trigger)' : ''}
          </li>
        ))}
      </ul>
      {unavailable && <span>Whether they have an enabled trigger could not be checked.</span>}
    </>
  )
}

function buttonLabel(confirming: Confirmation | null, publishing: boolean, again: boolean): string {
  if (confirming !== null) return confirming.calls.length > 0 ? 'Confirm the called workflows…' : 'Confirm the publish…'
  if (publishing) return 'Waiting for passkey…'
  return again ? 'Publish again' : 'Publish'
}

export default function PublishButton(props: Props) {
  const { name, version, publication, onPublished } = props
  const [publishing, setPublishing] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // What awaits the publisher's answer, and that answer's resolver.
  const [confirming, setConfirming] = useState<Confirmation | null>(null)
  const answer = useRef<((proceed: boolean) => void) | null>(null)
  const reason = disabledReason(props)
  const stale = notCounting(props)
  const blocked = held(props)
  const again = rebinds(props)

  function confirmCalls(calls: WorkflowBindingInfo[], stopped: StoppedCallers): Promise<boolean> {
    return new Promise((resolve) => {
      answer.current = resolve
      setConfirming({ calls, stopped })
    })
  }

  function decide(proceed: boolean) {
    const resolve = answer.current
    answer.current = null
    setConfirming(null)
    resolve?.(proceed)
  }

  async function handlePublish() {
    if (publishing || reason !== null || blocked) return
    setPublishing(true)
    setError(null)
    try {
      onPublished(await publishWorkflow(name, version, undefined, confirmCalls))
    } catch (e: unknown) {
      // A dismissed prompt or confirmation is the operator's choice, not a failure.
      if (!(e instanceof SignCancelledError)) setError(errorMessage(e))
    } finally {
      setPublishing(false)
    }
  }

  return (
    <>
      {publication !== null && !stale && (
        <span className="pill ok" data-testid="publish-chip">
          <span className="dot" />
          Published by {publication.signer_account_id} · {signedAtLabel(publication.signed_at)}
        </span>
      )}
      {unchecked(props) && (
        <span className="mut" data-testid="publish-unchecked">
          Whether this publication still counts could not be checked now.
        </span>
      )}
      {publication !== null && stale && (
        <span data-testid="publish-not-counting">
          <span className="pill warn">
            <span className="dot" />
            Publication no longer counts (published by {publication.signer_account_id} · {signedAtLabel(publication.signed_at)})
          </span>{' '}
          <span className="mut">
            {props.publicationState?.message || publicationNote(props.publicationState)}
          </span>
        </span>
      )}
      {publication !== null && publication.workflow_bindings.length > 0 && (
        <span className="mut" data-testid="publish-calls">
          Calls {publication.workflow_bindings.map((b) => `${b.name} ${b.version}`).join(', ')}
        </span>
      )}
      {confirming !== null && <ConfirmPublish {...confirming} decide={decide} />}
      {error !== null && <span className="wf-form-error" data-testid="publish-error">{error}</span>}
      {reason !== null && (
        <span className="mut" id="publish-disabled-reason" data-testid="publish-disabled-reason">{reason}</span>
      )}
      <button
        type="button"
        className="wf-btn-secondary"
        onClick={handlePublish}
        disabled={publishing || reason !== null || blocked}
        title={again ? 'Publish again binds the newest published version of each workflow it calls.' : undefined}
        aria-describedby={reason !== null ? 'publish-disabled-reason' : undefined}
        data-testid="builder-publish"
      >
        {buttonLabel(confirming, publishing, stale || again)}
      </button>
    </>
  )
}
