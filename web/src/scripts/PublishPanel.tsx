// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Publishes a script version into the caller's own tenant library in three
 * steps: input, review, result. "Review" checks the input, reads the files and
 * freezes the request body; "Publish" sends that body, and apiFetch with the
 * step-up modal takes the passkey tap. Just before, the session is read: nothing
 * is sent when it names another account or tenant. A failure shown here keeps the
 * input and the frozen body. The tenant switcher's selection plays no
 * part: the route uses the caller's own tenant.
 */
import { useRef, useState } from 'react'
import { fetchWebSession } from '../api/client.ts'
import { useAuth } from '../auth/AuthContext.tsx'
import PublishFields from './PublishFields.tsx'
import PublishResult from './PublishResult.tsx'
import PublishReview, { OwnTenant } from './PublishReview.tsx'
import { useOwnTenant } from './runTenant.ts'
import {
  PUBLISH_LIBRARY_TEXT,
  PUBLISH_OTHER_ACCOUNT_TEXT,
  emptyPublishForm,
  preparePublish,
  publishFormFromScript,
  sendPublish,
  type Publication,
  type PublishForm,
  type PublishResult as Result,
} from './publishScript.ts'
import type { ScriptMetadata } from './useScripts.ts'
import './PublishPanel.css'

type Step =
  | { name: 'form' }
  | { name: 'review'; publication: Publication }
  | { name: 'result'; publication: Publication; result: Result }

export interface PublishPanelProps {
  /** The listed script this is a new version of; null for a new script. */
  from: ScriptMetadata | null
  /** The version that script has in the list now; null for a new script. */
  listedVersion: string | null
  onClose: () => void
  /** The library holds, or may hold, a version of script id. */
  onPublished: (id: string) => void
}

export default function PublishPanel({ from, listedVersion, onClose, onPublished }: PublishPanelProps) {
  // What the form was opened from; a later list read does not change it.
  const [source] = useState(from)
  const [form, setForm] = useState<PublishForm>(() =>
    source === null ? emptyPublishForm() : publishFormFromScript(source),
  )
  const [step, setStep] = useState<Step>({ name: 'form' })
  const [problems, setProblems] = useState<string[]>([])
  const [reading, setReading] = useState(false)
  const [publishing, setPublishing] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  // Set before the first await, so a double click sends one request.
  const inFlight = useRef(false)
  // The bodies whose last attempt ended unsettled.
  const unsettledBodies = useRef(new Set<string>())
  const tenant = useOwnTenant()
  const { principal } = useAuth()

  /* Another tab can change the session cookie, so who is signed in is read just before
   * sending. A read that fails does not block the publish. */
  async function signedInAsAnother(): Promise<boolean> {
    const session = await fetchWebSession().catch(() => null)
    if (session === null || !session.ok || principal === null) return false
    return session.username !== principal.username || session.tenantId !== principal.tenantId
  }

  async function review() {
    if (inFlight.current) return
    inFlight.current = true
    setReading(true)
    setProblems([])
    setFailure(null)
    try {
      const prepared = await preparePublish(form)
      if ('problems' in prepared) setProblems(prepared.problems)
      else setStep({ name: 'review', publication: prepared.publication })
    } finally {
      inFlight.current = false
      setReading(false)
    }
  }

  async function publish(publication: Publication) {
    if (inFlight.current) return
    inFlight.current = true
    setPublishing(true)
    setFailure(null)
    try {
      if (await signedInAsAnother()) {
        setFailure(PUBLISH_OTHER_ACCOUNT_TEXT)
        return
      }
      const outcome = await sendPublish(publication, unsettledBodies.current.has(publication.body))
      const unsettled = outcome.kind === 'failed' && outcome.unsettled
      if (unsettled) unsettledBodies.current.add(publication.body)
      else unsettledBodies.current.delete(publication.body)
      if (outcome.kind === 'published') {
        setStep({ name: 'result', publication, result: outcome.result })
        onPublished(outcome.result.script_id)
      } else {
        setFailure(outcome.message)
        if (unsettled) onPublished(publication.input.metadata.id)
      }
    } finally {
      inFlight.current = false
      setPublishing(false)
    }
  }

  function backToForm() {
    setFailure(null)
    setStep({ name: 'form' })
  }

  return (
    <div className="cfg-push-panel publish-panel" data-testid="publish-panel">
      <div className="cfg-push-form">
        <h2 className="cfg-push-label">{source === null ? 'Publish a script version' : `Publish a new version of ${source.name}`}</h2>

        {step.name === 'form' && (
          <>
            <p>{PUBLISH_LIBRARY_TEXT}</p>
            {!tenant.loading && <OwnTenant label={tenant.label} />}
            {source?.run_pick && (
              <p data-testid="publish-hidden-fields">
                Your permissions do not show this script&apos;s platforms, author, category, tags, idempotent setting,
                timeout, or the defaults and DNA paths of its parameters. Those fields start empty.
              </p>
            )}
            {/* Not editable while the files are read, so the review shows what was entered. */}
            <fieldset
              className="cfg-push-form publish-fields"
              disabled={reading}
              aria-label="Version to publish"
            >
              <PublishFields
                form={form}
                listedVersion={listedVersion}
                onChange={(patch) => setForm((prev) => ({ ...prev, ...patch }))}
              />
            </fieldset>
            {problems.length > 0 && (
              <div className="cfg-validation-err" role="alert">
                <ul className="cfg-validation-err-list">
                  {problems.map((problem) => (
                    <li className="cfg-validation-err-item" key={problem}>
                      {problem}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </>
        )}
        {step.name === 'review' && (
          <PublishReview publication={step.publication} tenantLabel={tenant.label} />
        )}
        {step.name === 'result' && (
          <PublishResult
            result={step.result}
            signed={step.publication.input.signature !== undefined}
            tenantLabel={tenant.label}
          />
        )}

        {failure !== null && (
          <div className="cfg-validation-err" role="alert" data-testid="publish-failure">
            {failure}
          </div>
        )}

        <div className="cfg-push-actions">
          {step.name === 'form' && (
            <button type="button" className="cfg-btn" disabled={reading} onClick={() => void review()}>
              {reading ? 'Reading files…' : 'Review'}
            </button>
          )}
          {step.name === 'review' && (
            <>
              <button type="button" className="cfg-btn-secondary" disabled={publishing} onClick={backToForm}>
                Back to edit
              </button>
              <button
                type="button"
                className="cfg-btn"
                disabled={publishing || tenant.loading}
                onClick={() => void publish(step.publication)}
              >
                {publishing ? 'Publishing…' : 'Publish'}
              </button>
            </>
          )}
          {step.name === 'result' && (
            <button type="button" className="cfg-btn-secondary" onClick={backToForm}>
              Back to the form
            </button>
          )}
          <button type="button" className="cfg-btn-secondary" disabled={publishing} onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  )
}
