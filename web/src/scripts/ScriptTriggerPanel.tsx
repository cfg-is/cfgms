// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Schedule and On event for a library script (Epic #6900). A schedule or an event
 * trigger of a script runs the script version's published one-step workflow
 * (script-run-<id> at the script version). It is set up through the existing trigger
 * create (POST /api/v1/triggers, one tap, the set-up check pins the published
 * content) with the targets and parameter values the run panel collected, stored as
 * the trigger's variables: the run inputs of every fire. An event's payload never
 * sets them. The panel also lists the triggers of that workflow.
 *
 * Setting a trigger up decides who may start which version where; what a run may do
 * comes from the version's permission list.
 *
 * Security A9.1: trigger names, cron expressions, paths and the controller's error
 * text are rendered as JSX text nodes only.
 */
import { useState } from 'react'
import { useTriggerList } from '../workflow/useWorkflows.ts'
import { saveTrigger, versionTriggerBody, type TriggerStart } from '../workflow/useTriggers.ts'
import { scriptRunInputs, type ScriptRunWorkflow } from './useScripts.ts'

interface ScriptTriggerPanelProps {
  runWorkflow: ScriptRunWorkflow
  /** The target selector of the run panel, trimmed. */
  selector: string
  /** The parameter values of the run panel that were given, trimmed. */
  params: Record<string, string>
}

type Kind = TriggerStart['kind']

interface FormState {
  kind: Kind
  name: string
  cron: string
  timezone: string
  webhookPath: string
}

/* Why the form cannot be sent, or null. */
function formProblem(form: FormState, selector: string): string | null {
  if (selector === '') return 'Enter the target selector first'
  if (form.name.trim() === '') return 'Trigger name is required'
  if (form.kind === 'schedule' && form.cron.trim() === '') return 'Cron expression is required'
  if (form.kind === 'event' && !form.webhookPath.trim().startsWith('/')) return 'Webhook path must start with /'
  return null
}

function startOf(form: FormState): TriggerStart {
  return form.kind === 'schedule'
    ? { kind: 'schedule', cron: form.cron.trim(), timezone: form.timezone.trim() }
    : { kind: 'event', webhookPath: form.webhookPath.trim() }
}

export default function ScriptTriggerPanel({ runWorkflow, selector, params }: ScriptTriggerPanelProps) {
  const { triggers, loading, error, retry } = useTriggerList()
  const mine = triggers.filter((t) => t.workflow_name === runWorkflow.workflow_id)
  const [form, setForm] = useState<FormState | null>(null)
  const [busy, setBusy] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [created, setCreated] = useState<string | null>(null)

  function open(kind: Kind) {
    setForm({ kind, name: '', cron: '', timezone: '', webhookPath: '' })
    setFormError(null)
    setCreated(null)
  }

  function patch(p: Partial<FormState>) {
    setForm((prev) => (prev === null ? prev : { ...prev, ...p }))
  }

  async function submit() {
    if (form === null || busy) return
    const problem = formProblem(form, selector)
    if (problem !== null) {
      setFormError(problem)
      return
    }
    setBusy(true)
    setFormError(null)
    try {
      const body = versionTriggerBody(form.name.trim(), runWorkflow.workflow_id, runWorkflow.workflow_version,
        scriptRunInputs(selector, params), startOf(form))
      await saveTrigger(null, body)
      setCreated(form.name.trim())
      setForm(null)
      retry()
    } catch (cause: unknown) {
      setFormError(cause instanceof Error && cause.message ? cause.message : 'Create failed')
    } finally {
      setBusy(false)
    }
  }

  const paramText = Object.entries(params).map(([k, v]) => `${k}=${v}`).join(', ')

  return (
    <div className="cfg-push-row" data-testid="script-triggers">
      <div className="cfg-push-actions">
        <button type="button" className="cfg-btn-secondary" onClick={() => open('schedule')} data-testid="script-schedule-btn">
          Schedule
        </button>
        <button type="button" className="cfg-btn-secondary" onClick={() => open('event')} data-testid="script-on-event-btn">
          On event
        </button>
      </div>

      {form !== null && (
        <div className="cfg-push-form" data-testid="script-trigger-form">
          <p className="mono2" data-testid="script-trigger-summary">
            {form.kind === 'schedule' ? 'On a schedule' : 'On an event'}, runs workflow{' '}
            <code>{runWorkflow.workflow_id}</code> version <code>{runWorkflow.workflow_version}</code> on{' '}
            <code>{selector === '' ? '(no selector)' : selector}</code>
            {paramText !== '' && <> with {paramText}</>}. You become its owner; it runs on your authority.
            The targets and values are stored on the trigger; an event never changes them.
          </p>
          <div className="cfg-push-field">
            <span className="cfg-push-label">Trigger name *</span>
            <input type="text" aria-label="Trigger name" value={form.name}
              onChange={(e) => patch({ name: e.target.value })} data-testid="script-trigger-name" />
          </div>
          {form.kind === 'schedule' ? (
            <>
              <div className="cfg-push-field">
                <span className="cfg-push-label">Cron expression *</span>
                <input type="text" aria-label="Cron expression" placeholder="0 2 * * *" value={form.cron}
                  onChange={(e) => patch({ cron: e.target.value })} data-testid="script-trigger-cron" />
              </div>
              <div className="cfg-push-field">
                <span className="cfg-push-label">Time zone</span>
                <input type="text" aria-label="Time zone" placeholder="UTC" value={form.timezone}
                  onChange={(e) => patch({ timezone: e.target.value })} data-testid="script-trigger-timezone" />
              </div>
            </>
          ) : (
            <>
              <div className="cfg-push-field">
                <span className="cfg-push-label">Webhook path *</span>
                <input type="text" aria-label="Webhook path" placeholder="/hooks/my-event" value={form.webhookPath}
                  onChange={(e) => patch({ webhookPath: e.target.value })} data-testid="script-trigger-webhook-path" />
              </div>
              <span className="mut" data-testid="script-trigger-webhook-note">
                A webhook trigger can be set up and is tested in-process. Delivering events from outside the
                controller is a separate epic.
              </span>
            </>
          )}
          <div className="cfg-push-actions">
            <button type="button" className="cfg-btn" disabled={busy} onClick={submit} data-testid="script-trigger-create-btn">
              {busy ? 'Creating…' : 'Create trigger'}
            </button>
            <button type="button" className="cfg-btn-secondary" onClick={() => setForm(null)}>
              Cancel
            </button>
          </div>
          {formError !== null && (
            <span className="cfg-validation-err" role="alert" data-testid="script-trigger-error">
              {formError}
            </span>
          )}
        </div>
      )}

      {created !== null && (
        <span className="mono2" data-testid="script-trigger-created">
          Trigger {created} created.
        </span>
      )}

      <div data-testid="script-trigger-list">
        <span className="cfg-push-label">Triggers of {runWorkflow.workflow_id}</span>
        {loading && <span className="mono2">Loading triggers…</span>}
        {error !== null && <span className="cfg-validation-err">{error}</span>}
        {!loading && error === null && mine.length === 0 && (
          <span className="mut" data-testid="script-trigger-none">No schedule or event triggers.</span>
        )}
        {mine.length > 0 && (
          <ul>
            {mine.map((t) => (
              <li key={t.id} data-testid="script-trigger-row">
                <b>{t.name}</b> {t.type}{' '}
                {t.schedule?.cron_expression !== undefined && <code>{t.schedule.cron_expression}</code>}
                {t.webhook?.path !== undefined && <code>{t.webhook.path}</code>} version{' '}
                <code>{t.workflow_version ?? '-'}</code> {t.status}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
