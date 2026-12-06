// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Trigger ownership requests and wording (Issue #6490).
 *
 * Every trigger has an owner (the person who set it up) and a pinned published
 * workflow version. The controller checks both each time the trigger fires and
 * stops a trigger whose owner was disabled or deleted. A trigger created before
 * that change has neither and does not fire until a person claims it.
 *
 *   POST /api/v1/triggers                 create (workflow_version required)  → saveTrigger(null, ...)
 *   PUT  /api/v1/triggers/{id}            update (owner only; else 409)        → saveTrigger(id, ...)
 *   POST /api/v1/triggers/{id}/claim      become owner, pin a version          → claimTrigger
 *   POST /api/v1/triggers/{id}/execute    run now (409 + fire-time code)       → runTriggerNow
 *   GET  /api/v1/workflows/{name}         latest stored version + publication  → latestPublishedVersion
 *
 * Create, update, claim and run now take a presence tap: apiFetch's shared
 * CFGMS-StepUp path raises the passkey step and replays the same request.
 *
 * Security A9.1: the controller's error text and every reason code are returned as
 * plain strings for rendering as text nodes only.
 */
import { apiFetch } from '../api/client.ts'
import { publicationFrom } from './publishWorkflow.ts'
import { parseTriggerItem, parseVersionedWorkflow, type TriggerItem } from './useWorkflows.ts'
import { readApiError, sessionEndedSentence, type ApiErrorInfo } from './workflowErrors.ts'

/*
 * The one sentence table for trigger reason codes: the fire-time codes (a refused
 * fire, a stopped trigger, a refused run now) and the set-up codes (a refused
 * create, update or claim). An unknown code answers the code itself.
 */
export function triggerReasonSentence(code: string): string {
  switch (code) {
    // Fire-time
    case 'trigger_not_active':
      return 'The trigger is not enabled.'
    case 'owner_unknown':
      return 'The trigger has no owner. It does not run until someone claims it.'
    case 'no_pinned_version':
    case 'not_pinned':
      return 'No pinned version. Pin a published version to let it run.'
    case 'owner_deleted':
      return 'The owner’s account was deleted. Someone must claim the trigger for it to run again.'
    case 'owner_disabled':
      return 'The owner’s account is disabled. Someone must claim the trigger for it to run again.'
    case 'owner_lost_access':
      return 'The owner no longer has the permission to run this workflow.'
    case 'version_not_found':
      return 'That workflow version is not stored in this tenant.'
    case 'version_not_verified':
      return 'The pinned version was changed after it was pinned, or is no longer published. Pin a published version again.'
    case 'start_failed':
      return 'The run could not be started.'
    case 'authorization_unavailable':
      return 'The controller could not check the owner’s authority right now. Try again shortly.'
    // Set-up
    case 'not_a_person':
      return 'Only a person can own a trigger. An automation account cannot set one up.'
    case 'not_owner':
      return 'Only the owner can change this trigger. Claim it to take it over.'
    case 'permission_missing':
      return 'You do not have the permission to set up triggers for this workflow.'
    case 'version_not_published':
      return 'That version is not published. A trigger can only pin a published version.'
    case 'scope_unsupported':
      return 'This trigger scope is not supported. A trigger runs in its own tenant.'
    case 'authority_unsupported':
      return 'This trigger authority is not supported. A trigger runs on its owner’s authority.'
    case 'audit_failed':
      return 'The change could not be written to the audit log, so nothing was changed. Try again shortly.'
    default:
      return code
  }
}

/* A known code's sentence, else the controller's own text, else the caller's fallback. */
export function triggerErrorMessage(info: ApiErrorInfo, fallback: string): string {
  if (info.code !== '' && triggerReasonSentence(info.code) !== info.code) return triggerReasonSentence(info.code)
  if (info.status === 401) return sessionEndedSentence
  return info.message !== '' ? info.message : fallback
}

/* A version a trigger can pin: MAJOR.MINOR.PATCH, no prefix, no pre-release. */
export function isPinnableVersion(v: string): boolean {
  return /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(v)
}

/* A refused trigger request; code is the controller's reason code ('' when none). */
export class TriggerRequestError extends Error {
  readonly code: string
  readonly status: number
  constructor(message: string, code: string, status: number) {
    super(message)
    this.name = 'TriggerRequestError'
    this.code = code
    this.status = status
  }
}

async function send(url: string, method: string, body: unknown, fallback: string): Promise<Response> {
  const response = await apiFetch(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!response.ok) {
    const info = await readApiError(response)
    throw new TriggerRequestError(triggerErrorMessage(info, `${fallback} — ${response.status}`), info.code, response.status)
  }
  return response
}

function triggerPath(id: string): string {
  return `/api/v1/triggers/${encodeURIComponent(id)}`
}

/* Creates (id null) or updates a trigger. The body carries workflow_version. */
export async function saveTrigger(id: string | null, body: Record<string, unknown>): Promise<void> {
  if (id === null) await send('/api/v1/triggers', 'POST', body, 'Create failed')
  else await send(triggerPath(id), 'PUT', body, 'Update failed')
}

/*
 * The caller becomes the trigger's owner and pins the version. Answers the trigger
 * the controller returned, or null when its answer carried no trigger.
 */
export async function claimTrigger(id: string, workflowVersion: string): Promise<TriggerItem | null> {
  const response = await send(`${triggerPath(id)}/claim`, 'POST', { workflow_version: workflowVersion }, 'Claim failed')
  const answer: unknown = await response.json().catch(() => null)
  return parseTriggerItem(answer)
}

/* Fires the trigger now. A refused fire throws with the reason's sentence. */
export async function runTriggerNow(id: string): Promise<void> {
  await send(`${triggerPath(id)}/execute`, 'POST', {}, 'Run failed')
}

/*
 * The workflow's latest stored version when it carries a publication, else null.
 * The console has no route that lists a workflow's stored versions, so this is
 * the one version it can offer to pin; any other is typed by the user.
 */
export async function latestPublishedVersion(workflowName: string): Promise<string | null> {
  try {
    const response = await apiFetch(`/api/v1/workflows/${encodeURIComponent(workflowName)}`)
    if (!response.ok) return null
    const raw: unknown = await response.json()
    const wf = parseVersionedWorkflow(raw)
    if (wf === null || !isPinnableVersion(wf.version)) return null
    return publicationFrom(wf.raw?.publication) !== null ? wf.version : null
  } catch {
    return null
  }
}
