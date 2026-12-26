// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Trigger ownership requests and wording (Issue #6490).
 *
 * Every trigger has an owner (the person who set it up) and a pinned published
 * workflow version. The controller checks both each time the trigger fires. A
 * change to the owner's access (disabled, a permission or role removed) does not
 * stop the trigger; a revocation of what the owner set up does, and so does the
 * deletion of an owner who cannot be shown not to have been root-bound. A trigger
 * created before owners were recorded has neither and does not fire until a person
 * claims it.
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
import {
  parseTriggerItem,
  parseVersionedWorkflow,
  type TriggerAuthority,
  type TriggerItem,
  type TriggerScope,
} from './useWorkflows.ts'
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
    case 'owner_access_revoked':
      return 'Revoked with its owner’s access. A person must claim it to resume it.'
    case 'trigger_revoked':
    case 'TRIGGER_REVOKED':
      return 'This trigger was revoked with its owner’s access. A person must claim it to resume it; it cannot be enabled.'
    case 'owner_lost_access':
      return 'The owner is an account of the root tenant and may not run in the tenant now: it needs an active access crossing there.'
    case 'version_not_found':
      return 'That workflow version is not stored in this tenant.'
    case 'version_not_verified':
      return 'The pinned version, or a workflow it calls at the version its publication binds, was changed or is no longer published, or the workflows it calls nest deeper than 8, call each other in a cycle or bind more than 64 versions in all. Publish it again and pin a published version.'
    case 'calls_other_workflows':
      return 'The pinned version calls other workflows its publication does not bind. A run calls each workflow at the version its publication binds: publish it again to bind the workflows it calls.'
    case 'start_failed':
      return 'The run could not be started.'
    case 'step_not_permitted':
      return 'The pinned version’s permission list does not allow one of its steps.'
    case 'step_permissions_unavailable':
      return 'The pinned version’s permission list could not be read, so nothing ran.'
    case 'run_now_not_permitted':
      return 'You are not this trigger’s owner and may not run its workflow (workflow:execute) in a tenant it runs in.'
    case 'authorization_unavailable':
      return 'The controller could not check the owner’s access right now. Try again shortly.'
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
      return 'This trigger authority is not supported. A trigger is authorized by its owner or an automation grant.'
    case 'audit_failed':
      return 'The change could not be written to the audit log, so nothing was changed. Try again shortly.'
    case 'inputs_invalid':
      return 'The pinned version does not take these inputs. Check the targets and parameter values.'
    // Set-up: where a trigger runs and on whose authority
    case 'scope_mode_invalid':
      return 'This choice of where the trigger runs is not known to the controller.'
    case 'scope_tenants_empty':
      return 'Choose at least one tenant for the trigger to run in.'
    case 'scope_tenants_too_many':
      return 'A trigger can run in at most 200 chosen tenants.'
    case 'scope_tenant_duplicate':
      return 'A tenant is chosen twice. Choose each tenant once.'
    case 'scope_tenants_unexpected':
      return 'Tenants can only be listed when the trigger runs in chosen tenants.'
    case 'scope_root_unsupported':
      return 'From the root tenant, or with a root-scoped account, a trigger runs only in its own tenant.'
    case 'scope_tenant_unavailable':
      return 'One of the tenants is not available to you. Nothing was changed.'
    case 'grant_unavailable':
      return 'This grant cannot be used here. It may be revoked or expired, out of reach, or you may not be allowed to bind triggers to it.'
    case 'version_not_approved':
      return 'Under an automation grant the pinned version must be approved for automation. Get it approved for automation first, or run as the owner.'
    // Fire-time: runs across tenants and grant runs
    case 'tenant_unavailable':
      return 'The tenant is not available to the trigger any more, so it was left out.'
    case 'over_limit':
      return 'The trigger would run in more than 200 tenants, so nothing was started.'
    case 'no_target':
      return 'There was no tenant to run in, so nothing was started.'
    case 'record_unavailable':
      return 'The run across tenants could not be recorded, so nothing was started.'
    case 'grant_revoked':
      return 'The automation grant was revoked. Someone must claim the trigger for it to run again.'
    case 'grant_expired':
      return 'The automation grant expired. Someone must claim the trigger for it to run again.'
    case 'outside_grant_reach':
      return 'The tenant is outside the automation grant’s reach, so it was left out.'
    case 'event_tenant_outside_scope':
      return 'The event came from a tenant the trigger does not run in, so nothing was started.'
    case 'grant_run_refused':
      return 'The automation grant refused the run, for example because it has too many open runs.'
    default:
      return code
  }
}

/*
 * The sentence for a stopped record. A revoked trigger names who revoked it and when:
 * "Revoked with its owner's access by <by> on <at>. A person must claim it to resume it."
 */
export function stoppedSentence(stopped: { reason: string; at?: string; by?: string }): string {
  if (stopped.reason !== 'owner_access_revoked') return triggerReasonSentence(stopped.reason)
  const by = stopped.by ? ` by ${stopped.by}` : ''
  const at = stopped.at ? ` on ${stopped.at}` : ''
  return `Revoked with its owner’s access${by}${at}. A person must claim it to resume it.`
}

/* A known code's sentence, else the controller's own text, else the caller's fallback. */
export function triggerErrorMessage(info: ApiErrorInfo, fallback: string): string {
  if (info.code === 'version_not_approved') {
    // The controller names why (for a script's built-in workflow, the header line to add).
    const at = info.message.indexOf(': ')
    const reason = at >= 0 ? info.message.slice(at + 2).trim() : ''
    if (reason !== '') return `${triggerReasonSentence(info.code)} ${reason}`
  }
  if (info.code !== '' && triggerReasonSentence(info.code) !== info.code) {
    // A refused pinned version: the controller says why and what to publish first.
    const why = info.publication !== undefined && !info.publication.verifies ? (info.publication.message ?? '') : ''
    return why !== '' ? `${triggerReasonSentence(info.code)} ${why}` : triggerReasonSentence(info.code)
  }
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

/*
 * Adds scope and authority to a create, update or claim body only when they are not
 * the defaults (own, owner): a body without them means own and owner.
 */
export function addScopeAndAuthority(
  body: Record<string, unknown>,
  scope: TriggerScope | undefined,
  authority: TriggerAuthority | undefined,
): void {
  if (scope !== undefined && scope.mode !== 'own') {
    // clients carries no list; a mode this console does not know is sent as it was read.
    body.scope =
      scope.mode === 'tenants'
        ? { mode: 'tenants', tenants: scope.tenants ?? [] }
        : scope.mode === 'clients'
          ? { mode: 'clients' }
          : { ...scope }
  }
  if (authority !== undefined && authority.kind === 'grant' && authority.grant_id) {
    body.authority = { kind: 'grant', grant_id: authority.grant_id }
  }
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
 * What starts a trigger: a schedule (cron, read in timezone) or an event on a webhook path.
 */
export type TriggerStart =
  | { kind: 'schedule'; cron: string; timezone: string }
  | { kind: 'event'; webhookPath: string }

/*
 * The create body of a trigger that runs one published version of workflowName with
 * stored inputs (its variables): a schedule or an event trigger, enabled. Scope and
 * authority are the defaults (own tenant, owner).
 */
export function versionTriggerBody(
  name: string,
  workflowName: string,
  workflowVersion: string,
  inputs: Record<string, string>,
  start: TriggerStart,
): Record<string, unknown> {
  const body: Record<string, unknown> = {
    name,
    workflow_name: workflowName,
    workflow_version: workflowVersion,
    variables: inputs,
  }
  if (start.kind === 'schedule') {
    body.type = 'schedule'
    const schedule: Record<string, unknown> = { cron_expression: start.cron, enabled: true }
    if (start.timezone !== '') schedule.timezone = start.timezone
    body.schedule = schedule
  } else {
    body.type = 'webhook'
    body.webhook = { path: start.webhookPath, enabled: true }
  }
  return body
}

/*
 * The caller becomes the trigger's owner and pins the version. Answers the trigger
 * the controller returned, or null when its answer carried no trigger.
 */
export async function claimTrigger(
  id: string,
  workflowVersion: string,
  scope?: TriggerScope,
  authority?: TriggerAuthority,
): Promise<TriggerItem | null> {
  const body: Record<string, unknown> = { workflow_version: workflowVersion }
  addScopeAndAuthority(body, scope, authority)
  const response = await send(`${triggerPath(id)}/claim`, 'POST', body, 'Claim failed')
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
