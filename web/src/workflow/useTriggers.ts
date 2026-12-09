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
    case 'owner_lost_access':
      return 'The owner no longer has the permission to run this workflow.'
    case 'version_not_found':
      return 'That workflow version is not stored in this tenant.'
    case 'version_not_verified':
      return 'The pinned version was changed after it was pinned, or is no longer published. Pin a published version again.'
    case 'start_failed':
      return 'The run could not be started.'
    case 'setup_grant_permission_lost':
      return 'The owner no longer holds a permission of the set-up grant in a tenant this trigger runs in.'
    case 'setup_grant_not_allowed':
      return 'The controller no longer allows a permission of the set-up grant in a tenant this trigger runs in.'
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
      return 'Under an automation grant the pinned version must be approved for automation. Approve it first, or run as the owner.'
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
      return 'The grant run was refused: a grant run can only read and run pre-approved content.'
    // Set-up: the set-up grant (script API access, not yet used by script runs)
    case 'setup_grant_too_many':
      return 'A set-up grant can name at most 32 permissions.'
    case 'setup_grant_permission_invalid':
      return 'One of the set-up grant permissions is not a valid permission id.'
    case 'setup_grant_with_grant_authority':
      return 'A trigger that runs as an automation grant cannot also have a set-up grant. Remove one of them.'
    case 'setup_grant_unknown_permission':
      return 'One of the set-up grant permissions does not exist.'
    case 'setup_grant_never_list':
      return 'One of the set-up grant permissions can never be in a set-up grant (for example config push, service control, terminal, or creating keys and grants).'
    case 'setup_grant_needs_presence':
      return 'One of the set-up grant permissions needs a presence tap each time, so a set-up grant cannot hold it.'
    case 'setup_grant_permission_held':
      return 'A set-up grant can only name permissions you hold yourself.'
    case 'setup_grant_permission_missing':
      return 'You do not have the permission needed to set a set-up grant.'
    case 'setup_grant_unavailable':
      return 'The set-up grant could not be checked right now, so nothing was changed. Try again shortly.'
    case 'setup_grant_owner_only':
      return 'This trigger has a set-up grant, so only its owner can run it now.'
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

/* The most permissions a script API access list may name. */
export const MAX_SETUP_GRANT_PERMISSIONS = 32

/*
 * Adds the script API access (setup_grant) to a create, update or claim body. The
 * controller stamps set_by and set_at, so only the permissions go. An empty list sends
 * nothing: an update without setup_grant removes the grant, so a caller that wants to
 * keep one passes its current permissions.
 */
export function addSetupGrant(body: Record<string, unknown>, permissions: readonly string[]): void {
  if (permissions.length > 0) body.setup_grant = { permissions: [...permissions] }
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
export async function claimTrigger(
  id: string,
  workflowVersion: string,
  scope?: TriggerScope,
  authority?: TriggerAuthority,
  setupGrantPermissions: readonly string[] = [],
): Promise<TriggerItem | null> {
  const body: Record<string, unknown> = { workflow_version: workflowVersion }
  addScopeAndAuthority(body, scope, authority)
  addSetupGrant(body, setupGrantPermissions)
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
