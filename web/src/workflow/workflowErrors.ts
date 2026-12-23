// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Error answers of the workflow routes (Issue #6490).
 *
 * The workflow API answers errors in two body shapes: the handler shape
 * {"error": "<text>", "code": "<CODE>", "holders": [...]} and the central shape
 * {"error": {"code": "<CODE>", "message": "<text>"}}. readApiError reads both into
 * one record; knownErrorSentence gives the codes the tenant, origin and share
 * routes can answer one clear sentence. Every caller of a workflow route reads
 * its failure through here (runInputs.ts RunError, the list/status hooks, cancel,
 * share and unshare).
 *
 * Security A9.1: holders and message text come from the controller; they are
 * returned as plain strings for rendering as text nodes only.
 */

export interface ApiErrorInfo {
  status: number
  code: string
  message: string
  /** Tenant IDs of the holders of an ambiguous workflow name, nearest first. */
  holders: string[]
}

export function parseApiError(status: number, body: unknown): ApiErrorInfo {
  const info: ApiErrorInfo = { status, code: '', message: '', holders: [] }
  if (typeof body !== 'object' || body === null) return info
  const r = body as Record<string, unknown>
  if (typeof r.error === 'string') {
    info.message = r.error
  } else if (typeof r.error === 'object' && r.error !== null) {
    const e = r.error as Record<string, unknown>
    if (typeof e.message === 'string') info.message = e.message
    if (typeof e.code === 'string') info.code = e.code
  }
  if (typeof r.code === 'string' && r.code !== '') info.code = r.code
  if (Array.isArray(r.holders)) {
    info.holders = r.holders.filter((h): h is string => typeof h === 'string')
  }
  return info
}

export async function readApiError(response: Response): Promise<ApiErrorInfo> {
  const body: unknown = await response.json().catch(() => null)
  return parseApiError(response.status, body)
}

/* What a request asked for; the same status means different things for each. */
export type ErrorContext = 'target' | 'cancel' | 'share' | 'unshare' | 'fanout'

/*
 * A plain 401 (no CFGMS-StepUp challenge) means the session is gone: apiFetch has already
 * sent the console to its sign-in screen. Same sentence as the rest of the console.
 */
export const sessionEndedSentence = 'Your session ended. Sign in again, then retry. Nothing changed.'

/* Names a tenant in a sentence: "name (id)" when the tenant list is loaded, else the ID. */
export type TenantLabeler = (id: string) => string

export function ambiguousSentence(holders: string[], label: TenantLabeler = (id) => id): string {
  const who = holders.length > 0 ? ` (held by ${holders.map(label).join(', ')})` : ''
  return `More than one tenant holds a workflow with this name${who}. Nothing was started. Open the entry of the tenant you mean from the workflow list.`
}

/*
 * The sentence for a code the tenant, origin and share features answer, or null for
 * any other failure. `context` is what was asked: 'target' for a start, a history
 * read or a status poll in a tenant, 'cancel', 'share', 'unshare'.
 */
export function knownErrorSentence(
  info: ApiErrorInfo,
  context: ErrorContext = 'target',
  label?: TenantLabeler,
): string | null {
  switch (info.code) {
    case 'TENANT_NOT_FOUND':
      if (context === 'fanout') {
        // One sentence for every way of naming the tenants; it never says whether a tenant exists.
        return 'One of the tenants is not available to you any more, so nothing was started. Reload and try again.'
      }
      return 'That tenant is not available to you. Choose another tenant to run in.'
    case 'WORKFLOW_NAME_AMBIGUOUS':
      return ambiguousSentence(info.holders, label)
    case 'SHARED_VERSION_NOT_VERIFIED':
      return 'The shared version could not be verified against its owner’s publication, so it was not started.'
    case 'WORKFLOW_NOT_SHAREABLE':
      return 'This version calls other workflows its publication does not bind, so it cannot be shared. Publish it again to bind the workflows it calls.'
    case 'WORKFLOW_SHARE_UNAVAILABLE':
      return 'The root tenant cannot share workflows. Sharing starts at an MSP tenant.'
    case 'WORKFLOW_VERSION_NOT_PUBLISHED':
      return 'Only a published version can be shared. Publish this version first.'
    case 'WORKFLOW_PUBLICATION_NOT_VERIFIED':
      return 'The publication of this version no longer verifies (what its signer set up was revoked, its signing passkey was removed or is no longer permitted, its signer was deleted with no record kept, the content changed, or a workflow it calls is no longer published at the version its publication binds), or the workflows it calls nest deeper than 8, call each other in a cycle or bind more than 64 versions in all. Publish it again before sharing or running it.'
    case 'WORKFLOW_VERSION_NOT_FOUND':
      return 'This version is not stored in your tenant.'
    case 'INVALID_FANOUT_TARGETS':
      return 'The controller did not accept this list of tenants: it needs at least one and at most 200. Nothing was started.'
    case 'FANOUT_UNAVAILABLE':
      return 'A run across tenants is not available from the root tenant or a root-scoped account. Run in one tenant at a time. Nothing was started.'
    case 'FANOUT_IN_PROGRESS':
      return 'Another run across tenants of your tenant is still starting. Nothing was started; try again shortly.'
    case 'SELF_APPROVAL':
      return 'Someone else must decide this approval.'
    case 'START_REFUSED':
      return 'The controller refused to start this run. Nothing was started.'
    case 'START_NOT_PERMITTED':
      return 'You may not start this workflow in this tenant: it needs workflow:execute there. Nothing was started.'
    case 'START_CHECK_UNAVAILABLE':
      return 'The controller could not check whether this run may start. Nothing was started. Try again shortly.'
    case 'APPROVAL_PENDING':
    case 'CONTENT_NOT_APPROVED': {
      // The controller adds why after ': ' when an approval would not resolve it.
      const at = info.message.indexOf(': ')
      const reason = at >= 0 ? info.message.slice(at + 2).trim() : ''
      if (info.code === 'APPROVAL_PENDING' && reason === '') {
        return 'A run under an automation grant may start only a version approved for automation, and this version awaits an approval. Nothing was started.'
      }
      const sentence = 'A run under an automation grant may start only a version approved for automation, and this version is not. Nothing was started.'
      return reason === '' ? sentence : `${sentence} ${reason}`
    }
    case 'WORKFLOW_CALLS_OTHER_WORKFLOWS':
      return 'A run calls each workflow at the version its publication binds, and this version calls other workflows its publication does not bind. Publish it again to bind the workflows it calls. Nothing was started.'
    case 'OUTSIDE_GRANT_REACH':
      return 'The run that asked acts under an automation grant, and this tenant is unavailable or outside that grant’s reach. Nothing was started.'
    case 'RUN_ORIGIN_ENDED':
      return 'The run that asked acts under a trigger or automation grant that was revoked, ended or set up again. Nothing was started.'
    default:
      break
  }
  if (info.status === 503) {
    switch (context) {
      case 'share':
        return 'Sharing is not available right now. Nothing was changed. Try again shortly.'
      case 'unshare':
        return 'Stopping the share is not available right now. Nothing was changed; the workflow is still shared. Try again shortly.'
      case 'cancel':
        return 'The run was not cancelled: the controller could not process the request right now. Try again shortly.'
      case 'fanout':
        return 'The run across tenants could not be started right now. Nothing was started. Try again shortly.'
      case 'target':
        if (info.code === 'SERVICE_UNAVAILABLE') {
          return 'The tenant could not be resolved right now, so nothing was read or started. Try again shortly.'
        }
        break
    }
  }
  return null
}

/* A known sentence, else the server's own text, else the caller's fallback. */
export function workflowErrorMessage(
  info: ApiErrorInfo,
  fallback: string,
  context: ErrorContext = 'target',
  label?: TenantLabeler,
): string {
  return knownErrorSentence(info, context, label) ?? (info.message !== '' ? info.message : fallback)
}
