// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Trigger ownership helpers (Issue #6490): reason sentences, version check, the
 * new trigger fields, claim, run now, the latest published version and the
 * attention filter of useTriggerList. Real functions and hooks; only fetch is stubbed.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook, waitFor } from '@testing-library/react'
import { parseTriggerItem, useTriggerList } from './useWorkflows.ts'
import { parseApiError } from './workflowErrors.ts'
import {
  TriggerRequestError,
  addScopeAndAuthority,
  claimTrigger,
  isPinnableVersion,
  latestPublishedVersion,
  runTriggerNow,
  saveTrigger,
  triggerErrorMessage,
  triggerReasonSentence,
  stoppedSentence,
} from './useTriggers.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

describe('triggerReasonSentence', () => {
  const codes = [
    'trigger_not_active',
    'owner_unknown',
    'no_pinned_version',
    'owner_deleted',
    'owner_disabled',
    'owner_lost_access',
    'owner_access_revoked',
    'version_not_found',
    'version_not_verified',
    'calls_other_workflows',
    'authorization_unavailable',
    'start_failed',
    'not_a_person',
    'not_owner',
    'permission_missing',
    'not_pinned',
    'version_not_published',
    'scope_unsupported',
    'authority_unsupported',
    'audit_failed',
  ]

  it.each(codes)('gives %s a sentence of its own', (code) => {
    const s = triggerReasonSentence(code)
    expect(s).not.toBe(code)
    expect(s).toMatch(/\.$/)
  })

  it('gives every code a different sentence, except the two "not pinned" codes, which share one', () => {
    expect(new Set(codes.map(triggerReasonSentence)).size).toBe(codes.length - 1)
    expect(triggerReasonSentence('no_pinned_version')).toBe(triggerReasonSentence('not_pinned'))
  })

  it('words the pinning and start codes as the contract says', () => {
    expect(triggerReasonSentence('no_pinned_version')).toBe('No pinned version. Pin a published version to let it run.')
    expect(triggerReasonSentence('not_pinned')).toBe('No pinned version. Pin a published version to let it run.')
    expect(triggerReasonSentence('version_not_verified')).toBe(
      'The pinned version, or a workflow it calls at the version its publication binds, was changed or is no longer published, or the workflows it calls nest deeper than 8, call each other in a cycle or bind more than 64 versions in all. Publish it again and pin a published version.',
    )
    expect(triggerReasonSentence('start_failed')).toBe('The run could not be started.')
    for (const code of ['step_not_permitted', 'step_permissions_unavailable']) {
      expect(triggerReasonSentence(code)).not.toBe(code)
    }
    expect(triggerReasonSentence('calls_other_workflows')).toBe(
      'The pinned version calls other workflows its publication does not bind. A run calls each workflow at the version its publication binds: publish it again to bind the workflows it calls.',
    )
  })

  it('says what the owner must do for not_owner', () => {
    expect(triggerReasonSentence('not_owner')).toBe(
      'Only the owner can change this trigger. Claim it to take it over.',
    )
  })

  it('answers an unknown code with the code itself', () => {
    expect(triggerReasonSentence('something_new')).toBe('something_new')
    expect(triggerReasonSentence('')).toBe('')
  })
})

describe('triggerErrorMessage', () => {
  it('names the reason a version is not approved when the controller gives one', () => {
    const message = 'the pinned workflow version is not approved for automation: script header does not request pre-approval for automation: add the line `# cfgms-preapproved: automation` at the top of the script'
    const text = triggerErrorMessage({ status: 400, code: 'version_not_approved', message, holders: [] }, 'fb')
    expect(text).toContain('# cfgms-preapproved: automation')
    expect(triggerErrorMessage({ status: 400, code: 'version_not_approved', message: 'plain', holders: [] }, 'fb')).toBe(
      triggerReasonSentence('version_not_approved'),
    )
  })

  it('names the automation opt-in a version lacks', () => {
    const reason = 'workflow does not request pre-approval for automation: set `preapproved_for_automation: true` on the version and save it again'
    const message = `the pinned workflow version is not approved for automation: ${reason}`
    expect(triggerErrorMessage({ status: 400, code: 'version_not_approved', message, holders: [] }, 'fb')).toContain(reason)
  })

  it('uses the sentence of a known code', () => {
    expect(triggerErrorMessage({ status: 403, code: 'permission_missing', message: 'x', holders: [] }, 'fb')).toBe(
      triggerReasonSentence('permission_missing'),
    )
  })

  it('adds why a pinned version does not verify and what to publish first', () => {
    const message = 'This version calls child 1.0.0, which is not published. Publish child first.'
    const info = parseApiError(409, {
      error: 'x',
      code: 'version_not_verified',
      publication: { verifies: false, reason: 'not_published', message },
    })
    expect(triggerErrorMessage(info, 'fb')).toBe(`${triggerReasonSentence('version_not_verified')} ${message}`)
    const plain = parseApiError(409, { error: 'x', code: 'version_not_verified' })
    expect(triggerErrorMessage(plain, 'fb')).toBe(triggerReasonSentence('version_not_verified'))
  })

  it('uses the controller text for an unknown code, then the fallback', () => {
    expect(triggerErrorMessage({ status: 400, code: 'other', message: 'Bad thing.', holders: [] }, 'fb')).toBe('Bad thing.')
    expect(triggerErrorMessage({ status: 400, code: '', message: '', holders: [] }, 'fb')).toBe('fb')
  })
})

describe('isPinnableVersion', () => {
  it('accepts MAJOR.MINOR.PATCH only', () => {
    expect(isPinnableVersion('1.2.0')).toBe(true)
    expect(isPinnableVersion('10.0.31')).toBe(true)
    expect(isPinnableVersion('1.2')).toBe(false)
    expect(isPinnableVersion('v1.2.0')).toBe(false)
    expect(isPinnableVersion('1.2.0-rc1')).toBe(false)
    expect(isPinnableVersion('01.2.0')).toBe(false)
    expect(isPinnableVersion('')).toBe(false)
  })
})

describe('parseTriggerItem — ownership fields', () => {
  it('reads owner, pinned version, authority, scope, attention, stopped and last fire', () => {
    const t = parseTriggerItem({
      id: 't1',
      name: 'n',
      type: 'schedule',
      status: 'active',
      owner: 'acct-7',
      workflow_version: '1.2.0',
      authority: { kind: 'owner' },
      scope: { mode: 'own' },
      authorized_by: 'acct-7',
      authorized_at: '2026-12-01T10:00:00Z',
      attention: ['stopped', 42],
      stopped: { reason: 'owner_disabled', at: '2026-12-02T10:00:00Z' },
      last_fire: {
        at: '2026-12-02T09:00:00Z',
        outcome: 'refused',
        reason: 'owner_disabled',
        targets: ['tenant-a'],
        dropped: [{ tenant: 'tenant-b', reason: 'owner_lost_access' }, 'bad'],
        execution_ids: ['e1'],
      },
    })
    expect(t).toMatchObject({
      owner: 'acct-7',
      workflow_version: '1.2.0',
      authority: { kind: 'owner' },
      scope: { mode: 'own' },
      authorized_by: 'acct-7',
      authorized_at: '2026-12-01T10:00:00Z',
      attention: ['stopped'],
      stopped: { reason: 'owner_disabled', at: '2026-12-02T10:00:00Z' },
      last_fire: {
        at: '2026-12-02T09:00:00Z',
        outcome: 'refused',
        reason: 'owner_disabled',
        targets: ['tenant-a'],
        dropped: [{ tenant: 'tenant-b', reason: 'owner_lost_access' }],
        execution_ids: ['e1'],
      },
    })
  })

  it('leaves every new field absent for an old controller', () => {
    const t = parseTriggerItem({ id: 't1', name: 'n', type: 'manual', status: 'active' })!
    for (const k of ['owner', 'workflow_version', 'authority', 'scope', 'authorized_by', 'authorized_at', 'attention', 'stopped', 'last_fire']) {
      expect(k in t).toBe(false)
    }
  })
})

describe('saveTrigger', () => {
  it('creates with POST and updates with PUT, sending the body as given', async () => {
    fetchMock.mockResolvedValue(json(200, { id: 't1' }))
    await saveTrigger(null, { name: 'n', workflow_version: '1.0.0' })
    await saveTrigger('t 1', { name: 'n', workflow_version: '1.0.0' })
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/triggers')
    expect(fetchMock.mock.calls[0]![1]!.method).toBe('POST')
    expect(fetchMock.mock.calls[1]![0]).toBe('/api/v1/triggers/t%201')
    expect(fetchMock.mock.calls[1]![1]!.method).toBe('PUT')
    expect(JSON.parse(String(fetchMock.mock.calls[1]![1]!.body))).toEqual({ name: 'n', workflow_version: '1.0.0' })
  })

  it('throws a TriggerRequestError carrying the code and its sentence', async () => {
    fetchMock.mockResolvedValue(json(409, { error: 'not the owner', code: 'not_owner' }))
    const err = await saveTrigger('t1', { name: 'n' }).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(TriggerRequestError)
    expect((err as TriggerRequestError).code).toBe('not_owner')
    expect((err as TriggerRequestError).message).toBe(triggerReasonSentence('not_owner'))
  })
})

describe('claimTrigger', () => {
  it('posts the version to the claim route and answers the trigger', async () => {
    fetchMock.mockResolvedValue(json(200, { id: 't/1', name: 'n', type: 'manual', status: 'active', owner: 'me', workflow_version: '1.2.0' }))
    const t = await claimTrigger('t/1', '1.2.0')
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/triggers/t%2F1/claim')
    expect(fetchMock.mock.calls[0]![1]!.method).toBe('POST')
    expect(JSON.parse(String(fetchMock.mock.calls[0]![1]!.body))).toEqual({ workflow_version: '1.2.0' })
    expect(t?.owner).toBe('me')
  })

  it('shows the controller text, as text, for an unknown code', async () => {
    fetchMock.mockResolvedValue(json(400, { error: '<b>odd</b>', code: 'new_code' }))
    await expect(claimTrigger('t1', '1.0.0')).rejects.toThrow('<b>odd</b>')
  })
})

describe('runTriggerNow', () => {
  it('answers a refused fire with the reason sentence', async () => {
    fetchMock.mockResolvedValue(json(409, { error: 'refused', code: 'owner_disabled' }))
    await expect(runTriggerNow('t1')).rejects.toThrow(triggerReasonSentence('owner_disabled'))
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/triggers/t1/execute')
  })
})

describe('latestPublishedVersion', () => {
  it('answers the latest stored version when it carries a publication', async () => {
    fetchMock.mockResolvedValue(
      json(200, { name: 'wf', version: '1.3.0', publication: { signer_account_id: 'a', signed_at: '2026-01-01T00:00:00Z' } }),
    )
    await expect(latestPublishedVersion('wf x')).resolves.toBe('1.3.0')
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/workflows/wf%20x')
  })

  it('answers null when the latest version is not published or the read fails', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { name: 'wf', version: '1.3.0' }))
    await expect(latestPublishedVersion('wf')).resolves.toBeNull()
    fetchMock.mockResolvedValueOnce(json(404, { error: 'no' }))
    await expect(latestPublishedVersion('wf')).resolves.toBeNull()
    fetchMock.mockRejectedValueOnce(new Error('down'))
    await expect(latestPublishedVersion('wf')).resolves.toBeNull()
  })
})

describe('useTriggerList — attention filter and row replace', () => {
  it('asks for ?attention=any when filtered', async () => {
    fetchMock.mockResolvedValue(json(200, { triggers: [] }))
    const { result } = renderHook(() => useTriggerList('any'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/triggers?attention=any')
  })

  it('replaces one row with a trigger the controller answered', async () => {
    fetchMock.mockResolvedValue(
      json(200, { triggers: [{ id: 't1', name: 'a', type: 'manual', status: 'active' }, { id: 't2', name: 'b', type: 'manual', status: 'active' }] }),
    )
    const { result } = renderHook(() => useTriggerList())
    await waitFor(() => expect(result.current.triggers).toHaveLength(2))
    act(() => result.current.replace({ id: 't2', name: 'b', type: 'manual', status: 'active', owner: 'me' }))
    expect(result.current.triggers[1]!.owner).toBe('me')
    expect(result.current.triggers[0]!.owner).toBeUndefined()
  })
})

// ── Scope and authority (Issue #6490) ────────────────────────────────────────

describe('triggerReasonSentence — scope and grant codes', () => {
  const newCodes = [
    'scope_mode_invalid',
    'scope_tenants_empty',
    'scope_tenants_too_many',
    'scope_tenant_duplicate',
    'scope_tenants_unexpected',
    'scope_root_unsupported',
    'scope_tenant_unavailable',
    'grant_unavailable',
    'version_not_approved',
    'tenant_unavailable',
    'over_limit',
    'no_target',
    'record_unavailable',
    'grant_revoked',
    'grant_expired',
    'outside_grant_reach',
    'event_tenant_outside_scope',
    'grant_run_refused',
  ]

  it.each(newCodes)('gives %s a sentence of its own', (code) => {
    expect(triggerReasonSentence(code)).not.toBe(code)
    expect(triggerReasonSentence(code)).toMatch(/\.$/)
  })

  it('gives each new code a different sentence', () => {
    expect(new Set(newCodes.map(triggerReasonSentence)).size).toBe(newCodes.length)
  })

  it('says neither whether a grant exists nor which tenant is unavailable', () => {
    expect(triggerReasonSentence('grant_unavailable')).toBe(
      'This grant cannot be used here. It may be revoked or expired, out of reach, or you may not be allowed to bind triggers to it.',
    )
    expect(triggerReasonSentence('scope_tenant_unavailable')).toBe(
      'One of the tenants is not available to you. Nothing was changed.',
    )
  })
})

describe('addScopeAndAuthority', () => {
  it('omits the defaults', () => {
    const body: Record<string, unknown> = {}
    addScopeAndAuthority(body, { mode: 'own' }, { kind: 'owner' })
    expect(body).toEqual({})
    addScopeAndAuthority(body, undefined, undefined)
    expect(body).toEqual({})
  })

  it('sends clients, chosen tenants and a grant as the contract names them', () => {
    const a: Record<string, unknown> = {}
    addScopeAndAuthority(a, { mode: 'clients', tenants: ['x'] }, { kind: 'grant', grant_id: 'g1', grant_tenant: 't' })
    expect(a).toEqual({ scope: { mode: 'clients' }, authority: { kind: 'grant', grant_id: 'g1' } })
    const b: Record<string, unknown> = {}
    addScopeAndAuthority(b, { mode: 'tenants', tenants: ['c1', 'c2'] }, undefined)
    expect(b).toEqual({ scope: { mode: 'tenants', tenants: ['c1', 'c2'] } })
  })
})

describe('claimTrigger — scope and authority', () => {
  it('sends scope and authority only when chosen', async () => {
    fetchMock.mockResolvedValue(json(200, { id: 't1' }))
    await claimTrigger('t1', '1.0.0')
    await claimTrigger('t1', '1.0.0', { mode: 'clients' }, { kind: 'grant', grant_id: 'g1' })
    expect(JSON.parse(String(fetchMock.mock.calls[0]![1]!.body))).toEqual({ workflow_version: '1.0.0' })
    expect(JSON.parse(String(fetchMock.mock.calls[1]![1]!.body))).toEqual({
      workflow_version: '1.0.0',
      scope: { mode: 'clients' },
      authority: { kind: 'grant', grant_id: 'g1' },
    })
  })
})

describe('parseTriggerItem — scope, grant and fan-out fields', () => {
  it('reads grant_tenant, fanout_id, since and per-tenant runs', () => {
    const t = parseTriggerItem({
      id: 't1',
      authority: { kind: 'grant', grant_id: 'g1', grant_tenant: 'msp-a' },
      scope: { mode: 'tenants', tenants: ['c1', 'c2'] },
      last_fire: {
        at: 'a',
        outcome: 'started',
        fanout_id: 'fo-1',
        since: 's',
        runs: [{ tenant: 'c1', execution_id: 'e1' }, { tenant: 'c2', error_reason: 'grant_run_refused' }, { bad: 1 }],
      },
    })!
    expect(t.authority).toEqual({ kind: 'grant', grant_id: 'g1', grant_tenant: 'msp-a' })
    expect(t.scope).toEqual({ mode: 'tenants', tenants: ['c1', 'c2'] })
    expect(t.last_fire).toMatchObject({
      fanout_id: 'fo-1',
      since: 's',
      runs: [{ tenant: 'c1', execution_id: 'e1' }, { tenant: 'c2', error_reason: 'grant_run_refused' }],
    })
  })
})

describe('stoppedSentence', () => {
  it('names who revoked a trigger and when, and that a person must claim it', () => {
    expect(stoppedSentence({ reason: 'owner_access_revoked', at: '2026-12-02T10:00:00Z', by: 'admin-1' })).toBe(
      'Revoked with its owner’s access by admin-1 on 2026-12-02T10:00:00Z. A person must claim it to resume it.',
    )
  })

  it('leaves out an unknown by or at, and answers other reasons with their own sentence', () => {
    expect(stoppedSentence({ reason: 'owner_access_revoked', at: '' })).toBe(
      'Revoked with its owner’s access. A person must claim it to resume it.',
    )
    expect(stoppedSentence({ reason: 'owner_deleted', at: 't' })).toBe(triggerReasonSentence('owner_deleted'))
  })
})

describe('parseTriggerItem — a run that did not start', () => {
  it('keeps the error detail and the refused execution', () => {
    const run = { tenant: 'c1', execution_id: 'e1', error_reason: 'inputs_invalid', error_detail: 'region: is required' }
    const t = parseTriggerItem({
      id: 't1',
      name: 'n',
      type: 'manual',
      status: 'active',
      last_fire: { at: '2026-12-06T09:00:00Z', outcome: 'failed', runs: [run] },
    })!
    expect(t.last_fire?.runs).toEqual([run])
  })
})
