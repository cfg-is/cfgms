// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { renderHook, waitFor, act } from '@testing-library/react'
import {
  parseWorkflowList,
  parseVersionedWorkflow,
  parseWorkflowExecution,
  parseExecutionList,
  parseTriggerItem,
  parseTriggerList,
  parseTriggerSetupGrant,
  parseRunRecord,
  parseWorkflowShare,
  entryKey,
  entryTarget,
  workflowQuery,
  useWorkflowList,
  useWorkflowExecutions,
  useExecutionStatus,
  useTriggerList,
} from './useWorkflows.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

function makeWorkflowListResponse(workflows: object[], status = 200) {
  return new Response(
    JSON.stringify({ workflows, count: workflows.length }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

function makeWorkflow(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    name: 'wf-1',
    description: 'Test workflow',
    version: '1.0.0',
    steps: [{ name: 'step-1', type: 'script' }],
    semantic_version: { major: 1, minor: 0, patch: 0, pre_release: '', build_meta: '' },
    ...overrides,
  }
}

function makeExecution(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    id: 'exec-1',
    workflow_name: 'wf-1',
    status: 'running',
    start_time: '2026-01-01T00:00:00Z',
    ...overrides,
  }
}

function makeExecutionsResponse(executions: object[], status = 200) {
  return new Response(
    JSON.stringify({ executions, count: executions.length }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

function makeExecutionStatusResponse(exec: object, status = 200) {
  return new Response(JSON.stringify(exec), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function makeTrigger(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    id: 'trig-1',
    name: 'My trigger',
    type: 'schedule',
    status: 'active',
    workflow_name: 'wf-1',
    ...overrides,
  }
}

function makeTriggersResponse(triggers: object[], status = 200) {
  return new Response(
    JSON.stringify({ triggers, count: triggers.length }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

// ── parseVersionedWorkflow ────────────────────────────────────────────────────

describe('parseVersionedWorkflow', () => {
  it('parses a valid workflow', () => {
    const w = parseVersionedWorkflow(makeWorkflow())
    expect(w).not.toBeNull()
    expect(w!.name).toBe('wf-1')
    expect(w!.description).toBe('Test workflow')
    expect(w!.version).toBe('1.0.0')
    expect(w!.steps).toHaveLength(1)
    expect(w!.steps[0]!.name).toBe('step-1')
  })

  it('keeps the automation opt-in the controller returned', () => {
    expect(parseVersionedWorkflow(makeWorkflow({ preapproved_for_automation: true }))!.preapproved_for_automation).toBe(true)
    expect(parseVersionedWorkflow(makeWorkflow())!.preapproved_for_automation).toBeUndefined()
  })

  it('returns null for non-object input', () => {
    expect(parseVersionedWorkflow(null)).toBeNull()
    expect(parseVersionedWorkflow('string')).toBeNull()
    expect(parseVersionedWorkflow(42)).toBeNull()
  })

  it('returns null when name is missing', () => {
    expect(parseVersionedWorkflow({ description: 'no name', steps: [] })).toBeNull()
  })

  it('coerces non-string description to empty string', () => {
    const w = parseVersionedWorkflow({ name: 'wf-1', description: 42, steps: [] })
    expect(w!.description).toBe('')
  })

  it('handles missing steps gracefully', () => {
    const w = parseVersionedWorkflow({ name: 'wf-1' })
    expect(w!.steps).toEqual([])
  })

  it('parses semantic version', () => {
    const w = parseVersionedWorkflow(makeWorkflow())
    expect(w!.semantic_version.major).toBe(1)
    expect(w!.semantic_version.minor).toBe(0)
    expect(w!.semantic_version.patch).toBe(0)
  })
})

// ── parseWorkflowList ─────────────────────────────────────────────────────────

describe('parseWorkflowList', () => {
  it('parses a valid array of workflows', () => {
    const result = parseWorkflowList([makeWorkflow(), makeWorkflow({ name: 'wf-2' })])
    expect(result).toHaveLength(2)
    expect(result[0]!.name).toBe('wf-1')
    expect(result[1]!.name).toBe('wf-2')
  })

  it('returns an empty array for empty input', () => {
    expect(parseWorkflowList([])).toEqual([])
  })

  it('throws on non-array input', () => {
    expect(() => parseWorkflowList(null)).toThrow('unexpected response shape')
    expect(() => parseWorkflowList({ workflows: [] })).toThrow('unexpected response shape')
  })

  it('skips items without a name', () => {
    const result = parseWorkflowList([makeWorkflow(), { description: 'no name' }])
    expect(result).toHaveLength(1)
  })
})

// ── parseWorkflowExecution ────────────────────────────────────────────────────

describe('parseWorkflowExecution', () => {
  it('parses a valid execution', () => {
    const e = parseWorkflowExecution(makeExecution())
    expect(e).not.toBeNull()
    expect(e!.id).toBe('exec-1')
    expect(e!.workflow_name).toBe('wf-1')
    expect(e!.status).toBe('running')
  })

  it('returns null for non-object or missing id', () => {
    expect(parseWorkflowExecution(null)).toBeNull()
    expect(parseWorkflowExecution({ workflow_name: 'wf-1' })).toBeNull()
  })

  it('handles optional fields gracefully', () => {
    const e = parseWorkflowExecution({ id: 'exec-2', workflow_name: 'wf-1', status: 'pending', start_time: '' })
    expect(e!.end_time).toBeUndefined()
    expect(e!.error).toBeUndefined()
  })
})

// ── parseExecutionList ────────────────────────────────────────────────────────

describe('parseExecutionList', () => {
  it('parses a valid array of executions', () => {
    const result = parseExecutionList([makeExecution(), makeExecution({ id: 'exec-2' })])
    expect(result).toHaveLength(2)
  })

  it('throws on non-array input', () => {
    expect(() => parseExecutionList(null)).toThrow('unexpected response shape')
  })

  it('skips items without id', () => {
    const result = parseExecutionList([makeExecution(), { workflow_name: 'wf-1' }])
    expect(result).toHaveLength(1)
  })
})

// ── parseTriggerItem ──────────────────────────────────────────────────────────

describe('parseTriggerItem', () => {
  it('parses a valid trigger', () => {
    const t = parseTriggerItem(makeTrigger())
    expect(t).not.toBeNull()
    expect(t!.id).toBe('trig-1')
    expect(t!.name).toBe('My trigger')
    expect(t!.type).toBe('schedule')
    expect(t!.status).toBe('active')
  })

  it('returns null for non-object or missing id', () => {
    expect(parseTriggerItem(null)).toBeNull()
    expect(parseTriggerItem({ name: 'no-id' })).toBeNull()
  })

  it('parses schedule config when present', () => {
    const t = parseTriggerItem(makeTrigger({ schedule: { cron_expression: '0 * * * *' } }))
    expect(t).not.toBeNull()
    expect(t!.schedule).toEqual({ cron_expression: '0 * * * *' })
    expect(t!.webhook).toBeUndefined()
  })

  it('parses webhook config when present', () => {
    const t = parseTriggerItem(
      makeTrigger({ type: 'webhook', webhook: { path: '/hooks/deploy' } }),
    )
    expect(t).not.toBeNull()
    expect(t!.webhook).toEqual({ path: '/hooks/deploy' })
    expect(t!.schedule).toBeUndefined()
  })

  it('returns undefined schedule and webhook when absent', () => {
    const t = parseTriggerItem(makeTrigger({ type: 'manual' }))
    expect(t).not.toBeNull()
    expect(t!.schedule).toBeUndefined()
    expect(t!.webhook).toBeUndefined()
  })

  it('coerces non-string schedule cron_expression to empty string', () => {
    const t = parseTriggerItem(makeTrigger({ schedule: { cron_expression: 42 } }))
    expect(t!.schedule).toEqual({ cron_expression: '' })
  })

  it('coerces non-string webhook path to empty string', () => {
    const t = parseTriggerItem(makeTrigger({ webhook: { path: null } }))
    expect(t!.webhook).toEqual({ path: '' })
  })
})

// ── parseTriggerList ──────────────────────────────────────────────────────────

describe('parseTriggerList', () => {
  it('parses a valid trigger array', () => {
    const result = parseTriggerList([makeTrigger(), makeTrigger({ id: 'trig-2', name: 'Trigger 2' })])
    expect(result).toHaveLength(2)
  })

  it('throws on non-array', () => {
    expect(() => parseTriggerList(null)).toThrow('unexpected response shape')
  })

  it('skips items without id', () => {
    const result = parseTriggerList([makeTrigger(), { name: 'no-id' }])
    expect(result).toHaveLength(1)
  })
})

describe('parseTriggerSetupGrant and the set-up grant of a list row', () => {
  const grant = { permissions: ['workflow:read', 'device:read'], set_by: 'acct-9', set_at: '2026-03-01T10:00:00Z' }

  it('every list row carries the set-up grant the controller sent, with who set it and when', () => {
    const [row] = parseTriggerList([makeTrigger({ setup_grant: grant })])
    expect(row!.setup_grant).toEqual(grant)
  })

  it('reads an absent or null grant as none', () => {
    expect(parseTriggerSetupGrant(undefined)).toBeUndefined()
    expect(parseTriggerSetupGrant(null)).toBeUndefined()
    expect(parseTriggerList([makeTrigger()])[0]!.setup_grant).toBeUndefined()
  })

  it('reads a grant it cannot read in full as unreadable (null), never as an empty list', () => {
    for (const bad of ['x', [], { permissions: 'workflow:read' }, { permissions: ['ok', 7] }, {}]) {
      expect(parseTriggerSetupGrant(bad)).toBeNull()
    }
  })
})

// ── useWorkflowList ───────────────────────────────────────────────────────────

describe('useWorkflowList', () => {
  it('starts in loading state', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const { result } = renderHook(() => useWorkflowList())
    expect(result.current.loading).toBe(true)
    expect(result.current.workflows).toEqual([])
    expect(result.current.error).toBeNull()
  })

  it('returns parsed workflows on success', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([makeWorkflow()]))
    const { result } = renderHook(() => useWorkflowList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.workflows).toHaveLength(1)
    expect(result.current.workflows[0]!.name).toBe('wf-1')
    expect(result.current.error).toBeNull()
  })

  it('surfaces an error on non-ok response', async () => {
    fetchMock.mockResolvedValue(makeWorkflowListResponse([], 500))
    const { result } = renderHook(() => useWorkflowList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toContain('500')
    expect(result.current.workflows).toEqual([])
  })

  it('refetches when retry is called', async () => {
    fetchMock.mockResolvedValueOnce(makeWorkflowListResponse([], 500))
    const { result } = renderHook(() => useWorkflowList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).not.toBeNull()

    fetchMock.mockResolvedValueOnce(makeWorkflowListResponse([makeWorkflow()]))
    act(() => result.current.retry())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.workflows).toHaveLength(1)
    expect(result.current.error).toBeNull()
  })
})

// ── useWorkflowExecutions ─────────────────────────────────────────────────────

describe('useWorkflowExecutions', () => {
  it('returns empty and not-loading when name is null', () => {
    const { result } = renderHook(() => useWorkflowExecutions(null))
    expect(result.current.executions).toEqual([])
    expect(result.current.loading).toBe(false)
  })

  it('starts loading when name is provided', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const { result } = renderHook(() => useWorkflowExecutions('wf-1'))
    expect(result.current.loading).toBe(true)
  })

  it('returns parsed executions on success', async () => {
    fetchMock.mockResolvedValue(makeExecutionsResponse([makeExecution()]))
    const { result } = renderHook(() => useWorkflowExecutions('wf-1'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.executions).toHaveLength(1)
    expect(result.current.executions[0]!.id).toBe('exec-1')
    expect(result.current.error).toBeNull()
  })

  it('surfaces an error on non-ok response', async () => {
    fetchMock.mockResolvedValue(makeExecutionsResponse([], 500))
    const { result } = renderHook(() => useWorkflowExecutions('wf-1'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toContain('500')
  })
})

// ── useExecutionStatus ────────────────────────────────────────────────────────

describe('useExecutionStatus', () => {
  it('returns null and not-loading when name or execId is null', () => {
    const { result } = renderHook(() => useExecutionStatus(null, null))
    expect(result.current.execution).toBeNull()
    expect(result.current.loading).toBe(false)
  })

  it('starts loading when both name and execId are provided', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const { result } = renderHook(() => useExecutionStatus('wf-1', 'exec-1'))
    expect(result.current.loading).toBe(true)
  })

  it('returns parsed execution on success', async () => {
    fetchMock.mockResolvedValue(makeExecutionStatusResponse(makeExecution({ status: 'completed' })))
    const { result } = renderHook(() => useExecutionStatus('wf-1', 'exec-1'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.execution?.id).toBe('exec-1')
    expect(result.current.execution?.status).toBe('completed')
    expect(result.current.error).toBeNull()
  })

  it('surfaces an error on non-ok response', async () => {
    fetchMock.mockResolvedValue(makeExecutionStatusResponse({}, 404))
    const { result } = renderHook(() => useExecutionStatus('wf-1', 'exec-bad'))
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toContain('404')
  })
})

// ── useTriggerList ────────────────────────────────────────────────────────────

describe('useTriggerList', () => {
  it('starts in loading state', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const { result } = renderHook(() => useTriggerList())
    expect(result.current.loading).toBe(true)
    expect(result.current.triggers).toEqual([])
  })

  it('returns parsed triggers on success', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([makeTrigger()]))
    const { result } = renderHook(() => useTriggerList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.triggers).toHaveLength(1)
    expect(result.current.triggers[0]!.id).toBe('trig-1')
    expect(result.current.error).toBeNull()
  })

  it('surfaces an error on non-ok response', async () => {
    fetchMock.mockResolvedValue(makeTriggersResponse([], 503))
    const { result } = renderHook(() => useTriggerList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).toContain('503')
  })

  it('refetches when retry is called', async () => {
    fetchMock.mockResolvedValueOnce(makeTriggersResponse([], 503))
    const { result } = renderHook(() => useTriggerList())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.error).not.toBeNull()

    fetchMock.mockResolvedValueOnce(makeTriggersResponse([makeTrigger()]))
    act(() => result.current.retry())
    await waitFor(() => expect(result.current.loading).toBe(false))
    expect(result.current.triggers).toHaveLength(1)
    expect(result.current.error).toBeNull()
  })
})

// ── parseStep id field (Issue #3036) ─────────────────────────────────────────
// parseStep is internal; test via parseVersionedWorkflow which calls it for each step.

describe('WorkflowStep id field', () => {
  it('round-trips a server-supplied step id', () => {
    const wf = parseVersionedWorkflow({
      name: 'wf-id',
      steps: [{ id: 's0.s1', name: 'my-step', type: 'task' }],
      semantic_version: { major: 1, minor: 0, patch: 0, pre_release: '', build_meta: '' },
    })
    expect(wf).not.toBeNull()
    expect(wf!.steps).toHaveLength(1)
    expect(wf!.steps[0]!.id).toBe('s0.s1')
  })

  it('coerces a missing step id to empty string', () => {
    const wf = parseVersionedWorkflow({
      name: 'wf-no-id',
      steps: [{ name: 'my-step', type: 'task' }],
      semantic_version: { major: 1, minor: 0, patch: 0, pre_release: '', build_meta: '' },
    })
    expect(wf).not.toBeNull()
    expect(wf!.steps[0]!.id).toBe('')
  })

  it('coerces a non-string step id to empty string', () => {
    const wf = parseVersionedWorkflow({
      name: 'wf-bad-id',
      steps: [{ id: 42, name: 'my-step', type: 'task' }],
      semantic_version: { major: 1, minor: 0, patch: 0, pre_release: '', build_meta: '' },
    })
    expect(wf).not.toBeNull()
    expect(wf!.steps[0]!.id).toBe('')
  })
})

describe('parseVersionedWorkflow — list summary fields (Story #4618)', () => {
  it('parses trigger counts and last_execution', () => {
    const w = parseVersionedWorkflow({
      name: 'wf',
      trigger_count: 4,
      enabled_trigger_count: 1,
      last_execution: { id: 'e', status: 'completed', start_time: '2026-01-01T00:00:00Z' },
    })
    expect(w?.trigger_count).toBe(4)
    expect(w?.enabled_trigger_count).toBe(1)
    expect(w?.last_execution).toEqual({
      id: 'e',
      status: 'completed',
      start_time: '2026-01-01T00:00:00Z',
    })
  })

  it('defaults to zero counts and null last_execution when absent or malformed', () => {
    const w = parseVersionedWorkflow({ name: 'wf', trigger_count: 'x', last_execution: 'bad' })
    expect(w?.trigger_count).toBe(0)
    expect(w?.enabled_trigger_count).toBe(0)
    expect(w?.last_execution).toBeNull()
  })
})

describe('parseVersionedWorkflow — origin and share fields (Issue #6490)', () => {
  it('parses an entry an ancestor shares', () => {
    const w = parseVersionedWorkflow({
      name: 'patch',
      origin_tenant: 'msp-a',
      inherited: true,
      shared_version: '1.2.0',
      read_only: true,
    })
    expect(w).toMatchObject({ origin_tenant: 'msp-a', inherited: true, shared_version: '1.2.0', read_only: true })
    expect(w?.shared).toBeUndefined()
  })

  it('parses the owner entry with its share', () => {
    const w = parseVersionedWorkflow({
      name: 'patch',
      shared: { version: '1.2.0', shared_by: 'acct-1', shared_at: '2026-12-05T12:00:00Z' },
    })
    expect(w?.shared).toEqual({ version: '1.2.0', shared_by: 'acct-1', shared_at: '2026-12-05T12:00:00Z' })
    expect(w?.read_only).toBe(false)
    expect(w?.inherited).toBe(false)
    expect(w?.origin_tenant).toBeUndefined()
  })

  it('treats malformed origin and share fields as absent', () => {
    const w = parseVersionedWorkflow({
      name: 'patch',
      origin_tenant: 5,
      inherited: 'yes',
      read_only: 1,
      shared_version: {},
      shared: { shared_by: 'acct-1' },
    })
    expect(w).toMatchObject({ inherited: false, read_only: false })
    expect(w?.origin_tenant).toBeUndefined()
    expect(w?.shared_version).toBeUndefined()
    expect(w?.shared).toBeUndefined()
  })

  it('parseWorkflowShare rejects non-objects and a missing version', () => {
    expect(parseWorkflowShare(null)).toBeNull()
    expect(parseWorkflowShare('1.0.0')).toBeNull()
    expect(parseWorkflowShare({})).toBeNull()
  })
})

describe('parseRunRecord and execution run_record', () => {
  const record = {
    started_by: { kind: 'user', id: 'acct-1' },
    authority: 'session',
    version: '1.2.0',
    owner_tenant: 'msp-a',
    shared: true,
  }

  it('parses a run record', () => {
    expect(parseRunRecord(record)).toEqual({
      started_by: { kind: 'user', id: 'acct-1' },
      authority: 'session',
      version: '1.2.0',
      owner_tenant: 'msp-a',
      shared: true,
    })
  })

  it('rejects a record without started_by or kind', () => {
    expect(parseRunRecord(null)).toBeNull()
    expect(parseRunRecord('x')).toBeNull()
    expect(parseRunRecord({ authority: 'session' })).toBeNull()
    expect(parseRunRecord({ started_by: { id: 'a' } })).toBeNull()
  })

  it('omits owner_tenant when absent and shared unless true', () => {
    const r = parseRunRecord({ started_by: { kind: 'api_key', id: 'k' }, shared: 'true' })
    expect(r?.owner_tenant).toBeUndefined()
    expect(r?.shared).toBe(false)
  })

  it('an execution carries its run record and tenant', () => {
    const e = parseWorkflowExecution({ id: 'e1', tenant_id: 'client-1', run_record: record })
    expect(e?.tenant_id).toBe('client-1')
    expect(e?.run_record?.started_by.id).toBe('acct-1')
    expect(parseWorkflowExecution({ id: 'e1', run_record: 'bad' })?.run_record).toBeUndefined()
  })
})

describe('workflowQuery, entryTarget and entryKey', () => {
  it('encodes tenant and origin and omits empty ones', () => {
    expect(workflowQuery(undefined)).toBe('')
    expect(workflowQuery({})).toBe('')
    expect(workflowQuery({ tenant: '', origin: '' })).toBe('')
    expect(workflowQuery({ tenant: 'client 1/a', origin: 'msp&a' })).toBe('?tenant=client%201%2Fa&origin=msp%26a')
    expect(workflowQuery({ origin: 'msp-a' })).toBe('?origin=msp-a')
  })

  it('an entry names its holder only when it has an origin', () => {
    expect(entryTarget({ origin_tenant: 'msp-a' })).toEqual({ origin: 'msp-a' })
    expect(entryTarget({})).toEqual({})
  })

  it('a name held twice has two keys', () => {
    expect(entryKey({ name: 'x', origin_tenant: 'a' })).not.toBe(entryKey({ name: 'x', origin_tenant: 'b' }))
    expect(entryKey({ name: 'x' })).not.toBe(entryKey({ name: 'x', origin_tenant: 'b' }))
  })
})

describe('execution hooks — tenant and origin (Issue #6490)', () => {
  it('useWorkflowExecutions sends tenant and origin and refetches when the tenant changes', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve(new Response(JSON.stringify({ executions: [] }), { status: 200 })),
    )
    const { rerender } = renderHook(
      ({ tenant }: { tenant: string }) => useWorkflowExecutions('my wf', { tenant, origin: 'msp-a' }),
      { initialProps: { tenant: '' } },
    )
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1))
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/workflows/my%20wf/executions?origin=msp-a')
    rerender({ tenant: 'client-1' })
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2))
    expect(fetchMock.mock.calls[1]![0]).toBe('/api/v1/workflows/my%20wf/executions?tenant=client-1&origin=msp-a')
  })

  it('useWorkflowExecutions without a target sends the bare path', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve(new Response(JSON.stringify({ executions: [] }), { status: 200 })),
    )
    renderHook(() => useWorkflowExecutions('wf'))
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1))
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/workflows/wf/executions')
  })

  it('useExecutionStatus sends tenant and origin', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve(new Response(JSON.stringify({ id: 'e 1', status: 'completed' }), { status: 200 })),
    )
    const { result } = renderHook(() =>
      useExecutionStatus('wf', 'e 1', { tenant: 'client-1', origin: 'msp-a' }),
    )
    await waitFor(() => expect(result.current.execution?.status).toBe('completed'))
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/workflows/wf/executions/e%201?tenant=client-1&origin=msp-a')
  })

  it('renders the sentence of a coded refusal, from either error body shape', async () => {
    fetchMock.mockImplementationOnce(() =>
      Promise.resolve(
        new Response(JSON.stringify({ error: { code: 'TENANT_NOT_FOUND', message: 'Tenant not found' } }), { status: 404 }),
      ),
    )
    const { result } = renderHook(() => useWorkflowExecutions('wf', { tenant: 'nope' }))
    await waitFor(() => expect(result.current.error).toMatch(/not available to you/))

    fetchMock.mockImplementationOnce(() =>
      Promise.resolve(
        new Response(JSON.stringify({ error: 'x', code: 'WORKFLOW_NAME_AMBIGUOUS', holders: ['client-1', 'msp-a'] }), { status: 409 }),
      ),
    )
    const status = renderHook(() => useExecutionStatus('wf', 'e1'))
    await waitFor(() => expect(status.result.current.error).toMatch(/client-1, msp-a/))
  })

  it('keeps the status line for an uncoded failure', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(new Response('{}', { status: 500 })))
    const { result } = renderHook(() => useWorkflowExecutions('wf'))
    await waitFor(() => expect(result.current.error).toBe('GET /api/v1/workflows/wf/executions — 500'))
  })
})
