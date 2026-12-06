// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook, waitFor } from '@testing-library/react'
import {
  MAX_POLL_FAILURES,
  POLL_TIME_LIMIT,
  lostOutcome,
  lostStartMark,
  fanoutSettled,
  fanoutStateWords,
  fanoutSummary,
  parseFanoutList,
  parseFanoutRecord,
  parseFanoutStart,
  parseFanoutTarget,
  reasonInWords,
  startFanout,
  useFanout,
  useFanoutList,
  type FanoutRecord,
} from './useFanouts.ts'
import { RunError } from './runInputs.ts'

const fetchMock = vi.fn<typeof fetch>()
beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const ID = 'fo_3f2a9c0d4b1e8f7a6c5d4e3f2a1b0c9d'

function record(over: Record<string, unknown> = {}) {
  return {
    fanout_id: ID,
    workflow_name: 'patch',
    version: '1.2.0',
    origin_tenant: 'msp-a',
    started_by: { kind: 'user', id: 'acct-1' },
    started_at: '2026-12-06T12:00:00Z',
    state: 'complete',
    targets: [{ tenant_id: 'client-1', status: 'started', execution_id: 'e1' }],
    ...over,
  }
}

describe('parsers', () => {
  it('parse a record, its targets and live executions', () => {
    const r = parseFanoutRecord(
      record({
        targets: [
          { tenant_id: 'c1', status: 'started', execution_id: 'e1', execution: { status: 'failed', start_time: 's', end_time: 'e', error: 'x' } },
          { tenant_id: 'c2', status: 'refused', reason: 'target_unavailable' },
          { tenant_id: 'c3', status: 'pending' },
        ],
      }),
    )
    expect(r?.fanout_id).toBe(ID)
    expect(r?.started_by).toEqual({ kind: 'user', id: 'acct-1' })
    expect(r?.targets[0]?.execution).toEqual({ status: 'failed', start_time: 's', end_time: 'e', error: 'x' })
    expect(r?.targets[1]).toMatchObject({ status: 'refused', reason: 'target_unavailable' })
  })

  it('reject a record without fanout_id, with a bad state, bad targets or a bad target status', () => {
    expect(parseFanoutRecord(record({ fanout_id: '' }))).toBeNull()
    expect(parseFanoutRecord({ ...record(), fanout_id: undefined })).toBeNull()
    expect(parseFanoutRecord(record({ state: 'done' }))).toBeNull()
    expect(parseFanoutRecord(record({ targets: 'x' }))).toBeNull()
    expect(parseFanoutRecord(record({ targets: [{ status: 'started' }] }))).toBeNull()
    expect(parseFanoutRecord(record({ targets: [{ tenant_id: 'c', status: 'weird' }] }))).toBeNull()
    expect(parseFanoutRecord(null)).toBeNull()
    expect(parseFanoutRecord([record()])).toBeNull()
    expect(parseFanoutTarget('x')).toBeNull()
  })

  it('parseFanoutStart needs a fanout_id and targets and yields a complete record', () => {
    const start: Record<string, unknown> = record()
    delete start.state
    delete start.started_by
    expect(parseFanoutStart(start)?.state).toBe('complete')
    expect(parseFanoutStart({ ...start, fanout_id: undefined })).toBeNull()
    expect(parseFanoutStart({ ...start, targets: null })).toBeNull()
  })

  it('parseFanoutList: null list is empty, a malformed payload throws, a malformed record is dropped', () => {
    expect(parseFanoutList({ fanouts: null })).toEqual([])
    expect(parseFanoutList({ fanouts: [record(), { fanout_id: '' }], count: 2 })).toHaveLength(1)
    expect(() => parseFanoutList(null)).toThrow('unexpected response shape')
    expect(() => parseFanoutList({})).toThrow('unexpected response shape')
    expect(() => parseFanoutList({ fanouts: 'x' })).toThrow('unexpected response shape')
  })
})

describe('summary, settled and reasons', () => {
  const base = parseFanoutRecord(record()) as FanoutRecord

  it('summarises N started, M refused', () => {
    expect(
      fanoutSummary([
        { tenant_id: 'a', status: 'started' },
        { tenant_id: 'b', status: 'started' },
        { tenant_id: 'c', status: 'refused' },
      ]),
    ).toBe('2 started, 1 refused')
    expect(fanoutSummary([{ tenant_id: 'a', status: 'pending' }])).toBe('0 started, 0 refused, 1 not attempted')
  })

  it('is settled only with no pending target and every started run terminal', () => {
    const started = (status?: string) => ({
      ...base,
      targets: [{ tenant_id: 'a', status: 'started' as const, execution: status ? { status, start_time: '' } : undefined }],
    })
    expect(fanoutSettled(started('running'))).toBe(false)
    expect(fanoutSettled(started('awaiting_approval'))).toBe(false)
    expect(fanoutSettled(started('completed'))).toBe(true)
    expect(fanoutSettled(started('failed'))).toBe(true)
    expect(fanoutSettled(started('cancelled'))).toBe(true)
    expect(fanoutSettled(started(undefined))).toBe(true)
    expect(fanoutSettled({ ...base, targets: [{ tenant_id: 'a', status: 'pending' }] })).toBe(false)
  })

  it('puts reasons in words', () => {
    expect(reasonInWords('start_refused')).toMatch(/refused to start/)
    expect(reasonInWords('target_unavailable')).toMatch(/no longer available/)
    expect(reasonInWords(undefined)).toBe('')
  })
})

describe('startFanout', () => {
  const answer = { fanout_id: ID, workflow_name: 'patch', version: '1', origin_tenant: 'msp-a', started_at: 't', targets: [{ tenant_id: 'c1', status: 'started', execution_id: 'e1' }] }

  it('POSTs the explicit {tenants} list to the encoded path, never all_clients', async () => {
    fetchMock.mockResolvedValue(json(202, answer))
    const r = await startFanout('patch fleet', { tenants: ['c1', 'c2'] }, {}, {})
    expect(r.fanout_id).toBe(ID)
    const [url, init] = fetchMock.mock.calls[0]!
    expect(url).toBe('/api/v1/workflows/patch%20fleet/fanout')
    expect(init?.method).toBe('POST')
    expect(JSON.parse(String(init?.body))).toEqual({ tenants: ['c1', 'c2'] })
  })

  it('POSTs {tenants, inputs, variables} for chosen tenants', async () => {
    fetchMock.mockResolvedValue(json(202, answer))
    await startFanout('wf', { tenants: ['c1', 'c 2'] }, { ring: 'early' }, { w: 'x' })
    expect(JSON.parse(String(fetchMock.mock.calls[0]![1]?.body))).toEqual({
      tenants: ['c1', 'c 2'],
      inputs: { ring: 'early' },
      variables: { w: 'x' },
    })
  })

  it.each([
    [400, { error: 'x', code: 'INVALID_FANOUT_TARGETS' }, 'The controller did not accept this list of tenants: it needs at least one and at most 200. Nothing was started.'],
    [404, { error: { code: 'TENANT_NOT_FOUND', message: 'Tenant not found' } }, 'One of the tenants is not available to you any more, so nothing was started. Reload and try again.'],
    [409, { error: 'x', code: 'FANOUT_UNAVAILABLE' }, 'A run across tenants is not available from the root tenant or a root-scoped account. Run in one tenant at a time. Nothing was started.'],
    [409, { error: 'x', code: 'FANOUT_IN_PROGRESS' }, 'Another run across tenants of your tenant is still starting. Nothing was started; try again shortly.'],
    [409, { error: 'x', code: 'WORKFLOW_NAME_AMBIGUOUS', holders: ['a', 'b'] }, 'More than one tenant holds a workflow with this name (held by a, b). Nothing was started. Open the entry of the tenant you mean from the workflow list.'],
    [413, { error: 'request body too large' }, 'The inputs and variables are too large (over 256 KiB). Nothing was started.'],
    [503, { error: { code: 'SERVICE_UNAVAILABLE', message: 'x' } }, 'The run across tenants could not be started right now. Nothing was started. Try again shortly.'],
  ])('answers %i with its sentence', async (status, body, sentence) => {
    fetchMock.mockResolvedValue(json(status, body))
    const err = (await startFanout('wf', { tenants: ['c1'] }, {}, {}).catch((e: unknown) => e)) as RunError
    expect(err).toBeInstanceOf(RunError)
    expect(err.message).toBe(sentence)
  })

  it('a 401 that still carries the step-up challenge says the passkey step was not completed', async () => {
    fetchMock.mockResolvedValue(
      new Response('{}', { status: 401, headers: { 'WWW-Authenticate': 'CFGMS-StepUp realm="cfgms", presence="required"' } }),
    )
    const err = (await startFanout('wf', { tenants: ['c1'] }, {}, {}).catch((e: unknown) => e)) as RunError
    expect(err.message).toBe('The passkey step was not completed. Nothing was started.')
  })

  it('a plain 401 says the session ended, not that a passkey step failed', async () => {
    fetchMock.mockResolvedValue(json(401, {}))
    const err = (await startFanout('wf', { tenants: ['c1'] }, {}, {}).catch((e: unknown) => e)) as RunError
    expect(err.message).toBe('Your session ended. Sign in again, then retry. Nothing changed.')
    expect(err.message).not.toMatch(/passkey/i)
  })

  it('keeps per-input field errors of a 400', async () => {
    fetchMock.mockResolvedValue(json(400, { error: 'invalid workflow inputs', fields: [{ field: 'ring', message: 'required' }] }))
    const err = (await startFanout('wf', { tenants: ['c1'] }, {}, {}).catch((e: unknown) => e)) as RunError
    expect(err.fieldErrors).toEqual({ ring: 'required' })
  })

  it('a transport failure says the runs may have started and points to the list', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'))
    const err = (await startFanout('wf', { tenants: ['c1'] }, {}, {}).catch((e: unknown) => e)) as RunError
    expect(err.message).toContain('runs may have started')
    expect(err.message).toContain('Runs across tenants')
  })

  it('an unreadable 202 answer is not shown as a failure to retry', async () => {
    fetchMock.mockResolvedValue(new Response('<html>', { status: 202 }))
    await expect(startFanout('wf', { tenants: ['c1'] }, {}, {})).rejects.toThrow(/runs may have started/)
  })
})

describe('useFanoutList', () => {
  it('fetches nothing while disabled, then lists only this workflow, as sent', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve(json(200, { fanouts: [record(), record({ fanout_id: 'fo_other', workflow_name: 'other' })], count: 2 })),
    )
    const { result, rerender } = renderHook(({ on }: { on: boolean }) => useFanoutList('patch', on), { initialProps: { on: false } })
    expect(fetchMock).not.toHaveBeenCalled()
    rerender({ on: true })
    await waitFor(() => expect(result.current.fanouts).toHaveLength(1))
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/workflows/fanouts')
    expect(result.current.fanouts[0]?.workflow_name).toBe('patch')
  })

  it('reports a failed read', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(json(500, {})))
    const { result } = renderHook(() => useFanoutList('patch', true))
    await waitFor(() => expect(result.current.error).toMatch(/500/))
  })

  it('never cancels a read in flight: reloadIfIdle is skipped, reload runs once after it', async () => {
    const pending: Array<(r: Response) => void> = []
    fetchMock.mockImplementation(() => new Promise<Response>((r) => pending.push(r)))
    const { result } = renderHook(() => useFanoutList('patch', true))
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1))
    act(() => result.current.reloadIfIdle())
    act(() => result.current.reload())
    act(() => result.current.reload())
    expect(fetchMock).toHaveBeenCalledTimes(1)
    await act(async () => pending[0]!(json(200, { fanouts: [record()], count: 1 })))
    await waitFor(() => expect(result.current.reads).toBe(1))
    expect(result.current.fanouts).toHaveLength(1)
    expect(result.current.loaded).toBe(true)
    // The two reloads asked meanwhile run as one read after the first answer.
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2))
    await act(async () => pending[1]!(json(500, {})))
    await waitFor(() => expect(result.current.error).toMatch(/500/))
    expect(result.current.loaded).toBe(false)
    expect(result.current.reads).toBe(1)
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('keeps the list read last on screen while a reload is in flight and after it fails', async () => {
    let answer: () => Promise<Response> = () => Promise.resolve(json(200, { fanouts: [record()], count: 1 }))
    fetchMock.mockImplementation(() => answer())
    const { result } = renderHook(() => useFanoutList('patch', true))
    await waitFor(() => expect(result.current.fanouts).toHaveLength(1))
    let release!: (r: Response) => void
    answer = () => new Promise((r) => (release = r))
    act(() => result.current.reload())
    expect(result.current.loading).toBe(true)
    expect(result.current.fanouts).toHaveLength(1)
    await act(async () => release(json(500, {})))
    await waitFor(() => expect(result.current.error).toMatch(/500/))
    expect(result.current.loading).toBe(false)
    expect(result.current.fanouts).toHaveLength(1)
  })
})

describe('lostOutcome, lostStartMark and fanoutStateWords', () => {
  const at = Date.parse('2026-12-06T12:00:00Z')
  const listed = (id: string, started = '2026-12-06T11:00:00Z') =>
    parseFanoutRecord(record({ fanout_id: id, started_at: started })) as FanoutRecord

  it('with a baseline, a new entry is an ID not listed before; clocks are never compared', () => {
    const lost = { at, baseline: ['fo_old'], reads: 1 }
    // An entry whose started_at is far in the past still counts: only the ID decides.
    expect(lostOutcome(lost, [listed('fo_new', '2001-01-01T00:00:00Z'), listed('fo_old')], 2)).toEqual({
      kind: 'maybe',
      startedAt: '2001-01-01T00:00:00Z',
    })
    expect(lostOutcome(lost, [listed('fo_old')], 5)).toBeNull()
  })

  it('without a baseline, names no entry and no time: only that a read after the start succeeded', () => {
    const lost = { at, baseline: null, reads: 1 }
    expect(lostOutcome(lost, [listed('fo_a'), listed('fo_b')], 1)).toBeNull()
    expect(lostOutcome(lost, [listed('fo_a'), listed('fo_b')], 2)).toEqual({ kind: 'unknown' })
    expect(lostOutcome(lost, [], 2)).toEqual({ kind: 'unknown' })
  })

  it('takes a baseline only from an idle list read successfully since the previous start', () => {
    const list = { fanouts: [listed('fo_a')], loaded: true, loading: false, reads: 3 }
    expect(lostStartMark(list, null)).toMatchObject({ baseline: ['fo_a'], reads: 3 })
    expect(lostStartMark(list, 2).baseline).toEqual(['fo_a'])
    // Not read since the previous start.
    expect(lostStartMark(list, 3).baseline).toBeNull()
    // A read is open: the shown list may predate the previous start's run, and that read
    // started before this start, so only a later read counts as read after it.
    expect(lostStartMark({ ...list, loading: true }, null)).toMatchObject({ baseline: null, reads: 4 })
    // The last read failed.
    expect(lostStartMark({ ...list, loaded: false }, null).baseline).toBeNull()
  })

  it('puts the state in words and shows an unknown value as it came', () => {
    expect(fanoutStateWords('starting')).toBe('Starting')
    expect(fanoutStateWords('complete')).toBe('Complete')
    expect(fanoutStateWords('paused')).toBe('paused')
  })
})

describe('useFanout polling', () => {
  function live(status: string, over: Record<string, unknown> = {}) {
    return record({ targets: [{ tenant_id: 'c1', status: 'started', execution_id: 'e1', execution: { status, start_time: 's' } }], ...over })
  }

  it('polls every 3 s, follows live status and stops once every run is terminal', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const answers = [live('running'), live('awaiting_approval'), live('completed')]
    let i = 0
    fetchMock.mockImplementation(() => Promise.resolve(json(200, answers[Math.min(i++, answers.length - 1)])))
    const { result } = renderHook(() => useFanout(ID, null))
    await waitFor(() => expect(result.current.record?.targets[0]?.execution?.status).toBe('running'))
    expect(fetchMock.mock.calls[0]![0]).toBe(`/api/v1/workflows/fanouts/${ID}`)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3100)
    })
    await waitFor(() => expect(result.current.record?.targets[0]?.execution?.status).toBe('awaiting_approval'))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3100)
    })
    await waitFor(() => expect(result.current.record?.targets[0]?.execution?.status).toBe('completed'))
    const calls = fetchMock.mock.calls.length
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10000)
    })
    expect(fetchMock.mock.calls.length).toBe(calls)
  })

  it('shows the 202 answer at once and does not poll beyond the settled first read', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockImplementation(() => Promise.resolve(json(200, live('completed'))))
    const initial = parseFanoutRecord(live('running')) as FanoutRecord
    const { result } = renderHook(() => useFanout(ID, initial))
    expect(result.current.record?.fanout_id).toBe(ID)
    await waitFor(() => expect(result.current.record?.targets[0]?.execution?.status).toBe('completed'))
    const calls = fetchMock.mock.calls.length
    await act(async () => {
      await vi.advanceTimersByTimeAsync(7000)
    })
    expect(fetchMock.mock.calls.length).toBe(calls)
  })

  const T0 = Date.parse('2026-12-06T12:00:00Z')
  // Fake time in one-second steps: each interval tick gets its own render and poll.
  async function advance(ms: number) {
    for (let done = 0; done < ms; done += 1000) {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(Math.min(1000, ms - done))
      })
    }
  }
  function stuck(over: Record<string, unknown> = {}) {
    return record({
      state: 'starting',
      targets: [{ tenant_id: 'c1', status: 'started', execution_id: 'e1', execution: { status: 'completed', start_time: 's' } }, { tenant_id: 'c2', status: 'pending' }],
      ...over,
    })
  }

  it('a young starting record that stops changing is not abandoned; polling slows to 10 s after 30 s and goes on', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    vi.setSystemTime(T0 + 60 * 1000) // started one minute ago
    fetchMock.mockImplementation(() => Promise.resolve(json(200, stuck())))
    const { result } = renderHook(() => useFanout(ID, null))
    await waitFor(() => expect(result.current.record).not.toBeNull())
    // Every 3 s while it last changed less than 30 s ago.
    await advance(9100)
    expect(fetchMock.mock.calls.length).toBe(4)
    expect(result.current.abandoned).toBe(false)
    await advance(30000)
    expect(result.current.abandoned).toBe(false)
    // Now unchanged for more than 30 s: one poll every 10 s.
    const before = fetchMock.mock.calls.length
    await advance(30000)
    const slow = fetchMock.mock.calls.length - before
    expect(slow).toBeGreaterThanOrEqual(2)
    expect(slow).toBeLessThanOrEqual(4)
    expect(result.current.abandoned).toBe(false)
  })

  // A poll answer carrying the controller's clock in its Date header.
  function dated(body: unknown, serverTime: number): Response {
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'Content-Type': 'application/json', Date: new Date(serverTime).toUTCString() },
    })
  }

  it('trusts the Date header over the browser clock: a browser 10 minutes ahead does not make a 1-minute-old record abandoned', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    vi.setSystemTime(T0 + 10 * 60 * 1000)
    fetchMock.mockImplementation(() => Promise.resolve(dated(stuck(), T0 + 60 * 1000)))
    const { result } = renderHook(() => useFanout(ID, null))
    await waitFor(() => expect(result.current.record).not.toBeNull())
    await advance(2 * 60 * 1000)
    expect(result.current.abandoned).toBe(false)
    expect(fetchMock.mock.calls.length).toBeGreaterThan(10)
  })

  it('an old record is abandoned only after this view saw it unchanged for 60 s: not at 59 s, yes on the first poll after 60 s', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    vi.setSystemTime(T0)
    fetchMock.mockImplementation(() => Promise.resolve(dated(stuck(), T0 + 10 * 60 * 1000 + (Date.now() - T0))))
    const { result } = renderHook(() => useFanout(ID, null))
    await waitFor(() => expect(result.current.record).not.toBeNull())
    await advance(59 * 1000)
    expect(result.current.abandoned).toBe(false)
    // Unchanged for 30 s, polls come every 10 s: the next one after the 60 s mark decides.
    await advance(2 * 1000)
    const polls = fetchMock.mock.calls.length
    await advance(12 * 1000)
    await waitFor(() => expect(result.current.abandoned).toBe(true))
    expect(fetchMock.mock.calls.length).toBeGreaterThan(polls)
    // Polling goes on after it.
    const calls = fetchMock.mock.calls.length
    await advance(20 * 1000)
    expect(fetchMock.mock.calls.length).toBeGreaterThan(calls)
  })

  it('clears the abandoned state when the record changes afterwards', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    vi.setSystemTime(T0 + 10 * 60 * 1000)
    let answer = stuck()
    fetchMock.mockImplementation(() => Promise.resolve(json(200, answer)))
    const { result } = renderHook(() => useFanout(ID, null))
    await waitFor(() => expect(result.current.record).not.toBeNull())
    await advance(75 * 1000)
    await waitFor(() => expect(result.current.abandoned).toBe(true))
    answer = stuck({
      targets: [
        { tenant_id: 'c1', status: 'started', execution_id: 'e1', execution: { status: 'completed', start_time: 's' } },
        { tenant_id: 'c2', status: 'started', execution_id: 'e2', execution: { status: 'running', start_time: 's' } },
      ],
    })
    await advance(11 * 1000)
    await waitFor(() => expect(result.current.abandoned).toBe(false))
    expect(result.current.record?.targets[1]?.status).toBe('started')
  })

  it('without a readable start time, is abandoned after 6 minutes of unchanged polling', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    vi.setSystemTime(T0)
    fetchMock.mockImplementation(() => Promise.resolve(json(200, stuck({ started_at: '' }))))
    const { result } = renderHook(() => useFanout(ID, null))
    await waitFor(() => expect(result.current.record).not.toBeNull())
    await advance(5 * 60 * 1000)
    expect(result.current.abandoned).toBe(false)
    await advance(70 * 1000)
    await waitFor(() => expect(result.current.abandoned).toBe(true))
  })

  it('a poll that never answers is given up after 20 s and counts as a failed poll: five of them stop polling', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const signals: AbortSignal[] = []
    fetchMock.mockImplementation((_input, init) => {
      if (init?.signal) signals.push(init.signal)
      return new Promise<Response>(() => {})
    })
    const { result } = renderHook(() => useFanout(ID, null))
    // Ticks while the poll is open are skipped: still one request after 19 s.
    await advance(19 * 1000)
    expect(fetchMock.mock.calls.length).toBe(1)
    await advance(2 * 1000)
    await waitFor(() => expect(result.current.error).toBe('The controller did not answer within 20 seconds.'))
    expect(signals[0]?.aborted).toBe(true)
    await advance(5 * (POLL_TIME_LIMIT + 4000))
    await waitFor(() => expect(result.current.stopped).toBe(true))
    expect(fetchMock.mock.calls.length).toBe(MAX_POLL_FAILURES)
  })

  it('a poll that answers after 4 s is used, not thrown away by the next tick', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockImplementation(
      () => new Promise<Response>((resolve) => setTimeout(() => resolve(json(200, live('running'))), 4000)),
    )
    const { result } = renderHook(() => useFanout(ID, null))
    await advance(3 * 1000)
    expect(fetchMock.mock.calls.length).toBe(1)
    await advance(2 * 1000)
    await waitFor(() => expect(result.current.record?.targets[0]?.execution?.status).toBe('running'))
    expect(fetchMock.mock.calls.length).toBe(1)
    expect(result.current.error).toBeNull()
  })

  it('stops on a 404 and resumes on retry', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fetchMock.mockImplementation(() => Promise.resolve(json(404, { error: 'workflow fan-out not found' })))
    const { result } = renderHook(() => useFanout(ID, null))
    await waitFor(() => expect(result.current.stopped).toBe(true))
    expect(result.current.error).toBe('workflow fan-out not found')
    expect(fetchMock.mock.calls.length).toBe(1)
    await advance(30000)
    expect(fetchMock.mock.calls.length).toBe(1)
    fetchMock.mockImplementation(() => Promise.resolve(json(200, live('completed'))))
    act(() => result.current.retry())
    await waitFor(() => expect(result.current.record?.targets[0]?.execution?.status).toBe('completed'))
    expect(result.current.error).toBeNull()
    expect(result.current.stopped).toBe(false)
  })

  it(`stops after ${MAX_POLL_FAILURES} failed polls in a row, keeps the first error, and retry resumes`, async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    let n = 0
    fetchMock.mockImplementation(() => Promise.resolve(json(500, { error: `boom ${++n}` })))
    const { result } = renderHook(() => useFanout(ID, null))
    await waitFor(() => expect(result.current.error).toBe('boom 1'))
    for (let k = 0; k < MAX_POLL_FAILURES + 2; k++) await advance(3100)
    await waitFor(() => expect(result.current.stopped).toBe(true))
    expect(fetchMock.mock.calls.length).toBe(MAX_POLL_FAILURES)
    // Not re-set on every failed poll: the error the user was told about stays.
    expect(result.current.error).toBe('boom 1')
    await advance(30000)
    expect(fetchMock.mock.calls.length).toBe(MAX_POLL_FAILURES)
    act(() => result.current.retry())
    await waitFor(() => expect(fetchMock.mock.calls.length).toBe(MAX_POLL_FAILURES + 1))
    expect(result.current.stopped).toBe(false)
    await advance(3100)
    expect(fetchMock.mock.calls.length).toBe(MAX_POLL_FAILURES + 2)
  })

  it('a record that is not readable is an error, not an empty fan-out', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(json(200, { workflow_name: 'x', targets: [] })))
    const { result } = renderHook(() => useFanout(ID, null))
    await waitFor(() => expect(result.current.error).toBe('unexpected response shape'))
    expect(result.current.record).toBeNull()
  })

  it('shows a 404 as its message', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(json(404, { error: 'workflow fan-out not found' })))
    const { result } = renderHook(() => useFanout(ID, null))
    await waitFor(() => expect(result.current.error).toBe('workflow fan-out not found'))
  })
})
