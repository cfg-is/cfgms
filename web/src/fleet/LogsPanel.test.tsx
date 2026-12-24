// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * LogsPanel suite (Story #2940): fetch and render of steward log records,
 * loading/error/empty states, untrusted wire data validation, chronological
 * ordering, and URL encoding of the steward ID.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import LogsPanel, { parseLogsResponse } from './LogsPanel.tsx'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

function renderPanel(stewardId = 'stw-001') {
  return render(
    <MemoryRouter initialEntries={[`/stewards/${encodeURIComponent(stewardId)}`]}>
      <Routes>
        <Route path="/stewards/:id" element={<LogsPanel />} />
      </Routes>
    </MemoryRouter>,
  )
}

function makeEvent(overrides: Partial<{
  timestamp: string
  level: string
  message: string
  component: string
}> = {}) {
  return {
    timestamp: overrides.timestamp ?? '2026-07-23T10:00:00Z',
    level: overrides.level ?? 'INFO',
    message: overrides.message ?? 'Test log message',
    component: overrides.component ?? 'test-component',
  }
}

function mockLogs(events: unknown[] = []) {
  fetchMock.mockResolvedValue(
    new Response(
      JSON.stringify({
        data: { events },
        timestamp: new Date().toISOString(),
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    ),
  )
}

// ---------------------------------------------------------------------------
// parseLogsResponse (untrusted wire data)
// ---------------------------------------------------------------------------

describe('parseLogsResponse (untrusted wire data)', () => {
  it('rejects non-object payloads', () => {
    expect(() => parseLogsResponse(null)).toThrow()
    expect(() => parseLogsResponse('str')).toThrow()
    expect(() => parseLogsResponse(42)).toThrow()
  })

  it('rejects payloads without an events array', () => {
    expect(() => parseLogsResponse({})).toThrow()
    expect(() => parseLogsResponse({ events: 'not-array' })).toThrow()
  })

  it('returns an empty array for an empty events list', () => {
    expect(parseLogsResponse({ events: [] })).toEqual([])
  })

  it('skips entries with no detection field', () => {
    const result = parseLogsResponse({
      events: [
        { correlation_id: 'x' }, // no detection
        { detection: makeEvent(), correlation_id: 'y' },
      ],
    })
    expect(result).toHaveLength(1)
    expect(result[0]?.correlationId).toBe('y')
  })

  it('skips detection entries that are not objects', () => {
    const result = parseLogsResponse({
      events: [
        { detection: 'not-an-object' },
        { detection: makeEvent(), correlation_id: 'valid' },
      ],
    })
    expect(result).toHaveLength(1)
  })

  it('coerces missing event fields to empty strings', () => {
    const result = parseLogsResponse({ events: [{ detection: {} }] })
    expect(result).toHaveLength(1)
    expect(result[0]?.detection.timestamp).toBe('')
    expect(result[0]?.detection.level).toBe('')
    expect(result[0]?.detection.message).toBe('')
    expect(result[0]?.detection.component).toBe('')
  })

  it('parses a full correlated record with detection and outcome', () => {
    const detection = makeEvent({ timestamp: '2026-07-23T10:00:00Z', message: 'detected' })
    const outcome = makeEvent({ timestamp: '2026-07-23T10:00:01Z', message: 'resolved' })
    const result = parseLogsResponse({
      events: [{ correlation_id: 'corr-1', detection, outcome, pending_outcome: false }],
    })
    expect(result).toHaveLength(1)
    expect(result[0]?.correlationId).toBe('corr-1')
    expect(result[0]?.detection.message).toBe('detected')
    expect(result[0]?.outcome?.message).toBe('resolved')
    expect(result[0]?.pendingOutcome).toBe(false)
  })

  it('sets pendingOutcome=true when the field is true', () => {
    const result = parseLogsResponse({
      events: [{ detection: makeEvent(), pending_outcome: true }],
    })
    expect(result[0]?.pendingOutcome).toBe(true)
  })

  it('outcome is null when absent or not an object', () => {
    const result = parseLogsResponse({
      events: [
        { detection: makeEvent() },
        { detection: makeEvent(), outcome: 'bad' },
      ],
    })
    expect(result[0]?.outcome).toBeNull()
    expect(result[1]?.outcome).toBeNull()
  })
})

// ---------------------------------------------------------------------------
// Fetch and rendering
// ---------------------------------------------------------------------------

describe('LogsPanel fetch and rendering', () => {
  it('fetches the correct endpoint for the route :id', async () => {
    mockLogs([{ detection: makeEvent({ message: 'boot complete' }), correlation_id: '' }])
    renderPanel('stw-42')

    expect(await screen.findByText('boot complete')).toBeTruthy()
    const url = String(fetchMock.mock.calls[0]?.[0])
    expect(url).toBe('/api/v1/stewards/stw-42/logs')
  })

  it('encodes special characters in the steward ID', async () => {
    mockLogs([{ detection: makeEvent(), correlation_id: '' }])
    renderPanel('stw/special id')

    await screen.findByText('Test log message')
    const url = String(fetchMock.mock.calls[0]?.[0])
    expect(url).toBe('/api/v1/stewards/stw%2Fspecial%20id/logs')
  })

  it('renders log entries with level and message', async () => {
    mockLogs([
      { detection: makeEvent({ level: 'ERROR', message: 'disk full' }), correlation_id: '' },
      { detection: makeEvent({ level: 'INFO', message: 'task started' }), correlation_id: '' },
    ])
    renderPanel()

    expect(await screen.findByText('disk full')).toBeTruthy()
    expect(screen.getByText('ERROR')).toBeTruthy()
    expect(screen.getByText('task started')).toBeTruthy()
    expect(screen.getByText('INFO')).toBeTruthy()
  })

  it('renders events in chronological order (as returned by the API)', async () => {
    mockLogs([
      { detection: makeEvent({ timestamp: '2026-07-23T09:00:00Z', message: 'first event' }), correlation_id: 'a' },
      { detection: makeEvent({ timestamp: '2026-07-23T10:00:00Z', message: 'second event' }), correlation_id: 'b' },
    ])
    renderPanel()

    const messages = await screen.findAllByText(/first event|second event/)
    expect(messages[0]?.textContent).toBe('first event')
    expect(messages[1]?.textContent).toBe('second event')
  })

  it('renders the outcome event when a correlated pair is present', async () => {
    mockLogs([
      {
        correlation_id: 'corr-x',
        detection: makeEvent({ message: 'module drift detected' }),
        outcome: makeEvent({ message: 'module applied' }),
      },
    ])
    renderPanel()

    expect(await screen.findByText('module drift detected')).toBeTruthy()
    expect(screen.getByText('module applied')).toBeTruthy()
  })

  it('renders a pending-outcome indicator when pending_outcome is true', async () => {
    mockLogs([
      {
        detection: makeEvent({ message: 'pending change' }),
        pending_outcome: true,
      },
    ])
    renderPanel()

    await screen.findByText('pending change')
    expect(screen.getByTestId('log-pending')).toBeTruthy()
  })
})

// ---------------------------------------------------------------------------
// Loading state
// ---------------------------------------------------------------------------

describe('loading state', () => {
  it('shows a loading indicator before the response arrives', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderPanel()
    expect(screen.getByTestId('logs-loading')).toBeTruthy()
  })

  it('loading state is distinct from error state', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderPanel()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.queryByTestId('logs-empty')).toBeNull()
  })
})

// ---------------------------------------------------------------------------
// Empty state
// ---------------------------------------------------------------------------

describe('empty state', () => {
  it('renders a distinct empty state when the events array is empty', async () => {
    mockLogs([])
    renderPanel()

    expect(await screen.findByTestId('logs-empty')).toBeTruthy()
    expect(screen.queryByTestId('logs-list')).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })
})

// ---------------------------------------------------------------------------
// Error state
// ---------------------------------------------------------------------------

describe('error states', () => {
  it('renders an error alert on a non-ok HTTP response', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ error: 'internal error' }), { status: 500 }),
    )
    renderPanel()

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('500')
    expect(screen.queryByTestId('logs-loading')).toBeNull()
    expect(screen.queryByTestId('logs-empty')).toBeNull()
  })

  it('renders an error alert on network failure with a retry button', async () => {
    fetchMock.mockRejectedValueOnce(new Error('network down'))
    mockLogs([{ detection: makeEvent({ message: 'recovered' }), correlation_id: '' }])
    renderPanel()

    await screen.findByRole('alert')
    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(await screen.findByText('recovered')).toBeTruthy()
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('renders an error alert on malformed response body (wire validation)', async () => {
    fetchMock.mockResolvedValue(
      new Response(
        JSON.stringify({ data: { not_events: [] } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    )
    renderPanel()

    const alert = await screen.findByRole('alert')
    expect(alert).toBeTruthy()
    expect(screen.queryByTestId('logs-list')).toBeNull()
  })

  it('error state is distinct from empty state', async () => {
    fetchMock.mockResolvedValue(
      new Response('{}', { status: 503 }),
    )
    renderPanel()

    await screen.findByRole('alert')
    expect(screen.queryByTestId('logs-empty')).toBeNull()
  })
})

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

function answer(events: unknown[] = [], completeness?: unknown) {
  return new Response(JSON.stringify({ data: { events, completeness } }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

const lastQuery = () => {
  const url = String(fetchMock.mock.calls.at(-1)?.[0])
  return Object.fromEntries(new URL(url, 'http://x').searchParams)
}

const choose = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } })

describe('filters', () => {
  beforeEach(() => {
    fetchMock.mockImplementation(() => Promise.resolve(answer()))
  })

  it('builds the query from source, minimum level and time range', async () => {
    renderPanel()
    await screen.findByTestId('logs-empty')
    expect(lastQuery()).toEqual({})

    choose('Source', 'events')
    choose('Level', 'WARN')
    choose('Time range', '168h')
    await screen.findByTestId('logs-empty')
    expect(lastQuery()).toEqual({ source: 'events', level: 'WARN,ERROR,FATAL', since: '168h' })

    choose('Source', 'all')
    choose('Level', '')
    choose('Time range', '1h')
    await screen.findByTestId('logs-empty')
    expect(lastQuery()).toEqual({ since: '1h' })

    choose('Entries', '1000')
    choose('Source', 'steward,launcher')
    await screen.findByTestId('logs-empty')
    expect(lastQuery()).toEqual({ since: '1h', tail: '1000', source: 'steward,launcher' })
  })

  it('applies the component when the field is left or on Enter, not on each key', async () => {
    renderPanel()
    await screen.findByTestId('logs-empty')
    choose('Component', ' execution ')
    expect(fetchMock).toHaveBeenCalledTimes(1)
    fireEvent.blur(screen.getByLabelText('Component'))
    await screen.findByTestId('logs-empty')
    expect(lastQuery()).toEqual({ module: 'execution' })

    choose('Component', '')
    fireEvent.keyDown(screen.getByLabelText('Component'), { key: 'Enter' })
    await screen.findByTestId('logs-empty')
    expect(lastQuery()).toEqual({})
  })

  it('sends a custom range as RFC 3339 times and refuses an inverted one', async () => {
    renderPanel()
    await screen.findByTestId('logs-empty')
    choose('Time range', 'custom')
    choose('From (UTC)', '2026-12-24T08:00')
    choose('To (UTC)', '2026-12-24T09:30')
    await screen.findByTestId('logs-empty')
    expect(lastQuery()).toEqual({
      since: '2026-12-24T08:00:00Z',
      until: '2026-12-24T09:30:00Z',
    })

    const calls = fetchMock.mock.calls.length
    choose('To (UTC)', '2026-12-24T07:00')
    expect(screen.getByRole('alert').textContent).toContain('later than its end')
    expect(fetchMock).toHaveBeenCalledTimes(calls)
  })

  it('refresh reads the log again', async () => {
    renderPanel()
    await screen.findByTestId('logs-empty')
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    await screen.findByTestId('logs-empty')
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('does not let a late answer of an earlier filter win', async () => {
    let release: (r: Response) => void = () => {}
    fetchMock.mockReset()
    fetchMock.mockReturnValueOnce(new Promise<Response>((resolve) => (release = resolve)))
    fetchMock.mockResolvedValueOnce(answer([{ detection: makeEvent({ message: 'new answer' }) }]))
    renderPanel()
    choose('Level', 'ERROR')
    await screen.findByText('new answer')

    await act(async () => {
      release(answer([{ detection: makeEvent({ message: 'late answer' }) }]))
    })
    expect(screen.queryByText('late answer')).toBeNull()
    expect(screen.getByText('new answer')).toBeTruthy()
  })
})

// ---------------------------------------------------------------------------
// Entries and completeness
// ---------------------------------------------------------------------------

describe('entries and completeness', () => {
  async function show(completeness: unknown, events: unknown[] = []) {
    fetchMock.mockResolvedValue(answer(events, completeness))
    renderPanel()
    return (await screen.findByTestId('logs-completeness')).textContent ?? ''
  }

  it('shows source, component and sorted fields without internal ones', async () => {
    await show(undefined, [
      {
        detection: {
          ...makeEvent({ component: 'execution' }),
          source: 'launcher',
          fields: { resource: 'motd', error: '<b>denied</b>', n: 3, log_seq: 9, steward_id: 's', service_name: 'launcher', component: 'execution' },
        },
      },
    ])
    expect(screen.getByText('launcher')).toBeTruthy()
    expect(screen.getByText('execution')).toBeTruthy()
    const fields = Array.from(document.querySelectorAll('.log-field-value'), (e) => e.textContent)
    expect(fields).toEqual(['error=<b>denied</b>', 'n=3', 'resource=motd'])
  })

  it('says up to when each log is complete and when the steward was last seen', async () => {
    const text = await show({
      last_seen: '2026-12-24T09:30:00Z',
      window_start: '2026-12-23T10:00:00Z',
      truncated: false,
      sources: {
        steward: { through: '2026-12-24T09:29:00Z', gaps: [] },
        launcher: { through: '2026-12-24T09:28:00Z', gaps: [] },
      },
    })
    expect(text).toContain('Steward log: Complete up to 2026-12-24T09:29:00Z.')
    expect(text).toContain('Launcher log: Complete up to 2026-12-24T09:28:00Z.')
    expect(text).toContain('Steward last seen 2026-12-24T09:30:00Z.')
    expect(text).not.toContain('cut')
  })

  it('gives a notice for each gap, for a source with no log and for a cut list', async () => {
    const text = await show({
      truncated: true,
      sources: {
        steward: {
          through: '2026-12-24T09:29:00Z',
          gaps: [
            { from: 'A', to: 'B', count: 12 },
            { from: 'C', to: 'D', count: 2 },
          ],
        },
        launcher: { gaps: [] },
      },
    })
    expect(text).toContain('except the gaps below')
    expect(text).toContain('12 entries missing between A and B')
    expect(text).toContain('2 entries missing between C and D')
    expect(text).toContain('Launcher log: the controller has not received this log, or only a part of it.')
    expect(text).toContain('The list is cut')
    expect(text).toContain('no record of when this steward was last seen')
  })

  it('says when the controller removed entries of the window', async () => {
    const window_start = '2026-12-23T10:00:00Z'
    expect(await show({ window_start, removed_through: '2026-12-24T01:00:00Z', sources: {} })).toContain(
      'Entries up to 2026-12-24T01:00:00Z may be missing',
    )
    cleanup()
    expect(await show({ window_start, removed_through: '2026-12-20T01:00:00Z', sources: {} })).not.toContain(
      'may be missing',
    )
  })

  it('says that entries are withheld from the reader', async () => {
    expect(await show({ withheld_before: '2026-12-24T01:00:00Z', sources: {} })).toContain(
      'Some entries before 2026-12-24T01:00:00Z are not available to you.',
    )
    cleanup()
    expect(await show({ sources: {} })).not.toContain('not available to you')
  })

  it('says so when the answer carries no completeness', async () => {
    expect(await show(undefined)).toContain('did not say how complete')
  })

  it('treats malformed completeness as unknown, never as complete', async () => {
    const text = await show({ sources: { steward: 'x', launcher: { through: 5, gaps: 'x' } } })
    expect(text).toContain('Steward log: the controller did not say')
    expect(text).toContain('Launcher log: the controller has not received')
    expect(text).not.toContain('Complete up to')
  })
})
