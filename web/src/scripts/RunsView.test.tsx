// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * RunsView test suite (Issue #2988).
 *
 * Covers: loading, error, empty, and table states for both the script-runs
 * section (GET /api/v1/runs) and the batch-jobs section (GET /api/v1/jobs).
 * Security A9.1: run IDs, script refs, job selectors, and status strings are
 * rendered as text nodes — never dangerouslySetInnerHTML.
 */
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import { withSessionProbe } from '../test/sessionProbe.ts'
import RunsView from './RunsView.tsx'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

// ── Fixtures ──────────────────────────────────────────────────────────────────

function makeRunRecord(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    run_id: 'run-1',
    tenant_id: 'root',
    created_by: 'admin',
    created_at: '2026-01-01T00:00:00Z',
    status: 'completed',
    script_ref: 'patch-system',
    shell: 'bash',
    job_count: 3,
    completed_jobs: 3,
    failed_jobs: 0,
    ...overrides,
  }
}

function makeBatchJob(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    ID: 'bjob-1',
    TenantID: 'root',
    Selector: 'name:web*',
    Status: 'completed',
    Targets: ['s-1', 's-2'],
    CreatedAt: '2026-01-01T00:00:00Z',
    UpdatedAt: '2026-01-01T00:01:00Z',
    InitiatedBy: 'admin',
    Steps: [
      {
        Index: 0,
        StewardIDs: ['s-1', 's-2'],
        Status: 'completed',
        StartedAt: '2026-01-01T00:00:10Z',
        CompletedAt: '2026-01-01T00:00:50Z',
        FailedIDs: [],
      },
    ],
    ...overrides,
  }
}

function makeRunsResponse(runs: object[], status = 200) {
  return new Response(
    JSON.stringify({ data: runs, timestamp: new Date().toISOString() }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

function makeJobsResponse(jobs: object[], status = 200) {
  return new Response(
    JSON.stringify({ data: jobs, timestamp: new Date().toISOString() }),
    { status, headers: { 'Content-Type': 'application/json' } },
  )
}

function renderRunsView() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <RunsView />
      </AuthProvider>
    </MemoryRouter>,
  )
}

// ── Container ─────────────────────────────────────────────────────────────────

describe('RunsView — container', () => {
  it('renders the runs-view container', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderRunsView()
    expect(screen.getByTestId('runs-view')).toBeInTheDocument()
  })

  it('shows both section headings', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderRunsView()
    expect(screen.getByRole('heading', { name: /script runs/i })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: /batch jobs/i })).toBeInTheDocument()
  })
})

// ── Script runs section ───────────────────────────────────────────────────────

describe('RunsView — script runs section', () => {
  it('shows loading skeleton while runs are loading', () => {
    // Runs never resolves; jobs resolves immediately
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/runs')) return new Promise(() => {})
      return Promise.resolve(makeJobsResponse([]))
    })
    renderRunsView()
    expect(screen.getByTestId('runs-loading')).toBeInTheDocument()
  })

  it('shows error card when the runs API returns non-ok', async () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/jobs')) return Promise.resolve(makeJobsResponse([]))
      return Promise.resolve(makeRunsResponse([], 500))
    })
    renderRunsView()
    await waitFor(() =>
      expect(screen.getByRole('heading', { name: /couldn't load runs/i })).toBeInTheDocument(),
    )
  })

  it('shows empty state when there are no script runs', async () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/jobs')) return Promise.resolve(makeJobsResponse([]))
      return Promise.resolve(makeRunsResponse([]))
    })
    renderRunsView()
    await waitFor(() =>
      expect(screen.getByTestId('runs-empty')).toBeInTheDocument(),
    )
  })

  it('renders the runs table with run rows', async () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/jobs')) return Promise.resolve(makeJobsResponse([]))
      return Promise.resolve(makeRunsResponse([makeRunRecord()]))
    })
    renderRunsView()
    await waitFor(() =>
      expect(screen.getByTestId('runs-table')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('run-row')).toBeInTheDocument()
  })

  it('renders run status as a text node (security A9.1)', async () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/jobs')) return Promise.resolve(makeJobsResponse([]))
      return Promise.resolve(
        makeRunsResponse([makeRunRecord({ run_id: 'run-xss', status: '<script>bad()</script>' })])
      )
    })
    renderRunsView()
    await waitFor(() =>
      expect(screen.getByTestId('run-row')).toBeInTheDocument(),
    )
    expect(document.querySelector('script[src]')).toBeNull()
    expect(screen.getByText('<script>bad()</script>')).toBeInTheDocument()
  })

  it('retries the runs fetch when the retry button is clicked', async () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/jobs')) return Promise.resolve(makeJobsResponse([]))
      return Promise.resolve(makeRunsResponse([], 503))
    })
    renderRunsView()
    await waitFor(() =>
      expect(screen.getAllByRole('button', { name: /retry/i })[0]).toBeInTheDocument(),
    )

    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/jobs')) return Promise.resolve(makeJobsResponse([]))
      return Promise.resolve(makeRunsResponse([makeRunRecord()]))
    })
    fireEvent.click(screen.getAllByRole('button', { name: /retry/i })[0]!)
    await waitFor(() =>
      expect(screen.getByTestId('runs-table')).toBeInTheDocument(),
    )
  })
})

// ── Batch jobs section ────────────────────────────────────────────────────────

describe('RunsView — batch jobs section', () => {
  it('shows loading skeleton while jobs are loading', () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/runs')) return Promise.resolve(makeRunsResponse([]))
      return new Promise(() => {})
    })
    renderRunsView()
    expect(screen.getByTestId('jobs-loading')).toBeInTheDocument()
  })

  it('shows error card when the jobs API returns non-ok', async () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/runs') && !input.toString().includes('/jobs'))
        return Promise.resolve(makeRunsResponse([]))
      return Promise.resolve(makeJobsResponse([], 500))
    })
    renderRunsView()
    await waitFor(() =>
      expect(screen.getByRole('heading', { name: /couldn't load batch jobs/i })).toBeInTheDocument(),
    )
  })

  it('shows empty state when there are no batch jobs', async () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/runs') && !input.toString().includes('/jobs'))
        return Promise.resolve(makeRunsResponse([]))
      return Promise.resolve(makeJobsResponse([]))
    })
    renderRunsView()
    await waitFor(() =>
      expect(screen.getByTestId('jobs-empty')).toBeInTheDocument(),
    )
  })

  it('renders the jobs table with job rows', async () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/runs') && !input.toString().includes('/jobs'))
        return Promise.resolve(makeRunsResponse([]))
      return Promise.resolve(makeJobsResponse([makeBatchJob()]))
    })
    renderRunsView()
    await waitFor(() =>
      expect(screen.getByTestId('jobs-table')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('job-row')).toBeInTheDocument()
  })

  it('renders job selector as a text node (security A9.1)', async () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/runs') && !input.toString().includes('/jobs'))
        return Promise.resolve(makeRunsResponse([]))
      return Promise.resolve(
        makeJobsResponse([makeBatchJob({ Selector: '<b>inject</b>' })])
      )
    })
    renderRunsView()
    await waitFor(() =>
      expect(screen.getByTestId('job-row')).toBeInTheDocument(),
    )
    expect(document.querySelector('b')).toBeNull()
    expect(screen.getByText('<b>inject</b>')).toBeInTheDocument()
  })

  it('opens a batch job from the batch jobs table', async () => {
    const json = (data: unknown) =>
      Promise.resolve(
        new Response(JSON.stringify({ data, timestamp: new Date().toISOString() }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
    fetchMock.mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/api/v1/jobs/bjob-1')) {
        return json(
          makeBatchJob({
            Steps: [
              {
                Index: 0,
                StewardIDs: ['s-detail'],
                Status: 'completed',
                StartedAt: null,
                CompletedAt: null,
                FailedIDs: null,
              },
            ],
          }),
        )
      }
      if (url.endsWith('/api/v1/jobs')) return json([makeBatchJob()])
      return json([])
    })
    renderRunsView()
    const open = await screen.findByTestId('job-open-btn')
    expect(open).toHaveAttribute('aria-expanded', 'false')

    fireEvent.click(open)
    const panel = await screen.findByTestId('batch-job-panel')
    expect(open).toHaveAttribute('aria-expanded', 'true')
    expect(open).toHaveAttribute('aria-controls', panel.id)
    expect(panel).toHaveAccessibleName('Batch job detail')
    await waitFor(() => expect(panel).toHaveTextContent('s-detail'))

    fireEvent.click(screen.getByTestId('batch-job-close-btn'))
    expect(screen.queryByTestId('batch-job-panel')).toBeNull()
    expect(open).toHaveAttribute('aria-expanded', 'false')
    expect(open).toHaveFocus()
  })
})

// ── Run detail ────────────────────────────────────────────────────────────────

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function requestedPaths(): string[] {
  return fetchMock.mock.calls.map(([input]) => String(input))
}

describe('RunsView — run detail', () => {
  beforeEach(() => {
    const runs = [
      makeRunRecord({ run_id: 'run-a', status: 'completed', job_count: 2, completed_jobs: 1, failed_jobs: 1 }),
      makeRunRecord({ run_id: 'run-b', status: 'completed' }),
    ]
    fetchMock.mockImplementation((input) => {
      const path = String(input)
      if (path === '/api/v1/runs') return Promise.resolve(jsonResponse({ data: runs }))
      if (path === '/api/v1/jobs') return Promise.resolve(makeJobsResponse([]))
      if (path === '/api/v1/runs/run-a/jobs') {
        return Promise.resolve(
          jsonResponse({
            data: [
              {
                job_id: 'job-a1',
                run_id: 'run-a',
                device_id: 'steward-ok',
                execution_id: 'e1',
                status: 'completed',
                created_at: '2026-01-01T00:00:00Z',
                output: 'patched 4 packages',
                stderr: 'warning: 1 package held back',
                exit_code: 0,
              },
              {
                job_id: 'job-a2',
                run_id: 'run-a',
                device_id: 'steward-bad',
                execution_id: 'e2',
                status: 'failed',
                created_at: '2026-01-01T00:00:00Z',
                output: 'downloading updates',
                stderr: 'disk full',
                exit_code: 28,
              },
            ],
          }),
        )
      }
      if (path === '/api/v1/runs/run-b/jobs') return Promise.resolve(jsonResponse({ data: [] }))
      const m = /^\/api\/v1\/runs\/([^/]+)$/.exec(path)
      if (m) {
        return Promise.resolve(
          jsonResponse({ data: makeRunRecord({ run_id: m[1], status: 'completed' }) }),
        )
      }
      return Promise.resolve(jsonResponse({ data: {} }))
    })
  })

  async function openRun(id: string) {
    await screen.findByTestId('runs-table')
    const btn = screen
      .getAllByTestId('run-open-btn')
      .find((b) => b.textContent === id)
    expect(btn).toBeDefined()
    fireEvent.click(btn!)
  }

  it('opens a past run and shows its per-device results', async () => {
    renderRunsView()
    await openRun('run-a')

    const detail = await screen.findByTestId('run-detail')
    expect(screen.getByTestId('run-detail-close-btn')).toHaveFocus()
    expect(requestedPaths()).toContain('/api/v1/runs/run-a')
    await waitFor(() => expect(requestedPaths()).toContain('/api/v1/runs/run-a/jobs'))

    const rows = await within(detail).findAllByTestId('run-job-row')
    expect(rows).toHaveLength(2)
    const cellTexts = (row: HTMLElement) =>
      within(row)
        .getAllByRole('cell')
        .map((cell) => cell.textContent)
    expect(cellTexts(rows[0]!)).toEqual([
      'steward-ok',
      'completed',
      '0',
      'patched 4 packages',
      'warning: 1 package held back',
    ])
    expect(cellTexts(rows[1]!)).toEqual([
      'steward-bad',
      'failed',
      '28',
      'downloading updates',
      'disk full',
    ])
    for (const cell of within(detail).getAllByRole('cell')) {
      expect(cell).toBeVisible()
    }
  })

  it('closes the detail with the Close button', async () => {
    renderRunsView()
    await openRun('run-a')
    await screen.findByTestId('run-detail')
    fireEvent.click(screen.getByTestId('run-detail-close-btn'))
    expect(screen.queryByTestId('run-detail')).not.toBeInTheDocument()
    const opener = screen.getAllByTestId('run-open-btn').find((b) => b.textContent === 'run-a')
    expect(opener).toHaveFocus()
    expect(opener).toHaveAttribute('aria-expanded', 'false')
  })

  it('switches the detail when a second run is opened', async () => {
    renderRunsView()
    await openRun('run-a')
    await screen.findByTestId('run-detail')
    fireEvent.click(
      screen.getAllByTestId('run-open-btn').find((b) => b.textContent === 'run-b')!,
    )
    await waitFor(() => expect(requestedPaths()).toContain('/api/v1/runs/run-b/jobs'))
    expect(requestedPaths()).toContain('/api/v1/runs/run-b')
    expect(screen.getAllByTestId('run-detail')).toHaveLength(1)
    await waitFor(() =>
      expect(screen.getByTestId('run-status')).toHaveTextContent('Run ID: run-b'),
    )
  })
})
