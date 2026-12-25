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
    Config: { BatchSize: 2, PreviousConfigRef: '' },
    PauseReason: '',
    ControlActions: null,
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

  it('names the workflow of a run a workflow execution started', async () => {
    fetchMock.mockImplementation((input) => {
      if (String(input).includes('/api/v1/jobs')) return Promise.resolve(makeJobsResponse([]))
      return Promise.resolve(
        makeRunsResponse([
          makeRunRecord({ run_id: 'run-wf', workflow_name: 'script-run-script-1', workflow_execution_id: 'exec_1' }),
          makeRunRecord({ run_id: 'run-direct' }),
        ]),
      )
    })
    renderRunsView()
    await waitFor(() => expect(screen.getAllByTestId('run-row')).toHaveLength(2))
    const marks = screen.getAllByTestId('run-row-workflow')
    expect(marks).toHaveLength(1)
    expect(marks[0]).toHaveTextContent('via script-run-script-1')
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

// ── Tenant choice and pages (Epic #6900) ─────────────────────────────────────

describe('RunsView — the tenant of the runs and the pages', () => {
  const MSP_TENANTS = [
    { id: 'root', name: 'Root', parent_id: '', status: 'active' },
    { id: 'msp-a', name: 'MSP A', parent_id: 'root', status: 'active' },
    { id: 'client-1', name: 'Client One', parent_id: 'msp-a', status: 'active' },
  ]

  /** Serves total runs per tenant ('' is the person's own), a page as limit and offset select it. */
  function installRuns(totals: [tenant: string, runs: number][], tenants = () => makeRunsResponse(MSP_TENANTS)) {
    vi.stubGlobal('fetch', withSessionProbe(fetchMock, { username: 'tech', tenant_id: 'msp-a', root_scope: false }))
    fetchMock.mockImplementation((input) => {
      const url = new URL(String(input), 'http://x')
      if (url.pathname === '/api/v1/tenants') return Promise.resolve(tenants())
      if (url.pathname !== '/api/v1/runs') return Promise.resolve(makeJobsResponse([]))
      const tenant = url.searchParams.get('tenant') ?? ''
      const offset = Number(url.searchParams.get('offset'))
      const runs = Array.from({ length: new Map(totals).get(tenant) ?? 0 }, (_, i) => makeRunRecord({ run_id: `${tenant || 'own'}-${i + 1}` }))
      return Promise.resolve(makeRunsResponse(runs.slice(offset, offset + Number(url.searchParams.get('limit')))))
    })
  }

  function renderOn(initialTenant?: string) {
    render(
      <MemoryRouter>
        <AuthProvider>
          <RunsView initialTenant={initialTenant} />
        </AuthProvider>
      </MemoryRouter>,
    )
  }

  function runQueries(): string[] {
    return fetchMock.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith('/api/v1/runs?'))
  }

  it('lists your own tenant with no ?tenant= and offers the tenants below it', async () => {
    installRuns([['', 1], ['client-1', 2]])
    renderOn()
    const pick = await screen.findByTestId('runs-tenant')
    expect(pick).toHaveValue('')
    expect(within(pick).getAllByRole('option').map((o) => o.textContent)).toEqual([
      'MSP A (msp-a) — your tenant',
      'Client One (client-1)',
    ])
    expect(await screen.findByText('own-1')).toBeInTheDocument()
    expect(runQueries().every((u) => !u.includes('tenant='))).toBe(true)

    fireEvent.change(pick, { target: { value: 'client-1' } })
    expect(await screen.findByText('client-1-2')).toBeInTheDocument()
    expect(screen.queryByText('own-1')).not.toBeInTheDocument()
    expect(runQueries().at(-1)).toContain('tenant=client-1')
  })

  it('opens on the tenant it is given, without reading another list first', async () => {
    installRuns([['', 1], ['client-1', 1]])
    renderOn('client-1')
    expect(await screen.findByText('client-1-1')).toBeInTheDocument()
    expect(screen.getByTestId('runs-tenant')).toHaveValue('client-1')
    expect(runQueries()).toHaveLength(1)
    expect(runQueries()[0]).toContain('tenant=client-1')
  })

  it('pages past 50 runs and starts a newly picked tenant on its first page', async () => {
    installRuns([['', 51], ['client-1', 1]])
    renderOn()
    expect(await screen.findByText('own-50')).toBeInTheDocument()
    expect(screen.queryByText('own-51')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /previous page/i })).toBeDisabled()

    fireEvent.click(screen.getByRole('button', { name: /next page/i }))
    expect(await screen.findByText('own-51')).toBeInTheDocument()
    expect(screen.getAllByTestId('run-row')).toHaveLength(1)
    expect(screen.getByTestId('runs-pager')).toHaveTextContent('Showing 51–51')
    expect(screen.getByRole('button', { name: /next page/i })).toBeDisabled()

    fireEvent.change(screen.getByTestId('runs-tenant'), { target: { value: 'client-1' } })
    expect(await screen.findByText('client-1-1')).toBeInTheDocument()
    expect(runQueries().at(-1)).toContain('offset=0')
    expect(screen.queryByTestId('runs-pager')).not.toBeInTheDocument()
  })

  it('shows no pager for exactly one full page', async () => {
    installRuns([['', 50]])
    renderOn()
    expect(await screen.findByText('own-50')).toBeInTheDocument()
    expect(screen.queryByTestId('runs-pager')).not.toBeInTheDocument()
  })

  it('says so and lists your own runs when the tenants cannot be read', async () => {
    installRuns([['', 1], ['client-1', 1]], () => makeRunsResponse([], 403))
    renderOn('client-1')
    expect(await screen.findByTestId('runs-tenant-unavailable')).toBeInTheDocument()
    expect(await screen.findByText('own-1')).toBeInTheDocument()
    expect(screen.queryByTestId('runs-tenant')).not.toBeInTheDocument()
  })

  it('does not call the list of a root-scoped person the runs of their own tenant', async () => {
    installRuns([['', 1]], () => makeRunsResponse([], 403))
    vi.stubGlobal('fetch', withSessionProbe(fetchMock))
    renderOn()
    expect(await screen.findByText('own-1')).toBeInTheDocument()
    await waitFor(() => expect(fetchMock.mock.calls.map((c) => String(c[0]))).toContain('/api/v1/tenants'))
    expect(screen.queryByTestId('runs-tenant-unavailable')).not.toBeInTheDocument()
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
      if (path.startsWith('/api/v1/runs?')) return Promise.resolve(jsonResponse({ data: runs }))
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

// ── Batch job controls ────────────────────────────────────────────────────────

const JOB_CONTROL_ERROR_SHAPE = (code: string, message: string) => ({
  error: { code, message },
  timestamp: '2026-01-01T00:00:00Z',
})

interface JobStub {
  jobs: object[]
  posts: string[]
  listReads: () => number
}

// Serves GET /api/v1/jobs from `stub.jobs`; a POST runs `onPost`, which may
// replace stub.jobs and returns the response.
function stubJobs(
  jobs: object[],
  onPost: (path: string, stub: JobStub) => Response | Promise<Response> = () =>
    jsonResponse({ data: {} }),
): JobStub {
  const stub: JobStub = {
    jobs,
    posts: [],
    listReads: () =>
      fetchMock.mock.calls.filter(
        ([input, init]) => String(input).endsWith('/api/v1/jobs') && (init?.method ?? 'GET') === 'GET',
      ).length,
  }
  fetchMock.mockImplementation((input, init) => {
    const url = String(input)
    if ((init?.method ?? 'GET') === 'POST') {
      stub.posts.push(new URL(url, 'http://x').pathname)
      return Promise.resolve(onPost(url, stub))
    }
    if (url.endsWith('/api/v1/jobs')) return Promise.resolve(jsonResponse({ data: stub.jobs }))
    if (url.includes('/api/v1/runs')) return Promise.resolve(jsonResponse({ data: [] }))
    return Promise.resolve(jsonResponse({ data: [] }))
  })
  return stub
}

function rowOf(id: string): HTMLElement {
  const row = screen.getAllByTestId('job-row').find((r) => within(r).queryByText(id) !== null)
  if (!row) throw new Error(`no row for ${id}`)
  return row
}

const CONTROLS = ['job-pause', 'job-resume', 'job-cancel'] as const

function controlsOf(row: HTMLElement): string[] {
  return CONTROLS.filter((id) => within(row).queryByTestId(id) !== null)
}

describe('RunsView — batch job controls', () => {
  it('shows each row only the controls its state allows', async () => {
    stubJobs([
      makeBatchJob({ ID: 'j-running', Status: 'running' }),
      makeBatchJob({ ID: 'j-op-paused', Status: 'paused', PauseReason: 'operator' }),
      makeBatchJob({ ID: 'j-fail-paused', Status: 'paused', PauseReason: 'step_failed' }),
      makeBatchJob({ ID: 'j-pending', Status: 'pending', Steps: null }),
      makeBatchJob({ ID: 'j-completed', Status: 'completed' }),
      makeBatchJob({ ID: 'j-failed', Status: 'failed' }),
      makeBatchJob({ ID: 'j-rolled', Status: 'rolled_back' }),
      makeBatchJob({ ID: 'j-cancelled', Status: 'cancelled' }),
    ])
    renderRunsView()
    await screen.findByTestId('jobs-table')

    expect(controlsOf(rowOf('j-running'))).toEqual(['job-pause', 'job-cancel'])
    expect(controlsOf(rowOf('j-op-paused'))).toEqual(['job-resume', 'job-cancel'])
    expect(controlsOf(rowOf('j-fail-paused'))).toEqual(['job-cancel'])
    expect(controlsOf(rowOf('j-pending'))).toEqual(['job-cancel'])
    for (const id of ['j-completed', 'j-failed', 'j-rolled', 'j-cancelled']) {
      expect(controlsOf(rowOf(id))).toEqual([])
    }
  })

  it('gives each control an accessible name with the action and the job ID', async () => {
    stubJobs([makeBatchJob({ ID: 'j-running', Status: 'running' })])
    renderRunsView()
    await screen.findByTestId('jobs-table')
    const row = rowOf('j-running')
    expect(within(row).getByRole('button', { name: 'Pause job j-running' })).toBe(
      within(row).getByTestId('job-pause'),
    )
    expect(within(row).getByRole('button', { name: 'Cancel job j-running' })).toBe(
      within(row).getByTestId('job-cancel'),
    )
  })

  it('says why a paused job is paused, next to its status', async () => {
    stubJobs([
      makeBatchJob({ ID: 'j-op', Status: 'paused', PauseReason: 'operator' }),
      makeBatchJob({ ID: 'j-fail', Status: 'paused', PauseReason: 'step_failed' }),
      makeBatchJob({ ID: 'j-run', Status: 'running' }),
    ])
    renderRunsView()
    await screen.findByTestId('jobs-table')
    expect(within(rowOf('j-op')).getByTestId('job-pause-reason')).toHaveTextContent('paused by operator')
    expect(within(rowOf('j-fail')).getByTestId('job-pause-reason')).toHaveTextContent('paused: wave failed')
    expect(within(rowOf('j-run')).queryByTestId('job-pause-reason')).toBeNull()
  })

  it('pauses a running job, refreshes the list and shows the new status', async () => {
    const stub = stubJobs(
      [
        makeBatchJob({ ID: 'j-a', Status: 'running' }),
        makeBatchJob({ ID: 'j-b', Status: 'running' }),
      ],
      (_url, s) => {
        s.jobs = [
          makeBatchJob({ ID: 'j-a', Status: 'paused', PauseReason: 'operator' }),
          makeBatchJob({ ID: 'j-b', Status: 'running' }),
        ]
        return jsonResponse({ data: s.jobs[0] })
      },
    )
    renderRunsView()
    await screen.findByTestId('jobs-table')
    const readsBefore = stub.listReads()

    fireEvent.click(within(rowOf('j-a')).getByTestId('job-pause'))

    await waitFor(() => expect(within(rowOf('j-a')).getByTestId('job-resume')).toBeInTheDocument())
    expect(stub.posts).toEqual(['/api/v1/jobs/j-a/pause'])
    expect(stub.listReads()).toBe(readsBefore + 1)
    expect(within(rowOf('j-a')).getByText('paused')).toBeInTheDocument()
    expect(controlsOf(rowOf('j-b'))).toEqual(['job-pause', 'job-cancel'])
  })

  it('resumes an operator-paused job and refreshes the list', async () => {
    const other = makeBatchJob({ ID: 'j-a', Status: 'paused', PauseReason: 'operator' })
    const stub = stubJobs(
      [other, makeBatchJob({ ID: 'j-b', Status: 'paused', PauseReason: 'operator' })],
      (_url, s) => {
        s.jobs = [other, makeBatchJob({ ID: 'j-b', Status: 'running' })]
        return jsonResponse({ data: s.jobs[1] })
      },
    )
    renderRunsView()
    await screen.findByTestId('jobs-table')
    const readsBefore = stub.listReads()

    fireEvent.click(within(rowOf('j-b')).getByTestId('job-resume'))

    await waitFor(() => expect(within(rowOf('j-b')).getByTestId('job-pause')).toBeInTheDocument())
    expect(stub.posts).toEqual(['/api/v1/jobs/j-b/resume'])
    expect(stub.listReads()).toBe(readsBefore + 1)
    expect(controlsOf(rowOf('j-a'))).toEqual(['job-resume', 'job-cancel'])
  })

  it('sends no cancel until the confirmation is accepted', async () => {
    const other = makeBatchJob({ ID: 'j-a', Status: 'running' })
    const stub = stubJobs([other, makeBatchJob({ ID: 'j-b', Status: 'running' })], (_url, s) => {
      s.jobs = [other, makeBatchJob({ ID: 'j-b', Status: 'cancelled' })]
      return jsonResponse({ data: s.jobs[1] })
    })
    renderRunsView()
    await screen.findByTestId('jobs-table')

    fireEvent.click(within(rowOf('j-b')).getByTestId('job-cancel'))
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent('j-b')
    expect(dialog).toHaveTextContent(/cannot be resumed/i)
    expect(dialog).toHaveTextContent(/already received the change keep it/i)
    expect(dialog).toHaveTextContent(/command already sent runs to its end/i)
    expect(stub.posts).toEqual([])

    fireEvent.click(screen.getByTestId('job-cancel-dismiss-btn'))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(stub.posts).toEqual([])

    fireEvent.click(within(rowOf('j-b')).getByTestId('job-cancel'))
    const readsBefore = stub.listReads()
    fireEvent.click(screen.getByTestId('job-cancel-confirm-btn'))

    await waitFor(() => expect(controlsOf(rowOf('j-b'))).toEqual([]))
    expect(stub.posts).toEqual(['/api/v1/jobs/j-b/cancel'])
    expect(stub.listReads()).toBe(readsBefore + 1)
    expect(controlsOf(rowOf('j-a'))).toEqual(['job-pause', 'job-cancel'])
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('shows the server message of a 409 in an alert and refreshes the list', async () => {
    const stub = stubJobs([makeBatchJob({ ID: 'j-a', Status: 'running' })], (_url, s) => {
      s.jobs = [makeBatchJob({ ID: 'j-a', Status: 'completed' })]
      return jsonResponse(
        JOB_CONTROL_ERROR_SHAPE('JOB_STATE_CONFLICT', 'job j-a is completed and cannot be paused'),
        409,
      )
    })
    renderRunsView()
    await screen.findByTestId('jobs-table')
    const readsBefore = stub.listReads()

    fireEvent.click(within(rowOf('j-a')).getByTestId('job-pause'))

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('job j-a is completed and cannot be paused')
    await waitFor(() => expect(controlsOf(rowOf('j-a'))).toEqual([]))
    expect(stub.listReads()).toBe(readsBefore + 1)
  })

  it('falls back to the request line and status when the error has no message', async () => {
    stubJobs([makeBatchJob({ ID: 'j-a', Status: 'running' })], () => new Response('', { status: 503 }))
    renderRunsView()
    await screen.findByTestId('jobs-table')
    fireEvent.click(within(rowOf('j-a')).getByTestId('job-pause'))
    expect(await screen.findByRole('alert')).toHaveTextContent('POST /api/v1/jobs/j-a/pause — 503')
  })

  it("disables the row's buttons while its request is pending, and no other row's", async () => {
    let release: (r: Response) => void = () => {}
    const stub = stubJobs(
      [
        makeBatchJob({ ID: 'j-a', Status: 'running' }),
        makeBatchJob({ ID: 'j-b', Status: 'running' }),
      ],
      () => new Promise<Response>((resolve) => (release = resolve)) as unknown as Response,
    )
    renderRunsView()
    await screen.findByTestId('jobs-table')

    fireEvent.click(within(rowOf('j-a')).getByTestId('job-pause'))
    await waitFor(() => expect(within(rowOf('j-a')).getByTestId('job-pause')).toBeDisabled())
    expect(within(rowOf('j-a')).getByTestId('job-cancel')).toBeDisabled()
    expect(within(rowOf('j-b')).getByTestId('job-pause')).toBeEnabled()

    fireEvent.click(within(rowOf('j-a')).getByTestId('job-pause'))
    expect(stub.posts).toEqual(['/api/v1/jobs/j-a/pause'])

    release(jsonResponse({ data: {} }))
    await waitFor(() => expect(within(rowOf('j-a')).getByTestId('job-pause')).toBeEnabled())
  })

  it('re-reads the open job after an action on it', async () => {
    let status = 'running'
    let reason = ''
    fetchMock.mockImplementation((input, init) => {
      const url = String(input)
      if ((init?.method ?? 'GET') === 'POST') {
        status = 'paused'
        reason = 'operator'
        return Promise.resolve(jsonResponse({ data: {} }))
      }
      const job = makeBatchJob({ ID: 'j-a', Status: status, PauseReason: reason })
      if (url.endsWith('/api/v1/jobs/j-a')) return Promise.resolve(jsonResponse({ data: job }))
      if (url.endsWith('/api/v1/jobs')) return Promise.resolve(jsonResponse({ data: [job] }))
      return Promise.resolve(jsonResponse({ data: [] }))
    })
    renderRunsView()
    fireEvent.click(await screen.findByTestId('job-open-btn'))
    const panel = await screen.findByTestId('batch-job-panel')
    await waitFor(() => expect(within(panel).getByTestId('batch-job-status')).toHaveTextContent('running'))

    fireEvent.click(within(rowOf('j-a')).getByTestId('job-pause'))

    await waitFor(() =>
      expect(within(panel).getByTestId('batch-job-status')).toHaveTextContent('paused'),
    )
    expect(within(panel).getByTestId('batch-job-pause-reason')).toHaveTextContent('paused by operator')
  })
})
