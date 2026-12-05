// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * BatchJobPanel test suite.
 *
 * Covers GET /api/v1/jobs/{id} rendering in the controller's wire shape:
 * waves (steps), per-steward rows, failed state, error state and the Close
 * button. Security A9.1: server strings are rendered as text nodes only.
 */
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import BatchJobPanel from './BatchJobPanel.tsx'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

function makeStep(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    Index: 0,
    StewardIDs: ['s-1', 's-2'],
    Status: 'completed',
    StartedAt: '2026-01-01T00:00:10Z',
    CompletedAt: null,
    FailedIDs: [],
    RollbackJobID: '',
    ...overrides,
  }
}

function makeBatchJob(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    ID: 'bjob-1',
    TenantID: 'root',
    Selector: 'name:web*',
    Status: 'failed',
    Targets: ['s-1', 's-2', 's-3', 's-4'],
    CreatedAt: '2026-01-01T00:00:00Z',
    UpdatedAt: '2026-01-01T00:01:00Z',
    InitiatedBy: 'admin',
    Steps: [
      makeStep(),
      makeStep({ Index: 1, StewardIDs: ['s-3', 's-4'], Status: 'failed', FailedIDs: ['s-4'] }),
    ],
    Config: {},
    ...overrides,
  }
}

function respond(data: unknown, status = 200) {
  fetchMock.mockImplementation(() =>
    Promise.resolve(
      new Response(JSON.stringify({ data, timestamp: '2026-01-01T00:00:00Z' }), {
        status,
        headers: { 'Content-Type': 'application/json' },
      }),
    ),
  )
}

function renderPanel(onClose?: () => void) {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <BatchJobPanel jobId="bjob-1" onClose={onClose} />
      </AuthProvider>
    </MemoryRouter>,
  )
}

describe('BatchJobPanel', () => {
  it("opens a batch job and shows each steward's wave and failed state", async () => {
    respond(makeBatchJob())
    renderPanel()
    await waitFor(() => expect(screen.getAllByTestId('batch-job-steward-row')).toHaveLength(4))

    expect(String(fetchMock.mock.calls[0]![0]).endsWith('/api/v1/jobs/bjob-1')).toBe(true)
    const container = screen.getByTestId('batch-job-panel')
    for (const id of ['s-1', 's-2', 's-3', 's-4']) {
      expect(within(container).getAllByText(id).length).toBeGreaterThan(0)
    }

    const rows = screen.getAllByTestId('batch-job-steward-row')
    const expected = [
      ['s-1', '0', 'completed', 'no'],
      ['s-2', '0', 'completed', 'no'],
      ['s-3', '1', 'failed', 'no'],
      ['s-4', '1', 'failed', 'yes'],
    ] as const
    expected.forEach(([id, wave, status, failed], i) => {
      const row = rows.at(i)!
      expect(within(row).getByText(id)).toBeInTheDocument()
      expect(within(row).getByText(wave)).toBeInTheDocument()
      expect(within(row).getByText(status)).toBeInTheDocument()
      expect(within(row).getByTestId('batch-job-steward-failed')).toHaveTextContent(failed)
    })
    const yes = screen
      .getAllByTestId('batch-job-steward-failed')
      .filter((c) => c.textContent === 'yes')
    expect(yes).toHaveLength(1)
    expect(yes[0]!.closest('tr')).toBe(rows[3]!)
  })

  it('shows loading before the job arrives', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderPanel()
    expect(screen.getByTestId('batch-job-loading')).toBeInTheDocument()
  })

  it('shows job ID, status, selector and target count', async () => {
    respond(makeBatchJob())
    renderPanel()
    const status = await screen.findByTestId('batch-job-status')
    expect(status).toHaveTextContent('failed')
    expect(status).toHaveTextContent('Job ID: bjob-1')
    expect(status).toHaveTextContent('Selector: name:web*')
    expect(status).toHaveTextContent('Targets: 4')
  })

  it('renders steps in index order', async () => {
    respond(
      makeBatchJob({
        Steps: [
          makeStep({ Index: 1, StewardIDs: ['s-late'] }),
          makeStep({ Index: 0, StewardIDs: ['s-early'] }),
        ],
      }),
    )
    renderPanel()
    await waitFor(() => expect(screen.getAllByTestId('batch-job-step')).toHaveLength(2))
    const steps = screen.getAllByTestId('batch-job-step')
    expect(steps[0]!).toHaveTextContent('Wave 0')
    expect(steps[0]!).toHaveTextContent('s-early')
    expect(steps[1]!).toHaveTextContent('Wave 1')
    expect(steps[1]!).toHaveTextContent('s-late')
  })

  it('shows "No steps yet." for a job with null Steps', async () => {
    respond(makeBatchJob({ Steps: null, Status: 'pending' }))
    renderPanel()
    expect(await screen.findByTestId('batch-job-no-steps')).toHaveTextContent('No steps yet.')
  })

  it('shows the error text for a non-ok answer', async () => {
    respond({}, 404)
    renderPanel()
    expect(await screen.findByTestId('batch-job-error')).toHaveTextContent(
      'GET /api/v1/jobs/bjob-1 — 404',
    )
    expect(screen.queryByTestId('batch-job-loading')).toBeNull()
  })

  it('renders hostile server strings as text (security A9.1)', async () => {
    const hostile = '<img src=x onerror=alert(1)>'
    respond(
      makeBatchJob({
        Selector: hostile,
        Steps: [makeStep({ StewardIDs: [hostile] })],
      }),
    )
    renderPanel()
    const panel = await screen.findByTestId('batch-job-panel')
    await waitFor(() => expect(screen.getByTestId('batch-job-steward-row')).toBeInTheDocument())
    expect(panel.textContent).toContain(hostile)
    expect(panel.querySelector('img')).toBeNull()
  })

  it('shows the rollback job ID only on the wave that was rolled back', async () => {
    respond(
      makeBatchJob({
        Steps: [
          makeStep({ RollbackJobID: 'rb-123' }),
          makeStep({ Index: 1, StewardIDs: ['s-3', 's-4'], RollbackJobID: '' }),
        ],
      }),
    )
    renderPanel()
    await waitFor(() => expect(screen.getAllByTestId('batch-job-step')).toHaveLength(2))

    const [first, second] = screen.getAllByTestId('batch-job-step')
    const rollback = within(first!).getByTestId('batch-job-step-rollback')
    expect(rollback.textContent).toBe('Rollback job: rb-123')
    expect(within(second!).queryByTestId('batch-job-step-rollback')).toBeNull()
  })

  it('shows no rollback element when no wave has a rollback job ID', async () => {
    respond(makeBatchJob())
    renderPanel()
    await waitFor(() => expect(screen.getAllByTestId('batch-job-step')).toHaveLength(2))
    expect(screen.queryByTestId('batch-job-step-rollback')).toBeNull()
  })

  it('renders a hostile rollback job ID as text (security A9.1)', async () => {
    const hostile = '<img src=x onerror=alert(1)>'
    respond(makeBatchJob({ Steps: [makeStep({ RollbackJobID: hostile })] }))
    renderPanel()
    const rollback = await screen.findByTestId('batch-job-step-rollback')
    expect(rollback.textContent).toBe(`Rollback job: ${hostile}`)
    expect(screen.getByTestId('batch-job-panel').querySelector('img')).toBeNull()
  })

  it('calls onClose from the Close button', async () => {
    respond(makeBatchJob())
    const onClose = vi.fn()
    renderPanel(onClose)
    const btn = screen.getByTestId('batch-job-close-btn')
    expect(btn).toHaveFocus()
    fireEvent.click(btn)
    expect(onClose).toHaveBeenCalledTimes(1)
    await screen.findByTestId('batch-job-status')
  })

  it('renders no Close button without onClose', async () => {
    respond(makeBatchJob())
    renderPanel()
    await screen.findByTestId('batch-job-status')
    expect(screen.queryByTestId('batch-job-close-btn')).toBeNull()
  })
})
