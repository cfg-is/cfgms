// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * RunDetail test suite.
 *
 * Covers: per-device results table, the cancel affordance (hidden for terminal
 * runs, confirm dialog, DELETE /api/v1/runs/{id}), server error messages, and
 * Security A9.1 (output, stderr, and ids are rendered as text nodes only).
 * The fetch stub stands for the controller HTTP API.
 */
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import { withSessionProbe } from '../test/sessionProbe.ts'
import RunDetail from './RunDetail.tsx'
import { RUN_POLL_INTERVAL } from './useScripts.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', withSessionProbe(fetchMock))
  fetchMock.mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
  cleanup()
})

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function makeRun(runId: string, status: string, overrides: Record<string, unknown> = {}) {
  return {
    run_id: runId,
    tenant_id: 'root',
    created_by: 'admin',
    created_at: '2026-01-01T00:00:00Z',
    status,
    script_ref: 'script-1',
    shell: 'bash',
    job_count: 2,
    completed_jobs: 1,
    failed_jobs: 1,
    ...overrides,
  }
}

function makeJob(overrides: Record<string, unknown> = {}) {
  return {
    job_id: 'job-1',
    run_id: 'run-1',
    device_id: 'steward-1',
    execution_id: 'exec-1',
    status: 'completed',
    created_at: '2026-01-01T00:00:00Z',
    completed_at: '2026-01-01T00:00:05Z',
    output: 'hello out',
    stderr: '',
    exit_code: 0,
    ...overrides,
  }
}

interface Api {
  status: string
  jobs: object[]
  statusCode?: number
  deleteResponse?: () => Response
}

function stubApi(api: Api) {
  fetchMock.mockImplementation((input, init) => {
    const path = String(input)
    const method = init?.method ?? 'GET'
    if (method === 'DELETE') {
      return Promise.resolve(
        api.deleteResponse ? api.deleteResponse() : json({ data: { cancelled: true } }),
      )
    }
    if (path.endsWith('/jobs')) return Promise.resolve(json({ data: api.jobs }))
    if (api.statusCode !== undefined) return Promise.resolve(json({}, api.statusCode))
    const id = decodeURIComponent(path.slice('/api/v1/runs/'.length))
    return Promise.resolve(json({ data: makeRun(id, api.status) }))
  })
}

function deleteCalls() {
  return fetchMock.mock.calls.filter(([, init]) => init?.method === 'DELETE')
}

function renderDetail(runId = 'run-1', onClose?: () => void) {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <RunDetail runId={runId} onClose={onClose} />
      </AuthProvider>
    </MemoryRouter>,
  )
}

describe('RunDetail — cancel', () => {
  it('hides Cancel for a finished run and asks for confirmation for a running one', async () => {
    for (const status of ['completed', 'failed', 'cancelled']) {
      stubApi({ status, jobs: [] })
      renderDetail()
      await screen.findByTestId('run-status')
      expect(screen.queryByTestId('run-cancel-btn')).not.toBeInTheDocument()
      cleanup()
    }

    for (const status of ['running', 'pending']) {
      fetchMock.mockReset()
      stubApi({ status, jobs: [] })
      renderDetail('run-1')
      const cancelBtn = await screen.findByTestId('run-cancel-btn')
      expect(cancelBtn).toHaveTextContent(/^Cancel run$/)

      fireEvent.click(cancelBtn)
      const dialog = screen.getByRole('dialog')
      expect(within(dialog).getByRole('button', { name: 'Keep running' })).toBe(
        screen.getByTestId('run-cancel-dismiss-btn'),
      )
      expect(within(dialog).getByRole('button', { name: 'Confirm cancel' })).toBe(
        screen.getByTestId('run-cancel-confirm-btn'),
      )
      expect(within(dialog).getByText('run-1')).toBeInTheDocument()
      expect(deleteCalls()).toHaveLength(0)

      fireEvent.click(screen.getByTestId('run-cancel-dismiss-btn'))
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
      expect(deleteCalls()).toHaveLength(0)

      fireEvent.click(screen.getByTestId('run-cancel-btn'))
      fireEvent.click(screen.getByTestId('run-cancel-confirm-btn'))
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

      expect(await screen.findByTestId('run-cancel-requested')).toHaveTextContent(
        'Cancel requested',
      )
      expect(deleteCalls()).toHaveLength(1)
      const [url, init] = deleteCalls()[0]!
      expect(String(url)).toBe('/api/v1/runs/run-1')
      expect(init?.method).toBe('DELETE')
      expect(screen.queryByTestId('run-cancel-btn')).not.toBeInTheDocument()
      cleanup()
    }
  })

  it('shows the server message when the run finished before the cancel', async () => {
    stubApi({
      status: 'running',
      jobs: [],
      deleteResponse: () =>
        json(
          { error: { code: 'ALREADY_TERMINAL', message: 'Run is already in a terminal state' } },
          409,
        ),
    })
    renderDetail()
    fireEvent.click(await screen.findByTestId('run-cancel-btn'))
    fireEvent.click(screen.getByTestId('run-cancel-confirm-btn'))

    const err = await screen.findByTestId('run-cancel-error')
    expect(err).toHaveTextContent('Run is already in a terminal state')
    expect(screen.queryByTestId('run-cancel-requested')).not.toBeInTheDocument()
  })

  it('clears a previous cancel error when the dialog is opened again', async () => {
    stubApi({
      status: 'running',
      jobs: [],
      deleteResponse: () => json({ error: 'boom' }, 500),
    })
    renderDetail()
    fireEvent.click(await screen.findByTestId('run-cancel-btn'))
    fireEvent.click(screen.getByTestId('run-cancel-confirm-btn'))
    await screen.findByTestId('run-cancel-error')

    fireEvent.click(screen.getByTestId('run-cancel-btn'))
    expect(screen.queryByTestId('run-cancel-error')).not.toBeInTheDocument()
    fireEvent.click(screen.getByTestId('run-cancel-dismiss-btn'))
  })
})

describe('RunDetail — results', () => {
  it('names the workflow execution that started the run, and nothing for a direct run', async () => {
    fetchMock.mockImplementation((input) => {
      const path = String(input)
      if (path.endsWith('/jobs')) return Promise.resolve(json({ data: [] }))
      return Promise.resolve(
        json({ data: makeRun('run-wf', 'running', { workflow_execution_id: 'exec_1', workflow_name: 'script-run-s' }) }),
      )
    })
    renderDetail('run-wf')
    expect(await screen.findByTestId('run-workflow-execution')).toHaveTextContent('Workflow: script-run-s · execution exec_1')
    cleanup()

    stubApi({ status: 'running', jobs: [] })
    renderDetail()
    await screen.findByTestId('run-status')
    expect(screen.queryByTestId('run-workflow-execution')).not.toBeInTheDocument()
  })

  it('says who signed a person\'s run and with which kind of signature, and nothing for another run', async () => {
    for (const [kind, words] of [
      ['passkey', 'Signed by alice with a passkey'],
      ['certificate', 'Signed by alice with a certificate'],
    ]) {
      fetchMock.mockImplementation((input) => {
        const path = String(input)
        if (path.endsWith('/jobs')) return Promise.resolve(json({ data: [] }))
        return Promise.resolve(
          json({ data: makeRun('run-signed', 'completed', { created_by: 'alice', signature_kind: kind, signed_by: 'alice' }) }),
        )
      })
      renderDetail('run-signed')
      expect(await screen.findByTestId('run-signed-by')).toHaveTextContent(words!)
      cleanup()
    }

    stubApi({ status: 'completed', jobs: [] })
    renderDetail()
    await screen.findByTestId('run-status')
    expect(screen.queryByTestId('run-signed-by')).not.toBeInTheDocument()
  })

  it('names the signer with the account id when the controller sends the name', async () => {
    fetchMock.mockImplementation((input) => {
      const path = String(input)
      if (path.endsWith('/jobs')) return Promise.resolve(json({ data: [] }))
      return Promise.resolve(
        json({ data: makeRun('run-signed', 'completed', { signature_kind: 'passkey', signed_by: 'acct-1', signed_by_name: 'alice' }) }),
      )
    })
    renderDetail('run-signed')
    expect(await screen.findByTestId('run-signed-by')).toHaveTextContent('Signed by alice (acct-1) with a passkey')
  })

  it('renders an HTML-looking signer as text', async () => {
    fetchMock.mockImplementation((input) => {
      const path = String(input)
      if (path.endsWith('/jobs')) return Promise.resolve(json({ data: [] }))
      return Promise.resolve(
        json({ data: makeRun('run-signed', 'completed', { signature_kind: 'passkey', signed_by: '<b>alice</b>' }) }),
      )
    })
    const { container } = renderDetail('run-signed')
    expect(await screen.findByTestId('run-signed-by')).toHaveTextContent('Signed by <b>alice</b> with a passkey')
    expect(container.querySelector('[data-testid="run-signed-by"] b')).toBeNull()
  })

  it('shows the jobs table with per-device results in text nodes', async () => {
    stubApi({
      status: 'completed',
      jobs: [
        makeJob(),
        makeJob({
          job_id: 'job-2',
          device_id: 'steward-2',
          status: 'failed',
          output: '',
          stderr: 'permission denied',
          exit_code: 7,
        }),
      ],
    })
    renderDetail()
    const table = await screen.findByTestId('run-jobs-table')
    for (const h of ['Steward', 'Status', 'Exit code', 'Output', 'Stderr']) {
      expect(within(table).getByRole('columnheader', { name: h })).toBeInTheDocument()
    }
    const rows = screen.getAllByTestId('run-job-row')
    expect(rows).toHaveLength(2)
    expect(rows[0]).toHaveTextContent('steward-1')
    expect(rows[0]).toHaveTextContent('completed')
    expect(rows[1]).toHaveTextContent('steward-2')
    expect(rows[1]).toHaveTextContent('failed')
    expect(rows[1]).toHaveTextContent('7')

    const out = screen.getByTestId('run-job-output')
    expect(out.tagName).toBe('PRE')
    expect(out).toHaveTextContent('hello out')
    const stderr = screen.getByTestId('run-job-stderr')
    expect(stderr.tagName).toBe('PRE')
    expect(stderr).toHaveTextContent('permission denied')
    expect(within(rows[0]!).queryByTestId('run-job-stderr')).not.toBeInTheDocument()
    expect(within(rows[1]!).queryByTestId('run-job-output')).not.toBeInTheDocument()
  })

  it('shows the pinned script version and hash of the run and of each job', async () => {
    const runHash = '9f2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1a3b5d7f9c1e3a5b7d9f'
    const jobHash = '1a3c5e7f9b0d2f4a6c8e0a2c4e6f8b1d3f5a7c9e1b3d5f7a9c0e2a4c6e8f0b2d'
    fetchMock.mockImplementation((input) => {
      const path = String(input)
      if (path.endsWith('/jobs')) {
        return Promise.resolve(
          json({ data: [makeJob({ script_version: '1.2.0', script_hash: jobHash })] }),
        )
      }
      return Promise.resolve(
        json({
          data: makeRun('run-1', 'completed', { script_version: '1.2.0', script_hash: runHash }),
        }),
      )
    })
    renderDetail()
    const table = await screen.findByTestId('run-jobs-table')
    expect(screen.getByTestId('run-script-version')).toHaveTextContent('Version: 1.2.0')
    expect(screen.getByTestId('run-script-hash')).toHaveTextContent(`Hash: ${runHash}`)
    await waitFor(() =>
      expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
        'Steward',
        'Status',
        'Exit code',
        'Version',
        'Hash',
        'Output',
        'Stderr',
      ]),
    )
    expect(
      within(screen.getByTestId('run-job-row'))
        .getAllByRole('cell')
        .map((cell) => cell.textContent),
    ).toEqual(['steward-1', 'completed', '0', '1.2.0', jobHash, 'hello out', '—'])
  })

  it('renders HTML-looking output as text', async () => {
    const hostile = '<img src=x onerror=alert(1)>'
    stubApi({ status: 'completed', jobs: [makeJob({ output: hostile })] })
    const { container } = renderDetail()
    await screen.findByTestId('run-job-output')
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText(hostile)).toBeInTheDocument()
  })

  it('renders no table for a run without jobs', async () => {
    stubApi({ status: 'completed', jobs: [] })
    renderDetail()
    await screen.findByTestId('run-status')
    expect(screen.queryByTestId('run-jobs-table')).not.toBeInTheDocument()
  })

  it('shows a dash as the exit code of a job that has no result', async () => {
    stubApi({
      status: 'running',
      jobs: [
        makeJob({ status: 'pending', exit_code: undefined, output: '', completed_at: undefined }),
        makeJob({ job_id: 'job-2', device_id: 'steward-2' }),
      ],
    })
    renderDetail()
    await screen.findByTestId('run-jobs-table')
    const rows = screen.getAllByTestId('run-job-row')
    expect(rows).toHaveLength(2)
    expect(rows[0]).toHaveTextContent('pending')
    expect(within(rows[0]!).getByTestId('run-job-exit-code').textContent).toBe('—')
    expect(rows[1]).toHaveTextContent('completed')
    expect(within(rows[1]!).getByTestId('run-job-exit-code').textContent).toBe('0')
  })

  it("shows the controller's result detail on the job row", async () => {
    stubApi({
      status: 'failed',
      jobs: [
        makeJob({
          status: 'expired',
          exit_code: undefined,
          output: '',
          result_detail: 'expired, not run',
        }),
        makeJob({ job_id: 'job-2', device_id: 'steward-2' }),
      ],
    })
    renderDetail()
    await screen.findByTestId('run-jobs-table')
    const rows = screen.getAllByTestId('run-job-row')
    expect(rows).toHaveLength(2)
    expect(within(rows[0]!).getByTestId('run-job-result-detail').textContent).toBe(
      'expired, not run',
    )
    expect(within(rows[0]!).getByTestId('run-job-exit-code').textContent).toBe('—')
    expect(within(rows[1]!).queryByTestId('run-job-result-detail')).not.toBeInTheDocument()
    expect(screen.getAllByTestId('run-job-result-detail')).toHaveLength(1)
  })

  it("says on the device's row that the script ran without cfg API access", async () => {
    const note = 'ran without cfg API access (steward locked)'
    stubApi({
      status: 'completed',
      jobs: [makeJob({ note }), makeJob({ job_id: 'job-2', device_id: 'steward-2' })],
    })
    renderDetail()
    await screen.findByTestId('run-jobs-table')
    const rows = screen.getAllByTestId('run-job-row')
    expect(within(rows[0]!).getByTestId('run-job-note').textContent).toBe(note)
    expect(within(rows[1]!).queryByTestId('run-job-note')).not.toBeInTheDocument()
  })

  it('lets a long result detail wrap inside the status cell', async () => {
    stubApi({
      status: 'failed',
      jobs: [
        makeJob({
          status: 'failed',
          exit_code: 1,
          output: '',
          result_detail: 'steward too old: it does not support this action',
        }),
      ],
    })
    renderDetail()
    expect(await screen.findByTestId('run-job-result-detail')).toHaveStyle({
      whiteSpace: 'normal',
    })
  })

  it('renders an HTML-looking result detail as text', async () => {
    const hostile = '<img src=x onerror=alert(1)>'
    stubApi({
      status: 'failed',
      jobs: [makeJob({ status: 'failed', exit_code: 1, output: '', result_detail: hostile })],
    })
    const { container } = renderDetail()
    const detail = await screen.findByTestId('run-job-result-detail')
    expect(container.querySelector('img')).toBeNull()
    expect(detail.textContent).toBe(hostile)
    expect(detail.children).toHaveLength(0)
  })
})

describe('RunDetail — states', () => {
  it('keeps the status and the Cancel control when a later poll fails', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    let statusCalls = 0
    fetchMock.mockImplementation((input) => {
      const path = String(input)
      if (path.endsWith('/jobs')) return Promise.resolve(json({ data: [makeJob()] }))
      statusCalls += 1
      return Promise.resolve(
        statusCalls === 1 ? json({ data: makeRun('run-1', 'running') }) : json({}, 502),
      )
    })
    renderDetail()
    await screen.findByTestId('run-cancel-btn')

    await act(async () => {
      await vi.advanceTimersByTimeAsync(RUN_POLL_INTERVAL)
    })
    expect(await screen.findByTestId('run-detail-error')).toHaveTextContent('502')
    expect(screen.getByTestId('run-status')).toHaveTextContent('running')
    expect(screen.getByTestId('run-cancel-btn')).toBeInTheDocument()
    expect(screen.getByTestId('run-job-row')).toHaveTextContent('steward-1')
  })

  it('shows an error and keeps Close reachable when the status fetch fails', async () => {
    stubApi({ status: 'running', jobs: [], statusCode: 500 })
    const onClose = vi.fn()
    renderDetail('run-1', onClose)
    expect(screen.getByTestId('run-detail-loading')).toHaveTextContent('Loading run')
    expect(await screen.findByTestId('run-detail-error')).toBeInTheDocument()
    fireEvent.click(screen.getByTestId('run-detail-close-btn'))
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('renders no Close button without onClose', async () => {
    stubApi({ status: 'completed', jobs: [] })
    renderDetail()
    await waitFor(() => expect(screen.getByTestId('run-status')).toBeInTheDocument())
    expect(screen.queryByTestId('run-detail-close-btn')).not.toBeInTheDocument()
  })
})

describe('RunDetail — steward too old for a locked library run', () => {
  it("names the device and shows the controller's sentence on its row only", async () => {
    const sentence =
      "this steward's version cannot run a library script while it is locked down; update the steward"
    stubApi({
      status: 'failed',
      jobs: [
        makeJob({
          job_id: 'job-old',
          device_id: 'steward-old',
          status: 'failed',
          output: '',
          stderr: sentence,
          exit_code: 1,
          result_code: 'locked_run_unsupported',
          result_detail: sentence,
        }),
        makeJob({ job_id: 'job-new', device_id: 'steward-new' }),
      ],
    })
    renderDetail()

    const rows = await screen.findAllByTestId('run-job-row')
    const [old, current] = rows as [HTMLElement, HTMLElement]
    expect(old).toHaveTextContent('steward-old')
    expect(within(old).getByTestId('run-job-result-detail')).toHaveTextContent(sentence)
    expect(current).toHaveTextContent('steward-new')
    expect(within(current).queryByTestId('run-job-result-detail')).not.toBeInTheDocument()
  })
})

describe('RunDetail — steward too old to verify a signed library run', () => {
  it("shows the controller's run_unsupported sentence on the device's row", async () => {
    const sentence = "this steward's version cannot verify a person's run of a library script; update the steward"
    stubApi({
      status: 'failed',
      jobs: [makeJob({ status: 'failed', output: '', result_code: 'run_unsupported', result_detail: sentence })],
    })
    renderDetail()
    expect(await screen.findByTestId('run-job-result-detail')).toHaveTextContent(sentence)
  })
})
