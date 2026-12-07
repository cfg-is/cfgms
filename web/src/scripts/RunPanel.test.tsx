// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * RunPanel test suite (Issue #2988, AC: confirm-before-run gate).
 *
 * Key invariants tested:
 * 1. POST /api/v1/runs/script is never called without an explicit confirm step.
 * 2. The confirm dialog shows the resolved target count before committing [REQUIRED].
 * 3. Cancelling the confirm dialog prevents the POST.
 * 4. Confirming fires the POST with the correct body.
 * 5. Param inputs are rendered for scripts with parameters.
 */
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { AuthProvider } from '../auth/AuthContext.tsx'
import RunPanel from './RunPanel.tsx'
import type { ScriptMetadata } from './useScripts.ts'
import { withSessionProbe } from '../test/sessionProbe.ts'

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

function makeScript(overrides: Partial<ScriptMetadata> = {}): ScriptMetadata {
  return {
    id: 'script-1',
    name: 'Test Script',
    description: 'A test script',
    version: { major: 1, minor: 0, patch: 0, prerelease: '', build_meta: '' },
    author: 'test-author',
    tags: [],
    category: 'maintenance',
    platform: ['linux'],
    shell: 'bash',
    parameters: [],
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    idempotent: true,
    ...overrides,
  }
}

function makeFleetResponse(total: number) {
  return new Response(
    JSON.stringify({
      data: { stewards: [], total, limit: 1, offset: 0 },
      timestamp: new Date().toISOString(),
    }),
    { status: 200, headers: { 'Content-Type': 'application/json' } },
  )
}

function makeRunScriptResponse(runId: string) {
  return new Response(
    JSON.stringify({ data: { run_id: runId }, timestamp: new Date().toISOString() }),
    { status: 200, headers: { 'Content-Type': 'application/json' } },
  )
}

function makeRunStatusResponse(runId: string, status: string) {
  return new Response(
    JSON.stringify({
      data: {
        run_id: runId,
        tenant_id: 'root',
        created_by: 'admin',
        created_at: new Date().toISOString(),
        status,
        script_ref: 'script-1',
        shell: 'bash',
        job_count: 1,
        completed_jobs: status === 'completed' ? 1 : 0,
        failed_jobs: 0,
      },
      timestamp: new Date().toISOString(),
    }),
    { status: 200, headers: { 'Content-Type': 'application/json' } },
  )
}

function renderRunPanel(script = makeScript(), onClose = vi.fn()) {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <RunPanel script={script} onClose={onClose} />
      </AuthProvider>
    </MemoryRouter>,
  )
}

// ── Resolve and confirm-before-run gate [REQUIRED] ────────────────────────────

describe('RunPanel — confirm-before-run gate [REQUIRED]', () => {
  it('shows the resolve button and disables Run script until count is resolved', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderRunPanel()
    expect(screen.getByTestId('resolve-btn')).toBeInTheDocument()
    expect(screen.getByTestId('run-btn')).toBeDisabled()
  })

  it('shows the resolved target count after resolving', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(7))
    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'name:web*' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('run-target-count')).toHaveTextContent('7 stewards match'),
    )
  })

  it('enables Run script only after resolve completes', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(3))
    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'os:linux' },
    })
    expect(screen.getByTestId('run-btn')).toBeDisabled()

    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    expect(screen.getByTestId('run-btn')).not.toBeDisabled()
  })

  it('shows confirm dialog with resolved count when Run script is clicked [REQUIRED]', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(5))
    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:prod' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('run-btn'))

    // Confirm dialog must be visible
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    // The dialog must show the resolved target count
    expect(screen.getByTestId('run-confirm-count')).toHaveTextContent('5 stewards')
    // POST must NOT have been called yet at this point
    expect(fetchMock).toHaveBeenCalledTimes(1) // only the resolve fleet call
  })

  it('does NOT fire POST when the confirm dialog is cancelled', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(4))
    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'name:api*' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('run-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()

    // Cancel the dialog — scope to the dialog to avoid matching the panel Cancel button
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: /cancel/i }))

    // Dialog dismissed
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    // POST never called
    expect(fetchMock).toHaveBeenCalledTimes(1) // only the resolve call
  })

  it('fires POST to /api/v1/runs/script only after confirm click', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(2))
    fetchMock.mockResolvedValueOnce(makeRunScriptResponse('run-abc'))
    // Run status and jobs polls after POST
    fetchMock.mockResolvedValue(makeRunStatusResponse('run-abc', 'completed'))

    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'id:steward-1' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('run-btn'))
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(fetchMock).toHaveBeenCalledTimes(1) // only resolve, no POST yet

    fireEvent.click(screen.getByTestId('run-confirm-btn'))

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2))

    // Verify the POST call
    const postCall = fetchMock.mock.calls[1]!
    expect(postCall[0]).toBe('/api/v1/runs/script')
    const init = postCall[1]!
    expect(init.method).toBe('POST')
    const body = JSON.parse(init.body as string) as Record<string, unknown>
    expect(body.script_id).toBe('script-1')
    expect(body.target).toBe('id:steward-1')
    expect(body.script_version).toBe('1.0.0')
  })

  it('posts correct params in request body', async () => {
    const scriptWithParams = makeScript({
      parameters: [
        { name: 'timeout', description: 'Timeout', type: 'int', required: true },
        { name: 'env', description: 'Environment', type: 'string', required: false },
      ],
    })

    fetchMock.mockResolvedValueOnce(makeFleetResponse(1))
    fetchMock.mockResolvedValueOnce(makeRunScriptResponse('run-xyz'))
    fetchMock.mockResolvedValue(makeRunStatusResponse('run-xyz', 'completed'))

    renderRunPanel(scriptWithParams)

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'name:api*' },
    })
    fireEvent.change(screen.getByRole('textbox', { name: /^timeout$/i }), {
      target: { value: '30' },
    })
    fireEvent.change(screen.getByRole('textbox', { name: /^env$/i }), {
      target: { value: 'production' },
    })

    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('run-btn'))
    fireEvent.click(screen.getByTestId('run-confirm-btn'))

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2))

    const postCall = fetchMock.mock.calls[1]!
    const body = JSON.parse((postCall[1] as RequestInit).body as string) as Record<string, unknown>
    expect(body.params).toEqual({ timeout: '30', env: 'production' })
  })

  it('clears resolved count when selector changes', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(5))
    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:prod' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    // Change the selector
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:staging' },
    })

    // Count should be cleared; Run script should be disabled again
    expect(screen.queryByTestId('run-target-count')).not.toBeInTheDocument()
    expect(screen.getByTestId('run-btn')).toBeDisabled()
  })

  it('shows singular "steward" when count is 1', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(1))
    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'id:single-steward' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('run-btn'))
    expect(screen.getByTestId('run-confirm-count')).toHaveTextContent('1 steward will')
  })
})

// ── Structure ─────────────────────────────────────────────────────────────────

describe('RunPanel — structure', () => {
  it('renders the panel container', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderRunPanel()
    expect(screen.getByTestId('run-panel')).toBeInTheDocument()
  })

  it('calls onClose when Cancel is clicked', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const onClose = vi.fn()
    renderRunPanel(makeScript(), onClose)
    fireEvent.click(screen.getByRole('button', { name: /cancel/i }))
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('renders param inputs for scripts with parameters', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    const scriptWithParams = makeScript({
      parameters: [
        { name: 'timeout', description: 'Timeout seconds', type: 'int', required: true },
        { name: 'env', description: 'Environment', type: 'string', required: false },
      ],
    })
    renderRunPanel(scriptWithParams)
    expect(screen.getByTestId('param-input-timeout')).toBeInTheDocument()
    expect(screen.getByTestId('param-input-env')).toBeInTheDocument()
  })

  it('does not render param inputs for scripts without parameters', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
    renderRunPanel(makeScript({ parameters: [] }))
    expect(screen.queryByTestId(/param-input-/)).not.toBeInTheDocument()
  })

  it('shows resolve error when fleet query fails', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({}), { status: 500 }),
    )
    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'name:web*' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('run-resolve-error')).toBeInTheDocument(),
    )
    expect(screen.queryByTestId('run-target-count')).not.toBeInTheDocument()
  })

  it('shows run error when POST fails', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(3))
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'service unavailable' }), {
        status: 503,
      }),
    )
    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'name:web*' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('run-btn'))
    fireEvent.click(screen.getByTestId('run-confirm-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('run-error')).toBeInTheDocument(),
    )
  })

  it('shows run status after successful POST', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(2))
    fetchMock.mockResolvedValueOnce(makeRunScriptResponse('run-live'))
    fetchMock.mockResolvedValue(makeRunStatusResponse('run-live', 'running'))

    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:prod' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('run-btn'))
    fireEvent.click(screen.getByTestId('run-confirm-btn'))

    await waitFor(() =>
      expect(screen.getByTestId('run-status')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('run-status')).toHaveTextContent('run-live')
  })

  it('renders the run through RunDetail with a Cancel run control while running', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(2))
    fetchMock.mockResolvedValueOnce(makeRunScriptResponse('run-live'))
    fetchMock.mockResolvedValue(makeRunStatusResponse('run-live', 'running'))

    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:prod' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('run-btn'))
    fireEvent.click(screen.getByTestId('run-confirm-btn'))

    const detail = await screen.findByTestId('run-detail')
    expect(await within(detail).findByTestId('run-cancel-btn')).toBeInTheDocument()
    expect(within(detail).queryByTestId('run-detail-close-btn')).not.toBeInTheDocument()
  })

  it('shows run jobs table when jobs are returned', async () => {
    fetchMock.mockResolvedValueOnce(makeFleetResponse(1))
    fetchMock.mockResolvedValueOnce(makeRunScriptResponse('run-jobs'))
    // Run status response
    fetchMock.mockResolvedValueOnce(makeRunStatusResponse('run-jobs', 'running'))
    // Run jobs response
    fetchMock.mockResolvedValue(
      new Response(
        JSON.stringify({
          data: [
            {
              job_id: 'job-1',
              run_id: 'run-jobs',
              device_id: 'steward-1',
              execution_id: 'exec-1',
              status: 'completed',
              created_at: '2026-01-01T00:00:00Z',
              exit_code: 0,
            },
          ],
          timestamp: new Date().toISOString(),
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    )

    renderRunPanel()

    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:prod' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())

    fireEvent.click(screen.getByTestId('run-btn'))
    fireEvent.click(screen.getByTestId('run-confirm-btn'))

    await waitFor(() =>
      expect(screen.queryByTestId('run-jobs-table')).toBeInTheDocument(),
    )
    expect(screen.getByTestId('run-job-row')).toBeInTheDocument()
  })
})

// ── Run command mode: passkey-signed operator envelope ────────────────────────

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data, timestamp: new Date().toISOString() }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function bytes(text: string): ArrayBuffer {
  return new TextEncoder().encode(text).buffer as ArrayBuffer
}

function makeAssertion(): PublicKeyCredential {
  return {
    id: 'cred-id',
    rawId: bytes('cred-id'),
    type: 'public-key',
    response: {
      clientDataJSON: bytes('{"type":"webauthn.get"}'),
      authenticatorData: bytes('auth-data'),
      signature: bytes('sig'),
      userHandle: null,
    } as AuthenticatorAssertionResponse,
    getClientExtensionResults: () => ({}) as AuthenticationExtensionsClientOutputs,
    authenticatorAttachment: null,
    toJSON: () => ({}),
  } as unknown as PublicKeyCredential
}

const BEGIN = {
  assertion: { publicKey: { challenge: 'Y2hhbGxlbmdl', rpId: 'localhost', userVerification: 'required' } },
  envelope: { nonce: 'nonce-1', expires_at: '2026-10-21T10:03:00Z', targets: ['steward-1', 'steward-2'] },
}
const FINISH = {
  authenticator_data: 'YXV0aA==',
  client_data_json: 'Y2xpZW50',
  signature: 'c2ln',
  credential_id: 'Y3JlZA==',
}

function bodyOf(path: string): Record<string, unknown> {
  const call = callsTo(path)[0]
  return JSON.parse(String(call?.[1]?.body)) as Record<string, unknown>
}

function callsTo(path: string) {
  return fetchMock.mock.calls.filter((c) => String(c[0]).includes(path))
}

function installCommandRoutes() {
  fetchMock.mockImplementation((input) => {
    const url = String(input)
    if (url.includes('/operator-payload/sign/begin')) return Promise.resolve(jsonResponse(BEGIN))
    if (url.includes('/operator-payload/sign/finish')) return Promise.resolve(jsonResponse(FINISH))
    if (url.includes('/runs/command')) return Promise.resolve(jsonResponse({ run_id: 'run-cmd' }))
    if (url.includes('/runs/run-cmd/jobs')) return Promise.resolve(jsonResponse([]))
    if (url.includes('/runs/run-cmd')) return Promise.resolve(jsonResponse({ run_id: 'run-cmd', status: 'running', job_count: 2, completed_jobs: 0, failed_jobs: 0 }))
    return Promise.resolve(jsonResponse({}))
  })
}

function startCommand() {
  renderRunPanel()
  fireEvent.click(screen.getByTestId('mode-command-btn'))
  fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
    target: { value: 'tag:prod' },
  })
  fireEvent.change(screen.getByTestId('command-content'), { target: { value: 'hostname' } })
  fireEvent.change(screen.getByTestId('command-shell'), { target: { value: 'pwsh' } })
  fireEvent.click(screen.getByTestId('run-command-btn'))
}

describe('RunPanel — Run command mode', () => {
  it('signs via sign/begin then sign/finish and posts the envelope fields from begin', async () => {
    const get = vi.fn().mockResolvedValue(makeAssertion())
    vi.stubGlobal('navigator', { credentials: { get } })
    installCommandRoutes()

    startCommand()

    // The confirm step shows the resolved target count and the content before any tap.
    await waitFor(() =>
      expect(screen.getByTestId('run-command-confirm-count')).toHaveTextContent('2 stewards'),
    )
    expect(screen.getByTestId('run-command-confirm-content')).toHaveTextContent('hostname')
    expect(get).not.toHaveBeenCalled()
    expect(callsTo('/runs/command')).toHaveLength(0)

    fireEvent.click(screen.getByTestId('run-command-confirm-btn'))
    await waitFor(() => expect(screen.getByTestId('run-status')).toBeInTheDocument())

    const order = fetchMock.mock.calls.map((c) => String(c[0]))
    const begin = order.findIndex((u) => u.includes('/sign/begin'))
    const finish = order.findIndex((u) => u.includes('/sign/finish'))
    const post = order.findIndex((u) => u.includes('/runs/command'))
    expect(begin).toBeGreaterThanOrEqual(0)
    expect(finish).toBeGreaterThan(begin)
    expect(post).toBeGreaterThan(finish)

    const beginBody = bodyOf('/sign/begin')
    expect(beginBody).toEqual({ selector: 'tag:prod', content: btoa('hostname'), shell: 'pwsh' })

    const posted = bodyOf('/runs/command')
    expect(posted).toEqual({
      target: 'tag:prod',
      content: btoa('hostname'),
      shell: 'pwsh',
      targets: BEGIN.envelope.targets,
      nonce: BEGIN.envelope.nonce,
      expires_at: BEGIN.envelope.expires_at,
      webauthn: FINISH,
    })
  })

  it('posts nothing when the passkey prompt is cancelled', async () => {
    const get = vi.fn().mockRejectedValue(new DOMException('cancelled', 'NotAllowedError'))
    vi.stubGlobal('navigator', { credentials: { get } })
    installCommandRoutes()

    startCommand()
    await waitFor(() => expect(screen.getByTestId('run-command-confirm-btn')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('run-command-confirm-btn'))

    await waitFor(() => expect(screen.getByTestId('run-error')).toHaveTextContent(/cancelled/i))
    expect(get).toHaveBeenCalledTimes(1)
    expect(callsTo('/sign/finish')).toHaveLength(0)
    expect(callsTo('/runs/command')).toHaveLength(0)
  })

  it('declining the confirm step never prompts for the passkey and posts nothing', async () => {
    const get = vi.fn().mockResolvedValue(makeAssertion())
    vi.stubGlobal('navigator', { credentials: { get } })
    installCommandRoutes()

    startCommand()
    await waitFor(() => expect(screen.getByRole('dialog')).toBeInTheDocument())
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }))

    await waitFor(() => expect(screen.getByTestId('run-error')).toBeInTheDocument())
    expect(get).not.toHaveBeenCalled()
    expect(callsTo('/runs/command')).toHaveLength(0)
  })
})

describe('RunPanel — pinned script version', () => {
  function mockRun(runRecord: Record<string, unknown>, jobs: Record<string, unknown>[]) {
    fetchMock.mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      if (url.includes('/api/v1/stewards')) return Promise.resolve(makeFleetResponse(2))
      if (url.includes('/api/v1/runs/script')) return Promise.resolve(makeRunScriptResponse('run-v'))
      if (url.includes('/api/v1/runs/run-v/jobs')) return Promise.resolve(jsonResponse(jobs))
      return Promise.resolve(
        jsonResponse({
          run_id: 'run-v',
          tenant_id: 'root',
          created_by: 'admin',
          created_at: '2026-01-01T00:00:00Z',
          status: 'completed',
          script_ref: 'script-1',
          shell: 'bash',
          job_count: jobs.length,
          completed_jobs: jobs.length,
          failed_jobs: 0,
          ...runRecord,
        }),
      )
    })
  }

  async function startRun() {
    renderRunPanel()
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:prod' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('run-btn'))
    fireEvent.click(screen.getByTestId('run-confirm-btn'))
    await waitFor(() => expect(screen.getByTestId('run-jobs-table')).toBeInTheDocument())
  }

  it('shows the script version and content hash of the run and each job', async () => {
    mockRun(
      { script_version: '1.2.0', script_hash: '9f2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1a3b5d7f9c1e3a5b7d9f', script_version_requested: '' },
      [
        { job_id: 'job-1', run_id: 'run-v', device_id: 'steward-1', status: 'completed', exit_code: 0, script_version: '1.2.0', script_hash: '1a3c5e7f9b0d2f4a6c8e0a2c4e6f8b1d3f5a7c9e1b3d5f7a9c0e2a4c6e8f0b2d' },
        { job_id: 'job-2', run_id: 'run-v', device_id: 'steward-2', status: 'completed', exit_code: 0, script_version: '1.2.0', script_hash: '2b4d6f8a0c1e3a5b7d9f1c3e5a7b9d0f2a4c6e8b0d1f3a5c7e9a1c3e5b7d9f0a' },
      ],
    )
    await startRun()

    expect(screen.getByTestId('run-script-version')).toBeVisible()
    expect(screen.getByTestId('run-script-version')).toHaveTextContent('1.2.0')
    expect(screen.getByTestId('run-script-hash')).toBeVisible()
    expect(screen.getByTestId('run-script-hash')).toHaveTextContent('9f2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1a3b5d7f9c1e3a5b7d9f')
    expect(screen.getByTestId('run-script-hash')).toHaveStyle({ wordBreak: 'break-all', whiteSpace: 'normal' })
    const table = screen.getByTestId('run-jobs-table')
    expect(within(table).getByRole('columnheader', { name: 'Version' })).toBeInTheDocument()
    expect(within(table).getByRole('columnheader', { name: 'Hash' })).toBeInTheDocument()
    expect(screen.getAllByTestId('run-job-version').map((e) => e.textContent)).toEqual(['1.2.0', '1.2.0'])
    expect(screen.getAllByTestId('run-job-hash').map((e) => e.textContent)).toEqual([
      '1a3c5e7f9b0d2f4a6c8e0a2c4e6f8b1d3f5a7c9e1b3d5f7a9c0e2a4c6e8f0b2d',
      '2b4d6f8a0c1e3a5b7d9f1c3e5a7b9d0f2a4c6e8b0d1f3a5c7e9a1c3e5b7d9f0a',
    ])
    for (const cell of [...screen.getAllByTestId('run-job-version'), ...screen.getAllByTestId('run-job-hash')]) {
      expect(cell).toBeVisible()
    }
    for (const cell of screen.getAllByTestId('run-job-hash')) {
      expect(cell).toHaveStyle({ wordBreak: 'break-all', whiteSpace: 'normal' })
    }
  })

  it('renders no version or hash elements when the run and jobs carry none', async () => {
    mockRun({}, [
      { job_id: 'job-1', run_id: 'run-v', device_id: 'steward-1', status: 'completed', exit_code: 0 },
    ])
    await startRun()

    expect(screen.getByTestId('run-status')).toBeInTheDocument()
    expect(screen.queryByTestId('run-script-version')).not.toBeInTheDocument()
    expect(screen.queryByTestId('run-script-hash')).not.toBeInTheDocument()
    expect(screen.queryByTestId('run-job-version')).not.toBeInTheDocument()
    expect(screen.queryByTestId('run-job-hash')).not.toBeInTheDocument()
    const table = screen.getByTestId('run-jobs-table')
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      'Steward',
      'Status',
      'Exit code',
      'Output',
      'Stderr',
    ])
  })
})

// ── Per-action passkey tap (Issue #5416) [REQUIRED] ──────────────────────────

describe('RunPanel — presence step-up on POST /api/v1/runs/script [REQUIRED]', () => {
  it('opens the step-up modal on a presence="required" challenge and retries with the minted token', async () => {
    const credential = {
      id: 'cred-id',
      type: 'public-key',
      rawId: new TextEncoder().encode('cred-id').buffer,
      response: {
        clientDataJSON: new TextEncoder().encode('{"type":"webauthn.get"}').buffer,
        authenticatorData: new TextEncoder().encode('authenticator-data').buffer,
        signature: new TextEncoder().encode('signature').buffer,
        userHandle: null,
      },
      getClientExtensionResults: () => ({}),
      authenticatorAttachment: null,
      toJSON: () => ({}),
    }
    vi.stubGlobal('navigator', { credentials: { get: vi.fn().mockResolvedValue(credential) } })

    const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json', ...headers },
      })
    const envelope = (data: unknown) => ({ data, timestamp: new Date().toISOString() })

    let runPosts = 0
    fetchMock.mockImplementation((input, init) => {
      const url = String(input)
      if (url.includes('/api/v1/fleet') || url.includes('stewards')) {
        return Promise.resolve(makeFleetResponse(2))
      }
      if (url.includes('presence/begin')) {
        return Promise.resolve(
          json(
            200,
            envelope({
              publicKey: {
                challenge: 'Y2hhbGxlbmdl',
                timeout: 60000,
                rpId: 'localhost',
                allowCredentials: [{ type: 'public-key', id: 'Y3JlZA', transports: ['internal'] }],
                userVerification: 'required',
              },
            }),
          ),
        )
      }
      if (url.includes('presence/finish')) {
        return Promise.resolve(json(200, envelope({ presence_token: 'tap-token-1', expires_in: 30 })))
      }
      if (url === '/api/v1/runs/script') {
        runPosts++
        const minted = ['tap-token-1'].includes(new Headers(init?.headers).get('X-Presence-Token') ?? '')
        if (minted) return Promise.resolve(makeRunScriptResponse('run-tap'))
        return Promise.resolve(
          json(
            401,
            { error: 'step_up_required', required_assurance: 'strong', presence_required: true },
            {
              'WWW-Authenticate':
                'CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="steward:execute-scripts"',
            },
          ),
        )
      }
      return Promise.resolve(makeRunStatusResponse('run-tap', 'completed'))
    })

    renderRunPanel()
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'id:steward-1' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())
    fireEvent.click(screen.getByTestId('run-btn'))
    fireEvent.click(screen.getByTestId('run-confirm-btn'))

    await waitFor(() => expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument())
    expect(runPosts).toBe(1)

    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    fireEvent.click(screen.getByTestId('step-up-verify-btn'))

    await waitFor(() => expect(runPosts).toBe(2))
    await waitFor(() => expect(screen.queryByTestId('step-up-overlay')).not.toBeInTheDocument())
  })
})

// ── Script version (confirm step shows it, request names it) ──────────────────

async function resolveTargets(total: number) {
  fetchMock.mockResolvedValueOnce(makeFleetResponse(total))
  fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
    target: { value: 'id:steward-1' },
  })
  fireEvent.click(screen.getByTestId('resolve-btn'))
  await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())
}

describe('RunPanel — script version', () => {
  const versioned = () =>
    makeScript({
      version: { major: 1, minor: 2, patch: 3, prerelease: 'rc.1', build_meta: 'b7' },
    })

  it('confirm step shows the version without build metadata', async () => {
    renderRunPanel(versioned())
    await resolveTargets(2)
    fireEvent.click(screen.getByTestId('run-btn'))
    expect(screen.getByTestId('run-confirm-version')).toHaveTextContent(/^1\.2\.3-rc\.1$/)
  })

  it('request body script_version equals the version shown in the dialog', async () => {
    renderRunPanel(versioned())
    await resolveTargets(2)
    fetchMock.mockResolvedValueOnce(makeRunScriptResponse('run-v'))
    fetchMock.mockResolvedValue(makeRunStatusResponse('run-v', 'completed'))
    fireEvent.click(screen.getByTestId('run-btn'))
    const shown = screen.getByTestId('run-confirm-version').textContent
    fireEvent.click(screen.getByTestId('run-confirm-btn'))
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(2))

    const init = fetchMock.mock.calls[1]![1]!
    const body = JSON.parse(init.body as string) as Record<string, unknown>
    expect(body.script_version).toBe('1.2.3-rc.1')
    expect(body.script_version).toBe(shown)
  })

  it('sends the script and version that were shown even if the script changes under the dialog', async () => {
    const { rerender } = renderRunPanel(versioned())
    await resolveTargets(2)
    fetchMock.mockResolvedValueOnce(makeRunScriptResponse('run-v'))
    fetchMock.mockResolvedValue(makeRunStatusResponse('run-v', 'completed'))
    fireEvent.click(screen.getByTestId('run-btn'))
    expect(screen.getByTestId('run-confirm-version')).toHaveTextContent('1.2.3-rc.1')

    const newer = makeScript({
      id: 'script-2',
      name: 'Other Script',
      version: { major: 2, minor: 0, patch: 0, prerelease: '', build_meta: '' },
    })
    rerender(
      <MemoryRouter>
        <AuthProvider>
          <RunPanel script={newer} onClose={vi.fn()} />
        </AuthProvider>
      </MemoryRouter>,
    )
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByTestId('run-confirm-version')).toHaveTextContent('1.2.3-rc.1')
    expect(within(dialog).getByText('Test Script')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('run-confirm-btn'))
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(2))
    const post = fetchMock.mock.calls.find((c) => c[0] === '/api/v1/runs/script')!
    const body = JSON.parse(post[1]!.body as string) as Record<string, unknown>
    expect(body.script_id).toBe('script-1')
    expect(body.script_version).toBe('1.2.3-rc.1')
  })

  it('a script with no version cannot be run as a script', async () => {
    renderRunPanel(makeScript({ version: null }))
    await resolveTargets(2)
    expect(screen.getByTestId('run-no-version')).toBeInTheDocument()
    expect(screen.getByTestId('run-btn')).toBeDisabled()
    fireEvent.click(screen.getByTestId('run-btn'))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    const posts = fetchMock.mock.calls.filter((c) => c[0] === '/api/v1/runs/script')
    expect(posts).toHaveLength(0)
  })

  it('Run command mode still works for a script with no version', () => {
    renderRunPanel(makeScript({ version: null }))
    fireEvent.click(screen.getByTestId('mode-command-btn'))
    expect(screen.queryByTestId('run-no-version')).not.toBeInTheDocument()
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'id:steward-1' },
    })
    fireEvent.change(screen.getByTestId('command-content'), { target: { value: 'uptime' } })
    expect(screen.getByTestId('run-command-btn')).toBeEnabled()
  })
})
