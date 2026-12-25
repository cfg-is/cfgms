// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * RunPanel test suite (Issue #2988, AC: confirm-before-run gate).
 *
 * Key invariants tested:
 * 1. The panel shows the one-step workflow state of the script version; only a
 *    published one can be run, and Publish (save, passkey ceremony, list) is its own act.
 * 2. Nothing is executed without an explicit confirm step that shows the resolved
 *    target count and the workflow version [REQUIRED].
 * 3. Run now executes the exact workflow version with the targets and parameters as
 *    run inputs, waits for the run the execution names, and shows it in RunDetail.
 * 4. POST /api/v1/runs/script is never used.
 * 5. Run now is signed with one passkey tap (sign/begin with library_run, confirm,
 *    tap, sign/finish) and the proof is the execute's run_signature; a declined,
 *    cancelled or mismatching signature sends no execute.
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
    run_pick: false,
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

function renderRunPanel(script = makeScript(), onClose = vi.fn()) {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <RunPanel script={script} onClose={onClose} />
      </AuthProvider>
    </MemoryRouter>,
  )
}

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

// ── Run now through the one-step workflow (Epic #6900) ────────────────────────

const WF_ID = 'script-run-script-1'
const EXEC_ID = 'exec_1'

function runWorkflow(state: string, version = '1.0.0') {
  return { state, workflow_id: WF_ID, workflow_version: version, content_hash: 'hash-1' }
}

interface ScriptRoutes {
  /** The run-workflow states GET answers, in order; the last repeats. */
  states?: Record<string, unknown>[]
  fleetTotal?: number
  /** The execute answer; default 202 with EXEC_ID. */
  execute?: (init: RequestInit | undefined) => Response
  /** The execution reads, in order; the last repeats. */
  executions?: Record<string, unknown>[]
  run?: Record<string, unknown>
  jobs?: Record<string, unknown>[]
  scriptPerms?: Record<string, unknown>
  workflowPerms?: Record<string, unknown>
  /** Libraries holding the script: a run-workflow read without ?origin= naming one is a 409. */
  holders?: string[]
  /** Changes what sign/begin says is being signed (and its shell). */
  content?: (content: Record<string, unknown>) => Record<string, unknown>
  shell?: string
  /** The sign/begin answer in place of the envelope. */
  begin?: () => Response
}

function utf8Base64(text: string): string {
  return btoa(String.fromCharCode(...new TextEncoder().encode(text)))
}

/** The stubbed passkey prompt of the current test. */
let getCredential: ReturnType<typeof vi.fn>

function plainJson(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
}

function installScriptRoutes(r: ScriptRoutes = {}) {
  const states = r.states ?? [runWorkflow('published')]
  const executions = r.executions ?? [{ id: EXEC_ID, status: 'completed', variables: { run_id: 'run-wf' } }]
  let stateReads = 0
  let execReads = 0
  getCredential = vi.fn().mockResolvedValue(makeAssertion())
  vi.stubGlobal('navigator', { credentials: { get: getCredential } })
  fetchMock.mockImplementation((input, init) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    if (url.includes('/run-workflow')) {
      if (r.holders && !r.holders.includes(new URL(url, 'http://x').searchParams.get('origin') ?? '')) {
        return Promise.resolve(
          plainJson({ error: 'the name does not resolve to one library', code: 'WORKFLOW_NAME_AMBIGUOUS', holders: r.holders }, 409),
        )
      }
      return Promise.resolve(jsonResponse(states[Math.min(stateReads++, states.length - 1)]))
    }
    if (url.includes('/operator-payload/sign/begin')) {
      if (r.begin) return Promise.resolve(r.begin())
      const run = (JSON.parse(String(init?.body)) as { library_run: { script_id: string; parameters: Record<string, string> } })
        .library_run
      const content = { v: 1, script_id: run.script_id, script_sha256: 'ab', shell: 'bash', parameters: run.parameters }
      return Promise.resolve(
        jsonResponse({
          assertion: BEGIN.assertion,
          envelope: {
            ...BEGIN.envelope,
            targets: Array.from({ length: r.fleetTotal ?? 2 }, (_, i) => `steward-${i + 1}`),
            shell: r.shell ?? 'library-script-run',
            content: utf8Base64(JSON.stringify(r.content ? r.content(content) : content)),
          },
        }),
      )
    }
    if (url.includes('/operator-payload/sign/finish')) return Promise.resolve(jsonResponse(FINISH))
    if (url.startsWith('/api/v1/stewards')) return Promise.resolve(makeFleetResponse(r.fleetTotal ?? 2))
    if (/\/execute(\?|$)/.test(url)) {
      if (r.execute) return Promise.resolve(r.execute(init))
      return Promise.resolve(plainJson({ execution_id: EXEC_ID, workflow_name: WF_ID, status: 'running' }, 202))
    }
    if (url.includes(`/executions/${EXEC_ID}`)) {
      return Promise.resolve(plainJson(executions[Math.min(execReads++, executions.length - 1)]))
    }
    if (url.includes('/scripts/script-1/versions/1.0.0/permissions')) {
      return Promise.resolve(jsonResponse(r.scriptPerms ?? { script_id: 'script-1', version: '1.0.0', state: 'received', items: [], basic_set: [], effective: [], revision: 0, approval_hash: 'sa' }))
    }
    if (url.includes(`/workflows/${WF_ID}/versions/1.0.0/permissions`)) {
      if (method === 'PUT') {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>
        return Promise.resolve(jsonResponse({ ...r.workflowPerms, state: 'edited', items: body.items, revision: 1 }))
      }
      return Promise.resolve(jsonResponse(r.workflowPerms))
    }
    if (url.includes('/runs/run-wf/jobs')) return Promise.resolve(jsonResponse(r.jobs ?? []))
    if (url.includes('/runs/run-wf')) {
      return Promise.resolve(
        jsonResponse({
          run_id: 'run-wf',
          status: 'running',
          job_count: 2,
          completed_jobs: 0,
          failed_jobs: 0,
          workflow_execution_id: EXEC_ID,
          workflow_name: WF_ID,
          ...r.run,
        }),
      )
    }
    if (url === '/api/v1/runs/script') return Promise.resolve(plainJson({ error: 'not used' }, 410))
    return Promise.resolve(jsonResponse({}))
  })
}

async function resolveAndConfirm(selector = 'tag:prod') {
  fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
    target: { value: selector },
  })
  fireEvent.click(screen.getByTestId('resolve-btn'))
  await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())
  await waitFor(() => expect(screen.getByTestId('run-btn')).toBeEnabled())
  fireEvent.click(screen.getByTestId('run-btn'))
  await screen.findByRole('dialog')
}

function executeCalls() {
  return fetchMock.mock.calls.filter((c) => /\/execute(\?|$)/.test(String(c[0])))
}

describe('RunPanel — the run workflow state', () => {
  it('reads the state of the picked script version and shows it', async () => {
    installScriptRoutes()
    renderRunPanel()
    await waitFor(() =>
      expect(screen.getByTestId('run-workflow-state')).toHaveTextContent(
        `Runs through workflow ${WF_ID} version 1.0.0: published — ready to run`,
      ),
    )
    expect(callsTo('/api/v1/scripts/script-1/versions/1.0.0/run-workflow')).toHaveLength(1)
    expect(screen.queryByTestId('run-workflow-publish-btn')).not.toBeInTheDocument()
  })

  it('an unpublished version says so, offers no publish and cannot be run', async () => {
    installScriptRoutes({ states: [runWorkflow('unpublished')] })
    renderRunPanel()
    await waitFor(() =>
      expect(screen.getByTestId('run-workflow-state')).toHaveTextContent(
        'has not been published or approved by a person with a tap',
      ),
    )
    expect(screen.queryByTestId('run-workflow-publish-btn')).not.toBeInTheDocument()
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:prod' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())
    expect(screen.getByTestId('run-btn')).toBeDisabled()
    expect(executeCalls()).toHaveLength(0)
  })

  it('refuses an answer about another workflow version', async () => {
    installScriptRoutes({ states: [runWorkflow('published', '9.9.9')] })
    renderRunPanel()
    await waitFor(() => expect(screen.getByTestId('run-workflow-error')).toHaveTextContent('another workflow version'))
    expect(screen.queryByTestId('run-workflow-state')).not.toBeInTheDocument()
  })
})

describe('RunPanel — Run now [REQUIRED]', () => {
  it('shows the signed count and the workflow in the confirm step before any tap', async () => {
    installScriptRoutes({ fleetTotal: 5 })
    renderRunPanel()
    await resolveAndConfirm()
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByTestId('run-confirm-count')).toHaveTextContent('5 stewards')
    expect(screen.getByTestId('run-confirm-workflow')).toHaveTextContent(`${WF_ID} version 1.0.0`)
    expect(getCredential).not.toHaveBeenCalled()
    expect(executeCalls()).toHaveLength(0)
  })

  it('cancelling the confirm step runs nothing', async () => {
    installScriptRoutes()
    renderRunPanel()
    await resolveAndConfirm()
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: /cancel/i }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('run-btn')).toBeEnabled())
    expect(getCredential).not.toHaveBeenCalled()
    expect(callsTo('/sign/finish')).toHaveLength(0)
    expect(executeCalls()).toHaveLength(0)
    expect(screen.queryByTestId('run-error')).not.toBeInTheDocument()
  })

  it('executes the exact version with the targets and parameters as run inputs, then shows the run', async () => {
    installScriptRoutes({
      jobs: [{ job_id: 'job-1', run_id: 'run-wf', device_id: 'steward-1', status: 'completed', exit_code: 0 }],
    })
    renderRunPanel(
      makeScript({
        parameters: [
          { name: 'timeout', description: 'Timeout', type: 'int', required: true },
          { name: 'env', description: 'Environment', type: 'string', required: false },
          { name: 'unset', description: 'Left empty', type: 'string', required: false },
        ],
      }),
    )
    fireEvent.change(screen.getByRole('textbox', { name: /^timeout$/i }), { target: { value: '30' } })
    fireEvent.change(screen.getByRole('textbox', { name: /^env$/i }), { target: { value: ' production ' } })
    await resolveAndConfirm('id:steward-1')
    fireEvent.click(screen.getByTestId('run-confirm-btn'))

    const detail = await screen.findByTestId('run-detail')
    expect(await within(detail).findByTestId('run-status')).toHaveTextContent('run-wf')
    expect(within(detail).getByTestId('run-workflow-execution')).toHaveTextContent(`Workflow: ${WF_ID} · execution ${EXEC_ID}`)
    expect(await within(detail).findByTestId('run-cancel-btn')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('run-job-row')).toBeInTheDocument())

    const calls = executeCalls()
    expect(calls).toHaveLength(1)
    expect(calls[0]![0]).toBe(`/api/v1/workflows/${WF_ID}/execute`)
    expect(JSON.parse(String(calls[0]![1]!.body))).toEqual({
      variables: {},
      version: '1.0.0',
      content_hash: 'hash-1',
      inputs: { targets: 'id:steward-1', param_timeout: '30', param_env: 'production' },
      run_signature: {
        targets: ['steward-1', 'steward-2'],
        nonce: BEGIN.envelope.nonce,
        expires_at: BEGIN.envelope.expires_at,
        webauthn: FINISH,
      },
    })
    expect(bodyOf('/sign/begin')).toEqual({
      selector: 'id:steward-1',
      library_run: { script_id: 'script-1', version: '1.0.0', parameters: { timeout: '30', env: 'production' } },
    })
    expect(callsTo('/sign/begin')).toHaveLength(1)
    expect(callsTo('/sign/finish')).toHaveLength(1)
    expect(getCredential).toHaveBeenCalledTimes(1)
    const order = fetchMock.mock.calls.map((c) => String(c[0]))
    const at = (part: string) => order.findIndex((u) => u.includes(part))
    expect(at('/sign/finish')).toBeGreaterThan(at('/sign/begin'))
    expect(at('/execute')).toBeGreaterThan(at('/sign/finish'))
    expect(callsTo('/api/v1/runs/script')).toHaveLength(0)
  })

  it('waits for the execution to name its run', async () => {
    installScriptRoutes({
      executions: [
        { id: EXEC_ID, status: 'running', variables: {} },
        { id: EXEC_ID, status: 'completed', variables: { run_id: 'run-wf' } },
      ],
    })
    renderRunPanel()
    await resolveAndConfirm()
    fireEvent.click(screen.getByTestId('run-confirm-btn'))
    await waitFor(() => expect(screen.getByTestId('run-waiting')).toHaveTextContent(EXEC_ID))
    await waitFor(() => expect(screen.getByTestId('run-detail')).toBeInTheDocument(), { timeout: 3000 })
    expect(callsTo(`/executions/${EXEC_ID}`).length).toBeGreaterThanOrEqual(2)
  })

  it('an execution that ends without a run shows why', async () => {
    installScriptRoutes({
      executions: [{ id: EXEC_ID, status: 'failed', error: 'the targets matched no device in the run tenant', variables: {} }],
    })
    renderRunPanel()
    await resolveAndConfirm()
    fireEvent.click(screen.getByTestId('run-confirm-btn'))
    await waitFor(() =>
      expect(screen.getByTestId('run-error')).toHaveTextContent('The run did not start: the targets matched no device'),
    )
    expect(screen.queryByTestId('run-detail')).not.toBeInTheDocument()
  })

  it('shows the refusal of the execute with its field errors', async () => {
    installScriptRoutes({
      execute: () => plainJson({ error: 'invalid inputs', fields: [{ field: 'param_env', message: 'not declared' }] }, 400),
    })
    renderRunPanel()
    await resolveAndConfirm()
    fireEvent.click(screen.getByTestId('run-confirm-btn'))
    await waitFor(() => expect(screen.getByTestId('run-error')).toHaveTextContent('param_env: not declared'))
  })

  it('runs the script and version that were shown even if the script changes under the dialog', async () => {
    installScriptRoutes()
    const { rerender } = renderRunPanel(
      makeScript({ version: { major: 1, minor: 0, patch: 0, prerelease: '', build_meta: 'b7' } }),
    )
    await resolveAndConfirm()
    expect(screen.getByTestId('run-confirm-version')).toHaveTextContent(/^1\.0\.0$/)
    rerender(
      <MemoryRouter>
        <AuthProvider>
          <RunPanel
            script={makeScript({ id: 'script-2', name: 'Other', version: { major: 2, minor: 0, patch: 0, prerelease: '', build_meta: '' } })}
            onClose={vi.fn()}
          />
        </AuthProvider>
      </MemoryRouter>,
    )
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByText('Test Script')).toBeInTheDocument()
    fireEvent.click(screen.getByTestId('run-confirm-btn'))
    await waitFor(() => expect(executeCalls()).toHaveLength(1))
    expect(executeCalls()[0]![0]).toBe(`/api/v1/workflows/${WF_ID}/execute`)
    expect(JSON.parse(String(executeCalls()[0]![1]!.body)).version).toBe('1.0.0')
  })

  it('a script with no version cannot be run as a script and reads no state', async () => {
    installScriptRoutes()
    renderRunPanel(makeScript({ version: null }))
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:prod' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())
    expect(screen.getByTestId('run-no-version')).toBeInTheDocument()
    expect(screen.getByTestId('run-btn')).toBeDisabled()
    expect(callsTo('/run-workflow')).toHaveLength(0)
  })

  it('Run command mode still works for a script with no version', () => {
    fetchMock.mockReturnValue(new Promise(() => {}))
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

describe('RunPanel — a person with workflow:execute only', () => {
  it('an execution read refused with 403 says the run started and shows the execution id, not a failure', async () => {
    installScriptRoutes()
    const base = fetchMock.getMockImplementation()!
    fetchMock.mockImplementation((input, init) => {
      if (String(input).includes(`/executions/${EXEC_ID}`)) {
        return Promise.resolve(plainJson({ error: 'forbidden', code: 'FORBIDDEN' }, 403))
      }
      return base(input, init)
    })
    renderRunPanel()
    await resolveAndConfirm()
    fireEvent.click(screen.getByTestId('run-confirm-btn'))

    const note = await screen.findByTestId('run-started-unfollowed')
    expect(note).toHaveTextContent('The run started')
    expect(note).toHaveTextContent(EXEC_ID)
    expect(note).toHaveTextContent('workflow:read')
    expect(screen.queryByTestId('run-error')).not.toBeInTheDocument()
    expect(screen.queryByTestId('run-detail')).not.toBeInTheDocument()
    expect(executeCalls()).toHaveLength(1)
  })

  it('a refused steward listing (403) does not block the run: the confirm shows the signed count', async () => {
    installScriptRoutes()
    const base = fetchMock.getMockImplementation()!
    fetchMock.mockImplementation((input, init) => {
      if (String(input).startsWith('/api/v1/stewards')) {
        return Promise.resolve(plainJson({ error: 'forbidden' }, 403))
      }
      return base(input, init)
    })
    renderRunPanel()
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), { target: { value: 'tag:prod' } })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-resolve-unavailable')).toBeInTheDocument())
    expect(screen.queryByTestId('run-resolve-error')).not.toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('run-btn')).toBeEnabled())
    fireEvent.click(screen.getByTestId('run-btn'))
    expect(await screen.findByTestId('run-confirm-count')).toHaveTextContent('2 stewards will execute this script')
    expect(executeCalls()).toHaveLength(0)
  })

  it('reads the run state with no script:admin read and an unpublished version cannot be run', async () => {
    installScriptRoutes({ states: [runWorkflow('unpublished')] })
    renderRunPanel(makeScript({ run_pick: true, author: '', tags: [], platform: [] }))
    await waitFor(() => expect(screen.getByTestId('run-workflow-state')).toHaveTextContent('has not been published'))
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), { target: { value: 'tag:prod' } })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())
    expect(screen.getByTestId('run-btn')).toBeDisabled()
    expect(callsTo('/permissions')).toHaveLength(0)
  })
})

describe('RunPanel — a script held by two libraries', () => {
  it('shows the holders, reads and runs with the library picked as ?origin=', async () => {
    installScriptRoutes({ holders: ['acme-corp', 'msp-a'] })
    renderRunPanel()

    const pick = await screen.findByTestId('run-origin')
    expect(within(pick).getAllByRole('option').map((o) => o.textContent)).toEqual([
      'Pick the library that holds the script',
      'acme-corp',
      'msp-a',
    ])
    expect(screen.getByTestId('run-workflow-error')).toHaveTextContent('More than one library')
    expect(screen.queryByTestId('run-workflow-state')).not.toBeInTheDocument()

    fireEvent.change(pick, { target: { value: 'msp-a' } })
    await waitFor(() => expect(screen.getByTestId('run-workflow-state')).toBeInTheDocument())
    expect(callsTo('/api/v1/scripts/script-1/versions/1.0.0/run-workflow?origin=msp-a')).toHaveLength(1)
    expect(screen.getByTestId('run-origin')).toBeInTheDocument()

    await resolveAndConfirm('tag:prod')
    fireEvent.click(screen.getByTestId('run-confirm-btn'))
    await screen.findByTestId('run-detail')
    expect(callsTo('/sign/begin')[0]![0]).toBe('/api/v1/operator-payload/sign/begin?origin=msp-a')
    expect(executeCalls()).toHaveLength(1)
    expect(executeCalls()[0]![0]).toBe(`/api/v1/workflows/${WF_ID}/execute?origin=msp-a`)
  })
})

// ── The person's run signature (Epic #6900) ───────────────────────────────────

describe('RunPanel — run now signature [REQUIRED]', () => {
  const env = [{ name: 'env', description: 'Environment', type: 'string', required: false }]

  async function confirmRun(routes: ScriptRoutes, value = 'prod') {
    installScriptRoutes(routes)
    renderRunPanel(makeScript({ parameters: [...env, { name: 'region', description: '', type: 'string', required: false }] }))
    fireEvent.change(screen.getByRole('textbox', { name: /^env$/i }), { target: { value } })
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), { target: { value: 'tag:prod' } })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-btn')).toBeEnabled())
    fireEvent.click(screen.getByTestId('run-btn'))
  }

  async function expectNothingRun(sentence: string | RegExp) {
    await waitFor(() => expect(screen.getByTestId('run-error')).toHaveTextContent(sentence))
    expect(executeCalls()).toHaveLength(0)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  }

  it('shows the signed values, defaults and controller-filled names before the tap', async () => {
    await confirmRun(
      { content: (c) => ({ ...c, parameters: { env: 'prod é' }, controller_parameters: ['region'] }) },
      'prod é',
    )
    expect(await screen.findByTestId('run-confirm-params')).toHaveTextContent('env = prod é')
    expect(screen.getByTestId('run-confirm-controller-params')).toHaveTextContent('region')
  })

  it.each<[string, ScriptRoutes]>([
    ['another script', { content: (c) => ({ ...c, script_id: 'script-2' }) }],
    ['a changed value', { content: (c) => ({ ...c, parameters: { env: 'dev' } }) }],
    ['a dropped value', { content: (c) => ({ ...c, parameters: {} }) }],
    ['an undeclared value', { content: (c) => ({ ...c, parameters: { env: 'prod', extra: 'x' } }) }],
    ['an entered value left to the controller', { content: (c) => ({ ...c, controller_parameters: ['env'] }) }],
    ['another shell', { shell: 'bash' }],
  ])('refuses content that names %s, with no tap and nothing sent', async (_name, routes) => {
    await confirmRun(routes)
    await expectNothingRun('is not the run you entered')
    expect(getCredential).not.toHaveBeenCalled()
    expect(callsTo('/sign/finish')).toHaveLength(0)
  })

  it('a cancelled passkey prompt runs nothing and says so', async () => {
    await confirmRun({})
    getCredential.mockRejectedValue(new DOMException('cancelled', 'NotAllowedError'))
    fireEvent.click(await screen.findByTestId('run-confirm-btn'))
    await expectNothingRun('Passkey prompt cancelled — nothing was run')
    expect(callsTo('/sign/finish')).toHaveLength(0)
  })

  it('an account with no passkey is told one is needed', async () => {
    await confirmRun({ begin: () => plainJson({ error: { code: 'NO_CREDENTIALS', message: 'none' } }, 409) })
    await expectNothingRun('A passkey is needed to run a script')
    expect(getCredential).not.toHaveBeenCalled()
  })

  it("shows the controller's sentence when it refuses to build the run", async () => {
    await confirmRun({ begin: () => plainJson({ error: 'selector matched no stewards', code: 'NO_TARGETS_MATCHED' }, 400) })
    await expectNothingRun('Signing failed — selector matched no stewards')
  })

  it.each([
    ['RUN_SIGNATURE_REQUIRED', 400, 'this run needs your passkey signature'],
    ['INVALID_RUN_SIGNATURE', 400, 'the run signature was malformed'],
    ['RUN_SIGNATURE_EXPIRED', 400, 'your signature for this run expired'],
    ['RUN_SIGNATURE_NOT_VERIFIED', 400, 'your signature does not match this run'],
    ['RUN_SIGNATURE_NONCE_USED', 409, 'this signature was already used'],
    ['RUN_SIGNATURE_NOT_ALLOWED', 403, 'this sign-in may not sign this run'],
  ])('%s shows its sentence', async (code, status, sentence) => {
    await confirmRun({ execute: () => plainJson({ error: 'server text', code }, status) })
    fireEvent.click(await screen.findByTestId('run-confirm-btn'))
    await waitFor(() => expect(screen.getByTestId('run-error')).toHaveTextContent(`Nothing was run: ${sentence}`))
    expect(executeCalls()).toHaveLength(1)
  })
})

// A tenant assurance policy may still require presence for workflow:execute.
describe('RunPanel — presence step-up on the execute [REQUIRED]', () => {
  it('opens the step-up modal on a presence="required" challenge and retries with the minted token', async () => {
    let posts = 0
    installScriptRoutes({
      execute: (init) => {
        posts++
        if (new Headers(init?.headers).get('X-Presence-Token') === 'tap-token-1') {
          return plainJson({ execution_id: EXEC_ID, workflow_name: WF_ID, status: 'running' }, 202)
        }
        return plainJson({ error: 'step_up_required' }, 401, {
          'WWW-Authenticate':
            'CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="workflow:execute"',
        })
      },
    })
    const inner = fetchMock.getMockImplementation()!
    fetchMock.mockImplementation((input, init) => {
      const url = String(input)
      if (url.includes('presence/begin')) {
        return Promise.resolve(
          jsonResponse({
            publicKey: {
              challenge: 'Y2hhbGxlbmdl',
              timeout: 60000,
              rpId: 'localhost',
              allowCredentials: [{ type: 'public-key', id: 'Y3JlZA', transports: ['internal'] }],
              userVerification: 'required',
            },
          }),
        )
      }
      if (url.includes('presence/finish')) return Promise.resolve(jsonResponse({ presence_token: 'tap-token-1', expires_in: 30 }))
      return inner(input, init)
    })

    renderRunPanel()
    await resolveAndConfirm()
    fireEvent.click(screen.getByTestId('run-confirm-btn'))

    await waitFor(() => expect(screen.getByTestId('step-up-overlay')).toBeInTheDocument())
    expect(posts).toBe(1)
    await waitFor(() => screen.getByTestId('step-up-verify-btn'))
    fireEvent.click(screen.getByTestId('step-up-verify-btn'))

    await waitFor(() => expect(posts).toBe(2))
    await waitFor(() => expect(screen.getByTestId('run-detail')).toBeInTheDocument())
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
    renderRunPanel(
      makeScript({
        parameters: [
          { name: 'timeout', description: 'Timeout seconds', type: 'int', required: true },
          { name: 'env', description: 'Environment', type: 'string', required: false },
        ],
      }),
    )
    expect(screen.getByTestId('param-input-timeout')).toBeInTheDocument()
    expect(screen.getByTestId('param-input-env')).toBeInTheDocument()
  })

  it('shows resolve error when fleet query fails', async () => {
    installScriptRoutes()
    const inner = fetchMock.getMockImplementation()!
    fetchMock.mockImplementation((input, init) =>
      String(input).startsWith('/api/v1/stewards')
        ? Promise.resolve(new Response('{}', { status: 500 }))
        : inner(input, init),
    )
    renderRunPanel()
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'name:web*' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-resolve-error')).toBeInTheDocument())
    expect(screen.queryByTestId('run-target-count')).not.toBeInTheDocument()
  })

  it('clears resolved count when selector changes', async () => {
    installScriptRoutes()
    renderRunPanel()
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:prod' },
    })
    fireEvent.click(screen.getByTestId('resolve-btn'))
    await waitFor(() => expect(screen.getByTestId('run-target-count')).toBeInTheDocument())
    fireEvent.change(screen.getByRole('textbox', { name: /target selector/i }), {
      target: { value: 'tag:staging' },
    })
    expect(screen.queryByTestId('run-target-count')).not.toBeInTheDocument()
    expect(screen.getByTestId('run-btn')).toBeDisabled()
  })
})
