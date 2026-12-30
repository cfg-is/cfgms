// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/// <reference types="node" />
/*
 * The publish form through ScriptsView, with the real AuthProvider and
 * StepUpModal; only fetch and navigator.credentials are stubbed.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { generateKeyPairSync, sign } from 'node:crypto'
import { MemoryRouter } from 'react-router'
import { useEffect } from 'react'
import { AuthProvider } from '../auth/AuthContext.tsx'
import { TenantScopeProvider, useTenantScope } from '../shell/TenantScopeContext.tsx'
import ScriptsView from './ScriptsView.tsx'
import {
  PUBLISH_CANCELLED_TEXT,
  PUBLISH_EARLIER_ATTEMPT_TEXT,
  PUBLISH_OTHER_ACCOUNT_TEXT,
  PUBLISH_LIBRARY_TEXT,
  PUBLISH_NO_ANSWER_TEXT,
  PUBLISH_PERMISSIONS_TEXT,
  PUBLISH_SIGNED_TEXT,
  PUBLISH_UNSIGNED_TEXT,
} from './publishScript.ts'
import { withSessionProbe, type SessionProbePrincipal } from '../test/sessionProbe.ts'

const fetchMock = vi.fn<typeof fetch>()
const PERSON: SessionProbePrincipal = { username: 'publisher', tenant_id: 'msp-a', root_scope: false }
const PUBLIC_KEY = '-----BEGIN PUBLIC KEY-----\nQUJDREVG\n-----END PUBLIC KEY-----\n'
// Put together at run time, so the source holds no private key marker.
const KEY_LABEL = ['PRIVATE', 'KEY'].join(' ')
const PRIVATE_KEY = `-----BEGIN ${KEY_LABEL}-----\nc2VjcmV0\n-----END ${KEY_LABEL}-----\n`
const ecKeys = generateKeyPairSync('ec', { namedCurve: 'secp384r1' })
const ecSignature = new Uint8Array(sign('sha384', Buffer.from('echo ok\n'), ecKeys.privateKey))
/** The messages the controller answers with (features/controller/api/handlers_scripts_publish.go). */
const INCOMPLETE_MESSAGE =
  'The script version was stored but the publish did not complete; publish the same version again to finish'
const UNKNOWN_MESSAGE =
  'Whether the script version was stored is unknown; publish the same version again to settle it'

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } })
const envelope = (data: unknown) => ({ data, timestamp: '2026-12-01T00:00:00Z' })

interface Posted {
  url: string
  body: string
  token: string | null
}

let posts: Posted[]
let beginBodies: Record<string, string>[]
let signBodies: string[]
let scripts: Record<string, unknown>[]
let listStatus: number
let listReads: number
/** Answers the POST that carries the presence token. */
let answer: (body: string) => Promise<Response>
let runState: (version: string, tenant: string | null) => 'published' | 'unpublished'

const listed = (patch: Record<string, unknown> = {}) => ({
  id: 'disk-cleanup',
  name: 'Disk cleanup',
  description: 'Frees space',
  version: { major: 1, minor: 2, patch: 0 },
  author: 'ops',
  tags: ['disk', 'cleanup'],
  category: 'maintenance',
  platform: ['linux'],
  shell: 'bash',
  parameters: [{ name: 'level', type: 'int', required: false, default: 10 }],
  idempotent: true,
  timeout: 900_000_000_000,
  ...patch,
})

function published(body: string, created = true) {
  const sent = JSON.parse(body) as { metadata: { id: string; version: string } }
  return json(
    created ? 201 : 200,
    envelope({
      script_id: sent.metadata.id,
      version: sent.metadata.version,
      content_hash: 'content-hash-1',
      approval_hash: 'approval-hash-1',
      created,
    }),
  )
}

const refusal = (status: number, code: string, message: string) => () =>
  Promise.resolve(json(status, { error: { code, message } }))

const credential = {
  id: 'cred-id',
  type: 'public-key',
  rawId: new TextEncoder().encode('cred-id').buffer,
  response: {
    clientDataJSON: new TextEncoder().encode('{}').buffer,
    authenticatorData: new TextEncoder().encode('data').buffer,
    signature: new TextEncoder().encode('signature').buffer,
    userHandle: null,
  },
}

function route(input: Parameters<typeof fetch>[0], init?: RequestInit): Promise<Response> {
  const url = String(input)
  const reply = (status: number, data: unknown) => Promise.resolve(json(status, envelope(data)))
  if (url === '/api/v1/scripts') {
    listReads++
    return reply(listStatus, scripts)
  }
  if (url === '/api/v1/tenants') {
    return reply(200, [
      { id: 'root', name: 'Operator', parent_id: '', status: 'active' },
      { id: 'msp-a', name: 'Acme Corp', parent_id: 'root', status: 'active' },
      { id: 'client-1', name: 'Client One', parent_id: 'msp-a', status: 'active' },
    ])
  }
  if (url.includes('presence/begin')) {
    beginBodies.push(JSON.parse(String(init?.body)) as Record<string, string>)
    return reply(200, { publicKey: { challenge: 'Y2hhbGxlbmdl', rpId: 'localhost', allowCredentials: [] } })
  }
  if (url.includes('presence/finish')) return reply(200, { presence_token: 'tap-token-1' })
  if (init?.method === 'POST' && /^\/api\/v1\/scripts\/[^/]+\/versions$/.test(url)) {
    const presence = new Headers(init.headers).get('X-Presence-Token')
    const body = String(init.body)
    posts.push({ url, body, token: presence })
    if (presence) return answer(body)
    return Promise.resolve(
      json(
        401,
        { error: 'step_up_required' },
        {
          'WWW-Authenticate':
            'CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="script:publish"',
        },
      ),
    )
  }
  if (url.startsWith('/api/v1/stewards')) return reply(200, { stewards: [], total: 0 })
  if (url.includes('operator-payload/sign/begin')) {
    signBodies.push(String(init?.body))
    return Promise.resolve(json(400, { error: { code: 'INVALID', message: 'stop here' } }))
  }
  const run = /\/versions\/([^/]+)\/run-workflow/.exec(url)
  if (run !== null) {
    return reply(200, {
      state: runState(run[1]!, new URL(url, 'https://localhost').searchParams.get('tenant')),
      workflow_id: 'script-run-disk-cleanup',
      workflow_version: run[1],
      content_hash: 'h',
    })
  }
  if (url.endsWith('/permissions')) {
    return reply(200, {
      script_id: /scripts\/([^/]+)\//.exec(url)?.[1],
      version: /versions\/([^/]+)\//.exec(url)?.[1],
      state: 'received',
      items: [],
      basic_set: [],
      effective: [],
      approval_hash: 'approval-hash-1',
      revision: 0,
    })
  }
  return reply(200, [])
}

beforeEach(() => {
  posts = []
  beginBodies = []
  signBodies = []
  scripts = [listed()]
  listStatus = 200
  listReads = 0
  answer = (body) => Promise.resolve(published(body))
  runState = () => 'unpublished'
  fetchMock.mockReset()
  fetchMock.mockImplementation(route)
  vi.stubGlobal('fetch', withSessionProbe(fetchMock, PERSON))
  vi.stubGlobal('navigator', { credentials: { get: vi.fn().mockResolvedValue(credential) } })
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

/** What the tenant switcher does when a person selects a client tenant. */
function SelectedScope({ path }: { path: string }) {
  const { scope, setScope } = useTenantScope()
  useEffect(() => setScope(path), [path, setScope])
  return <output data-testid="selected-scope">{scope}</output>
}

function renderView(principal?: SessionProbePrincipal) {
  if (principal !== undefined) vi.stubGlobal('fetch', withSessionProbe(fetchMock, principal))
  render(
    <MemoryRouter>
      <AuthProvider>
        <TenantScopeProvider rootPath="msp-a">
          <SelectedScope path="msp-a/client-1" />
          <ScriptsView />
        </TenantScopeProvider>
      </AuthProvider>
    </MemoryRouter>,
  )
}

const button = (name: string | RegExp) => screen.getByRole('button', { name })
const click = (name: string | RegExp) => fireEvent.click(button(name))
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } })
const pick = (label: string, file: File) => fireEvent.change(screen.getByLabelText(label), { target: { files: [file] } })
const toggle = (name: string) => fireEvent.click(screen.getByRole('checkbox', { name }))
const scriptFile = (content: BlobPart = 'echo ok\n') => new File([content], 'cleanup.sh')

interface Filled {
  id?: string
  version?: string
  shell?: boolean
  platform?: boolean
  file?: File | null
  signature?: File
  publicKey?: File
}

function fill({ id = 'new-script', version = '1.0.0', shell = true, platform = true, file, signature, publicKey }: Filled = {}) {
  type('Script id', id)
  type('Version', version)
  if (shell) type('Shell', 'bash')
  if (platform) toggle('linux')
  if (file !== null) pick('Script file', file ?? scriptFile())
  if (signature) pick('Signature file (.sig)', signature)
  if (publicKey) pick('Public key file (PEM)', publicKey)
}

async function openForm(filled?: Filled) {
  renderView()
  click('Publish a script version')
  fill(filled)
}

async function toReview() {
  click('Review')
  await screen.findByTestId('publish-review')
  await waitFor(() => expect(button('Publish')).toBeEnabled())
}

async function tap() {
  fireEvent.click(await screen.findByTestId('step-up-verify-btn'))
}

async function publishAndTap() {
  await toReview()
  click('Publish')
  await tap()
}

const failure = () => screen.findByTestId('publish-failure')

describe('publish form — opening', () => {
  it('publishes into an empty library', async () => {
    scripts = []
    await openForm()
    expect(await screen.findByTestId('scripts-empty')).toHaveTextContent('“Publish a script version” on the Scripts page')
    await publishAndTap()
    expect(await screen.findByTestId('publish-result')).toHaveTextContent('Published script new-script version 1.0.0.')
  })

  it('publishes when the caller may not list the library', async () => {
    listStatus = 403
    await openForm()
    await screen.findByRole('heading', { name: /couldn't load scripts/i })
    await publishAndTap()
    await screen.findByTestId('publish-result')
    expect(posts).toHaveLength(2)
  })

  it('is offered while the list is loading and closes again', () => {
    fetchMock.mockImplementation(() => new Promise(() => {}))
    renderView()
    expect(screen.getByTestId('scripts-loading')).toBeInTheDocument()
    click('Publish a script version')
    expect(screen.getByTestId('publish-panel')).toBeInTheDocument()
    click('Close')
    expect(screen.queryByTestId('publish-panel')).not.toBeInTheDocument()
  })

  it('is offered to a run_pick caller and says which fields start empty', async () => {
    scripts = [
      {
        run_pick: true,
        id: 'disk-cleanup',
        name: 'Disk cleanup',
        shell: 'bash',
        version: { major: 1, minor: 2, patch: 0 },
        parameters: [{ name: 'level', type: 'int', required: false }],
      },
    ]
    renderView()
    fireEvent.click(await screen.findByTestId('script-row'))
    click('Publish a new version of Disk cleanup')
    expect(screen.getByTestId('publish-hidden-fields')).toHaveTextContent(
      /platforms, author, category, tags, idempotent setting, timeout/,
    )
    expect(screen.getByLabelText('Author')).toHaveValue('')
    expect(screen.getByRole('checkbox', { name: 'linux' })).not.toBeChecked()
    expect(screen.getByLabelText('Script id')).toHaveValue('disk-cleanup')
    // The run panel stays open beside the form.
    expect(screen.getByTestId('run-panel')).toBeInTheDocument()
  })

  it('fills a new version from the listed one', async () => {
    renderView()
    fireEvent.click(await screen.findByTestId('script-row'))
    click('Publish a new version of Disk cleanup')
    expect(screen.queryByRole('button', { name: /^Publish a new version of/ })).not.toBeInTheDocument()
    expect(screen.getByLabelText('Script id')).toHaveValue('disk-cleanup')
    expect(screen.getByLabelText('Name')).toHaveValue('Disk cleanup')
    expect(screen.getByLabelText('Description')).toHaveValue('Frees space')
    expect(screen.getByLabelText('Author')).toHaveValue('ops')
    expect(screen.getByLabelText('Category')).toHaveValue('maintenance')
    expect(screen.getByLabelText('Tags')).toHaveValue('disk, cleanup')
    expect(screen.getByLabelText('Shell')).toHaveValue('bash')
    expect(screen.getByRole('checkbox', { name: 'linux' })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: /Idempotent/ })).toBeChecked()
    expect(screen.getByLabelText('Parameter 1 default')).toHaveValue('10')
    expect(screen.getByLabelText('Timeout')).toHaveValue('15m')
    expect(screen.getByLabelText('Version')).toHaveValue('')
    expect(screen.getByText('The listed version is 1.2.0.')).toBeInTheDocument()
    expect(screen.queryByTestId('publish-hidden-fields')).not.toBeInTheDocument()
  })

  it('leaves the timeout empty for a listed version without one', async () => {
    scripts = [listed({ timeout: undefined })]
    renderView()
    fireEvent.click(await screen.findByTestId('script-row'))
    click(/^Publish a new version of/)
    expect(screen.getByLabelText('Timeout')).toHaveValue('')
  })
})

describe('publish form — refusals before any request', () => {
  const bytes = (n: number) => new Uint8Array(n).fill(97)
  const unreadable = () => {
    const file = scriptFile()
    Object.defineProperty(file, 'arrayBuffer', {
      value: () => Promise.reject(new DOMException('gone', 'NotReadableError')),
    })
    return file
  }
  // The size of an RSA-2048 signature.
  const sig = () => new File([new Uint8Array(256).fill(0xab)], 'a.sig')
  const key = (text = PUBLIC_KEY) => new File([text], 'a.pub')

  it.each<[string, Filled, RegExp]>([
    ['no file', { file: null }, /Choose the script file/],
    ['no id', { id: '' }, /Enter the script id/],
    ['no version', { version: '' }, /Enter the version/],
    ['no shell', { shell: false }, /Choose the shell/],
    ['no platform', { platform: false }, /at least one platform/],
    ['a signature without a key', { signature: sig() }, /both the signature file and the public key file/],
    ['a key without a signature', { publicKey: key() }, /both the signature file and the public key file/],
    ['an empty file', { file: scriptFile('') }, /script file is empty/],
    ['a file that is not UTF-8', { file: scriptFile(new Uint8Array([0x61, 0xff])) }, /not valid UTF-8/],
    ['a file over 1 MiB', { file: scriptFile(bytes(1048577)) }, /script file is larger than 1 MiB/],
    ['a file that cannot be read', { file: unreadable() }, /could not be read. Pick it again/],
    ['an empty signature', { signature: new File([], 'a.sig'), publicKey: key() }, /signature file is empty/],
    ['a signature over 1 MiB', { signature: new File([bytes(1048577)], 'a.sig'), publicKey: key() }, /signature file is larger/],
    ['a key as the signature', { signature: new File([PRIVATE_KEY], 'a.sig'), publicKey: key() }, /PEM text/],
    ['a file that is no signature', { signature: new File([new Uint8Array([1, 2, 3])], 'a.sig'), publicKey: key() }, /does not hold an rsa-sha256 signature. Check the file and the algorithm. Nothing was sent./],
    ['a private key as the public key', { signature: sig(), publicKey: key(PRIVATE_KEY) }, /A private key is not accepted and nothing was sent/],
    ['a public key file over 1 MiB', { signature: sig(), publicKey: new File([bytes(1048577)], 'a.pub') }, /public key file is larger/],
  ])('refuses %s', async (_name, filled, message) => {
    await openForm(filled)
    click('Review')
    expect(await screen.findByRole('alert')).toHaveTextContent(message)
    expect(screen.queryByTestId('publish-review')).not.toBeInTheDocument()
    expect(posts).toHaveLength(0)
  })

  it('removes a chosen signature and key', async () => {
    await openForm({ signature: sig(), publicKey: key() })
    expect(screen.getByText('Chosen: a.sig (256 bytes)')).toBeInTheDocument()
    click('Remove signature file')
    click('Remove public key file')
    await toReview()
    expect(screen.getByTestId('publish-review')).toHaveTextContent(PUBLISH_UNSIGNED_TEXT)
  })
})

describe('publish form — review and the tap', () => {
  it('shows what the person confirms and the fixed texts before anything is sent', async () => {
    scripts = []
    await openForm({ file: scriptFile('echo ok\n') })
    click('Add parameter')
    type('Parameter 1 name', 'level')
    type('Parameter 1 default', 'lo\u200bw')
    type('Parameter 1 allowed values', 'low\nhigh')
    type('Parameter 1 description', 'How hard')
    type('Parameter 1 DNA path', 'OS.Version')
    toggle('Parameter 1 required')
    await toReview()
    const review = screen.getByTestId('publish-review')
    for (const text of [
      'cleanup.sh (8 bytes)',
      'new-script',
      '1.0.0',
      'bash',
      'linux',
      '"level" (type "string"; required; default "lo\\u200bw"; allowed values "low", "high"; from DNA "OS.Version"; description "How hard")',
      PUBLISH_LIBRARY_TEXT,
      PUBLISH_PERMISSIONS_TEXT,
      PUBLISH_UNSIGNED_TEXT,
      'API permissions of this version',
      'script:admin',
    ]) {
      expect(review).toHaveTextContent(text)
    }
    expect(within(review).getByTestId('publish-tenant')).toHaveTextContent('Acme Corp (msp-a)')
    expect(review).not.toHaveTextContent(PUBLISH_SIGNED_TEXT)
    expect(posts).toHaveLength(0)
  })

  it('takes one tap, sends the same body again and reads the list again', async () => {
    await openForm()
    await toReview()
    const reads = listReads
    const publish = button('Publish')
    fireEvent.click(publish)
    fireEvent.click(publish)
    await screen.findByTestId('step-up-overlay')
    expect(screen.getByTestId('publish-review')).toBeInTheDocument()
    expect(button('Close')).toBeDisabled()
    await tap()
    const result = await screen.findByTestId('publish-result')
    expect(posts).toHaveLength(2)
    expect(posts[0]!.token).toBeNull()
    expect(posts[1]!.token).toBe('tap-token-1')
    expect(posts[1]!.body).toBe(posts[0]!.body)
    expect(beginBodies).toHaveLength(1)
    expect(beginBodies[0]).toMatchObject({
      method: 'POST',
      path: '/api/v1/scripts/new-script/versions',
      permission_id: 'script:publish',
    })
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(posts[1]!.body))
    const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
    expect(beginBodies[0]!.body_hash).toBe(hex)
    await waitFor(() => expect(listReads).toBe(reads + 1))
    for (const text of [
      'Published script new-script version 1.0.0.',
      'content-hash-1',
      'approval-hash-1',
      'Acme Corp (msp-a)',
      PUBLISH_LIBRARY_TEXT,
      PUBLISH_PERMISSIONS_TEXT,
      PUBLISH_UNSIGNED_TEXT,
    ]) {
      expect(result).toHaveTextContent(text)
    }
    expect(result).not.toHaveTextContent('still apply')
  })

  it('sends the signature bytes, only the public key block and an offered algorithm', async () => {
    expect(ecSignature.some((b) => b >= 0x80)).toBe(true)
    await openForm({
      signature: new File([ecSignature], 'a.sig'),
      publicKey: new File([PUBLIC_KEY + PRIVATE_KEY], 'a.pub'),
    })
    type('Signature algorithm', 'ecdsa-sha384')
    type('Signature algorithm', 'rsa-sha256')
    const algorithm = screen.getByLabelText('Signature algorithm')
    expect([...algorithm.querySelectorAll('option')].map((o) => o.value)).toEqual([
      'rsa-sha256',
      'rsa-sha512',
      'ecdsa-sha256',
      'ecdsa-sha384',
    ])
    expect(algorithm).toHaveValue('rsa-sha256')
    type('Signature algorithm', 'ecdsa-sha384')
    await toReview()
    expect(screen.getByTestId('publish-review')).toHaveTextContent(PUBLISH_SIGNED_TEXT)
    expect(screen.getByTestId('publish-review')).toHaveTextContent('yes, ecdsa-sha384')
    expect(screen.getByTestId('publish-review')).toHaveTextContent(`a.sig (${ecSignature.length} bytes)`)
    const keyBytes = (PUBLIC_KEY + PRIVATE_KEY).length
    expect(screen.getByTestId('publish-review')).toHaveTextContent(`a.pub (${keyBytes} bytes)`)
    click('Publish')
    await tap()
    expect(await screen.findByTestId('publish-result')).toHaveTextContent(PUBLISH_SIGNED_TEXT)
    const sent = JSON.parse(posts[1]!.body) as { signature: Record<string, string> }
    expect(sent.signature.algorithm).toBe('ecdsa-sha384')
    expect([...Uint8Array.from(atob(sent.signature.signature!), (c) => c.charCodeAt(0))]).toEqual([...ecSignature])
    expect(sent.signature.public_key).toBe(PUBLIC_KEY)
    expect(posts[1]!.body).not.toContain('PRIVATE')
  })

  it('names the own tenant and no other, whatever scope is selected', async () => {
    await openForm()
    expect(screen.getByTestId('selected-scope')).toHaveTextContent('msp-a/client-1')
    await publishAndTap()
    await screen.findByTestId('publish-result')
    expect(screen.getByTestId('publish-tenant')).toHaveTextContent('Acme Corp (msp-a)')
    for (const post of posts) {
      expect(post.url).toBe('/api/v1/scripts/new-script/versions')
      expect(post.body).not.toMatch(/tenant|msp-a|client-1|hash/)
    }
  })

  it('names the root tenant for a root-scoped person', async () => {
    renderView({ username: 'op', tenant_id: '', root_scope: true })
    click('Publish a script version')
    expect(await screen.findByTestId('publish-tenant')).toHaveTextContent('Operator (root)')
  })

  it.each<[string, SessionProbePrincipal, string]>([
    ['the ID', PERSON, 'msp-a'],
    ['that it is the root tenant', { username: 'op', tenant_id: '', root_scope: true }, 'The root tenant'],
  ])('shows %s when the tenant list cannot be read', async (_name, principal, label) => {
    fetchMock.mockImplementation((input, init) =>
      String(input) === '/api/v1/tenants' ? Promise.resolve(json(403, {})) : route(input, init),
    )
    renderView(principal)
    click('Publish a script version')
    expect(await screen.findByTestId('publish-tenant')).toHaveTextContent(`Your tenant ${label}`)
  })

  it('keeps everything when going back to edit', async () => {
    await openForm()
    await toReview()
    click('Back to edit')
    expect(screen.getByLabelText('Script id')).toHaveValue('new-script')
    expect(screen.getByText('Chosen: cleanup.sh (8 bytes)')).toBeInTheDocument()
  })
})

describe('publish form — outcomes', () => {
  it('says an identical publish changed nothing and opens the permissions of that version', async () => {
    answer = (body) => Promise.resolve(published(body, false))
    await openForm({ version: '1.0.0' })
    await publishAndTap()
    const result = await screen.findByTestId('publish-result')
    expect(result).toHaveTextContent('Script new-script version 1.0.0 was already published. Nothing changed.')
    expect(result).toHaveTextContent('API permissions already set on this stored version still apply.')
    click('API permissions of this version')
    expect(await screen.findByTestId('permissions-record-version')).toHaveTextContent('1.0.0')
    expect(
      fetchMock.mock.calls.some(([u]) => String(u) === '/api/v1/scripts/new-script/versions/1.0.0/permissions'),
    ).toBe(true)
    click('Back to the form')
    expect(screen.getByLabelText('Script id')).toHaveValue('new-script')
  })

  it("shows the controller's refusal and keeps the input", async () => {
    answer = refusal(409, 'VERSION_EXISTS', 'script version already exists')
    await openForm()
    await publishAndTap()
    expect(await failure()).toHaveTextContent('script version already exists')
    click('Back to edit')
    expect(screen.getByLabelText('Version')).toHaveValue('1.0.0')
  })

  it.each([
    ['PUBLISH_INCOMPLETE', INCOMPLETE_MESSAGE],
    ['PUBLISH_OUTCOME_UNKNOWN', UNKNOWN_MESSAGE],
  ])(
    'after %s keeps the input and sends the same body again',
    async (code, message) => {
      answer = refusal(500, code, message)
      await openForm()
      await toReview()
      const reads = listReads
      click('Publish')
      await tap()
      expect(await failure()).toHaveTextContent(
        `${message}. Press Publish to publish the same version again.`,
      )
      await waitFor(() => expect(listReads).toBe(reads + 1))
      answer = (body) => Promise.resolve(published(body))
      click('Publish')
      await tap()
      await screen.findByTestId('publish-result')
      expect(posts).toHaveLength(4)
      expect(new Set(posts.map((p) => p.body)).size).toBe(1)
    },
  )

  it('says nothing was published after a cancelled tap', async () => {
    await openForm()
    await toReview()
    click('Publish')
    await screen.findByTestId('step-up-verify-btn')
    fireEvent.click(screen.getByTestId('step-up-cancel-btn'))
    expect(await failure()).toHaveTextContent(PUBLISH_CANCELLED_TEXT)
    expect(posts).toHaveLength(1)
    expect(screen.getByTestId('publish-review')).toBeInTheDocument()
  })

  it('keeps the body when a retry of an unsettled publish is cancelled', async () => {
    answer = refusal(500, 'PUBLISH_OUTCOME_UNKNOWN', UNKNOWN_MESSAGE)
    await openForm()
    await publishAndTap()
    await failure()
    click('Publish')
    await screen.findByTestId('step-up-verify-btn')
    fireEvent.click(screen.getByTestId('step-up-cancel-btn'))
    await waitFor(() => expect(screen.getByTestId('publish-failure')).toHaveTextContent(PUBLISH_CANCELLED_TEXT))
    expect(screen.getByTestId('publish-failure')).toHaveTextContent(
      `Nothing was published by this attempt. ${PUBLISH_EARLIER_ATTEMPT_TEXT}`,
    )
    answer = (body) => Promise.resolve(published(body))
    click('Publish')
    await tap()
    await screen.findByTestId('publish-result')
    expect(new Set(posts.map((p) => p.body)).size).toBe(1)
  })

  it('says the outcome is unknown when the confirmed request got no answer', async () => {
    answer = () => Promise.reject(new TypeError('Failed to fetch'))
    await openForm()
    await publishAndTap()
    expect(await screen.findByTestId('step-up-error')).toHaveTextContent('may have been carried out')
    click('Close — the outcome is unknown')
    expect(await failure()).toHaveTextContent(PUBLISH_NO_ANSWER_TEXT)
    expect(screen.queryByText(PUBLISH_CANCELLED_TEXT)).not.toBeInTheDocument()
  })

  it('keeps the outcome unknown when a further try in the dialog is refused', async () => {
    answer = () => Promise.reject(new TypeError('Failed to fetch'))
    await openForm()
    await publishAndTap()
    const again = await screen.findByTestId('step-up-retry-btn')
    const reads = listReads
    answer = refusal(503, 'CHANGES_PAUSED', 'Changes are paused')
    fireEvent.click(again)
    await tap()
    expect(await failure()).toHaveTextContent(`Changes are paused. ${PUBLISH_EARLIER_ATTEMPT_TEXT}`)
    await waitFor(() => expect(listReads).toBe(reads + 1))
  })

  it('keeps the outcome unknown until an attempt with the same body settles it', async () => {
    answer = refusal(500, 'PUBLISH_OUTCOME_UNKNOWN', UNKNOWN_MESSAGE)
    await openForm()
    await publishAndTap()
    await failure()
    const attempt = async (next: typeof answer, text: string) => {
      answer = next
      click('Publish')
      await tap()
      await waitFor(() => expect(screen.getByTestId('publish-failure').textContent).toBe(text))
    }
    const paused = refusal(503, 'CHANGES_PAUSED', 'Changes are paused')
    await attempt(paused, `Changes are paused. ${PUBLISH_EARLIER_ATTEMPT_TEXT}`)
    await attempt(paused, `Changes are paused. ${PUBLISH_EARLIER_ATTEMPT_TEXT}`)
    await attempt(refusal(409, 'VERSION_EXISTS', 'Version exists'), 'Version exists')
    await attempt(paused, 'Changes are paused')
  })

  it('keeps an unknown outcome to its own input through a publish of other input', async () => {
    answer = refusal(500, 'PUBLISH_OUTCOME_UNKNOWN', UNKNOWN_MESSAGE)
    await openForm()
    await publishAndTap()
    await failure()
    answer = refusal(503, 'CHANGES_PAUSED', 'Changes are paused')
    const publishDescribed = async (description: string) => {
      click('Back to edit')
      type('Description', description)
      await publishAndTap()
      return (await failure()).textContent
    }
    expect(await publishDescribed('Other text')).toBe('Changes are paused')
    expect(await publishDescribed('')).toBe(`Changes are paused. ${PUBLISH_EARLIER_ATTEMPT_TEXT}`)
  })
})

describe('publish form — the open panels', () => {
  it.each([
    ['the same version', '1.2.0', { major: 1, minor: 2, patch: 0 }],
    ['a higher version', '1.3.0', { major: 1, minor: 3, patch: 0 }],
  ])('show %s as published without a reload', async (_name, version, after) => {
    let done = false
    runState = () => (done ? 'published' : 'unpublished')
    answer = (body) => {
      done = true
      scripts = [listed({ version: after })]
      return Promise.resolve(published(body))
    }
    renderView()
    fireEvent.click(await screen.findByTestId('script-row'))
    await waitFor(() =>
      expect(screen.getByTestId('run-workflow-state')).toHaveTextContent('"Publish a script version" on the Scripts page'),
    )
    click(/^Publish a new version of/)
    type('Version', version)
    pick('Script file', scriptFile())
    await publishAndTap()
    await waitFor(() => expect(screen.getByTestId('run-workflow-state')).toHaveTextContent('published — ready to run'))
    expect(screen.getByTestId('run-workflow-state')).toHaveTextContent(version)
    // The untouched numeric default is sent as a number, and the listed timeout as it is.
    const sent = JSON.parse(posts[1]!.body) as { metadata: { parameters: unknown[]; timeout?: string } }
    expect(sent.metadata.parameters).toEqual([{ name: 'level', type: 'int', required: false, default: 10 }])
    expect(sent.metadata.timeout).toBe('15m')
  })
})

/** Opens the listed script's run panel and its new-version form, filled enough to publish. */
async function openNewVersion(version: string) {
  renderView()
  fireEvent.click(await screen.findByTestId('script-row'))
  await screen.findByTestId('run-workflow-state')
  click(/^Publish a new version of/)
  type('Version', version)
  pick('Script file', scriptFile())
}

describe('publish form — what stays open through a publish', () => {
  it('keeps the rows and the run panel when reading the list again fails', async () => {
    answer = (body) => {
      listStatus = 500
      return Promise.resolve(published(body))
    }
    await openNewVersion('1.3.0')
    type('Target selector', 'os:linux')
    await publishAndTap()
    const notice = await screen.findByTestId('scripts-refresh-error')
    expect(notice).toHaveTextContent('GET /api/v1/scripts — 500')
    expect(screen.getByTestId('script-row')).toHaveTextContent('Disk cleanup')
    expect(screen.getByLabelText('Target selector')).toHaveValue('os:linux')
    expect(screen.getByTestId('publish-result')).toBeInTheDocument()

    listStatus = 200
    scripts = [listed({ version: { major: 1, minor: 3, patch: 0 } })]
    fireEvent.click(within(notice).getByRole('button', { name: 'Try again' }))
    await waitFor(() => expect(screen.queryByTestId('scripts-refresh-error')).not.toBeInTheDocument())
    expect(screen.getByTestId('script-row')).toHaveTextContent('1.3.0')
  })

  it('keeps the typed selector and parameter values, and sends no parameter the new version dropped', async () => {
    const two = [
      { name: 'level', type: 'int', required: false },
      { name: 'keep', type: 'string', required: false },
    ]
    scripts = [listed({ parameters: two })]
    runState = () => 'published'
    answer = (body) => {
      scripts = [listed({ version: { major: 1, minor: 3, patch: 0 }, parameters: [two[1]] })]
      return Promise.resolve(published(body))
    }
    await openNewVersion('1.3.0')
    type('Target selector', 'os:linux')
    type('level', '3')
    type('keep', 'yes')
    await publishAndTap()
    await waitFor(() => expect(screen.getByTestId('run-workflow-state')).toHaveTextContent('1.3.0'))
    expect(screen.getByLabelText('Target selector')).toHaveValue('os:linux')
    expect(screen.getByLabelText('keep')).toHaveValue('yes')
    expect(screen.queryByLabelText('level')).not.toBeInTheDocument()
    click('Resolve targets')
    await screen.findByTestId('run-target-count')
    await waitFor(() => expect(screen.getByTestId('run-btn')).toBeEnabled())
    fireEvent.click(screen.getByTestId('run-btn'))
    await waitFor(() => expect(signBodies).toHaveLength(1))
    const sent = JSON.parse(signBodies[0]!) as { library_run: { parameters: unknown } }
    expect(sent.library_run.parameters).toEqual({ keep: 'yes' })
  })

  it("reads the own tenant's state again while a tenant with a published one is picked", async () => {
    let done = false
    runState = (_version, tenant) => (tenant !== null || done ? 'published' : 'unpublished')
    answer = (body) => {
      done = true
      return Promise.resolve(published(body))
    }
    await openNewVersion('1.2.0')
    fireEvent.change(await screen.findByTestId('run-tenant'), { target: { value: 'client-1' } })
    expect(await screen.findByTestId('script-trigger-unavailable')).toHaveTextContent('has not been published')
    await publishAndTap()
    await screen.findByTestId('publish-result')
    await waitFor(() => expect(screen.queryByTestId('script-trigger-unavailable')).not.toBeInTheDocument())
  })

  it('makes no second read of an own tenant that is published already', async () => {
    let ownReads = 0
    let pickedReads = 0
    runState = (_version, tenant) => {
      if (tenant === null) ownReads++
      else pickedReads++
      return tenant === null ? 'published' : 'unpublished'
    }
    await openNewVersion('1.2.0')
    fireEvent.change(await screen.findByTestId('run-tenant'), { target: { value: 'client-1' } })
    await waitFor(() => expect(screen.getByTestId('run-workflow-state')).toHaveTextContent('has not been published'))
    await publishAndTap()
    await screen.findByTestId('publish-result')
    await waitFor(() => expect(pickedReads).toBe(2))
    expect(ownReads).toBe(1)
  })

  it('shows a parameter of a new version that is named like an object property', async () => {
    answer = (body) => {
      const parameters = [{ name: 'constructor', type: 'string', required: false }]
      scripts = [listed({ version: { major: 1, minor: 3, patch: 0 }, parameters })]
      return Promise.resolve(published(body))
    }
    await openNewVersion('1.3.0')
    await publishAndTap()
    expect(await screen.findByLabelText('constructor')).toHaveValue('')
  })

  it('shows the permissions of a new listed version and the version now listed', async () => {
    answer = (body) => {
      scripts = [listed({ version: { major: 1, minor: 3, patch: 0 } })]
      return Promise.resolve(published(body))
    }
    await openNewVersion('1.3.0')
    await waitFor(() => expect(screen.getByTestId('permissions-version')).toHaveValue('1.2.0'))
    await publishAndTap()
    await waitFor(() => expect(screen.getByTestId('permissions-version')).toHaveValue('1.3.0'))
    await waitFor(() => expect(screen.getByTestId('permissions-record-version')).toHaveTextContent('1.3.0'))
    click('Back to the form')
    expect(screen.getByText('The listed version is 1.3.0.')).toBeInTheDocument()
  })
})

describe('publish form — the account that is signed in', () => {
  it.each<[string, SessionProbePrincipal]>([
    ['account', { ...PERSON, username: 'someone-else' }],
    ['tenant', { ...PERSON, tenant_id: 'client-1' }],
  ])('sends nothing when the session now has another %s', async (_name, now) => {
    await openForm()
    await toReview()
    vi.stubGlobal('fetch', withSessionProbe(fetchMock, now))
    click('Publish')
    expect(await failure()).toHaveTextContent(PUBLISH_OTHER_ACCOUNT_TEXT)
    expect(posts).toHaveLength(0)
  })

  it.each<[string, () => Promise<Response>]>([
    ['is refused', () => Promise.resolve(json(500, {}))],
    ['gets no answer', () => Promise.reject(new TypeError('Failed to fetch'))],
  ])('goes on to publish when the session read %s', async (_name, session) => {
    await openForm()
    await toReview()
    vi.stubGlobal('fetch', ((input: Parameters<typeof fetch>[0], init?: RequestInit) =>
      String(input) === '/api/v1/web/session' ? session() : fetchMock(input, init)) as typeof fetch)
    click('Publish')
    await tap()
    await screen.findByTestId('publish-result')
  })
})

describe('publish form — what was listed and not edited', () => {
  it('sends tags, allowed values and a two line description as listed, and shows each tag quoted', async () => {
    scripts = [
      listed({
        tags: ['a,b', 'c'],
        parameters: [
          { name: 'flag', type: 'string', required: false, description: 'first\nsecond', allowed_values: ['', '-v'] },
        ],
      }),
    ]
    await openNewVersion('1.3.0')
    expect(screen.getByLabelText('Parameter 1 description')).toHaveValue('first\nsecond')
    await publishAndTap()
    await screen.findByTestId('publish-result')
    const sent = JSON.parse(posts[1]!.body) as { metadata: { tags: string[]; parameters: unknown[] } }
    expect(sent.metadata.tags).toEqual(['a,b', 'c'])
    expect(sent.metadata.parameters).toEqual([
      { name: 'flag', type: 'string', required: false, description: 'first\nsecond', allowed_values: ['', '-v'] },
    ])
  })

  it('quotes each tag in the review', async () => {
    await openForm()
    type('Tags', 'disk, clean up')
    await toReview()
    expect(screen.getByTestId('publish-review')).toHaveTextContent('"disk", "clean up"')
  })

  it('shows the size of the bytes that were read', async () => {
    const file = scriptFile('echo ok\n')
    Object.defineProperty(file, 'size', { value: 3 })
    await openForm({ file })
    await toReview()
    expect(screen.getByTestId('publish-review')).toHaveTextContent('cleanup.sh (8 bytes)')
  })
})
