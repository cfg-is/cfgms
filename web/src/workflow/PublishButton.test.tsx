// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * PublishButton tests (Issue #5857) — the real button, real publishWorkflow and real
 * apiFetch over a fetch transport. Only navigator.credentials is shimmed.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import PublishButton from './PublishButton.tsx'
import WorkflowBuilder from './WorkflowBuilder.tsx'
import type { PublicationInfo } from './publishWorkflow.ts'

let paths: string[]
let credentialsGet: ReturnType<typeof vi.fn>
let finishStatus: number
let beginStatus: number
let beginCode: string
let finishCode: string
let beginStopped: Record<string, unknown>
let beginCalls: unknown[]

function jsonResp(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function fakeCredential() {
  const buf = new Uint8Array([1, 2, 3]).buffer
  return {
    id: 'cred', type: 'public-key', rawId: buf,
    response: { authenticatorData: buf, clientDataJSON: buf, signature: buf, userHandle: null },
  }
}

beforeEach(() => {
  paths = []
  finishStatus = 200
  beginStatus = 200
  beginCode = 'FORBIDDEN'
  finishCode = 'CONTENT_CHANGED'
  beginCalls = []
  beginStopped = {}
  vi.stubGlobal('fetch', async (input: RequestInfo | URL) => {
    const path = String(input)
    paths.push(path)
    if (path.endsWith('/publish/begin')) {
      if (beginStatus !== 200) return jsonResp(beginStatus, { error: { code: beginCode } })
      return jsonResp(200, {
        data: {
          assertion: { publicKey: { challenge: 'AAEC' } }, name: 'wf', version: '1.0.0', content_hash: 'h',
          workflow_bindings: beginCalls, ...beginStopped,
        },
      })
    }
    if (path.endsWith('/publish/finish')) {
      if (finishStatus !== 200) return jsonResp(finishStatus, { error: { code: finishCode } })
      return jsonResp(200, {
        data: {
          name: 'wf', version: '1.0.0', content_hash: 'h', signer_account_id: 'acct-7', signed_at: '2030-01-02T03:04:05Z',
          workflow_bindings: beginCalls,
        },
      })
    }
    return jsonResp(404, {})
  })
  credentialsGet = vi.fn(async () => fakeCredential())
  Object.defineProperty(navigator, 'credentials', { value: { get: credentialsGet }, configurable: true })
})

afterEach(() => vi.unstubAllGlobals())

const PUBLISHED: PublicationInfo = {
  signer_account_id: 'acct-7', signed_at: '2030-01-02T03:04:05Z', content_hash: 'h', workflow_bindings: [],
}

function view(over: Partial<React.ComponentProps<typeof PublishButton>> = {}) {
  const onPublished = vi.fn()
  const utils = render(
    <PublishButton
      name="wf" version="1.0.0" isNew={false} unsaved={false} publication={null}
      onPublished={onPublished} {...over}
    />,
  )
  return { ...utils, onPublished }
}

describe('PublishButton', () => {
  it('enables Publish again for a publication that no longer verifies, and keeps it disabled for one that does', async () => {
    const { onPublished, rerender } = view({
      publication: PUBLISHED,
      publicationState: { verifies: false, reason: 'calls_not_bound', message: 'Publish middle first, then publish this version again.' },
    })
    expect(screen.queryByTestId('publish-chip')).toBeNull()
    expect(screen.getByTestId('publish-not-counting')).toHaveTextContent('Publish middle first, then publish this version again.')
    const btn = screen.getByTestId('builder-publish')
    expect(btn).toBeEnabled()
    expect(btn).toHaveTextContent('Publish again')
    fireEvent.click(btn)
    await waitFor(() => expect(onPublished).toHaveBeenCalledWith(PUBLISHED))

    rerender(
      <PublishButton name="wf" version="1.0.0" isNew={false} unsaved={false} publication={PUBLISHED}
        publicationState={{ verifies: true }} onPublished={onPublished} />,
    )
    expect(screen.getByTestId('publish-chip')).toHaveTextContent('acct-7')
    expect(screen.getByTestId('builder-publish')).toBeDisabled()
  })

  const CALLING: PublicationInfo = {
    ...PUBLISHED, workflow_bindings: [{ name: 'child', version: '1.4.0', content_hash: 'c1' }],
  }

  it('publishes a verifying calling publication again, naming what it stops before the passkey prompt', async () => {
    beginCalls = [{ name: 'child', version: '1.5.0', content_hash: 'c2' }]
    beginStopped = { stopped_callers: [{ name: 'zulu', version: '1.0.0', enabled_trigger: true }] }
    const { onPublished } = view({ publication: CALLING, publicationState: { verifies: true } })
    expect(screen.getByTestId('publish-chip')).toHaveTextContent('acct-7')
    const btn = screen.getByTestId('builder-publish')
    expect(btn).toBeEnabled()
    expect(btn).toHaveTextContent('Publish again')
    expect(btn).toHaveAttribute('title', 'Publish again binds the newest published version of each workflow it calls.')
    fireEvent.click(btn)
    const confirm = await screen.findByTestId('publish-confirm')
    expect(confirm).toHaveTextContent('child 1.5.0')
    expect(confirm).toHaveTextContent('zulu 1.0.0 (has an enabled trigger)')
    expect(screen.getByTestId('publish-chip')).toHaveTextContent('acct-7')
    expect(credentialsGet).not.toHaveBeenCalled()

    fireEvent.click(screen.getByTestId('publish-confirm-continue'))
    await waitFor(() => expect(onPublished).toHaveBeenCalledTimes(1))
    expect(credentialsGet).toHaveBeenCalledTimes(1)
  })

  it('keeps Publish disabled for a verifying publication that calls nothing', () => {
    view({ publication: PUBLISHED, publicationState: { verifies: true } })
    const btn = screen.getByTestId('builder-publish')
    expect(btn).toBeDisabled()
    expect(btn).not.toHaveTextContent('Publish again')
    expect(btn).not.toHaveAttribute('title')
  })

  it('disables publishing a calling publication again while the editor has unsaved edits, with the reason', () => {
    view({ publication: CALLING, publicationState: { verifies: true }, unsaved: true })
    const btn = screen.getByTestId('builder-publish')
    expect(btn).toBeDisabled()
    expect(screen.getByTestId('publish-disabled-reason')).toHaveTextContent(/save your changes/i)
    fireEvent.click(btn)
    expect(paths).toEqual([])
  })

  it('does not offer to publish a calling publication again when its check could not be made', () => {
    view({ publication: CALLING, publicationState: { verifies: false, reason: 'unavailable' } })
    expect(screen.getByTestId('builder-publish')).toBeDisabled()
  })

  it('says a publication that could not be checked is unknown, and does not offer to publish it again', () => {
    const { onPublished } = view({
      publication: PUBLISHED,
      publicationState: { verifies: false, reason: 'unavailable', message: 'Whether this version’s publication verifies could not be checked now.' },
    })
    expect(screen.getByTestId('publish-chip')).toHaveTextContent('acct-7')
    expect(screen.queryByTestId('publish-not-counting')).toBeNull()
    expect(screen.getByTestId('publish-unchecked')).toHaveTextContent('could not be checked')
    const btn = screen.getByTestId('builder-publish')
    expect(btn).toBeDisabled()
    expect(btn).toHaveTextContent('Publish')
    expect(btn).not.toHaveTextContent('Publish again')
    fireEvent.click(btn)
    expect(onPublished).not.toHaveBeenCalled()
    expect(paths).toEqual([])
  })

  it('runs begin, WebAuthn and finish, then reports the publication', async () => {
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    await waitFor(() => expect(onPublished).toHaveBeenCalledWith(PUBLISHED))
    expect(paths).toEqual([
      '/api/v1/workflows/wf/versions/1.0.0/publish/begin',
      '/api/v1/workflows/wf/versions/1.0.0/publish/finish',
    ])
    expect(credentialsGet).toHaveBeenCalledTimes(1)
    expect(screen.queryByTestId('publish-error')).toBeNull()
  })

  it('sends no finish request and shows no error when the passkey prompt is cancelled', async () => {
    credentialsGet.mockRejectedValue(new DOMException('cancelled', 'NotAllowedError'))
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    await waitFor(() => expect(credentialsGet).toHaveBeenCalled())
    await waitFor(() => expect(screen.getByTestId('builder-publish')).toBeEnabled())
    expect(paths).toEqual(['/api/v1/workflows/wf/versions/1.0.0/publish/begin'])
    expect(onPublished).not.toHaveBeenCalled()
    expect(screen.queryByTestId('publish-error')).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('disables Publish with a reason while the editor has unsaved edits', () => {
    view({ unsaved: true })
    const btn = screen.getByTestId('builder-publish')
    expect(btn).toBeDisabled()
    expect(screen.getByTestId('publish-disabled-reason')).toHaveTextContent(/save your changes/i)
    fireEvent.click(btn)
    expect(paths).toEqual([])
    expect(credentialsGet).not.toHaveBeenCalled()
  })

  it('disables Publish with a reason for a workflow that is not saved yet', () => {
    view({ isNew: true, version: '' })
    expect(screen.getByTestId('builder-publish')).toBeDisabled()
    expect(screen.getByTestId('publish-disabled-reason')).toHaveTextContent(/save the workflow/i)
  })

  it('disables Publish when the open workflow has no stored version', () => {
    view({ version: '' })
    expect(screen.getByTestId('builder-publish')).toBeDisabled()
  })

  it('shows the Published chip with the signer and time once a publication exists', () => {
    view({ publication: PUBLISHED })
    const chip = screen.getByTestId('publish-chip')
    expect(chip).toHaveTextContent('Published')
    expect(chip).toHaveTextContent('acct-7')
    expect(chip).toHaveTextContent(new Date('2030-01-02T03:04:05Z').toLocaleString())
    expect(screen.getByTestId('builder-publish')).toBeDisabled()
    expect(screen.queryByTestId('publish-disabled-reason')).toBeNull()
  })

  it('lists each called workflow at the version the publication binds', () => {
    view({
      publication: {
        ...PUBLISHED,
        workflow_bindings: [{ name: 'child', version: '1.4.0', content_hash: 'c1' }, { name: 'other', version: '2.0.0', content_hash: 'c2' }],
      },
    })
    expect(screen.getByTestId('publish-calls')).toHaveTextContent('Calls child 1.4.0, other 2.0.0')
  })

  it('lists no calls for a publication that binds none', () => {
    view({ publication: PUBLISHED })
    expect(screen.queryByTestId('publish-calls')).toBeNull()
  })

  it('says why when begin refuses a called workflow with no published version, and never prompts', async () => {
    beginStatus = 409
    beginCode = 'WORKFLOW_REFERENCE_UNRESOLVED'
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    const error = await screen.findByTestId('publish-error')
    expect(error).toHaveTextContent(/calls a workflow it cannot bind: one with no published version in this tenant/i)
    expect(error).toHaveTextContent(/publish each workflow it calls first/i)
    // The same code also refuses a call by no name and more than 64 called workflows.
    expect(error).toHaveTextContent(/by path or by no name/i)
    expect(error).toHaveTextContent(/more than 64 different workflows/i)
    expect(credentialsGet).not.toHaveBeenCalled()
    expect(onPublished).not.toHaveBeenCalled()
  })

  it('says that a called workflow could not be checked, and never prompts', async () => {
    beginStatus = 503
    beginCode = 'WORKFLOW_REFERENCE_UNCHECKED'
    view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    expect(await screen.findByTestId('publish-error')).toHaveTextContent(/could not check the publication of a workflow this one calls\. Try again shortly/i)
    expect(credentialsGet).not.toHaveBeenCalled()
  })

  it('shows no chip for an unpublished version', () => {
    view()
    expect(screen.queryByTestId('publish-chip')).toBeNull()
  })

  it('keeps the chip while edits are unsaved: the stored version is still published', () => {
    view({ publication: PUBLISHED, unsaved: true })
    expect(screen.getByTestId('publish-chip')).toBeInTheDocument()
  })

  it('renders a permission denial from begin and never prompts', async () => {
    beginStatus = 403
    view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    expect(await screen.findByTestId('publish-error')).toHaveTextContent(/permission/i)
    expect(credentialsGet).not.toHaveBeenCalled()
    expect(paths).toHaveLength(1)
  })

  it('tells the admin to register a passkey when none exists', async () => {
    beginStatus = 409
    beginCode = 'NO_CREDENTIALS'
    view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    expect(await screen.findByTestId('publish-error')).toHaveTextContent(/passkey/i)
  })

  it('renders a refused finish and reports nothing published', async () => {
    finishStatus = 409
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    expect(await screen.findByTestId('publish-error')).toHaveTextContent(/409/)
    expect(onPublished).not.toHaveBeenCalled()
  })

  it('says why when begin refuses an unresolved script reference, and never prompts', async () => {
    beginStatus = 400
    beginCode = 'SCRIPT_REFERENCE_UNRESOLVED'
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    const error = await screen.findByTestId('publish-error')
    expect(error).toHaveTextContent(/script version that is not in this tenant's script library/i)
    expect(error).not.toHaveTextContent(/400/)
    expect(credentialsGet).not.toHaveBeenCalled()
    expect(paths).toEqual(['/api/v1/workflows/wf/versions/1.0.0/publish/begin'])
    expect(onPublished).not.toHaveBeenCalled()
    await waitFor(() => expect(screen.getByTestId('builder-publish')).toBeEnabled())
  })

  it('says why when finish refuses a script reference that stopped resolving', async () => {
    finishStatus = 400
    finishCode = 'SCRIPT_REFERENCE_UNRESOLVED'
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    expect(await screen.findByTestId('publish-error')).toHaveTextContent(/not in this tenant's script library/i)
    expect(onPublished).not.toHaveBeenCalled()
  })

  it('tells the admin to publish again when the workflow or a library script changed during the ceremony', async () => {
    finishStatus = 409
    finishCode = 'VERSION_CHANGED'
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    const error = await screen.findByTestId('publish-error')
    expect(error).toHaveTextContent(/changed while you were publishing/i)
    expect(error).toHaveTextContent(/a workflow it calls/i)
    expect(error).toHaveTextContent(/publish again/i)
    expect(onPublished).not.toHaveBeenCalled()
  })

  it('lists the called workflow versions the tap also approves before the passkey prompt, then publishes', async () => {
    beginCalls = [
      { name: 'child', version: '1.4.0', content_hash: 'c1' },
      { name: '<b>other</b>', version: '2.0.0', content_hash: 'c2' },
    ]
    const { onPublished, container } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    const confirm = await screen.findByTestId('publish-confirm')
    expect(confirm).toHaveTextContent('This also approves:')
    const items = Array.from(screen.getByTestId('publish-confirm-calls').querySelectorAll('li')).map((li) => li.textContent)
    expect(items).toEqual(['child 1.4.0', '<b>other</b> 2.0.0'])
    // Names are text, never markup.
    expect(container.querySelector('b')).toBeNull()
    expect(credentialsGet).not.toHaveBeenCalled()
    expect(paths).toEqual(['/api/v1/workflows/wf/versions/1.0.0/publish/begin'])

    fireEvent.click(screen.getByTestId('publish-confirm-continue'))
    await waitFor(() => expect(onPublished).toHaveBeenCalledTimes(1))
    expect(credentialsGet).toHaveBeenCalledTimes(1)
    expect(screen.queryByTestId('publish-confirm')).toBeNull()
  })

  it('sends nothing more and shows no error when the publisher cancels at the called workflow versions', async () => {
    beginCalls = [{ name: 'child', version: '1.4.0', content_hash: 'c1' }]
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    fireEvent.click(await screen.findByTestId('publish-confirm-cancel'))
    await waitFor(() => expect(screen.getByTestId('builder-publish')).toBeEnabled())
    expect(screen.queryByTestId('publish-confirm')).toBeNull()
    expect(credentialsGet).not.toHaveBeenCalled()
    expect(paths).toEqual(['/api/v1/workflows/wf/versions/1.0.0/publish/begin'])
    expect(onPublished).not.toHaveBeenCalled()
    expect(screen.queryByTestId('publish-error')).toBeNull()
  })

  it('shows no confirmation for a version that calls no workflow', async () => {
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    await waitFor(() => expect(onPublished).toHaveBeenCalledTimes(1))
    expect(screen.queryByTestId('publish-confirm')).toBeNull()
  })

  it('names the workflows the publish stops, marking enabled triggers, before the passkey prompt', async () => {
    beginStopped = {
      stopped_callers: [
        { name: 'zulu', version: '1.0.0', enabled_trigger: true },
        { name: '<b>bravo</b>', version: '2.0.0', enabled_trigger: false },
      ],
    }
    beginCalls = [{ name: 'child', version: '1.5.0', content_hash: 'c2' }]
    const { onPublished, container } = view({ publication: CALLING, publicationState: { verifies: true } })
    fireEvent.click(screen.getByTestId('builder-publish'))
    const confirm = await screen.findByTestId('publish-confirm')
    expect(confirm).toHaveTextContent('This publish stops these published workflows until each is published again, in this order:')
    expect(confirm).not.toHaveTextContent('could not be checked')
    const items = Array.from(screen.getByTestId('publish-confirm-stopped').querySelectorAll('li')).map((li) => li.textContent)
    expect(items).toEqual(['zulu 1.0.0 (has an enabled trigger)', '<b>bravo</b> 2.0.0'])
    expect(container.querySelector('b')).toBeNull()
    expect(screen.getByTestId('builder-publish')).toHaveTextContent('Confirm the called workflows')
    expect(credentialsGet).not.toHaveBeenCalled()

    fireEvent.click(screen.getByTestId('publish-confirm-continue'))
    await waitFor(() => expect(onPublished).toHaveBeenCalledTimes(1))
    expect(credentialsGet).toHaveBeenCalledTimes(1)
  })

  it.each([
    ['the workflows it stops', [], 'Which published workflows this publish stops could not be checked.'],
    ['their triggers', [{ name: 'zulu', version: '1.0.0', enabled_trigger: false }],
      'Whether they have an enabled trigger could not be checked.'],
  ])('asks before the passkey prompt when the controller could not check %s', async (_what, stopped, text) => {
    beginStopped = { stopped_callers: stopped, stopped_callers_unavailable: true }
    view({ publication: CALLING, publicationState: { verifies: true } })
    fireEvent.click(screen.getByTestId('builder-publish'))
    expect(await screen.findByTestId('publish-confirm')).toHaveTextContent(text)
    expect(credentialsGet).not.toHaveBeenCalled()
    fireEvent.click(screen.getByTestId('publish-confirm-cancel'))
    await waitFor(() => expect(screen.getByTestId('builder-publish')).toBeEnabled())
    expect(credentialsGet).not.toHaveBeenCalled()
  })

  it('shows no confirmation when the publish stops nothing', async () => {
    beginStopped = { stopped_callers: [] }
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    await waitFor(() => expect(onPublished).toHaveBeenCalledTimes(1))
    expect(screen.queryByTestId('publish-confirm')).toBeNull()
  })

  it('ignores a second click while a ceremony is running', async () => {
    let release!: () => void
    credentialsGet.mockImplementation(
      () => new Promise((resolve) => { release = () => resolve(fakeCredential()) }),
    )
    const { onPublished } = view()
    fireEvent.click(screen.getByTestId('builder-publish'))
    await waitFor(() => expect(credentialsGet).toHaveBeenCalledTimes(1))
    expect(screen.getByTestId('builder-publish')).toBeDisabled()
    expect(screen.getByTestId('builder-publish')).toHaveTextContent('Waiting for passkey…')
    fireEvent.click(screen.getByTestId('builder-publish'))
    release()
    await waitFor(() => expect(onPublished).toHaveBeenCalledTimes(1))
    expect(credentialsGet).toHaveBeenCalledTimes(1)
  })
})

/*
 * In the real builder: Publish follows the editor's saved state and the chip follows
 * the stored publication. React Flow needs ResizeObserver and DOMMatrixReadOnly,
 * which jsdom lacks; nothing else is shimmed.
 */
describe('PublishButton in WorkflowBuilder', () => {
  let stored: Record<string, unknown>
  let writes: string[]

  beforeAll(() => {
    if (typeof globalThis.ResizeObserver === 'undefined') {
      globalThis.ResizeObserver = class implements ResizeObserver {
        observe(): void {}
        unobserve(): void {}
        disconnect(): void {}
      }
    }
    if (typeof globalThis.DOMMatrixReadOnly === 'undefined') {
      globalThis.DOMMatrixReadOnly = class {
        m22 = 1
      } as unknown as typeof DOMMatrixReadOnly
    }
  })

  function mountBuilder(extra: Record<string, unknown> = {}) {
    stored = { name: 'wf', version: '1.0.0', description: 'd', steps: [{ id: 's1', name: 'first', type: 'script' }], ...extra }
    writes = []
    const publishFetch = globalThis.fetch
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      const method = (init?.method ?? 'GET').toUpperCase()
      if (method === 'GET' && path.endsWith('/api/v1/workflows')) {
        return jsonResp(200, { workflows: [stored], count: 1 })
      }
      if (method === 'PUT') {
        writes.push(path)
        return jsonResp(200, {})
      }
      return publishFetch(input, init)
    })
    return render(
      <MemoryRouter initialEntries={['/workflows/wf/builder']}>
        <Routes>
          <Route path="/workflows/:name/builder" element={<WorkflowBuilder />} />
        </Routes>
      </MemoryRouter>,
    )
  }

  it('enables Publish for the stored version and disables it once the editor has unsaved edits', async () => {
    mountBuilder()
    await screen.findByTestId('workflow-builder')
    expect(screen.getByTestId('builder-publish')).toBeEnabled()

    fireEvent.click(screen.getByTestId('palette-notify'))
    expect(screen.getByTestId('builder-dirty')).toBeInTheDocument()
    expect(screen.getByTestId('builder-publish')).toBeDisabled()
    expect(screen.getByTestId('publish-disabled-reason')).toHaveTextContent(/save your changes/i)
    fireEvent.click(screen.getByTestId('builder-publish'))
    expect(paths).toEqual([])

    fireEvent.click(screen.getByTestId('builder-save'))
    await screen.findByTestId('builder-save-success')
    expect(writes).toEqual(['/api/v1/workflows/wf'])
    expect(screen.getByTestId('builder-publish')).toBeEnabled()
  })

  it('publishes the stored version and shows the chip in the toolbar', async () => {
    mountBuilder()
    await screen.findByTestId('workflow-builder')
    fireEvent.click(screen.getByTestId('builder-publish'))
    expect(await screen.findByTestId('publish-chip')).toHaveTextContent('acct-7')
    expect(paths).toEqual([
      '/api/v1/workflows/wf/versions/1.0.0/publish/begin',
      '/api/v1/workflows/wf/versions/1.0.0/publish/finish',
    ])
  })

  it('shows Published for a loaded version that carries a publication, and drops it when a save replaces the version', async () => {
    mountBuilder({
      publication: {
        content_hash: 'h', signer_account_id: 'acct-3', signed_at: '2030-05-06T07:08:09Z', signature: 'x',
        workflow_bindings: [{ name: 'child', version: '1.0.0', content_hash: 'c' }],
      },
    })
    await screen.findByTestId('workflow-builder')
    expect(screen.getByTestId('publish-chip')).toHaveTextContent('acct-3')
    expect(screen.getByTestId('publish-calls')).toHaveTextContent('Calls child 1.0.0')

    fireEvent.click(screen.getByTestId('builder-save'))
    await screen.findByTestId('builder-save-success')
    expect(screen.queryByTestId('publish-chip')).toBeNull()
    expect(screen.queryByTestId('publish-calls')).toBeNull()
    expect(screen.getByTestId('builder-publish')).toBeEnabled()
  })

  it('publishes a verifying calling version again from the builder', async () => {
    beginCalls = [{ name: 'child', version: '1.5.0', content_hash: 'c2' }]
    mountBuilder({
      publication: {
        content_hash: 'h', signer_account_id: 'acct-3', signed_at: '2030-05-06T07:08:09Z', signature: 'x',
        workflow_bindings: [{ name: 'child', version: '1.4.0', content_hash: 'c1' }],
      },
      publication_state: { verifies: true },
    })
    await screen.findByTestId('workflow-builder')
    const btn = screen.getByTestId('builder-publish')
    expect(btn).toBeEnabled()
    expect(btn).toHaveTextContent('Publish again')
    fireEvent.click(btn)
    fireEvent.click(await screen.findByTestId('publish-confirm-continue'))
    await waitFor(() => expect(screen.getByTestId('publish-calls')).toHaveTextContent('Calls child 1.5.0'))
    expect(screen.getByTestId('publish-chip')).toHaveTextContent('acct-7')
  })

  it('shows a publication that no longer verifies as not counting, and publishes the version again', async () => {
    mountBuilder({
      publication: {
        content_hash: 'h', signer_account_id: 'acct-3', signed_at: '2030-05-06T07:08:09Z', signature: 'x',
        workflow_bindings: [],
      },
      publication_state: { verifies: false, reason: 'revoked', message: 'An administrator revoked what this version’s signer set up.' },
    })
    await screen.findByTestId('workflow-builder')
    expect(screen.queryByTestId('publish-chip')).toBeNull()
    expect(screen.getByTestId('publish-not-counting')).toHaveTextContent('Publication no longer counts')
    expect(screen.getByTestId('publish-not-counting')).toHaveTextContent('An administrator revoked what this version’s signer set up.')
    const btn = screen.getByTestId('builder-publish')
    expect(btn).toBeEnabled()
    expect(btn).toHaveTextContent('Publish again')

    fireEvent.click(btn)
    expect(await screen.findByTestId('publish-chip')).toHaveTextContent('acct-7')
    expect(screen.queryByTestId('publish-not-counting')).toBeNull()
    expect(paths).toEqual([
      '/api/v1/workflows/wf/versions/1.0.0/publish/begin',
      '/api/v1/workflows/wf/versions/1.0.0/publish/finish',
    ])
    expect(screen.getByTestId('builder-publish')).toBeDisabled()
  })

  it('disables Publish for a new, unsaved workflow', async () => {
    render(
      <MemoryRouter initialEntries={['/workflows/new/builder']}>
        <Routes>
          <Route path="/workflows/new/builder" element={<WorkflowBuilder />} />
        </Routes>
      </MemoryRouter>,
    )
    expect(screen.getByTestId('builder-publish')).toBeDisabled()
    expect(screen.getByTestId('publish-disabled-reason')).toHaveTextContent(/save the workflow/i)
  })
})
