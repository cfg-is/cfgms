// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * ShareControl and the share routes (Issue #6490): the real control, real
 * shareWorkflow/unshareWorkflow and real apiFetch over a stubbed fetch boundary
 * routed by method and URL. The presence tap of PUT share is the central
 * step-up flow of apiFetch, so these tests answer the PUT as the controller
 * does once the tap has been given.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import ShareControl from './ShareControl.tsx'
import WorkflowBuilder from './WorkflowBuilder.tsx'
import { shareWorkflow, unshareWorkflow } from './shareWorkflow.ts'
import type { WorkflowShare } from './useWorkflows.ts'

interface Seen {
  method: string
  url: string
  body: unknown
}
let seen: Seen[]
let answer: (s: Seen) => Response

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function install() {
  seen = []
  answer = () => json(404, {})
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const s: Seen = {
      method: (init?.method ?? 'GET').toUpperCase(),
      url: typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
    }
    seen.push(s)
    return Promise.resolve(answer(s))
  })
}

beforeEach(install)
afterEach(() => {
  vi.unstubAllGlobals()
  cleanup()
})

const SHARE_RECORD = {
  owner_tenant: 'msp-a',
  name: 'patch fleet',
  version: '1.2.0',
  content_hash: 'h',
  shared_by: 'acct-1',
  shared_at: '2026-12-05T12:00:00Z',
}

describe('shareWorkflow / unshareWorkflow', () => {
  it('PUTs the version to the encoded share route and returns the share', async () => {
    answer = () => json(200, SHARE_RECORD)
    const share = await shareWorkflow('patch fleet', '1.2.0')
    expect(seen).toEqual([{ method: 'PUT', url: '/api/v1/workflows/patch%20fleet/share', body: { version: '1.2.0' } }])
    expect(share).toEqual({ version: '1.2.0', shared_by: 'acct-1', shared_at: '2026-12-05T12:00:00Z' })
  })

  it('DELETEs the share route', async () => {
    answer = () => json(200, { unshared: 'patch fleet', version: '1.2.0' })
    await unshareWorkflow('patch fleet')
    expect(seen).toEqual([{ method: 'DELETE', url: '/api/v1/workflows/patch%20fleet/share', body: undefined }])
  })

  it('rejects a success answer that is not a share record', async () => {
    answer = () => json(200, { ok: true })
    await expect(shareWorkflow('wf', '1.0.0')).rejects.toThrow(/unexpected response shape/)
  })

  it.each([
    [409, 'WORKFLOW_VERSION_NOT_PUBLISHED', /Only a published version can be shared/],
    [409, 'WORKFLOW_PUBLICATION_NOT_VERIFIED', /no longer verifies/],
    [409, 'WORKFLOW_NOT_SHAREABLE', /publish it again to bind the workflows it calls/i],
    [409, 'WORKFLOW_SHARE_UNAVAILABLE', /root tenant cannot share/],
    [404, 'WORKFLOW_VERSION_NOT_FOUND', /not stored in your tenant/],
  ])('renders the %i %s refusal as a sentence', async (status, code, sentence) => {
    answer = () => json(status, { error: 'server text', code })
    await expect(shareWorkflow('wf', '1.0.0')).rejects.toThrow(sentence)
  })

  it('a 503 on share and on unshare says what did not happen, not that a tenant could not be resolved', async () => {
    answer = () => json(503, { error: { code: 'SERVICE_UNAVAILABLE', message: 'x' } })
    await expect(shareWorkflow('wf', '1.0.0')).rejects.toThrow(
      'Sharing is not available right now. Nothing was changed. Try again shortly.',
    )
    await expect(unshareWorkflow('wf')).rejects.toThrow(/still shared/)
    answer = () => json(503, { error: 'x', code: 'AUDIT_UNAVAILABLE' })
    await expect(shareWorkflow('wf', '1.0.0')).rejects.toThrow(/Nothing was changed/)
    await expect(unshareWorkflow('wf')).rejects.not.toThrow(/tenant could not be resolved/)
  })

  it('reads the central error body shape too', async () => {
    answer = () => json(403, { error: { code: 'FORBIDDEN', message: 'workflow:share required' } })
    await expect(shareWorkflow('wf', '1.0.0')).rejects.toThrow('workflow:share required')
    answer = () => json(500, null)
    await expect(unshareWorkflow('wf')).rejects.toThrow('Stop sharing failed — 500')
  })
})

describe('ShareControl', () => {
  const pinned: WorkflowShare = { version: '1.2.0', shared_by: 'acct-1', shared_at: '2026-12-05T12:00:00Z' }

  function renderControl(props: Partial<React.ComponentProps<typeof ShareControl>> = {}) {
    const onChanged = vi.fn()
    render(<ShareControl name="wf" version="1.2.0" published share={null} stale={false} onChanged={onChanged} {...props} />)
    return onChanged
  }

  it('renders nothing for a version that is neither published nor shared', () => {
    renderControl({ published: false })
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    expect(screen.queryByTestId('share-chip')).not.toBeInTheDocument()
  })

  it('shares the stored published version', async () => {
    answer = () => json(200, SHARE_RECORD)
    const onChanged = renderControl()
    fireEvent.click(screen.getByRole('button', { name: 'Share with tenants below' }))
    await waitFor(() => expect(onChanged).toHaveBeenCalledWith({ version: '1.2.0', shared_by: 'acct-1', shared_at: '2026-12-05T12:00:00Z' }))
    expect(seen).toEqual([{ method: 'PUT', url: '/api/v1/workflows/wf/share', body: { version: '1.2.0' } }])
  })

  it('shows the pinned version and Stop sharing when shared, and no second share button for the same version', () => {
    renderControl({ share: pinned })
    expect(screen.getByTestId('share-chip')).toHaveTextContent('Shared with tenants below · v1.2.0')
    expect(screen.getByRole('button', { name: 'Stop sharing' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /share this version|share with tenants below/i })).not.toBeInTheDocument()
  })

  it('offers to move the pin when the stored published version differs', async () => {
    answer = () => json(200, { ...SHARE_RECORD, version: '1.3.0' })
    const onChanged = renderControl({ share: pinned, version: '1.3.0' })
    fireEvent.click(screen.getByRole('button', { name: 'Share this version' }))
    await waitFor(() => expect(onChanged).toHaveBeenCalled())
    expect(seen[0]!.body).toEqual({ version: '1.3.0' })
  })

  it('keeps the share visible, with Stop sharing, after a save dropped the publication', () => {
    renderControl({ share: pinned, published: false })
    expect(screen.getByTestId('share-chip')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Stop sharing' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /share this version/i })).not.toBeInTheDocument()
  })

  it('stops sharing only after the confirm step, and Cancel sends nothing', async () => {
    answer = () => json(200, { unshared: 'wf', version: '1.2.0' })
    const onChanged = renderControl({ share: pinned })
    fireEvent.click(screen.getByRole('button', { name: 'Stop sharing' }))
    const dialog = screen.getByRole('dialog')
    expect(seen).toEqual([])
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(seen).toEqual([])
    expect(dialog).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Stop sharing' }))
    fireEvent.click(screen.getByTestId('unshare-confirm-btn'))
    await waitFor(() => expect(onChanged).toHaveBeenCalledWith(null))
    expect(seen).toEqual([{ method: 'DELETE', url: '/api/v1/workflows/wf/share', body: undefined }])
  })

  it('shows a neutral busy label while the request is pending', async () => {
    let release: (r: Response) => void = () => {}
    answer = () => new Promise<Response>((resolve) => { release = resolve }) as unknown as Response
    renderControl()
    fireEvent.click(screen.getByRole('button', { name: 'Share with tenants below' }))
    expect(await screen.findByRole('button', { name: 'Working…' })).toBeDisabled()
    expect(screen.queryByText(/passkey/i)).not.toBeInTheDocument()
    release(json(200, SHARE_RECORD))
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Working…' })).not.toBeInTheDocument())
  })

  it('the confirm dialog takes focus, closes on Escape and returns focus to Stop sharing', () => {
    renderControl({ share: pinned })
    const stop = screen.getByRole('button', { name: 'Stop sharing' })
    fireEvent.click(stop)
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus()
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(stop).toHaveFocus()
    expect(seen).toEqual([])
  })

  it('Cancel returns focus to Stop sharing too', () => {
    renderControl({ share: pinned })
    fireEvent.click(screen.getByRole('button', { name: 'Stop sharing' }))
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.getByRole('button', { name: 'Stop sharing' })).toHaveFocus()
  })

  it('a stale share asks for a publish first, then to share the version again', () => {
    const { rerender } = render(
      <ShareControl name="wf" version="1.2.0" published={false} share={pinned} stale onChanged={vi.fn()} />,
    )
    expect(screen.getByTestId('share-republish')).toHaveTextContent(/publish it again/i)
    expect(screen.queryByRole('button', { name: /share this version/i })).not.toBeInTheDocument()
    rerender(<ShareControl name="wf" version="1.2.0" published share={pinned} stale onChanged={vi.fn()} />)
    expect(screen.getByTestId('share-republish')).toHaveTextContent(/share this version again/i)
    expect(screen.getByRole('button', { name: 'Share this version' })).toBeInTheDocument()
  })

  it('shows the refusal sentence and keeps the state', async () => {
    answer = () => json(409, { error: 'x', code: 'WORKFLOW_NOT_SHAREABLE' })
    const onChanged = renderControl()
    fireEvent.click(screen.getByRole('button', { name: 'Share with tenants below' }))
    expect(await screen.findByTestId('share-error')).toHaveTextContent(/calls other workflows/)
    expect(onChanged).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Share with tenants below' })).toBeEnabled()
  })

  it('shows the refusal of Stop sharing and keeps the share', async () => {
    answer = () => json(404, { error: 'not shared' })
    const onChanged = renderControl({ share: pinned })
    fireEvent.click(screen.getByRole('button', { name: 'Stop sharing' }))
    fireEvent.click(screen.getByTestId('unshare-confirm-btn'))
    expect(await screen.findByTestId('share-error')).toHaveTextContent('not shared')
    expect(onChanged).not.toHaveBeenCalled()
    expect(screen.getByTestId('share-chip')).toBeInTheDocument()
  })
})

describe('ShareControl in WorkflowBuilder', () => {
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

  const PUBLICATION = { signer_account_id: 'acct-7', signed_at: '2030-01-02T03:04:05Z', content_hash: 'h' }

  function entry(extra: Record<string, unknown> = {}) {
    return { name: 'wf', version: '1.0.0', description: 'd', steps: [{ id: 's1', name: 'first', type: 'script' }], ...extra }
  }

  function mount(workflows: Record<string, unknown>[], extraRoutes?: (s: Seen) => Response | null) {
    answer = (s) => {
      if (s.method === 'GET' && s.url === '/api/v1/workflows') return json(200, { workflows })
      return extraRoutes?.(s) ?? json(404, {})
    }
    return render(
      <MemoryRouter initialEntries={['/workflows/wf/builder']}>
        <Routes>
          <Route path="/workflows/:name/builder" element={<WorkflowBuilder />} />
          <Route path="/workflows" element={<div data-testid="list-route" />} />
        </Routes>
      </MemoryRouter>,
    )
  }

  it('offers sharing next to Publish once the version is published, and shows the pin after sharing', async () => {
    mount([entry({ publication: PUBLICATION })], (s) =>
      s.method === 'PUT' && s.url === '/api/v1/workflows/wf/share' ? json(200, { ...SHARE_RECORD, version: '1.0.0' }) : null,
    )
    await screen.findByTestId('workflow-builder')
    fireEvent.click(screen.getByRole('button', { name: 'Share with tenants below' }))
    expect(await screen.findByTestId('share-chip')).toHaveTextContent('v1.0.0')
    expect(screen.getByRole('button', { name: 'Stop sharing' })).toBeInTheDocument()
  })

  it('save, publish and share all name the one stored version', async () => {
    const stored = entry({ version: '2.3.1' })
    const puts: unknown[] = []
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: {
        get: async () => ({
          id: 'c', type: 'public-key', rawId: new Uint8Array([1]).buffer,
          response: { authenticatorData: new Uint8Array([1]).buffer, clientDataJSON: new Uint8Array([1]).buffer, signature: new Uint8Array([1]).buffer, userHandle: null },
        }),
      },
    })
    mount([stored], (x) => {
      if (x.method === 'PUT' && x.url === '/api/v1/workflows/wf') return json(200, x.body)
      if (x.url.endsWith('/publish/begin')) {
        return json(200, { data: { assertion: { publicKey: { challenge: 'AAEC' } }, name: 'wf', version: '2.3.1', content_hash: 'h' } })
      }
      if (x.url.endsWith('/publish/finish')) {
        return json(200, { data: { name: 'wf', version: '2.3.1', content_hash: 'h', signer_account_id: 'acct-7', signed_at: '2030-01-02T03:04:05Z' } })
      }
      if (x.method === 'PUT' && x.url.endsWith('/share')) {
        puts.push(x.body)
        return json(200, { ...SHARE_RECORD, version: (x.body as { version: string }).version })
      }
      return null
    })
    await screen.findByTestId('workflow-builder')
    fireEvent.click(screen.getByTestId('palette-notify'))
    fireEvent.click(screen.getByTestId('builder-save'))
    await screen.findByTestId('builder-save-success')
    fireEvent.click(screen.getByTestId('builder-publish'))
    await screen.findByTestId('publish-chip')
    fireEvent.click(screen.getByRole('button', { name: 'Share with tenants below' }))
    expect(await screen.findByTestId('share-chip')).toHaveTextContent('v2.3.1')

    const save = seen.find((x) => x.method === 'PUT' && x.url === '/api/v1/workflows/wf')
    expect((save?.body as { version: string }).version).toBe('2.3.1')
    expect(seen.some((x) => x.url === '/api/v1/workflows/wf/versions/2.3.1/publish/begin')).toBe(true)
    expect(puts).toEqual([{ version: '2.3.1' }])
  })

  it('a save over a shared version flags the share until it is published and shared again', async () => {
    mount([entry({ publication: PUBLICATION, shared: { version: '1.0.0', shared_by: 'a', shared_at: 't' } })], (x) =>
      x.method === 'PUT' && x.url === '/api/v1/workflows/wf' ? json(200, x.body) : null,
    )
    await screen.findByTestId('workflow-builder')
    expect(screen.queryByTestId('share-republish')).not.toBeInTheDocument()
    fireEvent.click(screen.getByTestId('builder-save'))
    await screen.findByTestId('builder-save-success')
    expect(screen.getByTestId('share-republish')).toHaveTextContent(/publish it again/i)
  })

  it('a shared version that carries no publication on load is flagged at once', async () => {
    mount([entry({ shared: { version: '1.0.0', shared_by: 'a', shared_at: 't' } })])
    await screen.findByTestId('workflow-builder')
    expect(screen.getByTestId('share-republish')).toBeInTheDocument()
  })

  it('offers no sharing for a version that is not published', async () => {
    mount([entry()])
    await screen.findByTestId('workflow-builder')
    expect(screen.queryByRole('button', { name: /share/i })).not.toBeInTheDocument()
  })

  it('shows the share of the owner entry and offers Stop sharing', async () => {
    mount([entry({ publication: PUBLICATION, shared: { version: '1.0.0', shared_by: 'acct-1', shared_at: '2026-12-05T12:00:00Z' } })])
    await screen.findByTestId('workflow-builder')
    expect(screen.getByTestId('share-chip')).toHaveTextContent('Shared with tenants below · v1.0.0')
    expect(screen.getByRole('button', { name: 'Stop sharing' })).toBeInTheDocument()
  })

  it('opens the own entry of a name that is also shared from above, and runs it with its origin', async () => {
    const shared = entry({ origin_tenant: 'msp-a', inherited: true, shared_version: '1.2.0', read_only: true, version: '1.2.0' })
    const own = entry({ origin_tenant: 'client-1' })
    mount([shared, own], (s) => {
      if (s.method === 'POST' && s.url.endsWith('/execute?origin=client-1')) return json(202, { execution_id: 'e1' })
      if (s.method === 'GET' && s.url.includes('/executions/e1')) {
        return json(200, { id: 'e1', workflow_name: 'wf', status: 'running', start_time: 't', step_results: {} })
      }
      if (s.method === 'POST' && s.url.includes('/cancel')) return json(200, {})
      return null
    })
    await screen.findByTestId('workflow-builder')
    expect(screen.getByTestId('builder-name')).toHaveTextContent('wf')
    fireEvent.click(screen.getByTestId('builder-run'))
    await screen.findByTestId('run-bar-status')
    expect(seen.some((s) => s.url === '/api/v1/workflows/wf/execute?origin=client-1')).toBe(true)
    expect(seen.some((s) => s.url === '/api/v1/workflows/wf/executions/e1?origin=client-1')).toBe(true)
    fireEvent.click(screen.getByTestId('run-bar-cancel'))
    await waitFor(() =>
      expect(seen.some((s) => s.url === '/api/v1/workflows/wf/executions/e1/cancel?origin=client-1')).toBe(true),
    )
  })

  it('does not open a name that only an ancestor shares in the builder', async () => {
    mount([entry({ origin_tenant: 'msp-a', inherited: true, shared_version: '1.2.0', read_only: true })])
    expect(await screen.findByTestId('builder-read-only')).toHaveTextContent(/cannot be edited here/)
    expect(screen.queryByTestId('workflow-builder')).not.toBeInTheDocument()
  })
})
