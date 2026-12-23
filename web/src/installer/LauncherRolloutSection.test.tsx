// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/* LauncherRolloutSection test suite (Epic #6896). Global fetch is stubbed; the real apiFetch and hook run. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import LauncherRolloutSection from './LauncherRolloutSection.tsx'
import { LAUNCHER_HALTED_NOTE } from './useLauncherRollout.ts'
import { contractCall, contractResponse } from './launcherApiContract.ts'

const fetchMock = vi.fn<typeof fetch>()

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const type = (id: string, value: string) => fireEvent.change(screen.getByTestId(id), { target: { value } })
const click = (id: string) => fireEvent.click(screen.getByTestId(id))
const call = (i: number) => {
  const [url, init] = fetchMock.mock.calls.at(i) ?? []
  return { url: String(url), method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : undefined }
}

describe('LauncherRolloutSection', () => {
  it('disables actions until a target and valid version are entered', () => {
    render(<LauncherRolloutSection />)
    expect(screen.getByTestId('launcher-load-btn')).toBeDisabled()
    expect(screen.getByTestId('launcher-rollout-btn')).toBeDisabled()
    expect(screen.getByTestId('launcher-halt-btn')).toBeDisabled()
    type('launcher-target', 's1')
    expect(screen.getByTestId('launcher-load-btn')).toBeEnabled()
    expect(screen.getByTestId('launcher-halt-btn')).toBeEnabled()
    expect(screen.getByTestId('launcher-rollout-btn')).toBeDisabled()
    type('launcher-version', '1.2.3')
    expect(screen.getByTestId('launcher-version-error')).toHaveTextContent('Use a version like v1.2.3')
    expect(screen.getByTestId('launcher-rollout-btn')).toBeDisabled()
    type('launcher-version', 'v1.2.3')
    expect(screen.queryByTestId('launcher-version-error')).toBeNull()
    expect(screen.getByTestId('launcher-rollout-btn')).toBeEnabled()
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('shows a declared launcher with its downgrade state', async () => {
    fetchMock.mockResolvedValue(contractResponse('rollout.get.steward.rolled_back', { steward_id: 's1', older_version: 'v1.2.3' }))
    render(<LauncherRolloutSection />)
    type('launcher-target', 's1')
    click('launcher-load-btn')
    await waitFor(() => expect(screen.getByTestId('launcher-declaration')).toHaveTextContent('v1.2.3'))
    expect(screen.getByTestId('launcher-declaration')).toHaveTextContent('downgrade authorized')
    const want = contractCall('rollout.get.steward.rolled_back', { steward_id: 's1' })
    expect(want.url).toBe('/api/v1/launcher-rollout?steward_id=s1')
    expect(call(0)).toMatchObject({ url: want.url, method: want.method })
  })

  it('shows the undeclared state', async () => {
    fetchMock.mockResolvedValue(contractResponse('rollout.get.tenant.undeclared', { tenant_id: 'acme-corp' }))
    render(<LauncherRolloutSection />)
    fireEvent.change(screen.getByTestId('launcher-target-kind'), { target: { value: 'tenant' } })
    type('launcher-target', 'acme-corp')
    click('launcher-load-btn')
    await waitFor(() => expect(screen.getByTestId('launcher-declaration')).toHaveTextContent('No launcher rollout declared'))
    const want = contractCall('rollout.get.tenant.undeclared', { tenant_id: 'acme-corp' })
    expect(want.url).toBe('/api/v1/launcher-rollout?tenant_id=acme-corp')
    expect(call(0)).toMatchObject({ url: want.url, method: want.method })
  })

  it('rolls out without a confirm and shows the result', async () => {
    const vars = { tenant_id: 'acme-corp', version: 'v2.0.0' }
    fetchMock.mockResolvedValue(contractResponse('rollout.start.tenant', vars))
    render(<LauncherRolloutSection />)
    fireEvent.change(screen.getByTestId('launcher-target-kind'), { target: { value: 'tenant' } })
    type('launcher-target', 'acme-corp')
    type('launcher-version', 'v2.0.0')
    click('launcher-rollout-btn')
    await waitFor(() => expect(screen.getByTestId('launcher-note')).toHaveTextContent('Launcher v2.0.0 declared.'))
    const want = contractCall('rollout.start.tenant', vars)
    expect(want).toMatchObject({ url: '/api/v1/launcher-rollout', method: 'POST', body: { tenant_id: 'acme-corp', version: 'v2.0.0' } })
    expect(call(0)).toEqual({ url: want.url, method: want.method, body: want.body })
    expect(screen.getByTestId('launcher-declaration')).toHaveTextContent('downgrade not authorized')
  })

  it('halt needs a confirm and can be cancelled', async () => {
    fetchMock.mockResolvedValue(contractResponse('rollout.halt.steward', { steward_id: 's1' }))
    render(<LauncherRolloutSection />)
    type('launcher-target', 's1')
    click('launcher-halt-btn')
    const confirmRow = screen.getByTestId('launcher-confirm-row')
    expect(confirmRow).toHaveTextContent(
      'Stewards under it no longer place the declared version, now or when they reconnect.',
    )
    expect(confirmRow).toHaveTextContent(
      'A change a steward already placed finishes or rolls back as usual, and stewards keep the launcher they run',
    )
    expect(confirmRow).toHaveTextContent('a declaration at another level still applies.')
    click('launcher-cancel-btn')
    expect(screen.queryByTestId('launcher-confirm-row')).toBeNull()
    expect(fetchMock).not.toHaveBeenCalled()
    click('launcher-halt-btn')
    click('launcher-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('launcher-declaration')).toHaveTextContent('No launcher rollout declared'))
    expect(screen.getByTestId('launcher-note')).toHaveTextContent(LAUNCHER_HALTED_NOTE)
    const want = contractCall('rollout.halt.steward', { steward_id: 's1' })
    expect(want).toMatchObject({ url: '/api/v1/launcher-rollout/halt', method: 'POST', body: { steward_id: 's1' } })
    expect(call(0)).toEqual({ url: want.url, method: want.method, body: want.body })
    expect(screen.queryByTestId('launcher-confirm-row')).toBeNull()
  })

  it('roll back needs a shown declaration and says from/to in the confirm', async () => {
    fetchMock.mockResolvedValue(contractResponse('rollout.get.steward.declared', { steward_id: 's1', version: 'v2.0.0' }))
    render(<LauncherRolloutSection />)
    type('launcher-target', 's1')
    type('launcher-version', 'v1.0.0')
    expect(screen.getByTestId('launcher-rollback-btn')).toBeDisabled()
    click('launcher-load-btn')
    await waitFor(() => expect(screen.getByTestId('launcher-rollback-btn')).toBeEnabled())
    fetchMock.mockClear()
    const vars = { steward_id: 's1', older_version: 'v1.0.0' }
    fetchMock.mockResolvedValue(contractResponse('rollout.rollback.steward', vars))
    click('launcher-rollback-btn')
    expect(screen.getByTestId('launcher-confirm-row')).toHaveTextContent('from v2.0.0 to v1.0.0')
    expect(screen.getByTestId('launcher-confirm-row')).toHaveTextContent('authorizes a launcher downgrade')
    expect(fetchMock).not.toHaveBeenCalled()
    click('launcher-confirm-btn')
    await waitFor(() => expect(screen.getByTestId('launcher-declaration')).toHaveTextContent('downgrade authorized'))
    const want = contractCall('rollout.rollback.steward', vars)
    expect(want).toMatchObject({ url: '/api/v1/launcher-rollout/rollback', method: 'POST', body: { steward_id: 's1', version: 'v1.0.0' } })
    expect(call(0)).toEqual({ url: want.url, method: want.method, body: want.body })
  })

  it('roll back stays disabled when nothing is declared', async () => {
    fetchMock.mockResolvedValueOnce(contractResponse('rollout.get.steward.undeclared', { steward_id: 's1' }))
    render(<LauncherRolloutSection />)
    type('launcher-target', 's1')
    type('launcher-version', 'v1.0.0')
    click('launcher-load-btn')
    await waitFor(() => expect(screen.getByTestId('launcher-declaration')).toBeInTheDocument())
    expect(screen.getByTestId('launcher-rollback-btn')).toBeDisabled()
  })

  it('shows the 409 refusal of a rollback', async () => {
    fetchMock.mockResolvedValueOnce(contractResponse('rollout.get.steward.declared', { steward_id: 's1', version: 'v2.0.0' }))
    render(<LauncherRolloutSection />)
    type('launcher-target', 's1')
    type('launcher-version', 'v3.0.0')
    click('launcher-load-btn')
    await waitFor(() => expect(screen.getByTestId('launcher-rollback-btn')).toBeEnabled())
    fetchMock.mockResolvedValueOnce(
      contractResponse('rollout.rollback.not_older', { message: 'version is not older than the declaration' }),
    )
    click('launcher-rollback-btn')
    click('launcher-confirm-btn')
    expect(await screen.findByRole('alert')).toHaveTextContent('Rollback failed — version is not older than the declaration')
  })

  it('a slow response for the old target never shows under the new one', async () => {
    let resolveA: (r: Response) => void = () => {}
    fetchMock.mockImplementationOnce(() => new Promise<Response>((r) => { resolveA = r }))
    render(<LauncherRolloutSection />)
    type('launcher-target', 'A')
    click('launcher-load-btn')
    type('launcher-target', 'B')
    resolveA(contractResponse('rollout.get.steward.declared', { steward_id: 'A', version: 'v9.9.9' }))
    await new Promise((r) => setTimeout(r, 20))
    expect(screen.queryByTestId('launcher-declaration')).toBeNull()
    expect(screen.getByTestId('launcher-rollback-btn')).toBeDisabled()
  })

  it('switching target clears the declaration and pending confirm', async () => {
    fetchMock.mockResolvedValue(contractResponse('rollout.get.steward.declared', { steward_id: 's1', version: 'v1.2.3' }))
    render(<LauncherRolloutSection />)
    type('launcher-target', 's1')
    click('launcher-load-btn')
    await waitFor(() => expect(screen.getByTestId('launcher-declaration')).toBeInTheDocument())
    click('launcher-halt-btn')
    fireEvent.change(screen.getByTestId('launcher-target-kind'), { target: { value: 'tenant' } })
    expect(screen.queryByTestId('launcher-declaration')).toBeNull()
    expect(screen.queryByTestId('launcher-confirm-row')).toBeNull()
    expect(screen.getByTestId('launcher-target')).toHaveAttribute('placeholder', 'acme-corp')
  })

  it('shows a server error in an alert', async () => {
    fetchMock.mockResolvedValue(contractResponse('rollout.start.unapproved', { message: 'launcher v9.9.9 is not approved' }))
    render(<LauncherRolloutSection />)
    type('launcher-target', 's1')
    type('launcher-version', 'v9.9.9')
    click('launcher-rollout-btn')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Launcher rollout failed — launcher v9.9.9 is not approved')
  })
})
