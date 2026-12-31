// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import NeverConnectedSection from './NeverConnectedSection.tsx'

afterEach(cleanup)

const neverConnected = { registered_at: '2026-12-31T10:00:00Z', waiting_seconds: 90_000 }

describe('NeverConnectedSection', () => {
  it('shows the registration time, waiting time and unknown last attempt', () => {
    render(<NeverConnectedSection neverConnected={neverConnected} />)
    const block = screen.getByTestId('never-connected-block')
    expect(block.textContent).toContain(new Date(neverConnected.registered_at).toLocaleString())
    expect(block.textContent).toContain('1d')
    expect(block.textContent).toContain('unknown')
    expect(block.querySelector('li')).toBeNull()
  })

  it('renders hostile reason text as text', () => {
    render(
      <NeverConnectedSection
        neverConnected={neverConnected}
        reasons={[{ component: '<i>c</i>', code: '<img src=x>', message: '<b>m</b>' }]}
      />,
    )
    const block = screen.getByTestId('never-connected-block')
    expect(block.textContent).toContain('<img src=x>')
    expect(block.textContent).toContain('<b>m</b>')
    expect(block.querySelector('img, b, i')).toBeNull()
  })
})
