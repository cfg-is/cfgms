// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { describe, expect, it } from 'vitest'
import { COLUMNS, launcherChangeDisplay, launcherDisplay, launcherTargetDisplay } from './columns.ts'
import type { Steward } from './columns.ts'
import { parseStewardPage } from './useStewards.ts'
import { unwrapEnvelope } from '../api/client.ts'
import { contractCall } from '../installer/launcherApiContract.ts'

const launcher = COLUMNS.find((c) => c.key === 'launcher')

/** The first steward of the controller's list response in the launcher API contract. */
function contractSteward(vars: Record<string, string>): Steward {
  const steward = parseStewardPage(unwrapEnvelope(contractCall('stewards.list', vars).response)).stewards[0]
  if (steward === undefined) throw new Error('the contract steward list is empty')
  return steward
}

function withAttrs(attributes: Record<string, string>, extra: Partial<Steward> = {}): Steward {
  return { id: 'stw-1', dna: { hostname: 'h', attributes }, ...extra }
}

describe('name column', () => {
  const name = COLUMNS.find((c) => c.key === 'name')

  it('shows the hostname, else the ID', () => {
    expect(name?.value(withAttrs({}))).toBe('h')
    expect(name?.value({ id: 'stw-1' })).toBe('stw-1')
  })

  it('marks a steward whose stored DNA cannot be read', () => {
    const entry = { id: 'stw-1', dna: {}, dna_unreadable: true }
    const steward = parseStewardPage({ stewards: [entry], total: 1, limit: 50, offset: 0 }).stewards[0]
    expect(steward && name?.value(steward)).toBe('stw-1 (DNA unreadable)')
  })
})

describe('launcher column', () => {
  it('is an optional mono column labelled Launcher', () => {
    expect(launcher?.label).toBe('Launcher')
    expect(launcher?.pickerLabel).toBe('Launcher version')
    expect(launcher?.defaultVisible).toBe(false)
    expect(launcher?.kind).toBe('mono')
  })

  it('shows the API launcher_version', () => {
    expect(launcher?.value({ id: 's', launcher_version: '1.4.2' })).toBe('1.4.2')
    expect(launcher?.value(contractSteward({ steward_id: 's', launcher_version: '1.4.2', launcher_sha256: 'ff'.repeat(32) }))).toBe('1.4.2')
  })

  it('falls back to the DNA attribute', () => {
    expect(launcher?.value(withAttrs({ 'steward.launcher.version': '1.3.0' }))).toBe('1.3.0')
  })

  it('shows the sha256 prefix when no version is reported', () => {
    const sha = 'abcdef0123456789abcdef'
    expect(launcher?.value(withAttrs({ 'steward.launcher.sha256': sha }))).toBe(
      'unknown (sha256 abcdef012345)',
    )
    expect(launcher?.value({ id: 's', launcher_sha256: sha })).toBe('unknown (sha256 abcdef012345)')
  })

  it('prefers the API launcher_version over the DNA attribute', () => {
    const s = withAttrs({ 'steward.launcher.version': '1.3.0' }, { launcher_version: '1.4.2' })
    expect(launcher?.value(s)).toBe('1.4.2')
  })

  it('prefers the API launcher_sha256 over the DNA attribute', () => {
    const s = withAttrs(
      { 'steward.launcher.sha256': 'bbbbbbbbbbbb1111' },
      { launcher_sha256: 'aaaaaaaaaaaa0000' },
    )
    expect(launcher?.value(s)).toBe('unknown (sha256 aaaaaaaaaaaa)')
  })

  it('a version from either source outranks a sha256', () => {
    const s = withAttrs({ 'steward.launcher.version': '1.3.0' }, { launcher_sha256: 'cc'.repeat(32) })
    expect(launcher?.value(s)).toBe('1.3.0')
  })

  it('is empty when neither is reported', () => {
    expect(launcher?.value(withAttrs({}))).toBe('')
    expect(launcher?.value({ id: 's' })).toBe('')
  })
})

describe('launcherDisplay', () => {
  it('renders the version, else the sha256 prefix, else nothing', () => {
    expect(launcherDisplay('1.4.2', 'ff'.repeat(32))).toBe('1.4.2')
    expect(launcherDisplay('', 'abcdef0123456789')).toBe('unknown (sha256 abcdef012345)')
    expect(launcherDisplay('', '')).toBe('')
  })
})

describe('launcher change column', () => {
  const change = COLUMNS.find((c) => c.key === 'launcher_change')

  it('is an optional mono column labelled Launcher change', () => {
    expect(change?.label).toBe('Launcher change')
    expect(change?.defaultVisible).toBe(false)
    expect(change?.kind).toBe('mono')
  })

  it('shows the API state and version', () => {
    const s = { id: 's', launcher_change_state: 'committed', launcher_change_version: 'v1.4.0' }
    expect(change?.value(s)).toBe('committed (v1.4.0)')
    // The state the controller sends in the contract, with its version.
    expect(change?.value(contractSteward({ steward_id: 's', launcher_change_version: 'v1.4.0' }))).toBe('rolled back (v1.4.0)')
  })

  it('falls back to the DNA attributes and prefers the API fields', () => {
    const attrs = {
      'steward.launcher.change_state': 'pending',
      'steward.launcher.change_version': 'v1.3.0',
    }
    expect(change?.value(withAttrs(attrs))).toBe('pending (v1.3.0)')
    expect(
      change?.value(
        withAttrs(attrs, { launcher_change_state: 'rolled_back', launcher_change_version: 'v1.4.0' }),
      ),
    ).toBe('rolled back (v1.4.0)')
  })

  it('does not mix the API state with a DNA version', () => {
    const s = withAttrs(
      { 'steward.launcher.change_version': 'v9.9.9' },
      { launcher_change_state: 'pending' },
    )
    expect(change?.value(s)).toBe('pending')
    const dnaOnly = withAttrs(
      { 'steward.launcher.change_state': 'committed', 'steward.launcher.change_version': 'v1.3.0' },
      { launcher_change_version: 'v9.9.9' },
    )
    expect(change?.value(dnaOnly)).toBe('committed (v1.3.0)')
  })

  it('is empty when no change is reported', () => {
    expect(change?.value({ id: 's' })).toBe('')
    expect(change?.value(withAttrs({}))).toBe('')
  })
})

describe('launcherChangeDisplay', () => {
  it('renders the state with its version, or nothing without a state', () => {
    expect(launcherChangeDisplay('pending', 'v1.4.0')).toBe('pending (v1.4.0)')
    expect(launcherChangeDisplay('rolled_back', 'v1.4.0')).toBe('rolled back (v1.4.0)')
    expect(launcherChangeDisplay('committed', '')).toBe('committed')
    expect(launcherChangeDisplay('', 'v1.4.0')).toBe('')
  })
})

describe('launcher target column', () => {
  const target = COLUMNS.find((c) => c.key === 'launcher_target')
  const attrs = {
    'steward.launcher.declared_version': 'v1.3.0',
    'steward.launcher.placement_state': 'failed',
    'steward.launcher.placement_error': 'disk full',
  }

  it('is an optional mono column labelled Launcher target', () => {
    expect(target?.label).toBe('Launcher target')
    expect(target?.pickerLabel).toBe('Launcher target')
    expect(target?.defaultVisible).toBe(false)
    expect(target?.kind).toBe('mono')
  })

  it('shows the API fields', () => {
    const s = {
      id: 's',
      launcher_declared_version: 'v1.4.0',
      launcher_placement_state: 'failed',
      launcher_placement_error: 'signature mismatch',
    }
    expect(target?.value(s)).toBe('v1.4.0 (placement failed: signature mismatch)')
  })

  it('falls back to the DNA attributes and prefers the API fields', () => {
    expect(target?.value(withAttrs(attrs))).toBe('v1.3.0 (placement failed: disk full)')
    expect(
      target?.value(
        withAttrs(attrs, { launcher_declared_version: 'v1.4.0', launcher_placement_state: 'ok' }),
      ),
    ).toBe('v1.4.0')
    // "none" is a report from the API: stale DNA attributes are not shown.
    expect(target?.value(withAttrs(attrs, { launcher_placement_state: 'none' }))).toBe('')
  })

  it('does not mix the API and DNA sources per field', () => {
    expect(target?.value(withAttrs(attrs, { launcher_placement_state: 'failed' }))).toBe(
      'placement failed',
    )
    const dnaOnly = withAttrs(
      { 'steward.launcher.declared_version': 'v1.3.0', 'steward.launcher.placement_state': 'failed' },
      { launcher_declared_version: 'v9.9.9', launcher_placement_error: 'other reason' },
    )
    expect(target?.value(dnaOnly)).toBe('v1.3.0 (placement failed)')
  })

  it('is empty when nothing is reported', () => {
    expect(target?.value({ id: 's' })).toBe('')
    expect(target?.value(withAttrs({}))).toBe('')
  })
})

describe('launcherTargetDisplay', () => {
  it('names the declared version and the failure reason', () => {
    expect(launcherTargetDisplay('v1.4.0', 'failed', 'disk full')).toBe(
      'v1.4.0 (placement failed: disk full)',
    )
  })

  it('omits a missing reason or a missing version', () => {
    expect(launcherTargetDisplay('v1.4.0', 'failed', '')).toBe('v1.4.0 (placement failed)')
    expect(launcherTargetDisplay('', 'failed', 'disk full')).toBe('placement failed: disk full')
    expect(launcherTargetDisplay('', 'failed', '')).toBe('placement failed')
  })

  it('shows only the declared version for any other state, ignoring a reason', () => {
    expect(launcherTargetDisplay('v1.4.0', 'ok', '')).toBe('v1.4.0')
    expect(launcherTargetDisplay('v1.4.0', '', 'stale')).toBe('v1.4.0')
    expect(launcherTargetDisplay('', 'none', '')).toBe('')
    expect(launcherTargetDisplay('', 'ok', 'stale')).toBe('')
  })
})
