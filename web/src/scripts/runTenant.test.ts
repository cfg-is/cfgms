// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * selectorNamesStewards reads a selector as the controller's selector grammar does
 * (features/controller/fleet/selector): an id: term or a bare steward ID names devices.
 */
import { describe, expect, it } from 'vitest'
import { selectorNamesStewards } from './runTenant.ts'

describe('selectorNamesStewards', () => {
  it.each([
    ['id:a', true],
    ['tag:prod id:a,b', true],
    ['steward-0a1b2c', true],
    ['steward-1700000000-0a1b', true],
    ['os:linux steward-ab12', true],
    ['msp-a/client-1/id:a', true],
    ['tag:prod', false],
    ['all', false],
    ['web-01', false],
    ['steward-xyz', false],
    ['steward-ab-cd-ef', false],
    ['name:"box id:a"', false],
    ['dna.id:a', false],
  ])('%s → %s', (selector, named) => {
    expect(selectorNamesStewards(selector)).toBe(named)
  })
})
