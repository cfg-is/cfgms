// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

import { describe, expect, it } from 'vitest'
import { knownErrorSentence, parseApiError, readApiError, workflowErrorMessage } from './workflowErrors.ts'

describe('parseApiError — both error body shapes', () => {
  it('reads the handler shape {error: text, code, holders}', () => {
    const info = parseApiError(409, { error: 'ambiguous', code: 'WORKFLOW_NAME_AMBIGUOUS', holders: ['msp-a', 'root', 7] })
    expect(info).toEqual({ status: 409, code: 'WORKFLOW_NAME_AMBIGUOUS', message: 'ambiguous', holders: ['msp-a', 'root'] })
  })

  it('reads the central shape {error: {code, message}}', () => {
    const info = parseApiError(404, { error: { code: 'TENANT_NOT_FOUND', message: 'Tenant not found' }, timestamp: 'x' })
    expect(info.code).toBe('TENANT_NOT_FOUND')
    expect(info.message).toBe('Tenant not found')
    expect(info.holders).toEqual([])
  })

  it('returns an empty record for a malformed body', () => {
    for (const body of [null, 'text', 42, [], { error: 5, code: 6, holders: 'x' }]) {
      expect(parseApiError(500, body)).toEqual({ status: 500, code: '', message: '', holders: [] })
    }
  })

  it('readApiError tolerates a body that is not JSON', async () => {
    const info = await readApiError(new Response('<html>', { status: 502 }))
    expect(info).toEqual({ status: 502, code: '', message: '', holders: [] })
  })
})

describe('knownErrorSentence', () => {
  const codes = [
    'TENANT_NOT_FOUND',
    'WORKFLOW_NAME_AMBIGUOUS',
    'SHARED_VERSION_NOT_VERIFIED',
    'WORKFLOW_NOT_SHAREABLE',
    'WORKFLOW_SHARE_UNAVAILABLE',
    'WORKFLOW_VERSION_NOT_PUBLISHED',
    'WORKFLOW_PUBLICATION_NOT_VERIFIED',
    'WORKFLOW_VERSION_NOT_FOUND',
    'START_REFUSED',
    'START_NOT_PERMITTED',
    'START_CHECK_UNAVAILABLE',
    'APPROVAL_PENDING',
    'CONTENT_NOT_APPROVED',
    'WORKFLOW_CALLS_OTHER_WORKFLOWS',
    'RUN_ORIGIN_ENDED',
    'OUTSIDE_GRANT_REACH',
  ]

  it('gives every code its own sentence', () => {
    const sentences = codes.map((code) => knownErrorSentence(parseApiError(409, { error: 'x', code })))
    for (const s of sentences) expect(s).toBeTruthy()
    expect(new Set(sentences).size).toBe(codes.length)
  })

  it.each(['APPROVAL_PENDING', 'CONTENT_NOT_APPROVED'])('names the reason a %s answer carries', (code) => {
    const reason = 'workflow does not request pre-approval for automation: set `preapproved_for_automation: true` on the version and save it again'
    const s = knownErrorSentence(parseApiError(409, { error: `This workflow version is not approved for automation: ${reason}`, code }))
    expect(s).toContain('and this version is not. Nothing was started.')
    expect(s).toContain(reason)
  })

  it('names the holders of an ambiguous name', () => {
    const s = knownErrorSentence(parseApiError(409, { error: 'x', code: 'WORKFLOW_NAME_AMBIGUOUS', holders: ['client-1', 'msp-a'] }))
    expect(s).toContain('client-1, msp-a')
    expect(s).toContain('Nothing was started')
  })

  it('answers a 503 by what was asked', () => {
    const central = parseApiError(503, { error: { code: 'SERVICE_UNAVAILABLE', message: 'm' } })
    expect(knownErrorSentence(central, 'target')).toMatch(/could not be resolved/)
    expect(knownErrorSentence(central, 'cancel')).toMatch(/run was not cancelled/)
    expect(knownErrorSentence(central, 'share')).toMatch(/Sharing is not available right now. Nothing was changed/)
    expect(knownErrorSentence(central, 'unshare')).toMatch(/Nothing was changed; the workflow is still shared/)
  })

  it('says the tenant could not be resolved only for SERVICE_UNAVAILABLE on the target path', () => {
    expect(knownErrorSentence(parseApiError(503, { error: 'x', code: 'AUDIT_UNAVAILABLE' }), 'target')).toBeNull()
    expect(knownErrorSentence(parseApiError(503, null), 'target')).toBeNull()
    expect(knownErrorSentence(parseApiError(503, { error: 'x', code: 'AUDIT_UNAVAILABLE' }), 'share')).toMatch(/Sharing/)
  })

  it('names holders through the labeler', () => {
    const info = parseApiError(409, { error: 'x', code: 'WORKFLOW_NAME_AMBIGUOUS', holders: ['a'] })
    expect(knownErrorSentence(info, 'target', (id) => `Name (${id})`)).toContain('held by Name (a)')
  })

  it('names a start check that could not be made apart from a refused start', () => {
    expect(knownErrorSentence(parseApiError(503, { error: 'x', code: 'START_CHECK_UNAVAILABLE' }), 'target')).toMatch(/could not check/)
    expect(knownErrorSentence(parseApiError(403, { error: 'x', code: 'START_NOT_PERMITTED' }), 'target')).toMatch(/may not start/)
  })

  it('tells the publisher to publish again to bind the workflows a version calls', () => {
    for (const code of ['WORKFLOW_CALLS_OTHER_WORKFLOWS', 'WORKFLOW_NOT_SHAREABLE']) {
      expect(knownErrorSentence(parseApiError(409, { error: 'x', code }))).toMatch(
        /does not bind.*Publish it again to bind the workflows it calls/,
      )
    }
    expect(knownErrorSentence(parseApiError(409, { error: 'x', code: 'WORKFLOW_CALLS_OTHER_WORKFLOWS' }))).toMatch(
      /A run calls each workflow at the version its publication binds/,
    )
  })

  it('knows nothing of other failures', () => {
    expect(knownErrorSentence(parseApiError(500, { error: 'boom' }))).toBeNull()
  })
})

describe('workflowErrorMessage', () => {
  it('prefers the known sentence, then the server text, then the fallback', () => {
    expect(workflowErrorMessage(parseApiError(403, { error: 'workflow start refused', code: 'START_REFUSED' }), 'f')).toMatch(/refused to start/)
    expect(workflowErrorMessage(parseApiError(400, { error: 'bad input' }), 'f')).toBe('bad input')
    expect(workflowErrorMessage(parseApiError(500, null), 'Run failed — 500')).toBe('Run failed — 500')
  })
})
