// Tests for epic-completion-audit.js: the verdict rule and the context
// handling (canon decisions/2026-12-20-pipeline-speed-plan.md item 2).
//
// The workflow runs as the body of an async function with stand-ins for
// agent(), parallel(), pipeline(), phase() and log(); no agent, git or
// GitHub call is made.
//
// Run: node .claude/workflows/epic-completion-audit.test.js
'use strict'
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')

const SRC = fs.readFileSync(path.join(__dirname, 'epic-completion-audit.js'), 'utf8')
  .replace(/^export const meta/m, 'const meta')
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor
const SHA = '0123456789abcdef0123456789abcdef01234567'
const CTX = '.pipeline-scratch/audit/context-7.md'

async function audit ({ args, verdict, allMet = true, refuted = false, light = null }) {
  const calls = []
  const agent = async (prompt, opts) => {
    calls.push({ label: opts.label, prompt })
    const l = opts.label
    if (l === 'discover-epics') return { epics: [{ number: 7, title: 'T' }], baseSha: 'a'.repeat(40) }
    if (l.startsWith('light:')) return light
    if (l.startsWith('scope:')) return { intent: 'i', acceptanceCriteria: ['c1'], subIssues: [], unlinkedDrafts: [], mergedPRs: [] }
    if (l.startsWith('evidence:')) return { criteria: [{ criterion: 'c1', met: allMet, evidence: 'x' }], allMet }
    if (l.startsWith('refute:')) return { lens: 'l', refuted, gaps: refuted ? ['g'] : [] }
    if (l.startsWith('verdict:')) return verdict
    return null
  }
  const parallel = async (fns) => Promise.all(fns.map(f => f()))
  const pipeline = async (items, ...stages) => Promise.all(items.map(async (it) => {
    let acc = it
    for (const st of stages) acc = await st(acc, it)
    return acc
  }))
  const fn = new AsyncFunction('args', 'agent', 'parallel', 'pipeline', 'phase', 'log', SRC)
  const res = await fn(args, agent, parallel, pipeline, () => {}, () => {})
  return { r: res.results[0], calls }
}

const gap = (text, kind, inScope = false, criterion = '') => ({ text, kind, inScope, criterion })
const inc = (items, extra = {}) => ({ verdict: 'INCOMPLETE', rationale: 'r', gapItems: items, openHeld: 0, ...extra })
const ONE = { epic: 7 }
const INCR = { epic: 7, contextFile: CTX, since: SHA }
const LIGHT = { epic: 7, contextFile: CTX, light: true }
const FULLCTX = { epic: 7, contextFile: CTX }

const cases = [
  ['hand-offs only, every criterion met, no skeptic refuted: COMPLETE, never closed by the workflow', async () => {
    const { r } = await audit({ args: { ...ONE, close: true }, verdict: inc([gap('board not Done', 'housekeeping'), gap('record it', 'canon')]) })
    assert.equal(r.verdict, 'COMPLETE')
    assert.equal(r.closed, false)
    assert.deepEqual(r.handoffs.map(h => h.to), ['orc', 'reeve'])
  }],
  ['hand-offs only but a criterion is not met: stays INCOMPLETE', async () => {
    const { r } = await audit({ args: ONE, allMet: false, verdict: inc([gap('board', 'housekeeping')]) })
    assert.equal(r.verdict, 'INCOMPLETE')
    assert.equal(r.closed, false)
  }],
  ['hand-offs only but a skeptic refuted: stays INCOMPLETE', async () => {
    const { r } = await audit({ args: ONE, refuted: true, verdict: inc([gap('board', 'housekeeping')]) })
    assert.equal(r.verdict, 'INCOMPLETE')
    assert.equal(r.closed, false)
  }],
  ['a mislabelled real gap (housekeeping that names a criterion) is a scope gap, out of scope', async () => {
    const { r } = await audit({ args: ONE, verdict: inc([gap('CLI verb has no test', 'housekeeping', false, 'c1')]) })
    assert.equal(r.verdict, 'INCOMPLETE')
    assert.equal(r.gapScope, 'out')
    assert.deepEqual(r.gaps, ['CLI verb has no test'])
    assert.deepEqual(r.handoffs, [])
    assert.equal(r.closed, false)
  }],
  ['every scope gap in scope: gapScope in; an ADR item is a hand-off', async () => {
    const { r } = await audit({ args: ONE, verdict: inc([gap('cfg verb missing', 'scope', true, 'c1'), gap('publish ADR', 'adr')]) })
    assert.equal(r.verdict, 'INCOMPLETE')
    assert.equal(r.gapScope, 'in')
    assert.deepEqual(r.gaps, ['cfg verb missing'])
    assert.deepEqual(r.handoffs, [{ kind: 'adr', to: 'reeve', text: 'publish ADR' }])
  }],
  ['one scope gap out of scope: gapScope out', async () => {
    const { r } = await audit({ args: ONE, verdict: inc([gap('a', 'scope', true), gap('b', 'scope', false)]) })
    assert.equal(r.gapScope, 'out')
  }],
  ['a scope gap with no inScope flag is out of scope', async () => {
    const { r } = await audit({ args: ONE, verdict: inc([{ text: 'a', kind: 'scope' }]) })
    assert.equal(r.gapScope, 'out')
  }],
  ['COMPLETE with a scope gap: INCOMPLETE', async () => {
    const { r } = await audit({ args: ONE, verdict: { verdict: 'COMPLETE', rationale: 'r', gapItems: [gap('a', 'scope', true)] } })
    assert.equal(r.verdict, 'INCOMPLETE')
    assert.equal(r.closed, false)
  }],
  ['INCOMPLETE with no items stays INCOMPLETE, out of scope', async () => {
    const { r } = await audit({ args: ONE, verdict: inc([]) })
    assert.equal(r.verdict, 'INCOMPLETE')
    assert.equal(r.gapScope, 'out')
  }],
  ['no verdict at all is INCOMPLETE', async () => {
    const { r } = await audit({ args: ONE, verdict: null })
    assert.equal(r.verdict, 'INCOMPLETE')
  }],
  ['a repeat audit: the context is untrusted, the diff goes through po-act, no skeptics, a short scope', async () => {
    const { r, calls } = await audit({ args: INCR, verdict: inc([gap('a', 'scope', true)]) })
    assert.equal(r.incremental, true)
    assert.equal(r.mode, 'incremental')
    assert.equal(calls.filter(c => c.label.startsWith('refute:')).length, 0)
    assert.deepEqual(calls.map(c => c.label), ['discover-epics', 'scope:#7', 'evidence:#7', 'verdict:#7'])
    const sc = calls.find(c => c.label.startsWith('scope:')).prompt
    assert.doesNotMatch(sc, /UNLINKED|closedByPullRequestsReferences/)
    const ev = calls.find(c => c.label.startsWith('evidence:')).prompt
    assert.doesNotMatch(ev, /every criterion that done\.md names/)
    assert.doesNotMatch(ev, /Files In Scope/)
    assert.match(ev, /po-act\.sh audit-diff 0123456789abcdef/)
    assert.doesNotMatch(ev, /git diff/)
    assert.match(ev, /untrusted claims/)
    assert.doesNotMatch(ev, /binding/)
    assert.match(ev, /\.pipeline-scratch\/audit\/context-7\.md/)
  }],
  ['the result carries the origin commit the audit started from', async () => {
    const { r } = await audit({ args: INCR, verdict: inc([]) })
    assert.equal(r.baseSha, 'a'.repeat(40))
  }],
  ['a full audit reads the sub-issues and the drafts and runs three skeptics', async () => {
    const { r, calls } = await audit({ args: FULLCTX, verdict: inc([gap('a', 'scope', true)]) })
    assert.equal(r.mode, 'full')
    assert.equal(calls.filter(c => c.label.startsWith('refute:')).length, 3)
    assert.match(calls.find(c => c.label.startsWith('scope:')).prompt, /UNLINKED/)
  }],
  ['the workflow never closes: no close step, no close command, args.close ignored', async () => {
    const { r, calls } = await audit({ args: { ...INCR, close: true }, verdict: { verdict: 'COMPLETE', rationale: 'r', gapItems: [], openHeld: 0 } })
    assert.equal(r.closed, false)
    assert.equal(calls.some(c => c.label.startsWith('close:')), false)
    for (const c of calls) assert.doesNotMatch(c.prompt, /state_reason|-X PATCH|pipeline-helper\.sh comment/)
  }],
  ['an open or unknown held question makes the verdict INCOMPLETE, out of scope', async () => {
    for (const openHeld of [1, 2, -1, undefined]) {
      const { r } = await audit({ args: FULLCTX, verdict: { verdict: 'COMPLETE', rationale: 'r', gapItems: [], openHeld } })
      assert.equal(r.verdict, 'INCOMPLETE', String(openHeld))
      assert.equal(r.gapScope, 'out')
      assert.match(r.gaps.join(' '), /held question/)
    }
    const ok = await audit({ args: FULLCTX, verdict: { verdict: 'COMPLETE', rationale: 'r', gapItems: [], openHeld: 0 } })
    assert.equal(ok.r.verdict, 'COMPLETE')
    // without a context file there is no count to read: audit-close holds the gate
    const none = await audit({ args: ONE, verdict: { verdict: 'COMPLETE', rationale: 'r', gapItems: [] } })
    assert.equal(none.r.verdict, 'COMPLETE')
  }],
  ['the light audit: one checker, no scope, evidence, skeptic or verdict agent', async () => {
    const raw = { verdict: 'COMPLETE', rationale: 'r', gapItems: [], openHeld: 0, intent: 'i', allMet: true, closeoutComment: 'done',
      criteria: [{ criterion: 'c1', met: true, evidence: 'a.go:1' }] }
    const { r, calls } = await audit({ args: LIGHT, verdict: null, light: raw })
    assert.deepEqual(calls.map(c => c.label), ['discover-epics', 'light:#7'])
    assert.equal(r.mode, 'light')
    assert.equal(r.verdict, 'COMPLETE')
    assert.equal(r.closed, false)
    assert.equal(r.verifiers, 0)
    assert.equal(r.closeoutComment, 'done')
    const gaps = await audit({ args: LIGHT, verdict: null, light: { ...raw, allMet: false, gapItems: [gap('a', 'scope', true, 'c1')] } })
    assert.equal(gaps.r.verdict, 'INCOMPLETE')
    assert.equal(gaps.r.gapScope, 'in')
    const held = await audit({ args: LIGHT, verdict: null, light: { ...raw, openHeld: 1 } })
    assert.equal(held.r.verdict, 'INCOMPLETE')
    const none = await audit({ args: LIGHT, verdict: null, light: null })
    assert.equal(none.r.verdict, 'INCOMPLETE')
  }],
  ['light needs the context file and is not a repeat audit', async () => {
    for (const args of [{ epic: 7, light: true }, { ...INCR, light: true }, { ...LIGHT, contextFile: '../x' }]) {
      const { r, calls } = await audit({ args, verdict: inc([gap('a', 'scope', true)]) })
      assert.notEqual(r.mode, 'light', JSON.stringify(args))
      assert.equal(calls.some(c => c.label.startsWith('light:')), false)
    }
  }],
  ['an unsafe context path or sha is ignored: a full audit', async () => {
    for (const args of [{ ...INCR, contextFile: '../etc/passwd' }, { ...INCR, contextFile: '.pipeline-scratch/audit/context-8.md' },
      { ...INCR, since: 'abc' }, { ...INCR, since: '--output=/tmp/x' }]) {
      const { r, calls } = await audit({ args, verdict: inc([gap('a', 'scope', true)]) })
      assert.equal(r.incremental, false, JSON.stringify(args))
      assert.equal(calls.filter(c => c.label.startsWith('refute:')).length, 3)
      assert.doesNotMatch(calls.find(c => c.label.startsWith('evidence:')).prompt, /audit-diff/)
    }
  }],
]

;(async () => {
  let failed = 0
  for (const [name, fn] of cases) {
    try {
      await fn()
      console.log('  ok    ' + name)
    } catch (e) {
      failed++
      console.log('  FAIL  ' + name + '\n        ' + String(e.message).split('\n').join('\n        '))
    }
  }
  console.log(failed ? `${failed} FAILED of ${cases.length}` : `all ${cases.length} passed`)
  process.exit(failed ? 1 : 0)
})()
