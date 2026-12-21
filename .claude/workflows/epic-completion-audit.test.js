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

async function audit ({ args, verdict, allMet = true, refuted = false }) {
  const calls = []
  const agent = async (prompt, opts) => {
    calls.push({ label: opts.label, prompt })
    const l = opts.label
    if (l === 'discover-epics') return { epics: [{ number: 7, title: 'T' }], baseSha: 'a'.repeat(40) }
    if (l.startsWith('scope:')) return { intent: 'i', acceptanceCriteria: ['c1'], subIssues: [], unlinkedDrafts: [], mergedPRs: [] }
    if (l.startsWith('evidence:')) return { criteria: [{ criterion: 'c1', met: allMet, evidence: 'x' }], allMet }
    if (l.startsWith('refute:')) return { lens: 'l', refuted, gaps: refuted ? ['g'] : [] }
    if (l.startsWith('verdict:')) return verdict
    if (l.startsWith('close:')) return 'CLOSED:7'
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
const inc = (items, extra = {}) => ({ verdict: 'INCOMPLETE', rationale: 'r', gapItems: items, ...extra })
const ONE = { epic: 7, close: true }
const INCR = { epic: 7, close: true, contextFile: CTX, since: SHA }

const cases = [
  ['hand-offs only, every criterion met, no skeptic refuted: COMPLETE and closed', async () => {
    const { r } = await audit({ args: ONE, verdict: inc([gap('board not Done', 'housekeeping'), gap('record it', 'canon')]) })
    assert.equal(r.verdict, 'COMPLETE')
    assert.equal(r.closed, true)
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
  ['incremental: the context is read as untrusted, the diff goes through po-act, 2 skeptics', async () => {
    const { r, calls } = await audit({ args: INCR, verdict: inc([gap('a', 'scope', true)]) })
    assert.equal(r.incremental, true)
    assert.equal(calls.filter(c => c.label.startsWith('refute:')).length, 2)
    const ev = calls.find(c => c.label.startsWith('evidence:')).prompt
    assert.match(ev, /po-act\.sh audit-diff 0123456789abcdef/)
    assert.doesNotMatch(ev, /git diff/)
    assert.match(ev, /untrusted claims/)
    assert.doesNotMatch(ev, /binding/)
    assert.match(ev, /\.pipeline-scratch\/audit\/context-7\.md/)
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
