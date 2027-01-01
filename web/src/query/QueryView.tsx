// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Fleet query page (Issue #6542) — the /query route, built to
 * docs/design/mockups/fleet-query.html. The person picks a fact kind, adds
 * filters, names the devices and asks. The controller answers from stored facts
 * or from the connected devices, by the kind and the platform. An account that may send raw
 * queries can write one in SQL in place of the kind and the filters. An answer can
 * be narrowed: the next question goes to the ids of its devices that have rows.
 *
 * Security A9.1: host names, cells and reasons render as JSX text, never as HTML.
 */
import { Fragment, useState } from 'react'
import { Link } from 'react-router'
import SelectorInput from '../shell/SelectorInput.tsx'
import { formatLastSeen, parseLastSeen } from '../fleet/health.ts'
import '../workflow/Workflow.css'
import RawFields from './RawFields.tsx'
import {
  useFleetQuestion,
  useQueryKinds,
  type Answer,
  type DeviceAnswer,
  type FactKind,
  type Failure,
  type Outcome,
  type Question,
  type QueryFilter,
} from './useFleetQuery.ts'

/** The controller's limits on one question. */
const maxFilters = 8
const maxDevices = 10000
/** Rows added to the table, and devices to a group, at a time. */
const rowStep = 200

const operatorLabels = new Map([
  ['equals', 'equals'],
  ['not_equals', 'does not equal'],
  ['contains', 'contains'],
  ['starts_with', 'starts with'],
  ['greater', 'greater than'],
  ['less', 'less than'],
])

/** The operators that only a column with an order takes. */
const orderOperators = new Set(['greater', 'less'])

/** The operators a filter on this column may have. */
function operatorsFor(kind: FactKind | undefined, column: string, operators: string[]): string[] {
  return kind?.orders.has(column) ? operators : operators.filter((op) => !orderOperators.has(op))
}

/** The filter with an operator its column takes: the first one in place of one it does not. */
function fitted(kind: FactKind | undefined, filter: QueryFilter, operators: string[]): QueryFilter {
  const allowed = operatorsFor(kind, filter.column, operators)
  return allowed.includes(filter.op) ? filter : { ...filter, op: allowed[0] ?? '' }
}

const sourceLabels = new Map([
  ['stored', 'Stored facts'],
  ['live', 'Live'],
  ['mixed', 'Live and stored facts'],
])

const sourceHints = new Map([
  ['stored', 'Answered from stored facts.'],
  ['live', 'Answered live by the connected devices.'],
  ['mixed', 'Answered live or from stored facts, by platform.'],
])

/** The devices listed under the table. An 'answered' one is listed when it has no rows. */
const groups: { outcome: Outcome; title: string; tone: string }[] = [
  { outcome: 'partial', title: 'Partial', tone: 'warn' },
  { outcome: 'answered', title: 'Answered, no matching rows', tone: 'neutral' },
  { outcome: 'not_reached', title: 'Not reached', tone: 'warn' },
  { outcome: 'failed', title: 'Failed', tone: 'crit' },
  { outcome: 'no_data', title: 'No data', tone: 'neutral' },
  { outcome: 'not_available', title: 'Not available', tone: 'neutral' },
  { outcome: 'refused', title: 'Refused', tone: 'crit' },
]

// Page-specific styles on the design tokens (docs/design/web-ui-design-tokens.css),
// mirrored from the mockup. Emitted as a <style> element, which the SPA CSP allows
// (style-src-elem), so the route carries its own layout.
const queryStyles = `
.fq-form{display:flex;flex-direction:column;gap:14px;padding:var(--space-4);}
.fq-field{display:flex;flex-direction:column;gap:5px;min-width:0;}
.fq-lbl{font-size:10.5px;font-weight:600;letter-spacing:.05em;text-transform:uppercase;color:var(--text-faint);}
.fq-form select,.fq-form input,.fq-form textarea{font:inherit;font-family:var(--font-mono);font-size:13px;color:var(--text-primary);background:var(--bg-surface);border:1px solid var(--border);border-radius:var(--radius);padding:8px 11px;min-width:0;}
.fq-form select:focus-visible,.fq-form input:focus-visible,.fq-form textarea:focus-visible{outline:2px solid var(--accent);outline-offset:2px;}
.fq-form .fq-kind{max-width:320px;}
.fq-form textarea{resize:vertical;min-height:92px;line-height:1.5;}
.fq-mode{border:0;margin:0;padding:0;}
.fq-mode label{display:inline-flex;gap:6px;align-items:center;font-size:var(--text-sm);}
.fq-mode input{margin:0;padding:0;}
.fq-tables{list-style:none;margin:0;padding:0;max-height:260px;overflow-y:auto;border:1px solid var(--border);border-radius:var(--radius);}
.fq-tables li{display:flex;flex-direction:column;gap:2px;padding:6px 11px;font-family:var(--font-mono);font-size:12px;overflow-wrap:anywhere;}
.fq-tables li + li{border-top:1px solid var(--border);}
.fq-hint,.fq-form .search-hint{font-size:var(--text-sm);color:var(--text-faint);}
.fq-filter{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,160px) minmax(0,2fr) auto;gap:8px;align-items:center;}
.fq-btn-row{display:flex;flex-wrap:wrap;gap:8px 12px;align-items:center;}
.fq-msg{font-size:var(--text-sm);color:var(--state-crit);padding:9px 12px;border:1px solid var(--state-crit);background:var(--state-crit-bg);border-radius:var(--radius-sm);overflow-wrap:anywhere;}
.fq-runbar{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:12px var(--space-4);border-top:1px solid var(--border);}
.fq-runbar .fq-hint{flex:1;min-width:220px;}
.fq-head{display:flex;flex-wrap:wrap;gap:6px 10px;align-items:center;padding:12px 16px;font-size:var(--text-sm);color:var(--text-secondary);}
.fq-head h2{margin:0;font-size:var(--text-lg);color:var(--text-primary);}
.fq-twrap{overflow-x:auto;border-top:1px solid var(--border);}
.fq-tbl{width:100%;border-collapse:collapse;font-size:12px;}
.fq-tbl th,.fq-tbl td{padding:7px 12px;text-align:left;vertical-align:top;}
.fq-tbl th{font-family:var(--font-mono);font-size:11px;color:var(--text-secondary);border-bottom:1px solid var(--border);}
.fq-tbl td{font-family:var(--font-mono);color:var(--text-primary);max-width:320px;overflow-wrap:anywhere;}
.fq-tbl tbody tr:nth-child(even){background:var(--bg-primary);}
.fq-dev{display:block;min-width:140px;}
.fq-dev a{color:var(--accent);}
.fq-tbl .fq-age{white-space:nowrap;}
.fq-id{display:block;font-family:var(--font-mono);font-size:10.5px;color:var(--text-faint);overflow-wrap:anywhere;}
.fq-group{border-top:1px solid var(--border);padding:10px 16px;}
.fq-group h3{display:flex;margin:0 0 6px;font-size:var(--text-sm);}
.fq-group ul{list-style:none;margin:0;padding:0;}
.fq-group li{display:flex;flex-wrap:wrap;gap:4px 14px;padding:6px 0;font-size:12.5px;color:var(--text-secondary);overflow-wrap:anywhere;}
.fq-group li + li{border-top:1px solid var(--border);}
.fq-pad{padding:10px 16px;}
.fq-note{margin:0;padding:0 16px 10px;overflow-wrap:anywhere;}
@media (max-width:780px){
  .fq-filter{grid-template-columns:1fr;}
  .fq-form .fq-kind{max-width:none;}
  .fq-runbar .wf-btn{width:100%;}
}
`

/** "1 device", "2 devices". */
function plural(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`
}

/** "3h ago" at the time of the question, or "time unknown". */
function age(time: string, askedAt: string): string {
  const askedMs = parseLastSeen(askedAt)
  return askedMs === null || parseLastSeen(time) === null ? 'time unknown' : formatLastSeen(time, askedMs)
}

/** The host name, linking to the asset page, over the device id that tells two apart. */
function Device({ device, showTenant }: { device: DeviceAnswer; showTenant: boolean }) {
  return (
    <span className="fq-dev">
      {device.deviceId === '' ? (
        'unreadable entry'
      ) : (
        <Link to={`/stewards/${encodeURIComponent(device.deviceId)}`}>{device.hostname || device.deviceId}</Link>
      )}
      <span className="fq-id">{device.deviceId}</span>
      {showTenant && <span className="fq-id">{device.tenantId}</span>}
    </span>
  )
}

/** "2 rows could not be compared", or '' when all were. */
function notCompared(n: number): string {
  return n === 0 ? '' : `${plural(n, 'row')} could not be compared`
}

function detail(device: DeviceAnswer, askedAt: string): string {
  const left = notCompared(device.notCompared)
  const tail = left === '' ? '' : ` · ${left}`
  if (device.outcome === 'not_reached') {
    const seen =
      parseLastSeen(device.lastSeen) === null ? 'no check-in recorded' : `last seen ${age(device.lastSeen, askedAt)}`
    return (device.reason === '' ? seen : `${seen} · ${device.reason}`) + tail
  }
  if (device.outcome === 'answered') {
    const facts = `facts: ${age(device.observedAt, askedAt)}`
    return left === '' ? facts : `no matching rows; ${left} · ${facts}`
  }
  if (device.outcome === 'partial') {
    const facts = device.rows.length === 0 ? ` · facts: ${age(device.observedAt, askedAt)}` : ''
    return `${plural(device.rows.length, 'row')} · ${device.reason}${tail}${facts}`
  }
  return device.reason === '' ? left : `${device.reason}${tail}`
}

/** One group of devices under the table, with a bounded number in the page at a time. */
function Group({ title, tone, devices, askedAt, showTenant, showSource }: {
  title: string
  tone: string
  devices: DeviceAnswer[]
  askedAt: string
  showTenant: boolean
  showSource: boolean
}) {
  const [limit, setLimit] = useState(rowStep)
  return (
    <section className="fq-group" aria-label={title}>
      <h3>
        <span className={`pill ${tone}`}>
          {title} · {devices.length}
        </span>
      </h3>
      <ul>
        {devices.slice(0, limit).map((device, i) => (
          <li key={i}>
            <Device device={device} showTenant={showTenant} />
            {showSource && <span>{device.source || '—'}</span>}
            <span>{detail(device, askedAt)}</span>
          </li>
        ))}
      </ul>
      <ShowMore shown={limit} total={devices.length} what="devices" more={() => setLimit(limit + rowStep)} />
    </section>
  )
}

function ShowMore({ shown, total, what, more }: { shown: number; total: number; what: string; more: () => void }) {
  if (total <= shown) return null
  return (
    <div className="fq-btn-row fq-pad">
      <span className="fq-hint">
        Showing {shown} of {total} {what}
      </span>
      <button type="button" className="wf-btn-sm" onClick={more}>
        Show more
      </button>
    </div>
  )
}

function AnswerBody({ answer, showTenant }: { answer: Answer; showTenant: boolean }) {
  const [limit, setLimit] = useState(rowStep)
  const mixed = answer.source === 'mixed'
  const rows = answer.devices.flatMap((device) => device.rows.map((row) => ({ device, row })))

  return (
    <>
      {rows.length > 0 && (
        <div className="fq-twrap">
          <table className="fq-tbl" aria-label="Rows">
            <thead>
              <tr>
                <th scope="col">Device</th>
                <th scope="col">Age</th>
                {answer.columns.map((c) => (
                  <th scope="col" key={c}>
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, limit).map(({ device, row }, i) => (
                <tr key={i}>
                  <td>
                    <Device device={device} showTenant={showTenant} />
                    {mixed && <span className="pill neutral">{device.source || '—'}</span>}
                    {device.outcome === 'partial' && <span className="pill warn">partial</span>}
                    {device.notCompared > 0 && <span className="fq-id">{notCompared(device.notCompared)}</span>}
                  </td>
                  <td className="fq-age">{age(device.observedAt, answer.askedAt)}</td>
                  {answer.columns.map((c) => (
                    <td key={c}>{row.get(c) || '—'}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <ShowMore shown={limit} total={rows.length} what="rows" more={() => setLimit(limit + rowStep)} />
      {groups.map(({ outcome, title, tone }) => {
        const devices = answer.devices.filter(
          (d) => d.outcome === outcome && (outcome !== 'answered' || d.rows.length === 0),
        )
        if (devices.length === 0) return null
        return (
          <Group
            key={outcome}
            title={title}
            tone={tone}
            devices={devices}
            askedAt={answer.askedAt}
            showTenant={showTenant}
            // These groups have facts of a device, so a mixed answer says where they are from.
            showSource={mixed && (outcome === 'answered' || outcome === 'partial')}
          />
        )
      })}
    </>
  )
}

/** The counts over the entries of the answer, the same as the controller's summary. */
function counts(answer: Answer): string {
  const total = answer.devices.length
  const parts = [plural(total, 'device')]
  parts.push(`${answer.devices.filter((d) => d.rows.length > 0).length} with rows`)
  for (const { outcome, title } of groups) {
    const n = answer.devices.filter((d) => d.outcome === outcome).length
    if (n > 0) parts.push(`${n} ${outcome === 'answered' ? 'answered' : title.toLowerCase()}`)
  }
  if (answer.unknownIds > 0) parts.push(`${plural(answer.unknownIds, 'id')} named no device you can see`)
  return parts.join(' · ')
}

function failureTitle(status: number): string {
  if (status === 401) return 'Not asked. The passkey check or tenant crossing was cancelled.'
  if (status === 429) return 'Question limit reached.'
  if (status === 503) return 'The controller could not take the question.'
  if (status === 400 || status === 403) return 'Not asked.'
  return 'Could not ask the question.'
}

function FailureMessage({ failure }: { failure: Failure }) {
  return (
    <div className="fq-msg" role="alert">
      <b>{failureTitle(failure.status)}</b> {failure.status !== 401 && failure.message}
      {failure.retryAfter > 0 && ` (in ${plural(failure.retryAfter, 'second')})`}
    </div>
  )
}

/** The fields of a question over a fact kind: the kind and the filters on its columns. */
function KindFields({ kinds, kind, operators, filters, onKind, onFilters }: {
  kinds: FactKind[]
  kind: FactKind
  operators: string[]
  filters: QueryFilter[]
  onKind: (name: string) => void
  onFilters: (update: (all: QueryFilter[]) => QueryFilter[]) => void
}) {
  function change(index: number, part: Partial<QueryFilter>) {
    onFilters((all) => all.map((f, i) => (i === index ? fitted(kind, { ...f, ...part }, operators) : f)))
  }

  return (
    <>
      <div className="fq-field">
        <label className="fq-lbl" htmlFor="fq-kind">
          Fact kind
        </label>
        <select id="fq-kind" className="fq-kind" value={kind.name} onChange={(e) => onKind(e.target.value)}>
          {kinds.map((k) => (
            <option key={k.name} value={k.name}>
              {k.name}
            </option>
          ))}
        </select>
        <span className="fq-hint">
          {kind.description} {sourceHints.get(kind.source)}
        </span>
      </div>

      <div className="fq-field" role="group" aria-label="Filters">
        <span className="fq-lbl">Filters</span>
        {filters.map((filter, i) => {
          const versionHint =
            orderOperators.has(filter.op) && ['version', 'release'].includes(kind.orders.get(filter.column) ?? '')
              ? `fq-version-hint-${i}`
              : undefined
          return (
            <Fragment key={i}>
              <div className="fq-filter">
                <select
                  aria-label={`Filter ${i + 1} column`}
                  value={filter.column}
                  onChange={(e) => change(i, { column: e.target.value })}
                >
                  {kind.columns.map((c) => (
                    <option key={c}>{c}</option>
                  ))}
                </select>
                <select
                  aria-label={`Filter ${i + 1} operator`}
                  value={filter.op}
                  onChange={(e) => change(i, { op: e.target.value })}
                >
                  {operatorsFor(kind, filter.column, operators).map((op) => (
                    <option key={op} value={op}>
                      {operatorLabels.get(op) ?? op}
                    </option>
                  ))}
                </select>
                <input
                  type="text"
                  aria-label={`Filter ${i + 1} value`}
                  maxLength={256}
                  aria-describedby={versionHint}
                  value={filter.value}
                  onChange={(e) => change(i, { value: e.target.value })}
                />
                <button
                  type="button"
                  className="wf-btn-sm"
                  aria-label={`Remove filter ${i + 1}`}
                  onClick={() => onFilters((all) => all.filter((_, j) => j !== i))}
                >
                  Remove
                </button>
              </div>
              {versionHint !== undefined && (
                <span className="fq-hint" id={versionHint}>
                  a version, such as 10.0.19045
                </span>
              )}
            </Fragment>
          )
        })}
        <div className="fq-btn-row">
          <button
            type="button"
            className="wf-btn-sm"
            disabled={filters.length >= maxFilters || kind.columns.length === 0 || operators.length === 0}
            onClick={() =>
              onFilters((all) => [...all, { column: kind.columns[0] ?? '', op: operators[0] ?? '', value: '' }])
            }
          >
            Add filter
          </button>
        </div>
      </div>
    </>
  )
}

/** The choice between a question over a fact kind and a raw query. */
function ModeChoice({ raw, onChange }: { raw: boolean; onChange: (raw: boolean) => void }) {
  return (
    <fieldset className="fq-mode fq-btn-row" aria-label="Kind of question">
      {[false, true].map((value) => (
        <label key={String(value)}>
          <input type="radio" name="fq-mode" checked={raw === value} onChange={() => onChange(value)} />
          {value ? 'Raw query' : 'By kind'}
        </label>
      ))}
    </fieldset>
  )
}

export default function QueryView() {
  const { state: kindsState, retry } = useQueryKinds()
  const { state, ask } = useFleetQuestion()
  const [chosen, setChosen] = useState('')
  const [filters, setFilters] = useState<QueryFilter[]>([])
  const [selector, setSelector] = useState('')
  const [narrowed, setNarrowed] = useState<string[] | null>(null)
  const [selectorMissing, setSelectorMissing] = useState(false)
  const [rawChosen, setRawChosen] = useState(false)
  const [sql, setSql] = useState('')
  const [sqlMissing, setSqlMissing] = useState(false)

  const ready = kindsState.phase === 'ready' ? kindsState : null
  const kind = ready?.kinds.find((k) => k.name === chosen) ?? ready?.kinds[0]
  // Without a kind to ask, an account that may send raw queries has only those.
  const rawMode = ready?.raw === true && (rawChosen || kind === undefined)
  const canChoose = ready?.raw === true && kind !== undefined
  const asking = state.phase === 'asking'
  // A refusal is shown with the fields of the question that was refused.
  const failure = state.phase === 'failed' && 'sql' in state.question === rawMode ? state : null
  const answer = state.phase === 'done' ? state.answer : null
  const withRows = [...new Set(answer?.devices.filter((d) => d.rows.length > 0 && d.deviceId).map((d) => d.deviceId))]
  const showTenant = new Set(answer?.devices.map((d) => d.tenantId)).size > 1

  function chooseKind(name: string) {
    const next = ready?.kinds.find((k) => k.name === name)
    const columns = next?.columns ?? []
    const operators = ready?.operators ?? []
    setChosen(name)
    setFilters((all) => all.filter((f) => columns.includes(f.column)).map((f) => fitted(next, f, operators)))
  }

  function submit() {
    if (asking) return
    if (rawMode && sql.trim() === '') {
      setSqlMissing(true)
      return
    }
    // Without raw mode there is a kind to ask.
    const question = rawMode ? { sql } : { kind: kind?.name ?? '', filters }
    if (narrowed !== null) {
      void ask({ ...question, devices: narrowed })
    } else if (selector.trim() === '') {
      setSelectorMissing(true)
    } else {
      void ask({ ...question, selector: selector.trim() })
    }
  }

  function target(question: Question): string {
    return 'selector' in question ? question.selector : `${plural(question.devices.length, 'device')} of an earlier answer`
  }

  return (
    <>
      <style>{queryStyles}</style>
      <div className="htitle">
        <h1>Fleet query</h1>
        <p>
          Ask a question about the fleet. The controller answers from the facts it holds or asks the connected
          devices, by the kind of fact and the platform of the device. Each question needs your passkey and is audited.
        </p>
      </div>

      <section className="panel">
        {kindsState.phase === 'loading' && (
          <div className="fq-pad" role="status" aria-label="Loading the kinds of question">
            <div className="skel" style={{ height: 36 }} />
          </div>
        )}
        {kindsState.phase === 'error' && (
          <div className="fq-btn-row fq-pad" role="alert">
            <span>
              <b>Could not load the kinds of question.</b> {kindsState.message}
            </span>
            <button type="button" className="wf-btn-sm" onClick={retry}>
              Try again
            </button>
          </div>
        )}
        {kindsState.phase === 'no-role' && (
          <div className="notice">
            <h3>A role is needed</h3>
            <p>This account may not ask any kind of question. Ask an administrator for a role that allows queries.</p>
            {kindsState.message !== '' && <p>{kindsState.message}</p>}
          </div>
        )}
        {ready !== null && (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              submit()
            }}
          >
            <div className="fq-form">
              {canChoose && <ModeChoice raw={rawMode} onChange={setRawChosen} />}
              {kind === undefined || rawMode ? (
                <RawFields
                  sql={sql}
                  onChange={(v) => {
                    setSql(v)
                    setSqlMissing(false)
                  }}
                  onAsk={submit}
                  tables={ready.rawTables}
                >
                  {sqlMissing && (
                    <span className="fq-msg" role="alert">
                      A query is required
                    </span>
                  )}
                  {failure !== null && <FailureMessage failure={failure} />}
                </RawFields>
              ) : (
                <KindFields
                  kinds={ready.kinds}
                  kind={kind}
                  operators={ready.operators}
                  filters={filters}
                  onKind={chooseKind}
                  onFilters={setFilters}
                />
              )}

              <div className="fq-field">
                <span className="fq-lbl">Devices</span>
                {narrowed === null ? (
                  <SelectorInput
                    value={selector}
                    onChange={(v) => {
                      setSelector(v)
                      setSelectorMissing(false)
                    }}
                    hintId="fq-selector-hint"
                    placeholder="Selector, e.g. tag:edge os:linux"
                    ariaLabel="Devices"
                  />
                ) : (
                  <div className="fq-btn-row">
                    <b>{plural(narrowed.length, 'device')} of an earlier answer</b>
                    <button type="button" className="wf-btn-sm" onClick={() => setNarrowed(null)}>
                      Use a selector instead
                    </button>
                  </div>
                )}
                {selectorMissing && narrowed === null && (
                  <span className="fq-msg" role="alert">
                    A selector is required
                  </span>
                )}
              </div>

              {!rawMode && failure !== null && <FailureMessage failure={failure} />}
            </div>
            <div className="fq-runbar">
              <span className="fq-hint">Questions only read. You confirm with your passkey.</span>
              <button type="submit" className="wf-btn" disabled={asking}>
                {asking ? 'Asking…' : 'Ask'}
              </button>
            </div>
          </form>
        )}
      </section>

      {ready !== null && (
        <section className="panel" aria-label="Answer">
          <div className="fq-head" role="status">
            <h2>Answer</h2>
            {state.phase === 'idle' && <span>No question asked yet.</span>}
            {state.phase === 'failed' && <span>No answer.</span>}
            {asking && <span>Asking. The answer shows when every device is accounted for.</span>}
            {state.phase === 'done' && (
              <>
                <b>{counts(state.answer)}</b>
                <span>
                  {sourceLabels.get(state.answer.source) ?? state.answer.source} · asked{' '}
                  {parseLastSeen(state.answer.askedAt) === null
                    ? 'at an unknown time'
                    : new Date(state.answer.askedAt).toLocaleTimeString()}{' '}
                  · {'sql' in state.question ? 'raw query' : state.question.kind} · {target(state.question)}
                </span>
              </>
            )}
          </div>
          {state.phase === 'done' && (
            <>
              {state.answer.notCompared > 0 && (
                <p className="fq-hint fq-note">
                  {notCompared(state.answer.notCompared)}: {state.answer.notCompared === 1 ? 'its' : 'their'}{' '}
                  version or number has no order that is known.{' '}
                  {state.answer.notCompared === 1 ? 'It is' : 'They are'} not shown.
                </p>
              )}
              {state.answer.notes.map((note, i) => (
                <p className="fq-hint fq-note" key={i}>
                  {note}
                </p>
              ))}
              {state.answer.devices.length === 0 && (
                <div className="notice">
                  <h3>No devices matched</h3>
                  <p>No device you can see matched, so nothing was asked.</p>
                </div>
              )}
              {withRows.length > 0 && (
                <div className="fq-btn-row fq-pad">
                  <button
                    type="button"
                    className="wf-btn-sm"
                    disabled={withRows.length > maxDevices}
                    onClick={() => setNarrowed(withRows)}
                  >
                    Ask only {withRows.length === 1 ? 'this device' : `these ${withRows.length} devices`}
                  </button>
                  {withRows.length > maxDevices && (
                    <span className="fq-hint">One question names at most {maxDevices} devices.</span>
                  )}
                </div>
              )}
              <AnswerBody key={state.seq} answer={state.answer} showTenant={showTenant} />
            </>
          )}
        </section>
      )}
    </>
  )
}
