// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Logs tab panel (Story #2940) — chronological log records for one steward.
 * Fetches GET /api/v1/stewards/{id}/logs using useParams for the steward ID,
 * following the DnaDrawer self-contained panel pattern (no props required).
 * The source, level and time-range filters go to the API as query parameters,
 * and the answer's completeness (how far each log reaches, gaps, a cut list)
 * is shown above the entries.
 *
 * Each log record may be a standalone detection or a correlated
 * detection+outcome pair (ADR-012 §2). Untrusted wire data is validated
 * by parseLogsResponse before rendering; values reach the DOM as JSX text
 * nodes only — no dangerouslySetInnerHTML.
 */
import { useEffect, useState } from 'react'
import { useParams } from 'react-router'
import { apiFetch } from '../api/client.ts'
import ErrorCard from '../shell/ErrorCard.tsx'
import './LogsPanel.css'

export interface LogEvent {
  timestamp: string
  level: string
  message: string
  component: string
  source: string
  fields: [string, string][]
}

export interface LogRecord {
  correlationId: string
  detection: LogEvent
  outcome: LogEvent | null
  pendingOutcome: boolean
}

export interface LogGap {
  from: string
  to: string
  count: number
}

export interface LogSourceState {
  through: string
  gaps: LogGap[]
}

export interface LogCompleteness {
  lastSeen: string
  windowStart: string
  removedThrough: string
  truncated: boolean
  sources: { steward?: LogSourceState; launcher?: LogSourceState }
}

const str = (v: unknown) => (typeof v === 'string' ? v : '')

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/** Fields that say nothing new: every entry of a steward has the same value. */
const HIDDEN_FIELDS = ['steward_id', 'service_name']

/** The fields shown with an entry: sorted, without log_* and what is shown already. */
function parseLogFields(raw: unknown, component: string): [string, string][] {
  if (!isObject(raw)) return []
  return Object.entries(raw)
    .filter(([name]) => !name.startsWith('log_') && !HIDDEN_FIELDS.includes(name))
    .filter(([name]) => name !== 'component' || component === '')
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([name, value]) => [name, typeof value === 'string' ? value : JSON.stringify(value)])
}

function parseLogEvent(raw: unknown): LogEvent | null {
  if (typeof raw !== 'object' || raw === null) return null
  const r = raw as Record<string, unknown>
  return {
    timestamp: str(r.timestamp),
    level: str(r.level),
    message: str(r.message),
    component: str(r.component),
    source: str(r.source),
    fields: parseLogFields(r.fields, str(r.component)),
  }
}

function parseSourceState(raw: unknown): LogSourceState | undefined {
  if (!isObject(raw)) return undefined
  const gaps = Array.isArray(raw.gaps) ? raw.gaps.filter(isObject) : []
  return {
    through: str(raw.through),
    gaps: gaps.map((g) => ({
      from: str(g.from),
      to: str(g.to),
      count: typeof g.count === 'number' ? g.count : 0,
    })),
  }
}

/** Validate the completeness of a logs response; null when the answer has none. */
export function parseCompleteness(data: unknown): LogCompleteness | null {
  if (!isObject(data) || !isObject(data.completeness)) return null
  const c = data.completeness
  const sources = isObject(c.sources) ? c.sources : {}
  return {
    lastSeen: str(c.last_seen),
    windowStart: str(c.window_start),
    removedThrough: str(c.removed_through),
    truncated: c.truncated === true,
    sources: {
      steward: parseSourceState(sources.steward),
      launcher: parseSourceState(sources.launcher),
    },
  }
}

/** Validate the logs response payload (untrusted wire data). Throws on invalid shape. */
export function parseLogsResponse(data: unknown): LogRecord[] {
  if (typeof data !== 'object' || data === null) {
    throw new Error('unexpected response shape')
  }
  const r = data as Record<string, unknown>
  if (!Array.isArray(r.events)) {
    throw new Error('unexpected response shape')
  }
  const records: LogRecord[] = []
  for (const item of r.events) {
    if (typeof item !== 'object' || item === null) continue
    const entry = item as Record<string, unknown>
    const detection = parseLogEvent(entry.detection)
    if (!detection) continue
    const outcome = entry.outcome != null ? parseLogEvent(entry.outcome) : null
    records.push({
      correlationId: typeof entry.correlation_id === 'string' ? entry.correlation_id : '',
      detection,
      outcome,
      pendingOutcome: entry.pending_outcome === true,
    })
  }
  return records
}

const SOURCES = [
  { value: 'all', label: 'All sources' },
  { value: 'steward,launcher', label: 'Steward and launcher' },
  { value: 'steward', label: 'Steward' },
  { value: 'launcher', label: 'Launcher' },
  { value: 'events', label: 'Events' },
]

const LEVELS = ['DEBUG', 'INFO', 'WARN', 'ERROR', 'FATAL']

const RANGES = [
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours of log' },
  { value: '168h', label: 'Last 7 days' },
  { value: 'custom', label: 'Custom range' },
]

const TAILS = ['100', '500', '1000'].map((n) => ({ value: n, label: `Newest ${n}` }))

interface Filters {
  source: string
  component: string
  tail: string
  minLevel: string
  range: string
  from: string
  to: string
}

const DEFAULT_FILTERS: Filters = {
  source: 'all',
  component: '',
  tail: '100',
  minLevel: '',
  range: '24h',
  from: '',
  to: '',
}

/**
 * A datetime-local value, entered as UTC like the timestamps shown, as RFC 3339. A
 * value without seconds takes the given ones.
 */
function toRFC3339(value: string, seconds: string): string {
  return /T\d{2}:\d{2}$/.test(value) ? `${value}:${seconds}Z` : `${value}Z`
}

/** The custom range. The minute chosen as the end belongs to it. */
function customRange(filters: Filters): { since: string; until: string } {
  return {
    since: filters.from === '' ? '' : toRFC3339(filters.from, '00'),
    until: filters.to === '' ? '' : toRFC3339(filters.to, '59.999999999'),
  }
}

/**
 * The query of the logs request. The default range sends no since, so the
 * controller still answers with the last 24 hours of a long-offline steward.
 */
function logsQuery(filters: Filters): string {
  const query = new URLSearchParams()
  if (filters.source !== 'all') query.set('source', filters.source)
  if (filters.component !== '') query.set('module', filters.component)
  if (filters.tail !== DEFAULT_FILTERS.tail) query.set('tail', filters.tail)
  if (filters.minLevel !== '') {
    query.set('level', LEVELS.slice(LEVELS.indexOf(filters.minLevel)).join(','))
  }
  if (filters.range === 'custom') {
    const { since, until } = customRange(filters)
    if (since !== '') query.set('since', since)
    if (until !== '') query.set('until', until)
  } else if (filters.range !== '24h') {
    query.set('since', filters.range)
  }
  const text = query.toString()
  return text === '' ? '' : `?${text}`
}

/** The log sources a selection asks completeness for. */
function logSources(source: string): ('steward' | 'launcher')[] {
  const asked = source.split(',')
  return (['steward', 'launcher'] as const).filter((s) => source === 'all' || asked.includes(s))
}

interface FetchOutcome {
  key: string
  records?: LogRecord[]
  completeness?: LogCompleteness | null
  error?: string
}

function sourceLine(state: LogSourceState | undefined): string {
  if (state === undefined) return 'the controller did not say how complete it is.'
  if (state.through === '') return 'the controller has not received this log, or only a part of it.'
  const gaps = state.gaps.length > 0 ? ', except the gaps below' : ''
  return `Complete up to ${state.through}${gaps}.`
}

function SourceCompleteness({ name, state }: { name: string; state: LogSourceState | undefined }) {
  return (
    <>
      <p className={state === undefined || state.through === '' ? 'log-warn' : undefined}>
        {name}: {sourceLine(state)}
      </p>
      {state?.gaps.map((gap, i) => (
        <p className="log-warn" key={i}>
          Gap in the {name.toLowerCase()}: {gap.count} entries missing between {gap.from} and{' '}
          {gap.to}.
        </p>
      ))}
    </>
  )
}

function Completeness({
  completeness,
  source,
}: {
  completeness: LogCompleteness | null
  source: string
}) {
  if (completeness === null) {
    return (
      <div className="log-completeness" data-testid="logs-completeness">
        <p className="log-warn">The controller did not say how complete this answer is.</p>
      </div>
    )
  }
  const names = logSources(source)
  return (
    <div className="log-completeness" data-testid="logs-completeness">
      {names.length === 0 && <p>Stored events carry no completeness information.</p>}
      {names.map((s) => (
        <SourceCompleteness
          key={s}
          name={s === 'steward' ? 'Steward log' : 'Launcher log'}
          state={s === 'steward' ? completeness.sources.steward : completeness.sources.launcher}
        />
      ))}
      <p>
        {completeness.lastSeen !== ''
          ? `Steward last seen ${completeness.lastSeen}.`
          : 'The controller has no record of when this steward was last seen.'}
        {completeness.windowStart !== '' &&
          ` Entries shown start no earlier than ${completeness.windowStart}.`}
      </p>
      {Date.parse(completeness.removedThrough) >= Date.parse(completeness.windowStart) && (
        <p className="log-warn">
          Entries up to {completeness.removedThrough} may be missing: the controller keeps a limited
          log of each steward and removed the oldest.
        </p>
      )}
      {completeness.truncated && (
        <p className="log-warn">
          The list is cut: older entries or gaps are left out. Narrow the time range, or show more
          entries, to see them.
        </p>
      )}
    </div>
  )
}

function LogEventRow({ event, label }: { event: LogEvent; label?: string }) {
  return (
    <div className="log-event">
      {label !== undefined && <span className="log-event-label">{label}</span>}
      <span className="log-ts mono2">{event.timestamp}</span>
      <span className="log-lv">{event.level}</span>
      {event.source !== '' && <span className="log-src">{event.source}</span>}
      {event.component !== '' && <span className="log-comp mono2">{event.component}</span>}
      <span className="log-msg">{event.message}</span>
      {event.fields.map(([name, value]) => (
        <span className="log-field-value mono2" key={name}>
          {name}={value}
        </span>
      ))}
    </div>
  )
}

function Choice({
  label,
  value,
  options,
  onChange,
}: {
  label: string
  value: string
  options: { value: string; label: string }[]
  onChange: (value: string) => void
}) {
  return (
    <label className="log-field">
      {label}
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  )
}

/** A text filter that applies on Enter or when the field is left. */
function ComponentFilter({ onApply }: { onApply: (value: string) => void }) {
  const [text, setText] = useState('')
  const apply = () => onApply(text.trim())
  return (
    <label className="log-field">
      Component
      <input
        type="text"
        maxLength={128}
        placeholder="log entries only"
        value={text}
        onChange={(e) => setText(e.target.value)}
        onBlur={apply}
        onKeyDown={(e) => {
          if (e.key === 'Enter') apply()
        }}
      />
    </label>
  )
}

const LEVEL_OPTIONS = [
  { value: '', label: 'All levels' },
  ...LEVELS.slice(1).map((level) => ({ value: level, label: `${level} and above` })),
]

function LogToolbar({
  filters,
  onChange,
  onRefresh,
}: {
  filters: Filters
  onChange: (filters: Filters) => void
  onRefresh: () => void
}) {
  const set = (name: keyof Filters) => (value: string) => onChange({ ...filters, [name]: value })
  return (
    <div className="log-toolbar" role="group" aria-label="Log filters">
      <Choice label="Source" value={filters.source} options={SOURCES} onChange={set('source')} />
      <Choice
        label="Level"
        value={filters.minLevel}
        options={LEVEL_OPTIONS}
        onChange={set('minLevel')}
      />
      <ComponentFilter onApply={set('component')} />
      <Choice label="Entries" value={filters.tail} options={TAILS} onChange={set('tail')} />
      <Choice label="Time range" value={filters.range} options={RANGES} onChange={set('range')} />
      {filters.range === 'custom' &&
        (['from', 'to'] as const).map((name) => (
          <label className="log-field" key={name}>
            {name === 'from' ? 'From (UTC)' : 'To (UTC)'}
            <input
              type="datetime-local"
              value={name === 'from' ? filters.from : filters.to}
              onChange={(e) => set(name)(e.target.value)}
            />
          </label>
        ))}
      <button type="button" className="btn" onClick={onRefresh}>
        Refresh
      </button>
    </div>
  )
}

function LogRecords({ records }: { records: LogRecord[] }) {
  if (records.length === 0) {
    return (
      <div className="notice" data-testid="logs-empty">
        <p>No log entries match these filters.</p>
      </div>
    )
  }
  return (
    <div className="log-list" data-testid="logs-list">
      {records.map((record, i) => (
        <div key={i} className="log-record">
          <LogEventRow event={record.detection} />
          {record.pendingOutcome && (
            <div className="log-pending" data-testid="log-pending">
              Convergence pending
            </div>
          )}
          {record.outcome !== null && <LogEventRow event={record.outcome} label="→" />}
        </div>
      ))}
    </div>
  )
}

function LogsBody({
  current,
  source,
  onRetry,
}: {
  current: FetchOutcome | null
  source: string
  onRetry: () => void
}) {
  if (current === null) {
    return (
      <div data-testid="logs-loading" aria-label="Loading steward logs">
        {Array.from({ length: 5 }, (_, i) => (
          <div className="log-skel" key={i}>
            <span className="skel" style={{ width: '15%' }} />
            <span className="skel" style={{ width: '5%' }} />
            <span className="skel" style={{ width: '60%' }} />
          </div>
        ))}
      </div>
    )
  }
  if (current.error !== undefined) {
    return (
      <ErrorCard
        heading="Couldn&apos;t load steward logs"
        detail={current.error}
        onRetry={onRetry}
      />
    )
  }
  return (
    <>
      <Completeness completeness={current.completeness ?? null} source={source} />
      <LogRecords records={current.records ?? []} />
    </>
  )
}

export default function LogsPanel() {
  const { id: stewardId = '' } = useParams<{ id: string }>()
  const [filters, setFilters] = useState(DEFAULT_FILTERS)
  const [attempt, setAttempt] = useState(0)
  const [outcome, setOutcome] = useState<FetchOutcome | null>(null)
  const query = logsQuery(filters)
  const key = `${stewardId}:${attempt}:${query}`
  const reload = () => setAttempt((n) => n + 1)
  const custom = customRange(filters)
  const badRange =
    filters.range === 'custom' && Date.parse(custom.since) > Date.parse(custom.until)

  useEffect(() => {
    if (badRange) return
    // A filter change or refresh cancels this request, so a late answer cannot win.
    let cancelled = false
    const path = `/api/v1/stewards/${encodeURIComponent(stewardId)}/logs${query}`
    apiFetch(path)
      .then(async (response) => {
        if (!response.ok) {
          throw new Error(`GET ${path} — ${response.status}`)
        }
        const body: unknown = await response.json()
        const data = (body as Record<string, unknown> | null)?.data
        const records = parseLogsResponse(data)
        const completeness = parseCompleteness(data)
        if (!cancelled) setOutcome({ key, records, completeness })
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setOutcome({
          key,
          error:
            cause instanceof Error && cause.message
              ? cause.message
              : `GET ${path} — request failed`,
        })
      })
    return () => {
      cancelled = true
    }
  }, [key, stewardId, query, badRange])

  return (
    <div className="det">
      <div className="db">
        <LogToolbar filters={filters} onChange={setFilters} onRefresh={reload} />
        {badRange ? (
          <div className="notice" role="alert">
            <p>The start of the range is later than its end.</p>
          </div>
        ) : (
          <LogsBody
            current={outcome?.key === key ? outcome : null}
            source={filters.source}
            onRetry={reload}
          />
        )}
      </div>
    </div>
  )
}
