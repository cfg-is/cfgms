// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The form of a new, changed or copied query set (Issue #6542). Saving takes a
 * presence tap, which apiFetch and StepUpModal run. A refusal keeps what was typed.
 */
import { useEffect, useId, useRef, useState } from 'react'
import { useFocusLater } from '../shell/useFocusLater.ts'
import {
  RequestRefused,
  failureText,
  readQuerySet,
  saveQuerySet,
  type Catalog,
  type QuerySet,
  type QuerySetDraft,
  type RiskyTable,
} from './useQuerySets.ts'

/** The pills that say what a table shows, in the words of cfg query-set kinds. */
export function Marks({ isPrivate, commandLines = false, id }: { isPrivate: boolean; commandLines?: boolean; id?: string }) {
  return (
    <>
      {isPrivate && (
        <span className="pill warn" id={id && `${id}-private`}>
          private
        </span>
      )}
      {commandLines && (
        <span className="pill warn" id={id && `${id}-lines`}>
          command lines
        </span>
      )}
    </>
  )
}

/** The aria-describedby value of the notes that are shown; none gives no attribute. */
function describedBy(...ids: (string | false)[]): string | undefined {
  return ids.filter(Boolean).join(' ') || undefined
}

/** "linux, windows: reason" for each risk of a table. */
function riskText(table: RiskyTable): string[] {
  return table.risks.map((risk) => `${risk.platforms.join(', ')}: ${risk.reason}`)
}

/** The draft of an existing set, or of nothing. */
export function draftOf(set: QuerySet | null): QuerySetDraft {
  return {
    tenantId: '',
    name: set?.name ?? '',
    description: set?.description ?? '',
    factKinds: set?.factKinds ?? [],
    tables: set?.tables ?? [],
    allowRaw: set?.allowRaw ?? false,
  }
}

function toggled(names: string[], name: string, on: boolean): string[] {
  return on ? [...new Set([...names, name])].sort() : names.filter((n) => n !== name)
}

const kindHint =
  'Picking a fact kind also picks the tables it needs. Removing it removes them too, except a table ' +
  'that another picked kind needs or that was picked before without a kind.'

/** The tables that the named fact kinds need. */
function neededTables(catalog: Catalog, factKinds: string[]): Set<string> {
  return new Set(catalog.kinds.filter((k) => factKinds.includes(k.name)).flatMap((k) => k.tables))
}

/** The tables of the draft that no fact kind of it needs: a person picked them for themselves. */
function ownTablesOf(catalog: Catalog, draft: QuerySetDraft): string[] {
  const needed = neededTables(catalog, draft.factKinds)
  return draft.tables.filter((t) => !needed.has(t))
}

function KindPicker({
  catalog,
  draft,
  ownTables,
  onChange,
}: {
  catalog: Catalog
  draft: QuerySetDraft
  /** Tables that stay when a fact kind that needs them is removed. */
  ownTables: string[]
  onChange: (part: Partial<QuerySetDraft>) => void
}) {
  function pick(kind: Catalog['kinds'][number], on: boolean) {
    const factKinds = toggled(draft.factKinds, kind.name, on)
    const needed = neededTables(catalog, factKinds)
    const tables = on
      ? [...new Set([...draft.tables, ...kind.tables])].sort()
      : draft.tables.filter((t) => !kind.tables.includes(t) || needed.has(t) || ownTables.includes(t))
    onChange({ factKinds, tables })
  }
  const ids = useId()
  return (
    <fieldset className="qs-box">
      <legend className="wf-form-label">Fact kinds</legend>
      <span className="mut">{kindHint}</span>
      <ul className="qs-list">
        {catalog.kinds.map((kind) => (
          <li key={kind.name}>
            <label className="qs-pick">
              <input
                type="checkbox"
                aria-describedby={describedBy(kind.private && `${ids}-${kind.name}-private`)}
                checked={draft.factKinds.includes(kind.name)}
                onChange={(e) => pick(kind, e.target.checked)}
              />
              <span className="mono2">{kind.name}</span>
            </label>
            <Marks id={`${ids}-${kind.name}`} isPrivate={kind.private} />
            <span className="mut">{kind.description}</span>
          </li>
        ))}
      </ul>
    </fieldset>
  )
}

function TablePicker({
  catalog,
  draft,
  onPick,
}: {
  catalog: Catalog
  draft: QuerySetDraft
  onPick: (table: string, on: boolean) => void
}) {
  const [filter, setFilter] = useState('')
  const ids = useId()
  const wanted = filter.trim().toLowerCase()
  const shown = catalog.tables.filter((t) => t.name.toLowerCase().includes(wanted))
  return (
    <fieldset className="qs-box">
      <legend className="wf-form-label">Tables</legend>
      <div className="wf-form-field">
        <input type="text" aria-label="Filter tables" placeholder="Filter tables" value={filter}
          onChange={(e) => setFilter(e.target.value)}
          // Enter would submit the form, which saves the set.
          onKeyDown={(e) => {
            if (e.key === 'Enter') e.preventDefault()
          }}
        />
      </div>
      <span className="mut" role="status">
        {draft.tables.length} of {catalog.tables.length} tables picked
      </span>
      <ul className="qs-list">
        {shown.map((table) => {
          const neededBy = catalog.kinds
            .filter((k) => draft.factKinds.includes(k.name) && k.tables.includes(table.name))
            .map((k) => k.name)
          const risky = catalog.risky.find((r) => r.name === table.name)
          const id = `${ids}-${table.name}`
          return (
            <li key={table.name}>
              <label className="qs-pick">
                <input
                  type="checkbox"
                  aria-describedby={describedBy(
                    table.private && `${id}-private`,
                    table.commandLines && `${id}-lines`,
                    neededBy.length > 0 && `${id}-needed`,
                    risky !== undefined && `${id}-risk`,
                  )}
                  checked={draft.tables.includes(table.name)}
                  disabled={neededBy.length > 0 && draft.tables.includes(table.name)}
                  onChange={(e) => onPick(table.name, e.target.checked)}
                />
                <span className="mono2">{table.name}</span>
              </label>
              <Marks id={id} isPrivate={table.private} commandLines={table.commandLines} />
              {neededBy.length > 0 && (
                <span className="mut" id={`${id}-needed`}>
                  needed by {neededBy.join(', ')}
                </span>
              )}
              {risky !== undefined && (
                <span className="mut" id={`${id}-risk`}>
                  risky on {riskText(risky).join('; ')}
                </span>
              )}
            </li>
          )
        })}
      </ul>
      {shown.length === 0 && <span className="mut">No table matches.</span>}
    </fieldset>
  )
}

/** The risky tables that are safe on no platform. */
function RiskyTables({ catalog }: { catalog: Catalog }) {
  const never = catalog.risky.filter((r) => !catalog.tables.some((t) => t.name === r.name))
  if (never.length === 0) return null
  return (
    <section className="qs-box" aria-label="Risky tables">
      <span className="wf-form-label">Risky tables</span>
      <span className="mut">A set holds one of these only after a person opens it for that set.</span>
      <ul className="qs-list">
        {never.map((table) => (
          <li key={table.name}>
            <span className="mono2">{table.name}</span>
            {riskText(table).map((text) => (
              <span className="mut" key={text}>
                {text}
              </span>
            ))}
          </li>
        ))}
      </ul>
    </section>
  )
}

export default function QuerySetEditor({
  catalog,
  initial,
  target: initialTarget,
  onSaved,
  onConflict,
  onClose,
}: {
  catalog: Catalog
  initial: QuerySetDraft
  /** The set that is changed; null for a new one. */
  target: { id: string; version: number } | null
  onSaved: (set: QuerySet) => void
  /** The stored set was changed by someone else. */
  onConflict: () => void
  onClose: () => void
}) {
  const [draft, setDraft] = useState(initial)
  const [ownTables, setOwnTables] = useState(() => ownTablesOf(catalog, initial))
  const [target, setTarget] = useState(initialTarget)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [conflict, setConflict] = useState(false)
  const nameRef = useRef<HTMLInputElement>(null)

  useEffect(() => nameRef.current?.focus(), [])
  const saveRef = useRef<HTMLButtonElement>(null)
  const focusLater = useFocusLater()

  const change = (part: Partial<QuerySetDraft>) => setDraft((d) => ({ ...d, ...part }))
  function pickTable(table: string, on: boolean) {
    change({ tables: toggled(draft.tables, table, on) })
    setOwnTables((own) => toggled(own, table, on))
  }

  async function save() {
    if (draft.name.trim() === '') {
      setError('A name is required')
      return
    }
    setSaving(true)
    setError(null)
    setConflict(false)
    try {
      onSaved(await saveQuerySet(draft, target))
    } catch (cause: unknown) {
      setError(failureText(cause))
      const changed = cause instanceof RequestRefused && cause.code === 'VERSION_CONFLICT'
      setConflict(changed)
      if (changed) onConflict()
      if (cause instanceof RequestRefused && cause.status === 401) focusLater(() => saveRef.current)
    } finally {
      setSaving(false)
    }
  }

  async function loadStored() {
    if (target === null) return
    try {
      const stored = await readQuerySet(target.id)
      setDraft(draftOf(stored))
      setOwnTables(ownTablesOf(catalog, draftOf(stored)))
      setTarget({ id: stored.id, version: stored.version })
      setError(null)
      setConflict(false)
      focusLater(() => nameRef.current)
    } catch (cause: unknown) {
      setError(failureText(cause))
    }
  }

  return (
    <section className="panel" aria-label={target === null ? 'New query set' : 'Edit query set'}>
      <form
        className="wf-form qs-pad"
        onSubmit={(e) => {
          e.preventDefault()
          void save()
        }}
      >
        <h2 className="qs-title">{target === null ? 'New query set' : 'Edit query set'}</h2>
        <div className="wf-form-row">
          <label className="wf-form-field">
            <span className="wf-form-label">Name *</span>
            <input ref={nameRef} type="text" maxLength={128} value={draft.name} onChange={(e) => change({ name: e.target.value })} />
          </label>
          <label className="wf-form-field">
            <span className="wf-form-label">Description</span>
            <input type="text" className="wide" maxLength={512} value={draft.description} onChange={(e) => change({ description: e.target.value })} />
          </label>
          {target === null && (
            <label className="wf-form-field">
              <span className="wf-form-label">Tenant (empty: your own)</span>
              <input type="text" value={draft.tenantId} onChange={(e) => change({ tenantId: e.target.value })} />
            </label>
          )}
        </div>
        <label className="qs-pick">
          <input type="checkbox" checked={draft.allowRaw} onChange={(e) => change({ allowRaw: e.target.checked })} />
          <span>Allow raw queries</span>
        </label>
        <span className="mut">
          An account that has this set as its own, or through a role when it has no own set, may write raw queries over
          the tables of the set.
        </span>
        <KindPicker catalog={catalog} draft={draft} ownTables={ownTables} onChange={change} />
        <TablePicker catalog={catalog} draft={draft} onPick={pickTable} />
        <RiskyTables catalog={catalog} />
        {error !== null && (
          <div className="wf-form-error" role="alert">
            {conflict && !error.endsWith('.') ? `${error}.` : error}
            {conflict && (
              <>
                {' '}
                Load the set again before you save. What you typed is kept until you do.
              </>
            )}
          </div>
        )}
        <div className="wf-form-actions">
          <button ref={saveRef} type="submit" className="wf-btn" disabled={saving}>
            {saving ? 'Saving…' : 'Save set'}
          </button>
          {conflict && (
            <button type="button" className="wf-btn-secondary" onClick={() => void loadStored()}>
              Load the set again (replaces what you typed)
            </button>
          )}
          <button type="button" className="wf-btn-secondary" disabled={saving} onClick={onClose}>
            Cancel
          </button>
          <span className="mut">You confirm with your passkey.</span>
        </div>
      </form>
    </section>
  )
}
