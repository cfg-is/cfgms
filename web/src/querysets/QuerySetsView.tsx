// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Query sets page (Issue #6542) — the /query-sets route, built to
 * docs/design/mockups/query-sets.html. A query set names the fact kinds and
 * osquery tables an account may ask for, and whether it allows raw queries. Shipped
 * sets and sets of a tenant above are read-only and can be copied.
 *
 * Security A9.1: names and descriptions render as JSX text, never as HTML.
 */
import { useRef, useState, type RefObject } from 'react'
import { useOwnPermissions, type OwnPermissions } from '../permissions/useOwnPermissions.ts'
import { useFocusLater } from '../shell/useFocusLater.ts'
import { useModalFocus } from '../shell/useModalFocus.ts'
import '../workflow/Workflow.css'
import QuerySetEditor, { Marks, draftOf } from './QuerySetEditor.tsx'
import {
  deleteQuerySet,
  failureText,
  useQueryCatalog,
  useQuerySets,
  type Catalog,
  type QuerySet,
  type QuerySetDraft,
} from './useQuerySets.ts'

// Page-specific styles on the design tokens, mirrored from the mockup.
const styles = `
.qs-pad{padding:var(--space-4);overflow-wrap:anywhere;}
.qs-twrap{overflow-x:auto;}
.qs-title{margin:0;font-size:var(--text-lg);color:var(--text-primary);}
.qs-box{display:flex;flex-direction:column;gap:8px;border:1px solid var(--border);border-radius:var(--radius);padding:12px;margin:0;min-width:0;}
.qs-list{list-style:none;margin:0;padding:0;max-height:260px;overflow:auto;}
.qs-list li{display:flex;flex-wrap:wrap;gap:4px 10px;align-items:center;padding:4px 0;font-size:12.5px;overflow-wrap:anywhere;}
.qs-pick{display:inline-flex;align-items:center;gap:6px;cursor:pointer;color:var(--text-primary);}
.qs-row{appearance:none;border:0;background:transparent;padding:0;font:inherit;color:inherit;cursor:pointer;text-align:left;}
`

/** The open editor: what it starts from and which set it changes. */
interface Editing {
  seq: number
  draft: QuerySetDraft
  target: { id: string; version: number } | null
  /** True for the copy of a set. */
  copy: boolean
}

function owner(set: QuerySet): string {
  return set.tenantId || 'Shipped'
}

function SetDetail({
  set,
  catalog,
  permissions,
  editorOpen,
  deleteRef,
  onEdit,
  onCopy,
  onDelete,
}: {
  set: QuerySet
  catalog: Catalog | null
  permissions: OwnPermissions
  editorOpen: boolean
  deleteRef: RefObject<HTMLButtonElement | null>
  onEdit: () => void
  onCopy: () => void
  onDelete: () => void
}) {
  return (
    <section className="panel" aria-label={`Query set ${set.name}`}>
      <div className="wf-form qs-pad">
        <h2 className="qs-title">{set.name}</h2>
        <span className="mut">
          {owner(set)}
          {set.readOnly && ' · read-only'} · raw queries: {set.allowRaw ? 'yes' : 'no'}
          {set.description !== '' && ` · ${set.description}`}
        </span>
        <div>
          <span className="wf-form-label">Fact kinds</span>
          {set.factKinds.length === 0 && <span className="mut"> None</span>}
          <ul className="qs-list" aria-label="Fact kinds">
            {set.factKinds.map((name) => (
              <li key={name}>
                <span className="mono2">{name}</span>
                <Marks isPrivate={catalog?.kinds.find((k) => k.name === name)?.private ?? false} />
              </li>
            ))}
          </ul>
        </div>
        <div>
          <span className="wf-form-label">Tables</span>
          {set.tables.length === 0 && <span className="mut"> None</span>}
          <ul className="qs-list" aria-label="Tables">
            {set.tables.map((name) => {
              const table = catalog?.tables.find((t) => t.name === name)
              return (
                <li key={name}>
                  <span className="mono2">{name}</span>
                  <Marks isPrivate={table?.private ?? false} commandLines={table?.commandLines ?? false} />
                </li>
              )
            })}
          </ul>
        </div>
        <div className="wf-form-actions">
          {!set.readOnly && catalog !== null && permissions.may('rbac:update-query-set') && (
            <button type="button" className="wf-btn-secondary" disabled={editorOpen} onClick={onEdit}>
              Edit
            </button>
          )}
          {set.readOnly && catalog !== null && permissions.may('rbac:create-query-set') && (
            <button type="button" className="wf-btn-secondary" disabled={editorOpen} onClick={onCopy}>
              Copy to a new set
            </button>
          )}
          {!set.readOnly && permissions.may('rbac:delete-query-set') && (
            <button ref={deleteRef} type="button" className="wf-btn-sm-danger" onClick={onDelete}>
              Delete
            </button>
          )}
        </div>
      </div>
    </section>
  )
}

function DeleteDialog({ set, onCancel, onConfirm }: { set: QuerySet; onCancel: () => void; onConfirm: () => void }) {
  const ref = useRef<HTMLDivElement>(null)
  useModalFocus(ref, onCancel)
  return (
    <div className="wf-overlay" role="dialog" aria-modal="true" aria-labelledby="delete-set-title">
      <div className="wf-modal" ref={ref}>
        <h3 id="delete-set-title">Delete query set?</h3>
        <p>
          This will permanently delete the query set <b>{set.name}</b>. You confirm with your passkey.
        </p>
        <div className="wf-modal-actions">
          <button type="button" className="wf-btn-secondary" onClick={onCancel}>
            Cancel
          </button>
          <button type="button" className="wf-btn-danger" onClick={onConfirm}>
            Delete set
          </button>
        </div>
      </div>
    </div>
  )
}

export default function QuerySetsView() {
  const sets = useQuerySets()
  const catalog = useQueryCatalog()
  const permissions = useOwnPermissions()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [editing, setEditing] = useState<Editing | null>(null)
  const [deleting, setDeleting] = useState<QuerySet | null>(null)
  const [message, setMessage] = useState<{ tone: 'status' | 'alert'; text: string } | null>(null)
  const opener = useRef<HTMLElement | null>(null)
  const seq = useRef(0)
  const newButton = useRef<HTMLButtonElement>(null)
  const deleteButton = useRef<HTMLButtonElement>(null)
  const list = useRef<HTMLElement>(null)
  const focusLater = useFocusLater()

  const rows = () => [...(list.current?.querySelectorAll<HTMLElement>('[data-set]') ?? [])]

  const selected = sets.data?.find((s) => s.id === selectedId) ?? null

  function open(draft: QuerySetDraft, target: Editing['target'], copy = false) {
    opener.current = document.activeElement as HTMLElement | null
    setMessage(null)
    seq.current += 1
    setEditing({ seq: seq.current, draft, target, copy })
  }

  function close() {
    setEditing(null)
    focusLater(() => (opener.current?.isConnected ? opener.current : newButton.current))
  }

  function saved(set: QuerySet) {
    setSelectedId(set.id)
    setMessage({ tone: 'status', text: `Saved query set ${set.name}.` })
    sets.update((held) =>
      held.some((s) => s.id === set.id) ? held.map((s) => (s.id === set.id ? set : s)) : [...held, set],
    )
    sets.reload()
    const copied = editing?.copy === true
    close()
    if (copied) focusLater(() => rows().find((row) => row.dataset.set === set.id))
  }

  async function remove(set: QuerySet) {
    setDeleting(null)
    setMessage(null)
    try {
      await deleteQuerySet(set.id)
      if (editing?.target?.id === set.id) setEditing(null)
      setMessage({ tone: 'status', text: `Deleted query set ${set.name}.` })
      sets.update((held) => held.filter((s) => s.id !== set.id))
      sets.reload()
      focusLater(() => newButton.current ?? rows()[0])
    } catch (cause: unknown) {
      setMessage({ tone: 'alert', text: failureText(cause) })
      sets.reload()
      focusLater(() => deleteButton.current)
    }
  }

  const readOnly = !permissions.loading && !['create', 'update', 'delete'].some((a) => permissions.may(`rbac:${a}-query-set`))

  return (
    <>
      <style>{styles}</style>
      <div className="htitle">
        <h1>Query sets</h1>
        <p>
          A query set names what an account may ask the fleet for. Each role has one set. An account can have a set of its
          own, which counts alone in place of the sets of its roles.
        </p>
      </div>

      <section className="panel" ref={list}>
        <div className="ptool">
          {/* A root-scope agent account reads as holding all; the refused list shows it does not. */}
          {sets.status !== 403 && permissions.may('rbac:create-query-set') && (
            <button
              ref={newButton}
              type="button"
              className="wf-btn-secondary"
              disabled={catalog.data === null || editing !== null}
              onClick={() => open(draftOf(null), null)}
            >
              + New set
            </button>
          )}
          {readOnly && (
            <span className="mut">
              {permissions.unreadable
                ? 'Your permissions could not be read, so this page is read-only.'
                : 'Read-only: your account cannot change query sets.'}
            </span>
          )}
          {sets.data !== null && (
            <span className="cnt">
              {sets.data.length} set{sets.data.length === 1 ? '' : 's'}
            </span>
          )}
        </div>
        {message !== null && (
          <div className={message.tone === 'alert' ? 'wf-form-error qs-pad' : 'qs-pad'} role={message.tone}>
            {message.text}
          </div>
        )}
        {catalog.error !== null && sets.error === null && (
          <div className="wf-form-error qs-pad" role="alert">
            Could not load the tables and fact kinds. {catalog.error}{' '}
            <button type="button" className="wf-btn-sm" onClick={catalog.reload}>
              Try again
            </button>
          </div>
        )}
        {sets.error !== null ? (
          <div className="notice err" role="alert">
            <h3>{sets.status === 403 ? 'You may not read query sets' : "Couldn't load query sets"}</h3>
            <p>{sets.error}</p>
            <button type="button" className="btn" onClick={sets.reload}>
              Retry
            </button>
          </div>
        ) : sets.data === null ? (
          <div role="status" aria-label="Loading query sets">
            <div className="skrow">
              <span className="skel" style={{ width: '60%' }} />
            </div>
          </div>
        ) : sets.data.length === 0 ? (
          <div className="notice empty">
            <h3>No query sets</h3>
            <p>The controller lists no query set.</p>
          </div>
        ) : (
          <div className="qs-twrap">
            <table className="tbl" aria-label="Query sets">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Owner</th>
                  <th>Fact kinds</th>
                  <th>Tables</th>
                  <th>Raw queries</th>
                </tr>
              </thead>
              <tbody>
                {sets.data.map((set) => (
                  <tr key={set.id} className={set.id === selectedId ? 'selected' : ''} onClick={() => setSelectedId(set.id)}>
                    <td className="wrap">
                      <button type="button" className="qs-row nm" data-set={set.id} aria-pressed={set.id === selectedId}>
                        {set.name}
                      </button>
                    </td>
                    <td className="wrap">
                      <span className="mono2">{owner(set)}</span>
                    </td>
                    <td>{set.factKinds.length}</td>
                    <td>{set.tables.length}</td>
                    <td>{set.allowRaw ? 'yes' : 'no'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {editing !== null && catalog.data !== null && (
        <QuerySetEditor
          key={editing.seq}
          catalog={catalog.data}
          initial={editing.draft}
          target={editing.target}
          onSaved={saved}
          onConflict={sets.reload}
          onClose={close}
        />
      )}

      {selected !== null && (
        <SetDetail
          set={selected}
          catalog={catalog.data}
          permissions={permissions}
          editorOpen={editing !== null}
          deleteRef={deleteButton}
          onEdit={() => open(draftOf(selected), { id: selected.id, version: selected.version })}
          onCopy={() => open({ ...draftOf(selected), name: `Copy of ${selected.name}` }, null, true)}
          onDelete={() => setDeleting(selected)}
        />
      )}

      {deleting !== null && (
        <DeleteDialog set={deleting} onCancel={() => setDeleting(null)} onConfirm={() => void remove(deleting)} />
      )}
    </>
  )
}
