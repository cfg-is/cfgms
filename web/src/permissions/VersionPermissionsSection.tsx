// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The permission list editor of one script or workflow version (Epic #6900),
 * shared by ScriptPrivilegePanel and WorkflowPermissionsPanel. Writes are
 * presence gated, so the passkey tap is handled centrally by apiFetch /
 * StepUpModal.
 *
 * Security A9.1: permission ids, versions and set_by are untrusted-origin data
 * and render as JSX text only.
 */
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import {
  VersionPermissionsError,
  type SetVersionPermissionsBody,
  type VersionPermissionsCore,
} from './versionPermissions.ts'

export function parsePermissionIds(text: string): string[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')
}

function errorMessage(cause: unknown, fallback: string): string {
  return cause instanceof Error && cause.message ? cause.message : fallback
}

function IdList({ ids, testId }: { ids: string[]; testId: string }) {
  if (ids.length === 0) {
    return (
      <span className="mut" data-testid={testId}>
        None
      </span>
    )
  }
  return (
    <ul className="mono2" data-testid={testId}>
      {ids.map((id) => (
        <li key={id}>{id}</li>
      ))}
    </ul>
  )
}

export interface VersionPermissionsSectionProps<R extends VersionPermissionsCore> {
  /** The field label of the section. */
  title: string
  /** The accessible name of the version input. */
  versionLabel: string
  /** The version loaded on mount; '' loads nothing until the person names one. */
  defaultVersion: string
  /** Shows the version input and Load button, so another version can be read. */
  versionEditable?: boolean
  /** Shows the list without an editor (a list an ancestor owns). */
  readOnly?: boolean
  /** Whether the caller may edit the loaded list (default: yes); no editor when not. */
  canEdit?: (record: R) => boolean
  /** Reads the list of version. Keep it stable (useCallback): it drives the load. */
  load: (version: string) => Promise<R>
  /** Replaces the list of version. */
  save: (version: string, body: SetVersionPermissionsBody) => Promise<R>
  /** Renders what the kind adds below the state (a workflow's content hash). */
  renderExtra?: (record: R) => ReactNode
}

/**
 * VersionPermissionsSection shows and edits the permission list of one version:
 * state, person-set items, basic set, effective list, who set it and when. A
 * request token guards every GET and PUT: a late response for a version that is
 * no longer the selected one is dropped.
 */
export function VersionPermissionsSection<R extends VersionPermissionsCore>({
  title,
  versionLabel,
  defaultVersion,
  versionEditable = true,
  readOnly = false,
  canEdit,
  load: loadList,
  save: saveList,
  renderExtra,
}: VersionPermissionsSectionProps<R>) {
  const [versionInput, setVersionInput] = useState(defaultVersion)
  const [record, setRecord] = useState<R | null>(null)
  const [itemText, setItemText] = useState('')
  const [loading, setLoading] = useState(defaultVersion !== '')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [conflict, setConflict] = useState(false)
  const [saved, setSaved] = useState(false)
  // Incremented on every load, save, loader change and unmount; a response
  // whose token is no longer current belongs to a superseded selection.
  const token = useRef(0)

  const fetchRecord = useCallback(
    (version: string, mine: number) => {
      loadList(version)
        .then((rec) => {
          if (token.current !== mine) return
          setRecord(rec)
          setItemText(rec.items.join('\n'))
        })
        .catch((cause: unknown) => {
          if (token.current !== mine) return
          setError(errorMessage(cause, 'Loading permissions failed'))
        })
        .finally(() => {
          if (token.current === mine) setLoading(false)
        })
    },
    [loadList],
  )

  function load(version: string) {
    const mine = ++token.current
    setRecord(null)
    setError(null)
    setConflict(false)
    setSaved(false)
    setSaving(false)
    if (version === '') {
      setLoading(false)
      return
    }
    setLoading(true)
    fetchRecord(version, mine)
  }

  useEffect(() => {
    const guard = token
    if (defaultVersion === '') return
    fetchRecord(defaultVersion, ++guard.current)
    return () => {
      guard.current++
    }
  }, [fetchRecord, defaultVersion])

  function handleSave() {
    if (record === null) return
    const mine = ++token.current
    setSaving(true)
    setError(null)
    setConflict(false)
    setSaved(false)
    saveList(record.version, {
      items: parsePermissionIds(itemText),
      approval_hash: record.approval_hash,
      revision: record.revision,
    })
      .then((rec) => {
        if (token.current !== mine) return
        setRecord(rec)
        setItemText(rec.items.join('\n'))
        setSaved(true)
      })
      .catch((cause: unknown) => {
        if (token.current !== mine) return
        setError(errorMessage(cause, 'Saving permissions failed'))
        setConflict(cause instanceof VersionPermissionsError && cause.status === 409)
      })
      .finally(() => {
        if (token.current === mine) setSaving(false)
      })
  }

  return (
    <div className="cfg-push-field" data-testid="permissions-section">
      <span className="cfg-push-label">{title}</span>
      {versionEditable && (
        <div className="cfg-push-row">
          <input
            aria-label={versionLabel}
            className="mono2"
            value={versionInput}
            onChange={(e) => setVersionInput(e.target.value)}
            data-testid="permissions-version"
          />
          <button
            type="button"
            className="cfg-btn-secondary"
            onClick={() => load(versionInput.trim())}
            data-testid="permissions-load-btn"
          >
            Load
          </button>
        </div>
      )}
      {loading && <span className="mut">Loading…</span>}
      {record !== null && (
        <div data-testid="permissions-record">
          <div>
            <span className="cfg-push-label">Version</span>{' '}
            <span className="mono2" data-testid="permissions-record-version">
              {record.version}
            </span>
          </div>
          <div>
            <span className="cfg-push-label">State</span>{' '}
            <span data-testid="permissions-state">{record.state}</span>
            {record.state === 'received' && <span className="mut"> (no list set by a person)</span>}
          </div>
          {renderExtra?.(record)}
          {record.set_by !== undefined && (
            <div data-testid="permissions-set-by">
              Set by {record.set_by}
              {record.set_at !== undefined ? ` at ${record.set_at}` : ''}
            </div>
          )}
          <div>
            <span className="cfg-push-label">Items</span>
            <IdList ids={record.items} testId="permissions-items" />
          </div>
          <div>
            <span className="cfg-push-label">Basic set</span>
            <IdList ids={record.basic_set} testId="permissions-basic" />
          </div>
          <div>
            <span className="cfg-push-label">Effective</span>
            <IdList ids={record.effective} testId="permissions-effective" />
          </div>
          {!readOnly && (canEdit?.(record) ?? true) && (
            <>
              <span className="cfg-push-label">Edit items (one permission id per line)</span>
              <textarea
                aria-label="Permission items"
                className="wide mono2"
                rows={3}
                value={itemText}
                onChange={(e) => {
                  setItemText(e.target.value)
                  setSaved(false)
                }}
                data-testid="permissions-items-input"
              />
              <div className="cfg-push-actions">
                <button
                  type="button"
                  className="cfg-btn"
                  disabled={saving}
                  onClick={handleSave}
                  data-testid="permissions-save-btn"
                >
                  {saving ? 'Saving…' : 'Save permissions'}
                </button>
              </div>
            </>
          )}
        </div>
      )}
      {error !== null && (
        <div className="cfg-validation-err" data-testid="permissions-error">
          {error}
          {conflict && (
            <>
              {' '}
              <span>Reload to see the current list.</span>{' '}
              <button
                type="button"
                className="cfg-btn-secondary"
                onClick={() => load(record?.version ?? versionInput.trim())}
                data-testid="permissions-reload-btn"
              >
                Reload
              </button>
            </>
          )}
        </div>
      )}
      {saved && (
        <div className="cfg-push-status" data-testid="permissions-saved">
          Permissions saved
        </div>
      )}
    </div>
  )
}
