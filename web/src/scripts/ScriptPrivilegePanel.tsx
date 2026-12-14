// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * ScriptPrivilegePanel (Issues #5447, #6900) — shows and edits the permission
 * list of one script VERSION (state, person-set items, basic set, effective
 * list, who set it and when) and edits parameter→platform bindings (key/value
 * rows). The list loads via GET and saves via PUT
 * /api/v1/scripts/{id}/versions/{version}/permissions with the approval_hash and
 * revision of the last GET; bindings save via PUT /api/v1/scripts/{id}/privilege.
 * script:admin writes are presence-gated, so the passkey tap is handled
 * centrally by apiFetch / StepUpModal.
 *
 * A request token guards every GET and PUT: a late response for a version (or
 * script) that is no longer the selected one is dropped.
 *
 * Security A9.1: script names, permission ids, set_by and parameter names are
 * untrusted-origin data and render as JSX text only.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  formatScriptVersion,
  getVersionPermissions,
  setPrivilege,
  setVersionPermissions,
  VersionPermissionsError,
  type ScriptMetadata,
  type VersionPermissions,
} from './useScripts.ts'

interface BindingRow {
  key: number
  param: string
  platform: string
}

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

function PermissionsSection({ script }: { script: ScriptMetadata }) {
  const defaultVersion = formatScriptVersion(script.version) ?? ''
  const [versionInput, setVersionInput] = useState(defaultVersion)
  const [record, setRecord] = useState<VersionPermissions | null>(null)
  const [itemText, setItemText] = useState('')
  const [loading, setLoading] = useState(defaultVersion !== '')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [conflict, setConflict] = useState(false)
  const [saved, setSaved] = useState(false)
  // Incremented on every load, save, script change and unmount; a response
  // whose token is no longer current belongs to a superseded selection.
  const token = useRef(0)

  const fetchRecord = useCallback(
    (version: string, mine: number) => {
      getVersionPermissions(script.id, version)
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
    [script.id],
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
    setVersionPermissions(script.id, record.version, {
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
      <span className="cfg-push-label">Permissions for a version</span>
      <div className="cfg-push-row">
        <input
          aria-label="Script version"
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
            {record.state === 'received' && (
              <span className="mut"> (no list set by a person)</span>
            )}
          </div>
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

export default function ScriptPrivilegePanel({ script }: { script: ScriptMetadata }) {
  const [rows, setRows] = useState<BindingRow[]>([])
  const [nextKey, setNextKey] = useState(0)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  function updateRow(key: number, patch: Partial<BindingRow>) {
    setRows((prev) => prev.map((r) => (r.key === key ? { ...r, ...patch } : r)))
    setSaved(false)
  }

  async function handleSave() {
    setSaving(true)
    setError(null)
    setSaved(false)
    const bindings = new Map<string, string>()
    for (const r of rows) {
      const param = r.param.trim()
      if (param !== '') bindings.set(param, r.platform.trim())
    }
    try {
      await setPrivilege(script.id, {
        param_platform_bindings: Object.fromEntries(bindings),
      })
      setSaved(true)
    } catch (cause: unknown) {
      setError(cause instanceof Error && cause.message ? cause.message : 'Saving privilege failed')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="cfg-push-panel" data-testid="privilege-panel">
      <div className="cfg-push-form">
        <div className="cfg-push-field">
          <span className="cfg-push-label">Privilege for {script.name}</span>
          <span className="mut">
            Saving replaces the script&apos;s current platform bindings with the values below.
          </span>
        </div>
        <PermissionsSection script={script} />

        <div className="cfg-push-field">
          <span className="cfg-push-label">Platform bindings (parameter → platform)</span>
          {rows.map((r, i) => (
            <div className="cfg-push-row" key={r.key}>
              <input
                aria-label={`Binding parameter ${i + 1}`}
                className="mono2"
                value={r.param}
                onChange={(e) => updateRow(r.key, { param: e.target.value })}
              />
              <input
                aria-label={`Binding platform ${i + 1}`}
                className="mono2"
                value={r.platform}
                onChange={(e) => updateRow(r.key, { platform: e.target.value })}
              />
              <button
                type="button"
                className="cfg-btn-secondary"
                onClick={() => setRows((prev) => prev.filter((x) => x.key !== r.key))}
                aria-label={`Remove binding ${i + 1}`}
              >
                Remove
              </button>
            </div>
          ))}
          <div className="cfg-push-actions">
            <button
              type="button"
              className="cfg-btn-secondary"
              onClick={() => {
                setRows((prev) => [...prev, { key: nextKey, param: '', platform: '' }])
                setNextKey((n) => n + 1)
              }}
              data-testid="privilege-add-binding-btn"
            >
              Add binding
            </button>
          </div>
        </div>

        <div className="cfg-push-actions">
          <button
            type="button"
            className="cfg-btn"
            disabled={saving}
            onClick={() => void handleSave()}
            data-testid="privilege-save-btn"
          >
            {saving ? 'Saving…' : 'Save privilege'}
          </button>
        </div>

        {error !== null && (
          <div className="cfg-validation-err" data-testid="privilege-error">
            {error}
          </div>
        )}
        {saved && (
          <div className="cfg-push-status" data-testid="privilege-saved">
            Privilege saved
          </div>
        )}
      </div>
    </div>
  )
}
