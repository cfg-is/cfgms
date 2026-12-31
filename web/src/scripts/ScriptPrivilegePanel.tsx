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
 * The list editor is the shared VersionPermissionsSection.
 *
 * Security A9.1: script names, permission ids, set_by and parameter names are
 * untrusted-origin data and render as JSX text only.
 */
import { useCallback, useState } from 'react'
import {
  formatScriptVersion,
  getVersionPermissions,
  setPrivilege,
  setVersionPermissions,
  type ScriptMetadata,
  type SetVersionPermissionsBody,
} from './useScripts.ts'
import { VersionPermissionsSection } from '../permissions/VersionPermissionsSection.tsx'

interface BindingRow {
  key: number
  param: string
  platform: string
}

export { parsePermissionIds } from '../permissions/VersionPermissionsSection.tsx'

/** The permission list editor of one script's versions, opened on `version`. */
export function ScriptPermissionsSection({ scriptId, version }: { scriptId: string; version: string }) {
  const load = useCallback((v: string) => getVersionPermissions(scriptId, v), [scriptId])
  const save = useCallback(
    (v: string, body: SetVersionPermissionsBody) => setVersionPermissions(scriptId, v, body),
    [scriptId],
  )
  return (
    <>
      <span className="mut" data-testid="script-permissions-relay-rule">
        A run of a version reaches the API only through the steward relay, which serves exactly its list. As a
        workflow step it gets only the items the workflow version&apos;s list also holds, plus the basic set.
      </span>
      <VersionPermissionsSection
        title="Permissions for a version"
        versionLabel="Script version"
        defaultVersion={version}
        load={load}
        save={save}
      />
    </>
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
        {/* Keyed by version, so the version input and the record agree after a new one is listed. */}
        <ScriptPermissionsSection
          key={formatScriptVersion(script.version) ?? ''}
          scriptId={script.id}
          version={formatScriptVersion(script.version) ?? ''}
        />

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
