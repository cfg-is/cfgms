// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The query set and the question limit of a role (Issue #6542), in the expanded
 * row of the roles table.
 *
 *   PUT /api/v1/rbac/roles/{id}/query-set
 *   PUT /api/v1/rbac/roles/{id}/query-limit
 *
 * Both need a justification and a presence tap (apiFetch and StepUpModal). The
 * ID of a built-in role holds a '.': its set cannot change, and only a default
 * tenant role's limit can.
 */
import { useEffect, useRef, useState } from 'react'
import { useOwnPermissions } from '../permissions/useOwnPermissions.ts'
import { failureText, send, RequestRefused, type Read, type QuerySet } from '../querysets/useQuerySets.ts'
import { useFocusLater } from '../shell/useFocusLater.ts'
import { useTenantList, type TenantInfo } from '../tenants/useTenants.ts'
import { JustificationField } from './RolesView.tsx'
import { mutationHeaders, parseRoleInfo, validateJustification, type RoleInfo } from './useAccounts.ts'

/** The highest question limit of a role (business.MaxQueryLimit). */
const maxQueryLimit = 6000

export type RoleSetting = Partial<Pick<RoleInfo, 'query_set_id' | 'query_limit'>>

export function setName(sets: QuerySet[] | null, id: string): string {
  return sets?.find((s) => s.id === id)?.name ?? id
}

/**
 * False when the page knows that a role or account of roleTenant cannot name the set: it is
 * neither shipped, of that tenant, nor of a tenant above it. The tenant list may
 * stop below the root, so an owner the page cannot place is offered and the
 * controller decides.
 */
export function mayApply(set: QuerySet, roleTenant: string, tenants: TenantInfo[]): boolean {
  if (set.tenantId === '' || set.tenantId === roleTenant || roleTenant === '') return true
  const parents = new Map(tenants.map((t) => [t.id, t.parent_id]))
  const chain = (id: string) => {
    const ids = [id]
    for (let p = parents.get(id); p && !ids.includes(p); p = parents.get(p)) ids.push(p)
    return ids
  }
  const above = chain(roleTenant)
  if (above.includes(set.tenantId)) return true
  // The whole line up to the root is known, so the owner is not on it.
  if (parents.get(above[above.length - 1]!) === '') return false
  // The owner sits below a tenant of the line, beside it.
  return !chain(set.tenantId).slice(1).some((id) => above.includes(id))
}

function putRoleSetting(role: RoleInfo, setting: 'query-set' | 'query-limit', body: RoleSetting, justification: string) {
  return send(`/api/v1/rbac/roles/${encodeURIComponent(role.id)}/${setting}`, {
    method: 'PUT',
    headers: mutationHeaders(justification, true),
    body: JSON.stringify(body),
  })
}

function SettingForm({
  role,
  setting,
  sets,
  saving,
  onSaving,
  onRead,
  onSaved,
  onUnchanged,
  onClose,
}: {
  role: RoleInfo
  setting: 'query-set' | 'query-limit'
  sets: Read<QuerySet[]>
  saving: boolean
  onSaving: (saving: boolean) => void
  /** What the role holds now, read after a conflict. */
  onRead: (change: RoleSetting) => void
  onSaved: (change: RoleSetting) => void
  onUnchanged: () => void
  onClose: () => void
}) {
  const [value, setValue] = useState(String((setting === 'query-set' ? role.query_set_id : role.query_limit) ?? ''))
  const [justification, setJustification] = useState('')
  const [error, setError] = useState<string | null>(null)
  const firstRef = useRef<HTMLInputElement & HTMLSelectElement>(null)

  useEffect(() => firstRef.current?.focus(), [])
  const saveRef = useRef<HTMLButtonElement>(null)
  const focusLater = useFocusLater()
  const { tenants } = useTenantList({ enabled: setting === 'query-set', pendingDeletion: false })
  const offered = sets.data?.filter((s) => mayApply(s, role.tenant_id, tenants))

  function change(): RoleSetting | string {
    if (setting === 'query-set') return value === '' ? 'Choose a query set' : { query_set_id: value }
    const limit = Number(value)
    if (!Number.isInteger(limit) || limit < 1 || limit > maxQueryLimit) {
      return `The limit is a whole number from 1 to ${maxQueryLimit}`
    }
    return { query_limit: limit }
  }

  async function readAgain() {
    try {
      const stored = parseRoleInfo(await send(`/api/v1/rbac/roles/${encodeURIComponent(role.id)}`))
      if (stored !== null) onRead({ query_set_id: stored.query_set_id, query_limit: stored.query_limit })
    } catch (cause: unknown) {
      setError(`The role could not be read again. ${failureText(cause)}`)
    }
  }

  async function save() {
    const body = change()
    if (
      typeof body !== 'string' &&
      (setting === 'query-set' ? body.query_set_id === role.query_set_id : body.query_limit === role.query_limit)
    ) {
      onUnchanged()
      return
    }
    const invalid = typeof body === 'string' ? body : validateJustification(justification)
    if (typeof body === 'string' || invalid !== null) {
      setError(invalid)
      return
    }
    onSaving(true)
    setError(null)
    try {
      await putRoleSetting(role, setting, body, justification)
      onSaved(body)
    } catch (cause: unknown) {
      setError(failureText(cause))
      if (cause instanceof RequestRefused) {
        if (cause.code === 'VERSION_CONFLICT' || cause.code === 'QUERY_LIMIT_CONFLICT') await readAgain()
        if (cause.status === 401) focusLater(() => saveRef.current)
      }
    } finally {
      onSaving(false)
    }
  }

  return (
    <form
      className="wf-form"
      style={{ padding: '8px 12px' }}
      noValidate
      aria-label={setting === 'query-set' ? 'Change query set' : 'Change question limit'}
      onSubmit={(e) => {
        e.preventDefault()
        void save()
      }}
    >
      <div className="wf-form-row" style={{ alignItems: 'flex-start' }}>
        {setting === 'query-set' ? (
          <label className="wf-form-field">
            <span className="wf-form-label">Query set</span>
            <select ref={firstRef} value={value} onChange={(e) => setValue(e.target.value)}>
              {!offered?.some((s) => s.id === value) && <option value={value}>{value || 'Choose a set'}</option>}
              {offered?.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.tenantId || 'Shipped'})
                </option>
              ))}
            </select>
          </label>
        ) : (
          <label className="wf-form-field">
            <span className="wf-form-label">Questions per minute (1 to {maxQueryLimit})</span>
            <input
              ref={firstRef}
              type="number"
              min={1}
              max={maxQueryLimit}
              value={value}
              onChange={(e) => setValue(e.target.value)}
            />
          </label>
        )}
        <JustificationField value={justification} onChange={setJustification} testId="role-setting-justification" />
      </div>
      {setting === 'query-set' && sets.error !== null && (
        <span className="wf-form-error" role="alert">
          Could not load the query sets. {sets.error}
        </span>
      )}
      <div className="wf-form-actions">
        <button ref={saveRef} type="submit" className="wf-btn" disabled={saving}>
          {saving ? 'Saving…' : 'Save'}
        </button>
        <button type="button" className="wf-btn-secondary" disabled={saving} onClick={onClose}>
          Cancel
        </button>
        {error !== null && (
          <span className="wf-form-error" role="alert">
            {error}
          </span>
        )}
      </div>
    </form>
  )
}

export default function RoleQuerySettings({
  role,
  sets,
  onChanged,
}: {
  role: RoleInfo
  sets: Read<QuerySet[]>
  onChanged: (change: RoleSetting) => void
}) {
  const permissions = useOwnPermissions()
  const [open, setOpen] = useState<'query-set' | 'query-limit' | null>(null)
  const [done, setDone] = useState('')
  const [saving, setSaving] = useState(false)
  const setButton = useRef<HTMLButtonElement>(null)
  const limitButton = useRef<HTMLButtonElement>(null)
  const focusLater = useFocusLater()

  const may = permissions.may('rbac:update-role')
  const builtIn = role.id.includes('.')
  const tenantDefault = role.tenant_id !== '' && role.id.startsWith(`${role.tenant_id}.tenant.`)
  const maySet = may && !builtIn
  const mayLimit = may && (!builtIn || tenantDefault)

  function close() {
    const button = open === 'query-set' ? setButton : limitButton
    setOpen(null)
    // After the render: the button is not active while a save runs.
    focusLater(() => button.current)
  }

  function start(setting: 'query-set' | 'query-limit') {
    setDone('')
    setOpen(setting)
  }

  if (permissions.loading) {
    return (
      <span className="mut" role="status" style={{ padding: '0 12px' }}>
        Reading your permissions…
      </span>
    )
  }
  if (!maySet && !mayLimit) return null
  return (
    <div>
      <div className="wf-form-actions" style={{ padding: '0 12px 4px' }}>
        {maySet && (
          <button ref={setButton} type="button" className="wf-btn-secondary" disabled={saving} onClick={() => start('query-set')}>
            Change query set
          </button>
        )}
        {mayLimit && (
          <button ref={limitButton} type="button" className="wf-btn-secondary" disabled={saving} onClick={() => start('query-limit')}>
            Change question limit
          </button>
        )}
        <span className="mut" role="status">
          {done}
        </span>
      </div>
      {open !== null && (
        <SettingForm
          key={open}
          role={role}
          setting={open}
          sets={sets}
          saving={saving}
          onSaving={setSaving}
          onRead={onChanged}
          onUnchanged={() => {
            setDone('Nothing to change.')
            close()
          }}
          onClose={close}
          onSaved={(change) => {
            onChanged(change)
            setDone(open === 'query-set' ? 'Query set changed.' : 'Question limit changed.')
            close()
          }}
        />
      )}
    </div>
  )
}
