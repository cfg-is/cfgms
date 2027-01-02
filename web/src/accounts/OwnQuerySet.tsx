// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The own query set of an account (Issue #6542), in the expanded row of the
 * accounts table. An own set counts alone, in place of the sets of the roles.
 *
 *   GET, PUT /api/v1/rbac/subjects/{id}/query-set
 *
 * A change needs a justification and a presence tap (apiFetch and StepUpModal).
 * Nothing is shown to a person who may not read the value (403), or when the
 * controller does not have the route (404).
 */
import { useEffect, useRef, useState } from 'react'
import { useOwnPermissions } from '../permissions/useOwnPermissions.ts'
import { failureText, send, RequestRefused, useQuerySets, useRead, type QuerySet, type Read } from '../querysets/useQuerySets.ts'
import { useFocusLater } from '../shell/useFocusLater.ts'
import { useTenantList } from '../tenants/useTenants.ts'
import { mayApply, setName } from './RoleQuerySettings.tsx'
import { JustificationField } from './RolesView.tsx'
import { mutationHeaders, validateJustification } from './useAccounts.ts'

const noOwnSet = 'No own set: the sets of the roles count'

const ownSetPath = (accountId: string) => `/api/v1/rbac/subjects/${encodeURIComponent(accountId)}/query-set`

/** The ID of the own set; empty for none. */
function parseOwnSet(value: unknown): string {
  const id = (value as { query_set_id?: unknown } | null)?.query_set_id
  if (typeof id !== 'string') throw new Error('unexpected response shape')
  return id
}

function OwnSetForm({
  accountId,
  tenantId,
  current,
  sets,
  saving,
  onSaving,
  onRead,
  onSaved,
  onUnchanged,
  onClose,
}: {
  accountId: string
  tenantId: string
  current: string
  sets: Read<QuerySet[]>
  saving: boolean
  onSaving: (saving: boolean) => void
  /** What the account holds now, read after a conflict. */
  onRead: (id: string) => void
  onSaved: (id: string) => void
  onUnchanged: () => void
  onClose: () => void
}) {
  const [value, setValue] = useState(current)
  const [justification, setJustification] = useState('')
  const [error, setError] = useState<string | null>(null)
  const firstRef = useRef<HTMLSelectElement>(null)
  const saveRef = useRef<HTMLButtonElement>(null)
  const focusLater = useFocusLater()
  const { tenants } = useTenantList({ enabled: true, pendingDeletion: false })
  const offered = sets.data?.filter((s) => mayApply(s, tenantId, tenants)) ?? []

  useEffect(() => firstRef.current?.focus(), [])

  async function readAgain() {
    try {
      onRead(parseOwnSet(await send(ownSetPath(accountId))))
    } catch (cause: unknown) {
      setError(`The own query set could not be read again. ${failureText(cause)}`)
    }
  }

  async function save() {
    if (value === current) {
      onUnchanged()
      return
    }
    const invalid = validateJustification(justification)
    if (invalid !== null) {
      setError(invalid)
      return
    }
    onSaving(true)
    setError(null)
    try {
      await send(ownSetPath(accountId), {
        method: 'PUT',
        headers: mutationHeaders(justification, true),
        body: JSON.stringify({ query_set_id: value }),
      })
      onSaved(value)
    } catch (cause: unknown) {
      setError(failureText(cause))
      if (cause instanceof RequestRefused) {
        if (cause.code === 'VERSION_CONFLICT') await readAgain()
        if (cause.status === 401) focusLater(() => saveRef.current)
      }
    } finally {
      onSaving(false)
    }
  }

  return (
    <form
      className="wf-form"
      style={{ padding: '8px 0' }}
      noValidate
      aria-label="Change own query set"
      onSubmit={(e) => {
        e.preventDefault()
        void save()
      }}
    >
      <div className="wf-form-row" style={{ alignItems: 'flex-start' }}>
        <label className="wf-form-field">
          <span className="wf-form-label">Own query set</span>
          <select ref={firstRef} value={value} onChange={(e) => setValue(e.target.value)}>
            <option value="">{noOwnSet}</option>
            {value !== '' && !offered.some((s) => s.id === value) && <option value={value}>{value}</option>}
            {offered.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.tenantId || 'Shipped'})
              </option>
            ))}
          </select>
        </label>
        <JustificationField value={justification} onChange={setJustification} testId="own-query-set-justification" />
      </div>
      {sets.error !== null && (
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

function OwnSet({
  accountId,
  tenantId,
  current,
  onChanged,
}: {
  accountId: string
  tenantId: string
  current: string
  onChanged: (id: string) => void
}) {
  const sets = useQuerySets()
  const permissions = useOwnPermissions()
  const [open, setOpen] = useState(false)
  const [done, setDone] = useState('')
  const [saving, setSaving] = useState(false)
  const button = useRef<HTMLButtonElement>(null)
  const focusLater = useFocusLater()

  function close() {
    setOpen(false)
    // After the render: the button is not active while a save runs.
    focusLater(() => button.current)
  }

  return (
    <>
      <span style={{ marginLeft: 8 }}>
        {current === '' ? (
          <span className="mut">{noOwnSet}</span>
        ) : (
          <>
            <b>{setName(sets.data, current)}</b>
            <span className="mut">. This set counts alone, in place of the sets of the roles.</span>
          </>
        )}
      </span>
      <div className="wf-form-actions" style={{ paddingTop: 4 }}>
        {permissions.may('rbac:assign-role') && (
          <button
            ref={button}
            type="button"
            className="wf-btn-secondary"
            disabled={saving}
            onClick={() => {
              setDone('')
              setOpen(true)
            }}
          >
            Change own query set
          </button>
        )}
        <span className="mut" role="status">
          {done}
        </span>
      </div>
      {open && (
        <OwnSetForm
          accountId={accountId}
          tenantId={tenantId}
          current={current}
          sets={sets}
          saving={saving}
          onSaving={setSaving}
          onRead={onChanged}
          onUnchanged={() => {
            setDone('Nothing to change.')
            close()
          }}
          onClose={close}
          onSaved={(id) => {
            onChanged(id)
            setDone(id === '' ? 'Own query set removed.' : 'Own query set changed.')
            close()
          }}
        />
      )}
    </>
  )
}

export default function OwnQuerySet({ accountId, tenantId }: { accountId: string; tenantId: string }) {
  const own = useRead(ownSetPath(accountId), parseOwnSet)

  if (own.data === null && (own.status === 403 || own.status === 404)) return null
  return (
    <div style={{ padding: '8px 12px' }} data-testid="own-query-set">
      <span className="wf-form-label">Own query set</span>
      {own.data !== null ? (
        <OwnSet
          accountId={accountId}
          tenantId={tenantId}
          current={own.data}
          onChanged={(id) => own.update(() => id)}
        />
      ) : own.error !== null ? (
        <div className="wf-form-actions">
          <span className="wf-form-error" role="alert">
            Could not read the own query set. {own.error}
          </span>
          <button type="button" className="wf-btn-secondary" onClick={own.reload}>
            Retry
          </button>
        </div>
      ) : (
        <span className="mut" role="status" style={{ marginLeft: 8 }}>
          Reading the own query set…
        </span>
      )}
    </div>
  )
}
