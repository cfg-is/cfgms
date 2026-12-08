// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * "Runs in" and "Runs as" of a trigger (Issue #6490), on the trigger form and in
 * the claim dialog. Runs in: this tenant (own), all client tenants (clients, looked
 * up again at every fire) or chosen tenants (tenants, at most 200), offered from the
 * same tenant list and option encoding as the Run tab (runTenants.ts). Runs as: the
 * owner, or an automation grant the user can see that is neither revoked nor expired
 * (useAutomationGrantList, fetched only once a grant is involved).
 *
 * The rule: the fields never show a scope or authority different from the one sent.
 * effectiveScopeAuthority computes what is sent; the fields render exactly that.
 * A stored scope the chooser cannot edit (no tenant list here, a root-only user, a
 * mode this console does not know) is shown read-only and sent unchanged.
 *
 * Security A9.1: tenant labels, grant names and IDs are rendered as JSX text only.
 */
import { useEffect, useId, useState, type Dispatch, type SetStateAction } from 'react'
import { grantStatus, useAutomationGrantList } from '../automation/useAutomationGrants.ts'
import { MAX_FANOUT_TARGETS, decodeRunIn, encodeRunIn, type RunTenantOption } from './runTenants.ts'
import { MAX_SETUP_GRANT_PERMISSIONS } from './useTriggers.ts'
import type { TriggerAuthority, TriggerScope, TriggerSetupGrant } from './useWorkflows.ts'

export const SCOPE_HELP =
  'The trigger starts one run in each tenant, each on its own. A tenant you can no longer act in is left out of that run.'
export const GRANT_HELP =
  'Runs under a grant can only read and run pre-approved scripts and workflows. The grant must reach every tenant the trigger runs in.'
const ROOT_ONLY =
  'From the root tenant, or with a root-scoped account, a trigger runs only in its own tenant.'
const READ_ONLY_SCOPE =
  "Where this trigger runs can be changed from the workflow's Schedule tab in the workflow list."
const GRANTS_UNAVAILABLE = 'The automation grants could not be listed, so the trigger runs as you.'
const GRANTS_UNCHECKED = 'Automation grants could not be read. The trigger stays bound to its current grant.'
const GRANT_UNUSABLE =
  "This trigger's automation grant can no longer be used. Choose another grant, or Me (the owner)."

const KNOWN_MODES = new Set(['own', 'clients', 'tenants'])

/* What the grant list said about the chosen grant. */
export type GrantCheck = 'pending' | 'ok' | 'unusable' | 'unchecked'

export interface ScopeAuthority {
  scope: TriggerScope
  authority: TriggerAuthority
  /** The grant the trigger was bound to when the form opened ('' for none). */
  storedGrantId?: string
  /** Set once the grants could not be listed while choosing a first grant: the choice is withdrawn. */
  grantsUnavailable?: boolean
  grantCheck?: GrantCheck
}

export const DEFAULT_SCOPE_AUTHORITY: ScopeAuthority = { scope: { mode: 'own' }, authority: { kind: 'owner' } }

/* Where the chooser is: what the fields can edit. */
export interface TenantChooser {
  /** Tenants below the user's own; empty with `available` true offers only this tenant. */
  options: RunTenantOption[]
  /** False without a tenant list here (the builder) or for a root-only user. */
  available: boolean
  /** The tenant list is still loading: the control and the save wait. */
  loading: boolean
}

/* The scope can be edited here: a tenant list is loaded and the stored mode is known. */
export function scopeEditable(v: ScopeAuthority, chooser: TenantChooser): boolean {
  return chooser.available && !chooser.loading && KNOWN_MODES.has(v.scope.mode)
}

/* Stored tenants that are not in the user's tenant list (only when the list is known). */
export function missingTenants(v: ScopeAuthority, chooser: TenantChooser): string[] {
  if (!scopeEditable(v, chooser) || v.scope.mode !== 'tenants') return []
  const offered = new Set(chooser.options.map((o) => o.id))
  return (v.scope.tenants ?? []).filter((id) => !offered.has(id))
}

/*
 * What is sent. An editable `tenants` scope drops the tenants not in the list (the
 * notice names them first); any scope the fields cannot edit is sent unchanged.
 */
export function effectiveScopeAuthority(v: ScopeAuthority, chooser: TenantChooser): ScopeAuthority {
  if (!scopeEditable(v, chooser) || v.scope.mode !== 'tenants') return v
  const gone = new Set(missingTenants(v, chooser))
  return { ...v, scope: { mode: 'tenants', tenants: (v.scope.tenants ?? []).filter((id) => !gone.has(id)) } }
}

/* Why what would be sent cannot be sent, or null when it can. */
export function scopeAuthorityProblem(v: ScopeAuthority, chooser: TenantChooser): string | null {
  if (chooser.available && chooser.loading) return 'The tenant list is still loading. Wait a moment, then save.'
  const sent = effectiveScopeAuthority(v, chooser)
  if (scopeEditable(v, chooser) && sent.scope.mode === 'tenants') {
    const n = sent.scope.tenants?.length ?? 0
    if (n === 0) return 'Choose at least one tenant for the trigger to run in.'
    if (n > MAX_FANOUT_TARGETS) return `Choose at most ${MAX_FANOUT_TARGETS} tenants.`
  }
  if (v.authority.kind === 'grant') {
    if (!v.authority.grant_id) return 'Choose an automation grant.'
    if (v.grantCheck === 'unusable') return GRANT_UNUSABLE
  }
  return null
}

function scopeText(scope: TriggerScope): string {
  if (scope.mode === 'clients') return 'All client tenants'
  if (scope.mode === 'tenants') {
    const ids = scope.tenants ?? []
    return `${ids.length} tenant${ids.length === 1 ? '' : 's'}${ids.length > 0 ? `: ${ids.join(', ')}` : ''}`
  }
  if (scope.mode === 'own') return 'This tenant'
  return scope.mode
}

/* "Runs in: … · Runs as: …", what a claim or save will set. */
export function scopeAuthoritySummary(v: ScopeAuthority): string {
  const n = v.scope.tenants?.length ?? 0
  const runsIn =
    v.scope.mode === 'tenants' ? `${n} chosen tenant${n === 1 ? '' : 's'}` : scopeText(v.scope)
  const runsAs = v.authority.kind === 'grant' ? `grant ${v.authority.grant_id ?? ''}`.trim() : 'Me (the owner)'
  return `Runs in: ${runsIn} · Runs as: ${runsAs}`
}

function GrantSelect({
  value,
  onChange,
  testPrefix,
}: {
  value: ScopeAuthority
  onChange: Dispatch<SetStateAction<ScopeAuthority>>
  testPrefix: string
}) {
  const id = useId()
  const { grants, loading, error } = useAutomationGrantList()
  const usable = grants.filter((g) => grantStatus(g) === 'active')
  const grantId = value.authority.grant_id ?? ''
  const isStored = grantId !== '' && grantId === (value.storedGrantId ?? '')
  const check: GrantCheck = loading
    ? 'pending'
    : error !== null
      ? 'unchecked'
      : grantId === '' || usable.some((g) => g.id === grantId)
        ? 'ok'
        : 'unusable'
  // A first grant choice falls back to the owner when the list cannot be read; a stored
  // grant stays bound (sent unchanged) and is marked as not checked.
  const fallBack = check === 'unchecked' && !isStored
  useEffect(() => {
    onChange((prev) => {
      if (prev.authority.kind !== 'grant') return prev
      if (fallBack) return { ...prev, authority: { kind: 'owner' }, grantsUnavailable: true, grantCheck: undefined }
      return prev.grantCheck === check ? prev : { ...prev, grantCheck: check }
    })
  }, [check, fallBack, onChange])
  const listed = usable.some((g) => g.id === grantId)
  return (
    <div className="wf-form-field">
      <label className="wf-form-label" htmlFor={id}>
        Grant *
      </label>
      <select
        id={id}
        value={grantId}
        disabled={loading}
        onChange={(e) => {
          const next = e.target.value
          onChange((prev) => ({ ...prev, authority: { kind: 'grant', grant_id: next } }))
        }}
        data-testid={`${testPrefix}-grant-select`}
      >
        <option value="">{loading ? 'Loading grants…' : 'Choose a grant'}</option>
        {grantId !== '' && !listed && !loading && (
          <option value={grantId}>
            {check === 'unchecked'
              ? `${grantId} (could not be checked)`
              : `${grantId} (not usable: revoked, expired or not visible to you)`}
          </option>
        )}
        {usable.map((g) => (
          <option key={g.id} value={g.id}>
            {g.name !== '' ? `${g.name} (${g.id})` : g.id}
          </option>
        ))}
      </select>
      {check === 'unchecked' && isStored && (
        <span className="mut" role="status" data-testid={`${testPrefix}-grants-unchecked`}>
          {GRANTS_UNCHECKED}
        </span>
      )}
      {check === 'unusable' && (
        <span className="wf-form-error" data-testid={`${testPrefix}-grant-unusable`}>
          {GRANT_UNUSABLE}
        </span>
      )}
    </div>
  )
}

export default function TriggerScopeFields({
  value,
  onChange,
  chooser,
  rootOnly,
  testPrefix,
}: {
  value: ScopeAuthority
  onChange: Dispatch<SetStateAction<ScopeAuthority>>
  chooser: TenantChooser
  /** The user is root-scoped or in the root tenant: only this tenant, with the reason. */
  rootOnly: boolean
  testPrefix: string
}) {
  const runsInId = useId()
  const runsAsId = useId()
  const editable = scopeEditable(value, chooser)
  const sent = effectiveScopeAuthority(value, chooser)
  const missing = missingTenants(value, chooser)
  const canChoose = editable && chooser.options.length > 0
  const readOnly = !chooser.loading && !editable && value.scope.mode !== 'own'
  const mode = sent.scope.mode
  const chosen = new Set(sent.scope.tenants ?? [])
  const encoded =
    mode === 'clients' ? encodeRunIn({ kind: 'all' }) : mode === 'tenants' ? encodeRunIn({ kind: 'chosen' }) : ''

  function setMode(encodedValue: string) {
    const choice = decodeRunIn(encodedValue)
    onChange((prev) => ({
      ...prev,
      scope:
        choice.kind === 'all'
          ? { mode: 'clients' }
          : choice.kind === 'chosen'
            ? { mode: 'tenants', tenants: prev.scope.mode === 'tenants' ? (prev.scope.tenants ?? []) : [] }
            : { mode: 'own' },
    }))
  }

  function toggleTenant(id: string, on: boolean) {
    onChange((prev) => {
      const current = prev.scope.tenants ?? []
      const tenants = on ? [...current.filter((t) => t !== id), id] : current.filter((t) => t !== id)
      return { ...prev, scope: { mode: 'tenants', tenants } }
    })
  }

  return (
    <>
      <div className="wf-form-field wf-trigger-version-field">
        <label className="wf-form-label" htmlFor={runsInId}>
          Runs in
        </label>
        {readOnly ? (
          <>
            <span className="mono2" id={runsInId} data-testid={`${testPrefix}-runs-in-readonly`}>
              {scopeText(value.scope)}
            </span>
            <span className="mut" data-testid={`${testPrefix}-runs-in-readonly-help`}>
              {READ_ONLY_SCOPE}
            </span>
          </>
        ) : (
          <select
            id={runsInId}
            value={encoded}
            disabled={chooser.loading}
            onChange={(e) => setMode(e.target.value)}
            data-testid={`${testPrefix}-runs-in-select`}
          >
            <option value="">{chooser.loading ? 'Loading tenants…' : 'This tenant'}</option>
            {canChoose && <option value={encodeRunIn({ kind: 'all' })}>All client tenants</option>}
            {canChoose && <option value={encodeRunIn({ kind: 'chosen' })}>Chosen tenants…</option>}
          </select>
        )}
        {rootOnly && !readOnly && (
          <span className="mut" data-testid={`${testPrefix}-runs-in-root`}>
            {ROOT_ONLY}
          </span>
        )}
        {mode !== 'own' && !readOnly && (
          <span className="mut" data-testid={`${testPrefix}-runs-in-help`}>
            {SCOPE_HELP}
          </span>
        )}
        {missing.length > 0 && (
          <span className="mut" role="status" data-testid={`${testPrefix}-tenants-missing`}>
            {missing.length} tenant{missing.length === 1 ? '' : 's'} of this trigger{' '}
            {missing.length === 1 ? 'is' : 'are'} not in your tenant list: {missing.join(', ')}. Saving removes{' '}
            {missing.length === 1 ? 'it' : 'them'} from where it runs.
          </span>
        )}
        {editable && mode === 'tenants' && (
          <fieldset className="wf-run-tenants" data-testid={`${testPrefix}-tenant-checklist`}>
            <legend>
              {chosen.size} chosen (at most {MAX_FANOUT_TARGETS})
            </legend>
            {chooser.options.map((o) => (
              <label key={o.id}>
                <input
                  type="checkbox"
                  checked={chosen.has(o.id)}
                  onChange={(e) => toggleTenant(o.id, e.target.checked)}
                  data-testid={`${testPrefix}-tenant-option`}
                  value={o.id}
                />{' '}
                {o.label}
              </label>
            ))}
          </fieldset>
        )}
      </div>
      <div className="wf-form-field wf-trigger-version-field">
        <label className="wf-form-label" htmlFor={runsAsId}>
          Runs as
        </label>
        <select
          id={runsAsId}
          value={value.authority.kind === 'grant' ? 'grant' : 'owner'}
          onChange={(e) => {
            const kind = e.target.value
            onChange((prev) => ({
              ...prev,
              grantCheck: undefined,
              authority: kind === 'grant' ? { kind: 'grant', grant_id: '' } : { kind: 'owner' },
            }))
          }}
          data-testid={`${testPrefix}-runs-as-select`}
        >
          <option value="owner">Me (the owner)</option>
          {(value.grantsUnavailable !== true || value.authority.kind === 'grant') && (
            <option value="grant">An automation grant</option>
          )}
        </select>
        {value.grantsUnavailable === true && value.authority.kind !== 'grant' && (
          <span className="mut" role="status" data-testid={`${testPrefix}-grants-unavailable`}>
            {GRANTS_UNAVAILABLE}
          </span>
        )}
        {value.authority.kind === 'grant' && (
          <span className="mut" data-testid={`${testPrefix}-grant-help`}>
            {GRANT_HELP}
          </span>
        )}
      </div>
      {value.authority.kind === 'grant' && (
        <GrantSelect value={value} onChange={onChange} testPrefix={testPrefix} />
      )}
    </>
  )
}

export const SETUP_GRANT_HELP =
  'The permissions you choose for scripts this trigger starts to call the API through the steward relay, only in the run’s tenant and only while that run lasts. The grant is stored, checked and audited now, but script runs do not receive this access yet. Permissions that need a presence tap are not allowed, and neither are config push, service control, terminal, or creating keys and grants. You can only list permissions you hold.'
const SETUP_GRANT_WITH_AUTHORITY =
  'A set-up grant is not available while the trigger runs as an automation grant. Choose Me (the owner) to use it.'
const SETUP_GRANT_BLOCKED_STORED =
  'A trigger that runs as an automation grant cannot have a set-up grant: saving would remove this one. Use Remove set-up grant to remove it on purpose, or choose Me (the owner) to keep it.'
export const SETUP_GRANT_REMOVE_FIRST =
  'A trigger that runs as an automation grant cannot have a set-up grant. Use Remove set-up grant under Set-up grant first, or choose Me (the owner) to keep it.'

/* A permission id as typed: no whitespace or control characters. Whether it exists is the controller's call. */
export function setupGrantEntryProblem(entry: string, current: readonly string[]): string | null {
  if (entry === '') return 'Type a permission id first.'
  // eslint-disable-next-line no-control-regex
  if (/[\s\u0000-\u001f\u007f]/.test(entry)) return 'A permission id has no spaces or control characters.'
  if (current.includes(entry)) return `${entry} is already listed.`
  if (current.length >= MAX_SETUP_GRANT_PERMISSIONS)
    return `A set-up grant can name at most ${MAX_SETUP_GRANT_PERMISSIONS} permissions.`
  return null
}

/*
 * The set-up grant a save or claim sends, or why it cannot be sent. A permission typed
 * but not added goes with it when it passes the same checks as Add; one that fails
 * blocks the save. Under a grant authority the list must have been emptied on purpose
 * (Remove set-up grant): a listed or typed permission is never dropped silently.
 */
export function setupGrantToSend(
  permissions: readonly string[],
  entry: string,
  blocked: boolean,
): { permissions: string[]; problem: null } | { permissions: null; problem: string } {
  const typed = entry.trim()
  if (blocked) {
    return permissions.length > 0 || typed !== ''
      ? { permissions: null, problem: SETUP_GRANT_REMOVE_FIRST }
      : { permissions: [], problem: null }
  }
  if (typed === '') return { permissions: [...permissions], problem: null }
  const problem = setupGrantEntryProblem(typed, permissions)
  return problem !== null
    ? { permissions: null, problem: `Set-up grant: ${problem}` }
    : { permissions: [...permissions, typed], problem: null }
}

/* The same permissions, in any order: the controller compares them as a set. */
function sameList(a: readonly string[], b: readonly string[]): boolean {
  // Permission ids are unique within a list (Add refuses a repeat), so equal size and containment is equality.
  if (a.length !== b.length) return false
  const inB = new Set(b)
  return a.every((v) => inB.has(v))
}

function stampText(stored: TriggerSetupGrant, permissions: readonly string[], blocked: boolean): string {
  const who = `Set by ${stored.set_by || 'unknown'}${stored.set_at ? ` at ${stored.set_at}` : ''}.`
  if (blocked) return who
  if (sameList(permissions, stored.permissions)) return `${who} Saving keeps this list.`
  if (permissions.length === 0) return `${who} You removed every permission: saving removes the set-up grant.`
  return `${who} You changed the list: saving stores the new list as set by you, now.`
}

function PermissionList({
  permissions,
  onChange,
  testPrefix,
}: {
  permissions: string[]
  onChange: (next: string[]) => void
  testPrefix: string
}) {
  return (
    <ul className="wf-run-tenants" data-testid={`${testPrefix}-setup-grant-list`}>
      {permissions.map((perm) => (
        <li key={perm}>
          <span className="mono2" data-testid={`${testPrefix}-setup-grant-permission`}>
            {perm}
          </span>{' '}
          <button
            type="button"
            className="wf-btn-sm-danger"
            aria-label={`Remove permission ${perm}`}
            onClick={() => onChange(permissions.filter((x) => x !== perm))}
            data-testid={`${testPrefix}-setup-grant-remove`}
          >
            ✕
          </button>
        </li>
      ))}
    </ul>
  )
}

/*
 * "Set-up grant": the permissions chosen for scripts the trigger starts (stored and
 * checked; script runs do not use them yet). `stored` is the grant the trigger has now
 * (set by, set at); the list starts as its permissions and is sent back on save unless
 * the person changes it. `entry` is the permission being typed: the save adds it or
 * refuses (setupGrantToSend). Under a grant authority a listed grant stays visible and
 * the save waits until Remove set-up grant is used. Permission ids are JSX text only
 * (Security A9.1).
 */
export function SetupGrantField({
  permissions,
  onChange,
  entry,
  onEntryChange,
  stored,
  blocked,
  testPrefix,
}: {
  permissions: string[]
  onChange: (next: string[]) => void
  entry: string
  onEntryChange: (next: string) => void
  stored?: TriggerSetupGrant
  /** The trigger runs as an automation grant: no set-up grant. */
  blocked: boolean
  testPrefix: string
}) {
  const inputId = useId()
  const labelId = useId()
  const helpId = useId()
  const stampId = useId()
  const problemId = useId()
  const [problem, setProblem] = useState<string | null>(null)
  const hasStored = stored !== undefined && stored.permissions.length > 0

  function add() {
    const value = entry.trim()
    const p = setupGrantEntryProblem(value, permissions)
    if (p !== null) {
      setProblem(p)
      return
    }
    setProblem(null)
    onEntryChange('')
    onChange([...permissions, value])
  }

  const stamp = hasStored && (
    <span className="mut" id={stampId} data-testid={`${testPrefix}-setup-grant-stamp`}>
      {stampText(stored, permissions, blocked)}
    </span>
  )

  if (blocked) {
    const listed = permissions.length > 0 || entry.trim() !== ''
    return (
      <div className="wf-form-field wf-trigger-version-field" role="group" aria-labelledby={labelId}>
        <span className="wf-form-label" id={labelId}>
          Set-up grant
        </span>
        {listed ? (
          <>
            <span className="wf-form-error" role="status" data-testid={`${testPrefix}-setup-grant-blocked-stored`}>
              {SETUP_GRANT_BLOCKED_STORED}
            </span>
            {permissions.length > 0 && (
              <PermissionList permissions={permissions} onChange={onChange} testPrefix={testPrefix} />
            )}
            {stamp}
            <button
              type="button"
              className="wf-btn-sm-danger"
              onClick={() => {
                setProblem(null)
                onEntryChange('')
                onChange([])
              }}
              data-testid={`${testPrefix}-setup-grant-remove-all`}
            >
              Remove set-up grant
            </button>
          </>
        ) : (
          <>
            <span className="mut" data-testid={`${testPrefix}-setup-grant-blocked`}>
              {SETUP_GRANT_WITH_AUTHORITY}
            </span>
            {hasStored && (
              <span className="mut" role="status" data-testid={`${testPrefix}-setup-grant-removed`}>
                Saving removes the set-up grant set by {stored.set_by || 'unknown'}
                {stored.set_at ? ` at ${stored.set_at}` : ''}.
              </span>
            )}
          </>
        )}
      </div>
    )
  }

  const describedBy = [helpId, hasStored ? stampId : '', problem !== null ? problemId : ''].filter((id) => id !== '')
  return (
    <div className="wf-form-field wf-trigger-version-field">
      <label className="wf-form-label" htmlFor={inputId}>
        Set-up grant
      </label>
      <span className="mut" id={helpId} data-testid={`${testPrefix}-setup-grant-help`}>
        {SETUP_GRANT_HELP}
      </span>
      {permissions.length === 0 ? (
        <span className="mut" data-testid={`${testPrefix}-setup-grant-none`}>
          None.
        </span>
      ) : (
        <PermissionList permissions={permissions} onChange={onChange} testPrefix={testPrefix} />
      )}
      <input
        id={inputId}
        type="text"
        placeholder="permission id"
        value={entry}
        aria-invalid={problem !== null ? true : undefined}
        aria-describedby={describedBy.join(' ')}
        onChange={(e) => onEntryChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault()
            add()
          }
        }}
        data-testid={`${testPrefix}-setup-grant-input`}
      />
      <button type="button" className="wf-btn-sm" onClick={add} data-testid={`${testPrefix}-setup-grant-add`}>
        Add permission
      </button>
      {problem !== null && (
        <span className="wf-form-error" id={problemId} role="alert" data-testid={`${testPrefix}-setup-grant-problem`}>
          {problem}
        </span>
      )}
      {stamp}
    </div>
  )
}
