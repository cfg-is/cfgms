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
 * A stored scope other than own that the chooser cannot edit (no tenant list, a root-only user, a
 * mode this console does not know) is shown read-only and sent unchanged.
 *
 * Security A9.1: tenant labels, grant names and IDs are rendered as JSX text only.
 */
import { useEffect, useId, type Dispatch, type SetStateAction } from 'react'
import { grantStatus, useAutomationGrantList } from '../automation/useAutomationGrants.ts'
import { MAX_FANOUT_TARGETS, decodeRunIn, encodeRunIn, type RunTenantOption } from './runTenants.ts'
import type { TriggerAuthority, TriggerScope } from './useWorkflows.ts'

export const SCOPE_HELP =
  'The trigger starts one run in each tenant, each on its own. A tenant you can no longer act in is left out of that run.'
export const GRANT_HELP =
  'A grant starts only a version that is approved for automation, and the run acts with the permission list of that version. The grant must reach every tenant the trigger runs in.'
const ROOT_ONLY =
  'From the root tenant, or with a root-scoped account, a trigger runs only in its own tenant.'
const KEPT_SCOPE = 'Where this trigger runs is kept as it is.'
const SCOPE_ELSEWHERE = `${KEPT_SCOPE} To change it, use the Triggers page (All triggers in the workflow list).`
const SCOPE_NEEDS_LIST = `${KEPT_SCOPE} To change it, the list of the tenants below yours is needed, and it could not be read.`
const GRANTS_UNAVAILABLE = 'The automation grants could not be listed, so the trigger runs as you.'
const GRANT_CHECKING = 'The automation grant is still being checked. Wait a moment, then save.'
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
  /** False when the caller has no tenant list to offer (the builder, a failed read) or for a root-only user. */
  available: boolean
  /** The tenant list is still loading: the control and the save wait. */
  loading: boolean
  /** The tenant list could not be read here. */
  failed?: boolean
}

/* Why the scope shown is read-only, and what changes it. */
function readOnlyHelp(mode: string, chooser: TenantChooser, rootOnly: boolean): string {
  if (rootOnly) return ROOT_ONLY
  if (!KNOWN_MODES.has(mode)) return KEPT_SCOPE
  return chooser.failed === true ? SCOPE_NEEDS_LIST : SCOPE_ELSEWHERE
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
    // The check reaches the form state one render after the grant list answers; until it has,
    // what the form holds is not yet known to be usable.
    if (v.grantCheck === undefined || v.grantCheck === 'pending') return GRANT_CHECKING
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
        disabled={loading || value.grantCheck !== check}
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
  const mode = sent.scope.mode
  const canChoose = editable && chooser.options.length > 0
  // The stored mode is offered also when no tenant is below, so the select names it.
  const offers = (m: string) => canChoose || (editable && mode === m)
  const readOnly = !chooser.loading && !editable && value.scope.mode !== 'own'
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
              {readOnlyHelp(value.scope.mode, chooser, rootOnly)}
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
            {offers('clients') && <option value={encodeRunIn({ kind: 'all' })}>All client tenants</option>}
            {offers('tenants') && <option value={encodeRunIn({ kind: 'chosen' })}>Chosen tenants…</option>}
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
