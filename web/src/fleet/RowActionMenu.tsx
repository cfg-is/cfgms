// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Per-row action menu (Story #2938, #2972) — mockup `.rowkebab` / `.pop .row`
 * pattern from `asset-live-activity.html` lines 204-205/500, applied to
 * FleetTable.
 *
 * The component is structured as an ordered MenuItemSpec list so later entries
 * can be appended without restructuring the JSX. Story #2972 adds move-tenant
 * and decommission behind CFGMS-StepUp (elevation path, AssuranceStrong);
 * step-up fires automatically via apiFetch on a 401 with WWW-Authenticate:
 * CFGMS-StepUp — no special handling is needed in this component.
 *
 * Popover lifecycle (Escape + outside-click) is a verbatim reuse of the
 * pattern established by ColumnPicker.tsx and SavedViews.tsx.
 *
 * Security: tag values from the wire are validated by parseTags before render
 * (same parse-validate-untrusted-wire discipline as useStewards / DnaDrawer).
 * All tag strings reach the DOM through JSX text nodes only.
 */
import { useEffect, useRef, useState } from 'react'
import { apiFetch } from '../api/client.ts'
import { CERTIFICATES_NOT_FOUND_CODE, readEnvelopeError } from '../api/errorEnvelope.ts'

export interface MenuItemSpec {
  id: string
  label: string
  onActivate: () => void
}

/** Validate the tag list from untrusted wire data (security A10.2). */
export function parseTags(data: unknown): string[] {
  if (typeof data !== 'object' || data === null) return []
  const record = data as Record<string, unknown>
  if (!Array.isArray(record.tags)) return []
  return record.tags.filter((t): t is string => typeof t === 'string')
}

function TagEditor({
  stewardId,
  onBack,
}: {
  stewardId: string
  onBack: () => void
}) {
  const [tags, setTags] = useState<string[] | null>(null)
  const [input, setInput] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let cancelled = false
    apiFetch(`/api/v1/stewards/${encodeURIComponent(stewardId)}/tags`)
      .then(async (resp) => {
        const body: unknown = await resp.json()
        if (cancelled) return
        if (!resp.ok) {
          setError(`Failed to load tags (${resp.status})`)
          return
        }
        setTags(parseTags((body as Record<string, unknown>)?.data))
      })
      .catch(() => {
        if (!cancelled) setError('Failed to load tags')
      })
    return () => {
      cancelled = true
    }
  }, [stewardId])

  async function add(raw: string) {
    const tag = raw.trim()
    if (!tag) return
    setBusy(true)
    setError(null)
    try {
      const resp = await apiFetch(
        `/api/v1/stewards/${encodeURIComponent(stewardId)}/tags`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tags: [tag] }),
        },
      )
      const body: unknown = await resp.json()
      if (!resp.ok) {
        setError(`Failed to add tag (${resp.status})`)
        return
      }
      setTags(parseTags((body as Record<string, unknown>)?.data))
      setInput('')
    } catch {
      setError('Failed to add tag')
    } finally {
      setBusy(false)
    }
  }

  async function remove(tag: string) {
    setBusy(true)
    setError(null)
    try {
      const resp = await apiFetch(
        `/api/v1/stewards/${encodeURIComponent(stewardId)}/tags`,
        {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tags: [tag] }),
        },
      )
      const body: unknown = await resp.json()
      if (!resp.ok) {
        setError(`Failed to remove tag (${resp.status})`)
        return
      }
      setTags(parseTags((body as Record<string, unknown>)?.data))
    } catch {
      setError('Failed to remove tag')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="row-tag-editor">
      <div className="rtag-hd">
        <button type="button" className="rtag-back" aria-label="Back to menu" onClick={onBack}>
          ←
        </button>
        <span className="rtag-title">Edit tags</span>
      </div>
      {error !== null && (
        <div className="rtag-err" role="alert">
          {error}
        </div>
      )}
      {tags === null && error === null && <div className="rtag-spin">Loading…</div>}
      {tags !== null && (
        <div className="rtag-chips">
          {tags.length === 0 && <span className="rtag-empty">No tags</span>}
          {tags.map((tag) => (
            <span key={tag} className="rtag-chip">
              {tag}
              <button
                type="button"
                className="rtag-rm"
                aria-label={`Remove tag ${tag}`}
                disabled={busy}
                onClick={() => void remove(tag)}
              >
                ×
              </button>
            </span>
          ))}
        </div>
      )}
      <div className="rtag-row">
        <input
          type="text"
          className="rtag-in"
          placeholder="add-tag"
          value={input}
          aria-label="New tag"
          disabled={busy}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault()
              void add(input)
            }
          }}
        />
        <button
          type="button"
          className="rtag-btn"
          disabled={busy || !input.trim()}
          onClick={() => void add(input)}
        >
          Add
        </button>
      </div>
    </div>
  )
}

function MoveTenantPanel({
  stewardId,
  onBack,
}: {
  stewardId: string
  onBack: () => void
}) {
  const [tenantId, setTenantId] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)

  async function move() {
    const tid = tenantId.trim()
    if (!tid) return
    setBusy(true)
    setError(null)
    try {
      const resp = await apiFetch(
        `/api/v1/stewards/${encodeURIComponent(stewardId)}/move`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ new_tenant_id: tid }),
        },
      )
      if (!resp.ok) {
        setError(`Failed to move steward (${resp.status})`)
        return
      }
      setDone(true)
    } catch {
      setError('Failed to move steward')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="row-move-panel">
      <div className="rtag-hd">
        <button type="button" className="rtag-back" aria-label="Back to menu" onClick={onBack}>
          ←
        </button>
        <span className="rtag-title">Move to tenant</span>
      </div>
      {error !== null && (
        <div className="rtag-err" role="alert">
          {error}
        </div>
      )}
      {done ? (
        <div className="rmove-ok" role="status">
          Moved successfully
        </div>
      ) : (
        <div className="rtag-row">
          <input
            type="text"
            className="rtag-in"
            placeholder="tenant-id"
            aria-label="New tenant ID"
            value={tenantId}
            disabled={busy}
            onChange={(e) => setTenantId(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault()
                void move()
              }
            }}
          />
          <button
            type="button"
            className="rtag-btn"
            disabled={busy || !tenantId.trim()}
            onClick={() => void move()}
          >
            Move
          </button>
        </div>
      )}
    </div>
  )
}

function DecommissionPanel({
  stewardId,
  onBack,
}: {
  stewardId: string
  onBack: () => void
}) {
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)

  async function decommission() {
    setBusy(true)
    setError(null)
    try {
      const resp = await apiFetch(
        `/api/v1/stewards/${encodeURIComponent(stewardId)}`,
        { method: 'DELETE' },
      )
      if (!resp.ok) {
        setError(`Failed to decommission (${resp.status})`)
        return
      }
      setDone(true)
    } catch {
      setError('Failed to decommission')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="row-decommission-panel">
      <div className="rtag-hd">
        <button type="button" className="rtag-back" aria-label="Back to menu" onClick={onBack}>
          ←
        </button>
        <span className="rtag-title">Decommission</span>
      </div>
      {error !== null && (
        <div className="rtag-err" role="alert">
          {error}
        </div>
      )}
      {done ? (
        <div className="rdecom-ok" role="status">
          Decommissioned
        </div>
      ) : (
        <div className="rdecom-confirm">
          <p className="rdecom-warn">This cannot be undone.</p>
          <button
            type="button"
            className="rtag-btn rtag-btn-danger"
            disabled={busy}
            onClick={() => void decommission()}
          >
            Confirm decommission
          </button>
        </div>
      )}
    </div>
  )
}

export interface QueuedCopy {
  pendingId: string
  hostname: string
  sourceIp: string
  registeredAt: string
  /** Set only for a copy the controller admitted locked after broken trust. */
  cloneReason?: string
  copyStewardId?: string
}

const CLONE_REASON_LABELS = new Map([['broken_trust', 'Broken trust']])

/** Label for a locked copy's reason; an unknown reason is shown verbatim. */
function cloneReasonLabel(reason: string): string {
  return CLONE_REASON_LABELS.get(reason) ?? reason
}

/**
 * Validate the identity-clone list from untrusted wire data and return the
 * queued copies of the entry whose steward_id equals stewardId. Entries or
 * copies with the wrong shape are dropped.
 */
export function parseQueuedCopies(data: unknown, stewardId: string): QueuedCopy[] {
  if (!Array.isArray(data)) return []
  const out: QueuedCopy[] = []
  for (const entry of data) {
    if (typeof entry !== 'object' || entry === null) continue
    const e = entry as Record<string, unknown>
    if (e.steward_id !== stewardId || !Array.isArray(e.queued_copies)) continue
    for (const c of e.queued_copies) {
      if (typeof c !== 'object' || c === null) continue
      const q = c as Record<string, unknown>
      if (typeof q.pending_id !== 'string' || q.pending_id === '') continue
      out.push({
        pendingId: q.pending_id,
        hostname: typeof q.hostname === 'string' ? q.hostname : '',
        sourceIp: typeof q.source_ip === 'string' ? q.source_ip : '',
        registeredAt: typeof q.registered_at === 'string' ? q.registered_at : '',
        ...(typeof q.clone_reason === 'string' && q.clone_reason !== ''
          ? { cloneReason: q.clone_reason }
          : {}),
        ...(typeof q.copy_steward_id === 'string' && q.copy_steward_id !== ''
          ? { copyStewardId: q.copy_steward_id }
          : {}),
      })
    }
  }
  return out
}

function PanelHeader({ title, onBack }: { title: string; onBack: () => void }) {
  return (
    <div className="rtag-hd">
      <button type="button" className="rtag-back" aria-label="Back to menu" onClick={onBack}>
        ←
      </button>
      <span className="rtag-title">{title}</span>
    </div>
  )
}

/**
 * The line to show for a failed action: the controller's message for
 * STEWARD_CERTIFICATES_NOT_FOUND, otherwise fallback.
 */
function failureLine(status: number, err: { code: string; message: string }, fallback: string): string {
  return status === 409 && err.code === CERTIFICATES_NOT_FOUND_CODE && err.message !== ''
    ? err.message
    : fallback
}

function RotateCredentialsPanel({
  stewardId,
  onBack,
}: {
  stewardId: string
  onBack: () => void
}) {
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)

  async function rotate() {
    setBusy(true)
    setError(null)
    try {
      const resp = await apiFetch(
        `/api/v1/stewards/${encodeURIComponent(stewardId)}/credentials/rotate`,
        { method: 'POST' },
      )
      if (!resp.ok) {
        const err = await readEnvelopeError(resp)
        setError(failureLine(resp.status, err, `Failed to rotate credentials (${resp.status})`))
        return
      }
      setDone(true)
    } catch {
      setError('Failed to rotate credentials')
    } finally {
      setBusy(false)
      setConfirming(false)
    }
  }

  return (
    <div className="row-rotate-panel">
      <PanelHeader title="Rotate credentials" onBack={onBack} />
      {error !== null && (
        <div className="rtag-err" role="alert">
          {error}
        </div>
      )}
      {done ? (
        <div className="rmove-ok" role="status">
          Credentials rotated
        </div>
      ) : confirming ? (
        <div className="rdecom-confirm">
          <p className="rdecom-warn">
            Revoke every certificate issued to {stewardId} and archive its record?
          </p>
          <div className="ract-btns">
            <button
              type="button"
              className="rtag-btn rtag-btn-danger"
              disabled={busy}
              onClick={() => void rotate()}
            >
              Confirm
            </button>
            <button
              type="button"
              className="rtag-btn rtag-btn-sec"
              disabled={busy}
              onClick={() => setConfirming(false)}
            >
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <div className="rdecom-confirm">
          <button type="button" className="rtag-btn" onClick={() => setConfirming(true)}>
            Rotate credentials
          </button>
        </div>
      )}
    </div>
  )
}

function MoveIdentityPanel({
  stewardId,
  onBack,
}: {
  stewardId: string
  onBack: () => void
}) {
  const [copies, setCopies] = useState<QueuedCopy[] | null>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)
  const [banning, setBanning] = useState(false)
  // The line that says the ban is in force, once it is.
  const [banned, setBanned] = useState<string | null>(null)
  const [liveWarning, setLiveWarning] = useState(false)

  useEffect(() => {
    let cancelled = false
    apiFetch('/api/v1/stewards/identity-clones')
      .then(async (resp) => {
        const body: unknown = await resp.json()
        if (cancelled) return
        if (!resp.ok) {
          setError(`Failed to load identity copies (${resp.status})`)
          return
        }
        setCopies(parseQueuedCopies((body as Record<string, unknown>)?.data, stewardId))
      })
      .catch(() => {
        if (!cancelled) setError('Failed to load identity copies')
      })
    return () => {
      cancelled = true
    }
  }, [stewardId])

  const selectedCopy = copies?.find((c) => c.pendingId === selected) ?? null
  const locked = selectedCopy?.cloneReason !== undefined

  async function ban() {
    if (selectedCopy?.copyStewardId === undefined) return
    setBusy(true)
    setError(null)
    try {
      const resp = await apiFetch(
        `/api/v1/stewards/${encodeURIComponent(selectedCopy.copyStewardId)}/tamper/ban`,
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' },
      )
      if (!resp.ok) {
        const err = await readEnvelopeError(resp)
        // With this code the ban is in force, so it is not offered again.
        if (resp.status === 409 && err.code === CERTIFICATES_NOT_FOUND_CODE) {
          setBanned(err.message || 'Copy banned')
          return
        }
        setError(`Failed to ban copy (${resp.status})`)
        return
      }
      setBanned('Copy banned')
    } catch {
      setError('Failed to ban copy')
    } finally {
      setBusy(false)
      setBanning(false)
    }
  }

  async function move(confirmLive = false) {
    if (selected === null) return
    setBusy(true)
    setError(null)
    setLiveWarning(false)
    try {
      const resp = await apiFetch(
        `/api/v1/stewards/${encodeURIComponent(stewardId)}/identity/move`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(
            confirmLive ? { pending_id: selected, confirm_live: true } : { pending_id: selected },
          ),
        },
      )
      if (!resp.ok) {
        const err = await readEnvelopeError(resp)
        if (resp.status === 409 && err.code === 'CONFIRM_LIVE_REQUIRED') {
          setLiveWarning(true)
          return
        }
        setError(failureLine(resp.status, err, `Failed to move identity (${resp.status})`))
        return
      }
      setDone(true)
    } catch {
      setError('Failed to move identity')
    } finally {
      setBusy(false)
      setConfirming(false)
    }
  }

  return (
    <div className="row-move-identity-panel">
      <PanelHeader title="Move identity" onBack={onBack} />
      {error !== null && (
        <div className="rtag-err" role="alert">
          {error}
        </div>
      )}
      {done || banned !== null ? (
        <div className="rmove-ok" role="status">
          {done ? 'Identity moved' : banned}
        </div>
      ) : (
        <>
          {copies === null && error === null && <div className="rtag-spin">Loading…</div>}
          {copies !== null && copies.length === 0 && (
            <div className="rtag-empty">No queued copies to move this identity to</div>
          )}
          {copies !== null && copies.length > 0 && (
            <ul className="rid-list" role="radiogroup" aria-label="Queued copies">
              {copies.map((c) => (
                <li key={c.pendingId}>
                  <label className="rid-copy">
                    <input
                      type="radio"
                      name={`pending-${stewardId}`}
                      checked={selected === c.pendingId}
                      disabled={busy}
                      onChange={() => {
                        setSelected(c.pendingId)
                        setConfirming(false)
                        setBanning(false)
                        setLiveWarning(false)
                      }}
                    />
                    <span className="rid-host">{c.hostname}</span>
                    {c.cloneReason !== undefined && (
                      <span className="rid-meta">{cloneReasonLabel(c.cloneReason)}</span>
                    )}
                    <span className="rid-meta">{c.sourceIp}</span>
                    <span className="rid-meta">{c.registeredAt}</span>
                  </label>
                </li>
              ))}
            </ul>
          )}
          {copies !== null && copies.length > 0 && liveWarning && (
            <div className="rdecom-confirm">
              <p className="rdecom-warn">
                The old record of {stewardId} reported in within the last 10 minutes, so it may still be the
                legitimate machine. Linking anyway moves the identity to the selected copy.
              </p>
              <div className="ract-btns">
                <button
                  type="button"
                  className="rtag-btn rtag-btn-danger"
                  disabled={busy}
                  onClick={() => void move(true)}
                >
                  Link anyway
                </button>
                <button
                  type="button"
                  className="rtag-btn rtag-btn-sec"
                  disabled={busy}
                  onClick={() => setLiveWarning(false)}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
          {copies !== null && copies.length > 0 && confirming && !liveWarning && (
            <div className="rdecom-confirm">
              <p className="rdecom-warn">
                {locked ? 'Link' : 'Move'} the identity of {stewardId} to the selected copy?
                {locked && ' The old record keeps any tampered state until it is restored.'}
              </p>
              <div className="ract-btns">
                <button
                  type="button"
                  className="rtag-btn rtag-btn-danger"
                  disabled={busy}
                  onClick={() => void move()}
                >
                  Confirm
                </button>
                <button
                  type="button"
                  className="rtag-btn rtag-btn-sec"
                  disabled={busy}
                  onClick={() => setConfirming(false)}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
          {copies !== null && copies.length > 0 && banning && (
            <div className="rdecom-confirm">
              <p className="rdecom-warn">
                Ban the selected copy? Its certificates are revoked and it cannot register again.
              </p>
              <div className="ract-btns">
                <button
                  type="button"
                  className="rtag-btn rtag-btn-danger"
                  disabled={busy}
                  onClick={() => void ban()}
                >
                  Confirm ban
                </button>
                <button
                  type="button"
                  className="rtag-btn rtag-btn-sec"
                  disabled={busy}
                  onClick={() => setBanning(false)}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
          {copies !== null && copies.length > 0 && !confirming && !banning && !liveWarning && (
            <div className="rdecom-confirm">
              <div className="ract-btns">
                <button
                  type="button"
                  className="rtag-btn"
                  disabled={selected === null}
                  onClick={() => setConfirming(true)}
                >
                  {locked ? 'Link' : 'Move'}
                </button>
                {locked && selectedCopy?.copyStewardId !== undefined && (
                  <button
                    type="button"
                    className="rtag-btn rtag-btn-danger"
                    onClick={() => setBanning(true)}
                  >
                    Ban
                  </button>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  )
}

/** Posts the refresh request as soon as the panel opens; no step-up applies. */
function RefreshAuthPanel({
  stewardId,
  onBack,
}: {
  stewardId: string
  onBack: () => void
}) {
  const [error, setError] = useState<string | null>(null)
  const [requested, setRequested] = useState(false)

  useEffect(() => {
    let cancelled = false
    apiFetch(`/api/v1/stewards/${encodeURIComponent(stewardId)}/auth/refresh`, {
      method: 'POST',
    })
      .then(async (resp) => {
        if (cancelled) return
        if (!resp.ok) {
          setError(`Failed to request auth refresh (${resp.status})`)
          return
        }
        const body: unknown = await resp.json().catch(() => null)
        const data = (body as Record<string, unknown> | null)?.data
        const status = (data as Record<string, unknown> | undefined)?.status
        if (!cancelled) {
          if (status === 'refresh_requested') setRequested(true)
          else setError('Unexpected response to auth refresh')
        }
      })
      .catch(() => {
        if (!cancelled) setError('Failed to request auth refresh')
      })
    return () => {
      cancelled = true
    }
  }, [stewardId])

  return (
    <div className="row-refresh-panel">
      <PanelHeader title="Refresh auth" onBack={onBack} />
      {error !== null && (
        <div className="rtag-err" role="alert">
          {error}
        </div>
      )}
      {requested && (
        <div className="rmove-ok" role="status">
          Auth refresh requested
        </div>
      )}
      {!requested && error === null && <div className="rtag-spin">Requesting…</div>}
    </div>
  )
}

export default function RowActionMenu({ stewardId }: { stewardId: string }) {
  const [open, setOpen] = useState(false)
  const [mode, setMode] = useState<
    'menu' | 'tags' | 'move' | 'decommission' | 'rotate' | 'moveIdentity' | 'refresh'
  >('menu')
  const wrapRef = useRef<HTMLDivElement>(null)

  /* Escape and outside-click lifecycle — verbatim reuse of ColumnPicker.tsx pattern. */
  useEffect(() => {
    if (!open) return
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        setOpen(false)
        setMode('menu')
      }
    }
    function onDown(e: MouseEvent) {
      if (!wrapRef.current?.contains(e.target as Node)) {
        setOpen(false)
        setMode('menu')
      }
    }
    document.addEventListener('keydown', onKey)
    document.addEventListener('mousedown', onDown)
    return () => {
      document.removeEventListener('keydown', onKey)
      document.removeEventListener('mousedown', onDown)
    }
  }, [open])

  /* Ordered spec list — append later entries here without restructuring the JSX. */
  const MENU_ITEMS: MenuItemSpec[] = [
    { id: 'tags', label: 'Edit tags', onActivate: () => setMode('tags') },
    { id: 'move', label: 'Move to tenant', onActivate: () => setMode('move') },
    { id: 'rotate', label: 'Rotate credentials', onActivate: () => setMode('rotate') },
    { id: 'moveIdentity', label: 'Move identity', onActivate: () => setMode('moveIdentity') },
    { id: 'refresh', label: 'Refresh auth', onActivate: () => setMode('refresh') },
    { id: 'decommission', label: 'Decommission', onActivate: () => setMode('decommission') },
  ]

  return (
    <div className="ram-wrap" ref={wrapRef}>
      <button
        type="button"
        className="rowkebab"
        aria-label="Actions"
        aria-expanded={open}
        onClick={(e) => {
          e.stopPropagation()
          setOpen((was) => {
            if (was) setMode('menu')
            return !was
          })
        }}
        onKeyDown={(e) => {
          /* Stop Enter/Space from bubbling to the tr's onKeyDown so it doesn't
           * fire onRowSelect while the kebab button handles the keypress. */
          if (e.key === 'Enter' || e.key === ' ') e.stopPropagation()
        }}
      >
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <circle cx="12" cy="5" r="1.6" fill="currentColor" />
          <circle cx="12" cy="12" r="1.6" fill="currentColor" />
          <circle cx="12" cy="19" r="1.6" fill="currentColor" />
        </svg>
      </button>
      {open && (
        <div
          className="pop right ram-pop"
          role={mode === 'menu' ? 'menu' : undefined}
        >
          {mode === 'menu' &&
            MENU_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                className="row"
                role="menuitem"
                onClick={(e) => {
                  e.stopPropagation()
                  item.onActivate()
                }}
              >
                {item.label}
              </button>
            ))}
          {mode === 'tags' && (
            <TagEditor stewardId={stewardId} onBack={() => setMode('menu')} />
          )}
          {mode === 'move' && (
            <MoveTenantPanel stewardId={stewardId} onBack={() => setMode('menu')} />
          )}
          {mode === 'rotate' && (
            <RotateCredentialsPanel stewardId={stewardId} onBack={() => setMode('menu')} />
          )}
          {mode === 'moveIdentity' && (
            <MoveIdentityPanel stewardId={stewardId} onBack={() => setMode('menu')} />
          )}
          {mode === 'refresh' && (
            <RefreshAuthPanel stewardId={stewardId} onBack={() => setMode('menu')} />
          )}
          {mode === 'decommission' && (
            <DecommissionPanel stewardId={stewardId} onBack={() => setMode('menu')} />
          )}
        </div>
      )}
    </div>
  )
}
