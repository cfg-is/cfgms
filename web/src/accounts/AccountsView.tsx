// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Accounts view (Issue #2733, #2974, #3134, #3132) — the /accounts route entry point.
 * Fetches GET /api/v1/accounts, renders a table, and exposes
 * account create, edit, delete, password reset, and enable/disable.
 * Roles are surfaced read-only in a tab.
 *
 * Issue #2974: "+ New account" is step-up gated (AssuranceStrong) via the
 * apiFetch interceptor — the StepUpModal appears automatically on 401 CFGMS-StepUp.
 * On successful create, a single-use enrollment magic link is shown once
 * (copy-to-clipboard) for out-of-band handoff. No password is ever set.
 * Admins can revoke an outstanding unredeemed link before it is used.
 *
 * Issue #3134: each account row is now clickable — expanding it reveals an
 * inline role management panel (the same expand-row pattern RolesView uses for
 * permissions). The panel fetches the subject's current roles, lets the admin
 * assign roles via a picker, and revoke them via chip × buttons + confirm
 * modal. A 403 from the assign endpoint (escalation-prevention rejection) is
 * surfaced as a distinct, non-generic message block.
 *
 * Issue #3132: each account row exposes an edit action (permissions only,
 * via EditAccountPanel), a passkey-reset action (separate confirm step, mints
 * an enrollment link the same way create does), and an enable/disable toggle
 * (confirm step; toggling disabled state via PUT /api/v1/accounts/{username};
 * disabled accounts show a Disabled badge and stay in the list).
 *
 * M-AUTH-2: granting and revoking a role are sensitive operations. Both
 * surfaces require an operator justification, validated client-side against the
 * controller's own bounds before the request is built, and sent in the
 * X-Justification header so it lands on the audit event.
 *
 * Security A9.1: username values originate from user-supplied content.
 * Every value reaches the DOM as a JSX text node — never dangerouslySetInnerHTML.
 * Passwords are never sent, stored, or echoed (passkey-only, ADR-021 Amendment 1).
 *
 * Delete requires a confirm step (modal) per implementation notes.
 */
import { useEffect, useState } from 'react'
import { apiFetch } from '../api/client.ts'
import {
  useWebAccountList,
  useSubjectRoles,
  useRoleList,
  createWebAccount,
  revokeEnrollmentLink,
  updateWebAccount,
  assignSubjectRole,
  revokeSubjectRole,
  validateJustification,
  EscalationError,
  AccountCreateUncertainError,
  type WebAccountCreateResult,
  type WebAccountInfo,
  type RoleInfo,
} from './useAccounts.ts'
import RolesView, { JustificationField } from './RolesView.tsx'
import CertBindingsSection from './CertBindingsSection.tsx'
import {
  MAX_ENROLLMENT_REQUEST_TEXT_LEN,
  isBlankEnrollmentRequest,
  parseEnrollmentRequest,
  type EnrollmentRequestInfo,
} from './enrollmentRequest.ts'

function LoadingRows() {
  return (
    <div data-testid="accounts-loading" aria-label="Loading accounts">
      {Array.from({ length: 3 }, (_, i) => (
        <div className="skrow" key={i}>
          <span className="skel" style={{ width: '40%' }} />
          <span className="skel" style={{ width: '30%' }} />
          <span className="skel" style={{ width: '50%' }} />
          <span className="skel" style={{ width: '20%' }} />
        </div>
      ))}
    </div>
  )
}

function ErrorNotice({ detail, onRetry }: { detail: string; onRetry: () => void }) {
  return (
    <div className="notice err" role="alert">
      <div className="ic">!</div>
      <h3>Couldn&apos;t load accounts</h3>
      <p>The account list request failed. Check your connection and try again.</p>
      <span className="mono2 detail">{detail}</span>
      <button type="button" className="btn" onClick={onRetry}>
        Retry
      </button>
    </div>
  )
}

function AccountEmpty() {
  return (
    <div className="notice empty" data-testid="accounts-empty">
      <div className="ic">◍</div>
      <h3>No accounts found</h3>
      <p>No web admin accounts have been created yet. Use New account to get started.</p>
    </div>
  )
}

/**
 * ApprovedKeyPanel is shown after a create that left the account holding an
 * approved, not yet registered agent key. No enrollment link exists for such an
 * account, so none is rendered.
 *
 * requestedFingerprint is the fingerprint the administrator was shown for the
 * request they submitted, or null when they submitted none (the account already
 * held an approved key). When the controller reports a different key than the one
 * shown, the panel says so: the key the admin compared with the agent host is not
 * the key that was approved.
 */
function ApprovedKeyPanel({
  username,
  fingerprint,
  requestedFingerprint,
  onDismiss,
}: {
  username: string
  fingerprint: string
  requestedFingerprint: string | null
  onDismiss: () => void
}) {
  const mismatch = requestedFingerprint !== null && requestedFingerprint !== fingerprint
  return (
    <div className="wf-form-panel" data-testid="approved-key-panel">
      <div className="wf-form">
        {requestedFingerprint === null ? (
          <p data-testid="approved-key-pending">
            Account <b>{username}</b> already holds an approved key that its agent has not registered yet,
            fingerprint <b className="mono2" data-testid="approved-key-fingerprint">{fingerprint}</b>. No new
            key was approved.
          </p>
        ) : (
          <p>
            Account <b>{username}</b> created. Key approved, fingerprint{' '}
            <b className="mono2" data-testid="approved-key-fingerprint">{fingerprint}</b>.
          </p>
        )}
        {mismatch && (
          <p className="wf-form-error" role="alert" data-testid="approved-key-mismatch">
            The approved key differs from the key in the request shown before you created the account
            (fingerprint <b className="mono2">{requestedFingerprint}</b>). Do not let the agent register with it:
            revoke the approved key for {username} now (cfg account revoke-enrollment-key {username}) and check
            the request with the agent host again.
          </p>
        )}
        <p data-testid="approved-key-no-link">
          No enrollment link was issued: the agent registers with the approved key.
        </p>
        <div className="wf-form-actions">
          <button
            type="button"
            className="wf-btn-secondary"
            onClick={onDismiss}
            data-testid="approved-key-dismiss-btn"
          >
            Dismiss
          </button>
        </div>
      </div>
    </div>
  )
}

/**
 * EnrollmentLinkPanel is shown exactly once after a successful account creation
 * (Issue #2974). It displays the raw enrollment magic link for copy-to-clipboard
 * and an email delivery toggle (disabled until a notification provider is built).
 */
function EnrollmentLinkPanel({
  username,
  rawToken,
  onDismiss,
}: {
  username: string
  rawToken: string
  onDismiss: () => void
}) {
  const [copied, setCopied] = useState(false)
  const [copyError, setCopyError] = useState<string | null>(null)
  // Must match the router's /enroll/:token route (App.tsx) — Issue #4505.
  const enrollLink = `${window.location.origin}/enroll/${rawToken}`

  async function handleCopy() {
    setCopyError(null)
    try {
      await navigator.clipboard.writeText(enrollLink)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch (cause: unknown) {
      // The Clipboard API is absent outside secure contexts and can be denied
      // by permissions policy. The link is shown exactly once, so a silent
      // failure would cost the operator the only copy of it — tell them to
      // copy the (already selectable) input manually instead.
      setCopied(false)
      const detail = cause instanceof Error && cause.message ? ` (${cause.message})` : ''
      setCopyError(
        `Couldn't copy automatically${detail} — select the link above and copy it manually.`,
      )
    }
  }

  return (
    <div
      className="wf-form-panel"
      data-testid="enrollment-link-panel"
      role="region"
      aria-label="Enrollment link"
    >
      <div className="wf-form">
        <div className="wf-form-row">
          <div className="wf-form-field" style={{ flexGrow: 1 }}>
            <span className="wf-form-label">
              Account <b>{username}</b> created — share this enrollment link
            </span>
            <p style={{ margin: '4px 0 8px', fontSize: '0.875rem', color: 'var(--color-muted)' }}>
              This link is shown <b>once</b>. Copy it and send it to the new admin out-of-band.
              It expires in 72 hours and can be revoked if compromised.
            </p>
            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              <input
                type="text"
                readOnly
                value={enrollLink}
                aria-label="Enrollment link"
                data-testid="enrollment-link-value"
                style={{ flexGrow: 1 }}
                onFocus={(e) => e.target.select()}
              />
              <button
                type="button"
                className="wf-btn"
                onClick={() => void handleCopy()}
                data-testid="enrollment-link-copy-btn"
              >
                {copied ? 'Copied!' : 'Copy'}
              </button>
            </div>
            {copyError !== null && (
              <span
                className="wf-form-error"
                role="alert"
                data-testid="enrollment-link-copy-error"
              >
                {copyError}
              </span>
            )}
          </div>
        </div>
        <div className="wf-form-row">
          <div className="wf-form-field">
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'not-allowed' }}>
              <input
                type="checkbox"
                disabled
                aria-label="Send via email (not yet available)"
                data-testid="enrollment-email-toggle"
              />
              <span style={{ color: 'var(--color-muted)' }}>
                Send via email
              </span>
              <span
                className="mono2"
                style={{ fontSize: '0.75rem' }}
                title="Email delivery is not yet available — a notification provider is required."
              >
                (coming soon)
              </span>
            </label>
          </div>
        </div>
        <div className="wf-form-actions">
          <button
            type="button"
            className="wf-btn-secondary"
            onClick={onDismiss}
            data-testid="enrollment-link-dismiss-btn"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  )
}

const MAX_VISIBLE_ROLE_CHIPS = 2

/**
 * Role chips for the collapsed account row (Issue #4602). `roles` is undefined
 * when the caller may not read subject roles. Role names are user-supplied, so
 * they render as text nodes only.
 */
function RoleChips({ roles }: { roles: string[] | undefined }) {
  if (roles === undefined) return <span className="mono2">—</span>
  if (roles.length === 0) return <span className="mut" data-testid="account-no-roles">No roles</span>
  const visible = roles.slice(0, MAX_VISIBLE_ROLE_CHIPS)
  const overflow = roles.length - visible.length
  return (
    <>
      {visible.map((name) => (
        <span key={name} className="chip" data-testid="account-role-chip" style={{ marginRight: 4 }}>
          {name}
        </span>
      ))}
      {overflow > 0 && (
        <span
          className="chip"
          data-testid="account-role-overflow"
          title={roles.slice(MAX_VISIBLE_ROLE_CHIPS).join(', ')}
        >
          +{overflow}
        </span>
      )}
    </>
  )
}

/**
 * Inline role management panel (Issue #3134). Renders inside the expansion
 * sub-row of an account row. Shows current roles as chips with a revoke
 * confirm, plus a role picker + Assign button for new assignments. A 403
 * from the assign endpoint is surfaced as a distinct non-generic message.
 */
function AccountExpandPanel({ account }: { account: WebAccountInfo }) {
  const { roles: subjectRoles, loading: subjectRolesLoading, error: subjectRolesError, retry: retrySubjectRoles } = useSubjectRoles(account.id)
  const { roles: allRoles, loading: allRolesLoading } = useRoleList()
  const [selectedRoleId, setSelectedRoleId] = useState('')
  const [assignJustification, setAssignJustification] = useState('')
  const [assigning, setAssigning] = useState(false)
  const [assignError, setAssignError] = useState<string | null>(null)
  const [isEscalation, setIsEscalation] = useState(false)
  const [revokingRole, setRevokingRole] = useState<RoleInfo | null>(null)
  const [revoking, setRevoking] = useState(false)
  const [revokeError, setRevokeError] = useState<string | null>(null)
  const [revokeJustification, setRevokeJustification] = useState('')
  const [revokeJustificationError, setRevokeJustificationError] = useState<string | null>(null)

  const assignedIds = new Set(subjectRoles.map((r) => r.id))
  const availableRoles = allRoles.filter((r) => !assignedIds.has(r.id))
  const effectiveSelectedId =
    selectedRoleId && availableRoles.some((r) => r.id === selectedRoleId)
      ? selectedRoleId
      : availableRoles[0]?.id ?? ''

  function closeRevokeModal() {
    setRevokingRole(null)
    setRevokeJustification('')
    setRevokeJustificationError(null)
  }

  async function handleAssign() {
    if (!effectiveSelectedId) return
    // M-AUTH-2: refuse locally rather than letting the controller answer 403
    // JUSTIFICATION_REQUIRED — the operator gets the specific reason.
    const justificationError = validateJustification(assignJustification)
    if (justificationError !== null) {
      setIsEscalation(false)
      setAssignError(justificationError)
      return
    }
    setAssigning(true)
    setAssignError(null)
    setIsEscalation(false)
    try {
      await assignSubjectRole(account.id, effectiveSelectedId, assignJustification)
      setSelectedRoleId('')
      setAssignJustification('')
      retrySubjectRoles()
    } catch (cause: unknown) {
      if (cause instanceof EscalationError) {
        setIsEscalation(true)
        setAssignError(cause.message)
      } else {
        setIsEscalation(false)
        setAssignError(cause instanceof Error && cause.message ? cause.message : 'Assign failed')
      }
    } finally {
      setAssigning(false)
    }
  }

  async function handleConfirmRevoke() {
    if (!revokingRole) return
    const justificationError = validateJustification(revokeJustification)
    if (justificationError !== null) {
      setRevokeJustificationError(justificationError)
      return
    }
    const role = revokingRole
    const justification = revokeJustification
    setRevoking(true)
    setRevokeError(null)
    closeRevokeModal()
    try {
      await revokeSubjectRole(account.id, role.id, justification)
      retrySubjectRoles()
    } catch (cause: unknown) {
      setRevokeError(cause instanceof Error && cause.message ? cause.message : 'Revoke failed')
    } finally {
      setRevoking(false)
    }
  }

  return (
    <div className="wf-form-panel" style={{ margin: '4px 0 8px' }} data-testid="account-expand-panel">
      <div style={{ padding: '8px 12px' }}>
        <span className="wf-form-label">Assigned roles</span>
        {subjectRolesLoading ? (
          <span className="mut" style={{ marginLeft: 8, fontSize: 13 }}>Loading…</span>
        ) : subjectRolesError !== null ? (
          <span className="wf-form-error" data-testid="subject-roles-error">{subjectRolesError}</span>
        ) : subjectRoles.length === 0 ? (
          <span className="mut" data-testid="subject-no-roles" style={{ marginLeft: 8 }}>No roles assigned</span>
        ) : (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 6 }}>
            {subjectRoles.map((role) => (
              <span key={role.id} className="chip" data-testid="role-chip">
                {role.name}
                <button
                  type="button"
                  aria-label={`Revoke ${role.name}`}
                  data-testid="chip-revoke-btn"
                  onClick={() => {
                    setRevokeError(null)
                    setRevokeJustification('')
                    setRevokeJustificationError(null)
                    setRevokingRole(role)
                  }}
                >
                  ×
                </button>
              </span>
            ))}
          </div>
        )}
      </div>

      <div
        className="wf-form-actions"
        style={{ paddingTop: 4, flexWrap: 'wrap', gap: 8 }}
        onClick={(e) => e.stopPropagation()}
      >
        {allRolesLoading ? (
          <span className="mut" style={{ fontSize: 13 }}>Loading roles…</span>
        ) : availableRoles.length === 0 ? (
          <span className="mut" style={{ fontSize: 13 }}>All roles already assigned</span>
        ) : (
          <>
            <select
              aria-label="Role to assign"
              value={effectiveSelectedId}
              onChange={(e) => setSelectedRoleId(e.target.value)}
              data-testid="role-assign-select"
            >
              {availableRoles.map((role) => (
                <option key={role.id} value={role.id}>{role.name}</option>
              ))}
            </select>
            <JustificationField
              value={assignJustification}
              onChange={(next) => {
                setAssignJustification(next)
                setAssignError(null)
                setIsEscalation(false)
              }}
              testId="assign-justification-input"
            />
            <button
              type="button"
              className="wf-btn"
              disabled={assigning || !effectiveSelectedId}
              onClick={() => void handleAssign()}
              data-testid="role-assign-btn"
            >
              {assigning ? 'Assigning…' : 'Assign role'}
            </button>
          </>
        )}

        {isEscalation && assignError !== null && (
          <div
            className="notice err"
            data-testid="assign-403-error"
            role="alert"
            style={{ width: '100%', marginTop: 4 }}
          >
            <div className="ic">!</div>
            <span>{assignError}</span>
          </div>
        )}

        {!isEscalation && assignError !== null && (
          <span className="wf-form-error" data-testid="assign-generic-error">{assignError}</span>
        )}

        {revokeError !== null && (
          <span className="wf-form-error" data-testid="revoke-error-panel">{revokeError}</span>
        )}
      </div>

      <CertBindingsSection username={account.username} />

      {revokingRole !== null && (
        <div
          className="wf-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="revoke-role-title"
          data-testid="revoke-role-overlay"
        >
          <div className="wf-modal">
            <h3 id="revoke-role-title">Revoke role?</h3>
            <p>
              This removes <b>{revokingRole.name}</b> from <b>{account.username}</b>.
              They will lose any access that role alone granted.
            </p>
            <div className="wf-form">
              <div className="wf-form-row">
                <JustificationField
                  value={revokeJustification}
                  onChange={(next) => {
                    setRevokeJustification(next)
                    setRevokeJustificationError(null)
                  }}
                  testId="revoke-role-justification-input"
                />
              </div>
              {revokeJustificationError && (
                <span
                  className="wf-form-error"
                  data-testid="revoke-role-justification-error"
                >
                  {revokeJustificationError}
                </span>
              )}
            </div>
            <div className="wf-modal-actions">
              <button
                type="button"
                className="wf-btn-secondary"
                disabled={revoking}
                onClick={closeRevokeModal}
              >
                Cancel
              </button>
              <button
                type="button"
                className="wf-btn-danger"
                disabled={revoking}
                onClick={() => void handleConfirmRevoke()}
                data-testid="revoke-role-confirm-btn"
              >
                {revoking ? 'Revoking…' : 'Revoke role'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

function AccountRow({
  account,
  selected,
  onDelete,
  onRevoke,
  onExpand,
  onEdit,
  onResetPasskey,
  onToggleDisable,
}: {
  account: WebAccountInfo
  selected: boolean
  onDelete: () => void
  onRevoke: () => void
  onExpand: () => void
  onEdit: () => void
  onResetPasskey: () => void
  onToggleDisable: () => void
}) {
  return (
    <>
      <tr
        data-testid="account-row"
        className={selected ? 'selected' : ''}
        onClick={onExpand}
        style={{ cursor: 'pointer' }}
      >
        <td>
          <span className="nm">{account.username}</span>
          {account.enrollment_key && (
            <div className="mono2" data-testid="account-enrollment-key">
              Key approved, fingerprint {account.enrollment_key.fingerprint}
            </div>
          )}
          {account.disabled && (
            <span
              className="chip"
              data-testid="account-disabled-badge"
              style={{ marginLeft: 6, opacity: 0.7 }}
            >
              Disabled
            </span>
          )}
        </td>
        <td>
          <span className="mono2">{account.tenant_id || '—'}</span>
        </td>
        <td>
          <span className="mono2">{account.permissions.length > 0 ? account.permissions.join(', ') : '—'}</span>
        </td>
        <td data-testid="account-roles-cell">
          <RoleChips roles={account.roles} />
        </td>
        <td>
          <span className="mono2">{account.created_at ? new Date(account.created_at).toLocaleDateString() : '—'}</span>
        </td>
        <td onClick={(e) => e.stopPropagation()}>
          <button
            type="button"
            className="wf-btn-sm-secondary"
            onClick={onEdit}
            data-testid="account-edit-btn"
          >
            Edit
          </button>{' '}
          <button
            type="button"
            className="wf-btn-sm-secondary"
            onClick={onResetPasskey}
            data-testid="account-reset-passkey-btn"
            title="Revoke all passkeys and send a new enrollment link"
          >
            Reset passkey
          </button>{' '}
          <button
            type="button"
            className="wf-btn-sm-secondary"
            onClick={onToggleDisable}
            data-testid="account-toggle-disable-btn"
          >
            {account.disabled ? 'Enable' : 'Disable'}
          </button>{' '}
          {account.has_outstanding_enrollment_link && (
            <button
              type="button"
              className="wf-btn-sm-secondary"
              onClick={onRevoke}
              data-testid="enrollment-revoke-btn"
              title="Revoke the outstanding enrollment link for this account"
            >
              Revoke link
            </button>
          )}{' '}
          <button
            type="button"
            className="wf-btn-sm-danger"
            onClick={onDelete}
            data-testid="account-delete-btn"
          >
            Delete
          </button>
        </td>
      </tr>
      {selected && (
        <tr data-testid="account-roles-row">
          <td colSpan={6} style={{ paddingTop: 0 }} onClick={(e) => e.stopPropagation()}>
            <AccountExpandPanel account={account} />
          </td>
        </tr>
      )}
    </>
  )
}

interface CreateFormState {
  username: string
  tenantId: string
  permissions: string
  enrollmentRequest: string
  /** The username the form filled in from the request, while the admin has not changed it. */
  autofilledUsername: string | null
}

function defaultCreateForm(): CreateFormState {
  return { username: '', tenantId: '', permissions: '', enrollmentRequest: '', autofilledUsername: null }
}

function CreateAccountPanel({
  onSaved,
  onMaybeCreated,
  onClose,
}: {
  /** submitted is the parsed request the admin reviewed and submitted, or null. */
  onSaved: (result: WebAccountCreateResult, submitted: EnrollmentRequestInfo | null) => void
  /** Called when the create may have happened but its result could not be confirmed. */
  onMaybeCreated: () => void
  onClose: () => void
}) {
  const [form, setForm] = useState<CreateFormState>(defaultCreateForm)
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)

  const [parsed, setParsed] = useState<{
    text: string
    info: EnrollmentRequestInfo | null
    error: string | null
  } | null>(null)
  const [uploadError, setUploadError] = useState<string | null>(null)

  function set<K extends keyof CreateFormState>(key: K, value: CreateFormState[K]) {
    setForm((prev) => ({ ...prev, [key]: value }))
  }

  // Clearing the request also clears a username that was filled in from it, unless
  // the admin has edited the username since.
  function setRequestText(value: string) {
    setForm((prev) => {
      if (!isBlankEnrollmentRequest(value) || prev.autofilledUsername === null) {
        return { ...prev, enrollmentRequest: value }
      }
      return {
        ...prev,
        enrollmentRequest: value,
        username: prev.username === prev.autofilledUsername ? '' : prev.username,
        autofilledUsername: null,
      }
    })
  }

  const requestText = form.enrollmentRequest
  // The parse result counts only while it describes the text now in the box.
  const current = parsed !== null && parsed.text === requestText ? parsed : null
  const request = current?.info ?? null
  const requestError = current?.error ?? null

  // Parse the pasted request in the browser to show its fingerprint. The controller
  // verifies it again; this only lets the admin compare it with the agent host.
  useEffect(() => {
    if (isBlankEnrollmentRequest(requestText)) return
    let cancelled = false
    parseEnrollmentRequest(requestText).then(
      (info) => {
        if (cancelled) return
        setParsed({ text: requestText, info, error: null })
        // Fill the username from the request when it is empty or was filled from an
        // earlier request; never overwrite a username the admin typed.
        setForm((prev) =>
          prev.username.trim() === '' || prev.username === prev.autofilledUsername
            ? { ...prev, username: info.account, autofilledUsername: info.account }
            : prev,
        )
      },
      (cause: unknown) => {
        if (cancelled) return
        setParsed({
          text: requestText,
          info: null,
          error: cause instanceof Error ? cause.message : 'This is not a valid agent enrollment request.',
        })
      },
    )
    return () => {
      cancelled = true
    }
  }, [requestText])

  const accountMismatch =
    request !== null && form.username.trim() !== '' && form.username.trim() !== request.account

  async function handleFile(file: File | undefined) {
    setUploadError(null)
    if (!file) return
    if (file.size > MAX_ENROLLMENT_REQUEST_TEXT_LEN) {
      setUploadError(`The file is larger than ${MAX_ENROLLMENT_REQUEST_TEXT_LEN} bytes, so it is not an enrollment request.`)
      return
    }
    try {
      setRequestText(await file.text())
    } catch {
      setUploadError('The file could not be read.')
    }
  }

  async function handleSubmit() {
    if (!form.username.trim()) {
      setSaveError('Username is required')
      return
    }
    let submitted: EnrollmentRequestInfo | null = null
    if (!isBlankEnrollmentRequest(form.enrollmentRequest)) {
      if (request === null) {
        setSaveError('Fix or clear the enrollment request before creating the account.')
        return
      }
      if (accountMismatch) {
        setSaveError('The username must match the account named in the enrollment request.')
        return
      }
      submitted = request
    }

    const permissions = form.permissions
      .split(',')
      .map((p) => p.trim())
      .filter(Boolean)

    setSaving(true)
    setSaveError(null)
    try {
      const result = await createWebAccount(
        form.username.trim(),
        form.tenantId.trim() || undefined,
        permissions.length > 0 ? permissions : undefined,
        // Sent exactly as parsed, so the controller verifies the text whose
        // fingerprint the admin was shown.
        submitted !== null ? form.enrollmentRequest : undefined,
      )
      onSaved(result, submitted)
    } catch (cause: unknown) {
      // The controller accepted the create but its answer was unusable: the account
      // may exist, so refresh the list for the admin to check.
      if (cause instanceof AccountCreateUncertainError) onMaybeCreated()
      setSaveError(
        cause instanceof Error && cause.message ? cause.message : 'Create failed',
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="wf-form-panel" data-testid="account-form-panel">
      <div className="wf-form">
        <div className="wf-form-row">
          <div className="wf-form-field">
            <span className="wf-form-label">Username *</span>
            <input
              type="text"
              aria-label="Username"
              placeholder="fleet-admin"
              value={form.username}
              onChange={(e) => set('username', e.target.value)}
              data-testid="account-username-input"
            />
          </div>
          <div className="wf-form-field">
            <span className="wf-form-label">Tenant ID</span>
            <input
              type="text"
              aria-label="Tenant ID"
              placeholder="default"
              value={form.tenantId}
              onChange={(e) => set('tenantId', e.target.value)}
            />
          </div>
        </div>
        <div className="wf-form-row">
          <div className="wf-form-field">
            <span className="wf-form-label">Permissions (comma-separated)</span>
            <input
              type="text"
              aria-label="Permissions"
              placeholder="steward:list, steward:read"
              value={form.permissions}
              onChange={(e) => set('permissions', e.target.value)}
              className="wide"
              data-testid="account-permissions-input"
            />
          </div>
        </div>
        <div className="wf-form-row">
          <div className="wf-form-field">
            <span className="wf-form-label">Agent enrollment request</span>
            <textarea
              aria-label="Agent enrollment request"
              placeholder="CFGMS-ENROLL-1.…"
              rows={3}
              value={form.enrollmentRequest}
              onChange={(e) => setRequestText(e.target.value)}
              className="wide"
              spellCheck={false}
              data-testid="account-enrollment-request-input"
            />
            <div data-testid="account-enrollment-request-file-hint">
              Or load the request from a file: plain UTF-8 text, at most {MAX_ENROLLMENT_REQUEST_TEXT_LEN} bytes.
            </div>
            <input
              type="file"
              aria-label="Load enrollment request from file"
              onChange={(e) => {
                void handleFile(e.target.files?.[0])
                e.target.value = ''
              }}
              data-testid="account-enrollment-request-file"
            />
            {uploadError && (
              <span className="wf-form-error" data-testid="account-enrollment-request-upload-error">
                {uploadError}
              </span>
            )}
            {requestError && (
              <span className="wf-form-error" data-testid="account-enrollment-request-error">
                {requestError}
              </span>
            )}
            {request && (
              <div data-testid="account-enrollment-request-summary">
                <div>
                  Key fingerprint:{' '}
                  <b className="mono2" data-testid="account-enrollment-request-fingerprint">
                    {request.fingerprint}
                  </b>
                </div>
                <div>Compare this fingerprint with the one shown on the agent host before creating the account.</div>
              </div>
            )}
            {accountMismatch && request && (
              <span className="wf-form-error" data-testid="account-enrollment-request-mismatch">
                The username must match the account named in the request ({request.account}).
              </span>
            )}
          </div>
        </div>
        <div className="wf-form-actions">
          <button
            type="button"
            className="wf-btn"
            disabled={saving}
            onClick={() => void handleSubmit()}
            data-testid="account-save-btn"
          >
            {saving ? 'Creating…' : 'Create account'}
          </button>
          <button type="button" className="wf-btn-secondary" onClick={onClose}>
            Cancel
          </button>
          {saveError && (
            <span className="wf-form-error" data-testid="account-save-error">
              {saveError}
            </span>
          )}
        </div>
      </div>
    </div>
  )
}

/**
 * EditAccountPanel (Issue #3132). Pre-filled with current permissions; saves
 * via PUT /api/v1/accounts/{username}. Password reset is a separate
 * action — this panel never touches credentials (passkey-only, ADR-021).
 */
function EditAccountPanel({
  account,
  onSaved,
  onClose,
}: {
  account: WebAccountInfo
  onSaved: () => void
  onClose: () => void
}) {
  const [permissions, setPermissions] = useState(account.permissions.join(', '))
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)

  async function handleSubmit() {
    const permList = permissions
      .split(',')
      .map((p) => p.trim())
      .filter(Boolean)

    setSaving(true)
    setSaveError(null)
    try {
      await updateWebAccount(account.username, { permissions: permList })
      onSaved()
    } catch (cause: unknown) {
      setSaveError(
        cause instanceof Error && cause.message ? cause.message : 'Update failed',
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="wf-form-panel" data-testid="account-edit-panel">
      <div className="wf-form">
        <div className="wf-form-row">
          <div className="wf-form-field" style={{ flexGrow: 1 }}>
            <span className="wf-form-label">
              Editing permissions for <b>{account.username}</b>
            </span>
          </div>
        </div>
        <div className="wf-form-row">
          <div className="wf-form-field" style={{ flexGrow: 1 }}>
            <span className="wf-form-label">Permissions (comma-separated)</span>
            <input
              type="text"
              aria-label="Permissions"
              placeholder="steward:list, steward:read"
              value={permissions}
              onChange={(e) => setPermissions(e.target.value)}
              className="wide"
              data-testid="edit-permissions-input"
            />
          </div>
        </div>
        <div className="wf-form-actions">
          <button
            type="button"
            className="wf-btn"
            disabled={saving}
            onClick={() => void handleSubmit()}
            data-testid="edit-save-btn"
          >
            {saving ? 'Saving…' : 'Save changes'}
          </button>
          <button type="button" className="wf-btn-secondary" onClick={onClose}>
            Cancel
          </button>
          {saveError && (
            <span className="wf-form-error" data-testid="edit-save-error">
              {saveError}
            </span>
          )}
        </div>
      </div>
    </div>
  )
}

export default function AccountsView() {
  const { accounts, loading, error, retry } = useWebAccountList()
  const [tab, setTab] = useState<'accounts' | 'roles'>('accounts')
  const [showCreate, setShowCreate] = useState(false)
  const [expandedAccountId, setExpandedAccountId] = useState<string | null>(null)
  const [deletingAccount, setDeletingAccount] = useState<WebAccountInfo | null>(null)
  const [deleteError, setDeleteError] = useState<string | null>(null)
  const [deleting, setDeleting] = useState(false)
  // Issue #2974: enrollment link shown once after create or credential reset.
  const [enrollmentLink, setEnrollmentLink] = useState<{ username: string; token: string } | null>(null)
  const [approvedKey, setApprovedKey] = useState<{
    username: string
    fingerprint: string
    requestedFingerprint: string | null
  } | null>(null)
  const [revokeError, setRevokeError] = useState<string | null>(null)
  // Issue #3132: edit, password reset, enable/disable.
  const [editingAccount, setEditingAccount] = useState<WebAccountInfo | null>(null)
  const [passwordResetAccount, setPasswordResetAccount] = useState<WebAccountInfo | null>(null)
  const [passwordResetError, setPasswordResetError] = useState<string | null>(null)
  const [passwordResetting, setPasswordResetting] = useState(false)
  const [toggleDisableAccount, setToggleDisableAccount] = useState<WebAccountInfo | null>(null)
  const [disableError, setDisableError] = useState<string | null>(null)
  const [disabling, setDisabling] = useState(false)

  function handleAccountExpand(id: string) {
    setExpandedAccountId((prev) => (prev === id ? null : id))
  }

  function handleCreateSaved(result: WebAccountCreateResult, submitted: EnrollmentRequestInfo | null) {
    setShowCreate(false)
    const username = result.account.username
    const token = result.enrollment_magic_link
    const key = result.account.enrollment_key
    if (key && !token) {
      // The account holds an approved agent key and no link exists: approved from the
      // submitted request, or (no request submitted) one approved earlier. A key
      // request always lands here; createWebAccount refuses any other answer to one.
      setEnrollmentLink(null)
      setApprovedKey({ username, fingerprint: key.fingerprint, requestedFingerprint: submitted?.fingerprint ?? null })
      retry()
      return
    }
    setApprovedKey(null)
    // The controller mints no enrollment link when the target account already
    // holds a passkey (ADR-021 Amendment 1 Decision 3), so the response may carry
    // no token. Only show the shown-once panel when a link was actually issued.
    setEnrollmentLink(token ? { username, token } : null)
    retry()
  }

  function handleEnrollmentLinkDismiss() {
    setEnrollmentLink(null)
  }

  async function handleConfirmDelete() {
    if (!deletingAccount) return
    const username = deletingAccount.username
    setDeleting(true)
    setDeleteError(null)
    setDeletingAccount(null)
    try {
      const response = await apiFetch(
        `/api/v1/accounts/${encodeURIComponent(username)}`,
        { method: 'DELETE' },
      )
      if (!response.ok) {
        const errBody = (await response.json().catch(() => ({}))) as Record<string, unknown>
        const errMsg =
          (errBody?.error as Record<string, unknown>)?.message as string ||
          `Delete failed — ${response.status}`
        throw new Error(errMsg)
      }
      retry()
    } catch (cause: unknown) {
      setDeleteError(
        cause instanceof Error && cause.message ? cause.message : 'Delete failed',
      )
    } finally {
      setDeleting(false)
    }
  }

  async function handleRevokeLink(username: string) {
    setRevokeError(null)
    try {
      await revokeEnrollmentLink(username)
      retry()
    } catch (cause: unknown) {
      setRevokeError(
        cause instanceof Error && cause.message ? cause.message : 'Revoke failed',
      )
    }
  }

  function handleEditAccount(account: WebAccountInfo) {
    setShowCreate(false)
    setEditingAccount(account)
  }

  function handleEditSaved() {
    setEditingAccount(null)
    retry()
  }

  async function handleConfirmPasswordReset() {
    if (!passwordResetAccount) return
    const { username } = passwordResetAccount
    setPasswordResetting(true)
    setPasswordResetAccount(null)
    setPasswordResetError(null)
    try {
      const result = await updateWebAccount(username, { resetCredentials: true })
      if (result.enrollmentMagicLink) {
        setEnrollmentLink({ username, token: result.enrollmentMagicLink })
      }
      retry()
    } catch (cause: unknown) {
      setPasswordResetError(
        cause instanceof Error && cause.message ? cause.message : 'Reset failed',
      )
    } finally {
      setPasswordResetting(false)
    }
  }

  async function handleConfirmToggleDisable() {
    if (!toggleDisableAccount) return
    const { username, disabled } = toggleDisableAccount
    setDisabling(true)
    setToggleDisableAccount(null)
    setDisableError(null)
    try {
      await updateWebAccount(username, { disabled: !disabled })
      retry()
    } catch (cause: unknown) {
      setDisableError(
        cause instanceof Error && cause.message ? cause.message : 'Update failed',
      )
    } finally {
      setDisabling(false)
    }
  }

  return (
    <>
      <div className="htitle">
        <h1>Accounts</h1>
        <p>Manage web admin accounts and view roles and their permissions.</p>
      </div>

      <div className="wf-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'accounts'}
          className={tab === 'accounts' ? 'wf-tab active' : 'wf-tab'}
          onClick={() => setTab('accounts')}
          data-testid="tab-accounts"
        >
          Accounts
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'roles'}
          className={tab === 'roles' ? 'wf-tab active' : 'wf-tab'}
          onClick={() => setTab('roles')}
          data-testid="tab-roles"
        >
          Roles
        </button>
      </div>

      {tab === 'accounts' && (
        <section className="panel">
          <div className="ptool">
            <button
              type="button"
              className={showCreate ? 'wf-btn' : 'wf-btn-secondary'}
              onClick={() => {
                setEditingAccount(null)
                setShowCreate((v) => !v)
              }}
              data-testid="toggle-create-btn"
            >
              {showCreate ? 'Close' : '+ New account'}
            </button>
            {!loading && error === null && (
              <span className="cnt" data-testid="account-count">
                {accounts.length} account{accounts.length !== 1 ? 's' : ''}
              </span>
            )}
          </div>

          {showCreate && (
            <CreateAccountPanel
              onSaved={handleCreateSaved}
              onMaybeCreated={retry}
              onClose={() => setShowCreate(false)}
            />
          )}

          {editingAccount !== null && (
            <EditAccountPanel
              key={editingAccount.id}
              account={editingAccount}
              onSaved={handleEditSaved}
              onClose={() => setEditingAccount(null)}
            />
          )}

          {approvedKey !== null && (
            <ApprovedKeyPanel
              username={approvedKey.username}
              fingerprint={approvedKey.fingerprint}
              requestedFingerprint={approvedKey.requestedFingerprint}
              onDismiss={() => setApprovedKey(null)}
            />
          )}

          {enrollmentLink !== null && (
            <EnrollmentLinkPanel
              username={enrollmentLink.username}
              rawToken={enrollmentLink.token}
              onDismiss={handleEnrollmentLinkDismiss}
            />
          )}

          {deleteError && (
            <div className="wf-form-error" style={{ padding: '8px 14px' }} data-testid="delete-error">
              {deleteError}
            </div>
          )}

          {revokeError && (
            <div className="wf-form-error" style={{ padding: '8px 14px' }} data-testid="revoke-error">
              {revokeError}
            </div>
          )}

          {passwordResetError && (
            <div className="wf-form-error" style={{ padding: '8px 14px' }} data-testid="password-reset-error">
              {passwordResetError}
            </div>
          )}

          {disableError && (
            <div className="wf-form-error" style={{ padding: '8px 14px' }} data-testid="disable-error">
              {disableError}
            </div>
          )}

          {loading ? (
            <LoadingRows />
          ) : error !== null ? (
            <ErrorNotice detail={error} onRetry={retry} />
          ) : accounts.length === 0 ? (
            <AccountEmpty />
          ) : (
            <table className="tbl" data-testid="accounts-table">
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Tenant</th>
                  <th>Permissions</th>
                  <th>Roles</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {accounts.map((account) => (
                  <AccountRow
                    key={account.id}
                    account={account}
                    selected={expandedAccountId === account.id}
                    onDelete={() => {
                      setDeleteError(null)
                      setDeletingAccount(account)
                    }}
                    onRevoke={() => void handleRevokeLink(account.username)}
                    onExpand={() => handleAccountExpand(account.id)}
                    onEdit={() => handleEditAccount(account)}
                    onResetPasskey={() => {
                      setPasswordResetError(null)
                      setPasswordResetAccount(account)
                    }}
                    onToggleDisable={() => {
                      setDisableError(null)
                      setToggleDisableAccount(account)
                    }}
                  />
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}

      {tab === 'roles' && <RolesView />}

      {deletingAccount !== null && (
        <div
          className="wf-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-account-title"
        >
          <div className="wf-modal">
            <h3 id="delete-account-title">Delete account?</h3>
            <p>
              This will permanently delete the account for{' '}
              <b>{deletingAccount.username}</b>.
            </p>
            <p>This action cannot be undone.</p>
            <div className="wf-modal-actions">
              <button
                type="button"
                className="wf-btn-secondary"
                disabled={deleting}
                onClick={() => setDeletingAccount(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="wf-btn-danger"
                disabled={deleting}
                onClick={() => void handleConfirmDelete()}
                data-testid="delete-confirm-btn"
              >
                {deleting ? 'Deleting…' : 'Delete account'}
              </button>
            </div>
          </div>
        </div>
      )}

      {passwordResetAccount !== null && (
        <div
          className="wf-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="reset-passkey-title"
        >
          <div className="wf-modal">
            <h3 id="reset-passkey-title">Reset passkey?</h3>
            <p>
              This will revoke all passkeys for <b>{passwordResetAccount.username}</b> and
              generate a new enrollment link. They will need to re-enroll before they can log in.
            </p>
            <p>This action cannot be undone.</p>
            <div className="wf-modal-actions">
              <button
                type="button"
                className="wf-btn-secondary"
                disabled={passwordResetting}
                onClick={() => setPasswordResetAccount(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="wf-btn-danger"
                disabled={passwordResetting}
                onClick={() => void handleConfirmPasswordReset()}
                data-testid="password-reset-confirm-btn"
              >
                {passwordResetting ? 'Resetting…' : 'Reset passkey'}
              </button>
            </div>
          </div>
        </div>
      )}

      {toggleDisableAccount !== null && (
        <div
          className="wf-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="toggle-disable-title"
        >
          <div className="wf-modal">
            <h3 id="toggle-disable-title">
              {toggleDisableAccount.disabled ? 'Enable account?' : 'Disable account?'}
            </h3>
            <p>
              {toggleDisableAccount.disabled ? (
                <>
                  This will allow <b>{toggleDisableAccount.username}</b> to log in again.
                  Their account and data are preserved.
                </>
              ) : (
                <>
                  This will prevent <b>{toggleDisableAccount.username}</b> from logging in.
                  Their account and data will be preserved.
                </>
              )}
            </p>
            <div className="wf-modal-actions">
              <button
                type="button"
                className="wf-btn-secondary"
                disabled={disabling}
                onClick={() => setToggleDisableAccount(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className={toggleDisableAccount.disabled ? 'wf-btn' : 'wf-btn-danger'}
                disabled={disabling}
                onClick={() => void handleConfirmToggleDisable()}
                data-testid="disable-confirm-btn"
              >
                {disabling
                  ? toggleDisableAccount.disabled
                    ? 'Enabling…'
                    : 'Disabling…'
                  : toggleDisableAccount.disabled
                    ? 'Enable account'
                    : 'Disable account'}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  )
}
