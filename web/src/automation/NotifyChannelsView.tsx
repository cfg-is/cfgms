// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Notify channels page (Epic #6490) — the /automation/notify-channels route.
 * Lists a tenant's notify channels, registers one (POST, presence tap handled by the
 * apiFetch interceptor) and removes one behind a per-row inline confirm (DELETE).
 * Layout mirrors AutomationGrantsView.tsx.
 *
 * The API never returns the address. The form refuses an input that breaks a registration
 * rule before sending anything; the address then stays in the field so it can be corrected.
 * Once the request is sent the field is cleared, whatever the outcome. While the passkey
 * prompt is open, the pending request (with the address) is held by the shared step-up
 * handler in apiFetch, not by this screen. No message, route, query string or storage
 * entry built here carries the address.
 *
 * Security A9.1: all wire values render as JSX text, never as HTML.
 */
import { useState } from 'react'
import { useAuth } from '../auth/AuthContext.tsx'
import ErrorCard from '../shell/ErrorCard.tsx'
import {
  createNotifyChannel,
  NotifyChannelError,
  removeNotifyChannel,
  useNotifyChannelList,
  validateNotifyChannelInput,
  type NotifyChannel,
} from './useNotifyChannels.ts'

// `.tbl td` is white-space: nowrap; a long name or host must wrap instead of widening the table.
const wrapCell = { whiteSpace: 'normal', overflowWrap: 'anywhere' } as const

function CreateForm({ onCreated }: { onCreated: () => void }) {
  const { principal } = useAuth()
  const callerTenant = principal?.tenantId ?? ''
  const rootScoped = principal?.rootScope === true
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  // Blank means the caller's own tenant; the field shows it as the default.
  const [tenant, setTenant] = useState<string | null>(null)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const tenantValue = tenant ?? callerTenant

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    const invalid = validateNotifyChannelInput(name, url)
    if (invalid !== null) {
      setError(invalid)
      return
    }
    setError(null)
    setPending(true)
    const sentUrl = url.trim()
    // The address is not kept once the call is made, whatever the outcome.
    setUrl('')
    try {
      await createNotifyChannel({ name: name.trim(), url: sentUrl, tenantId: tenantValue.trim() })
      setName('')
      setTenant(null)
      onCreated()
    } catch (cause: unknown) {
      setError(cause instanceof NotifyChannelError ? cause.message : 'Create failed. Nothing was saved.')
    } finally {
      setPending(false)
    }
  }

  return (
    <form
      className="wf-form"
      noValidate
      aria-labelledby="channel-form-title"
      onSubmit={(e) => void handleSubmit(e)}
      data-testid="channel-form"
    >
      <h3 id="channel-form-title">Register notify channel</h3>
      <div className="wf-field">
        <label htmlFor="channel-name">Name</label>
        <input
          id="channel-name"
          type="text"
          className="wf-input"
          value={name}
          autoComplete="off"
          required
          aria-describedby="channel-name-hint"
          onChange={(e) => setName(e.target.value)}
          placeholder="ops-alerts"
          data-testid="channel-name"
        />
        <span id="channel-name-hint" className="mut">
          At most 128 bytes; no control or formatting characters. Unique within the tenant.
        </span>
      </div>
      <div className="wf-field">
        <label htmlFor="channel-url">Address</label>
        <input
          id="channel-url"
          type="url"
          autoComplete="off"
          spellCheck={false}
          autoCapitalize="off"
          required
          aria-describedby="channel-url-hint"
          className="wf-input mono2"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://"
          data-testid="channel-url"
        />
        <span id="channel-url-hint" className="mut" data-testid="channel-url-hint">
          The address must be https and at most 2048 bytes; percent-encode quotes, backslashes, spaces and non-ASCII
          characters. It is not shown again after saving.
        </span>
      </div>
      <div className="wf-field">
        <label htmlFor="channel-tenant">Tenant</label>
        <input
          id="channel-tenant"
          type="text"
          required={rootScoped}
          className="wf-input mono2"
          value={tenantValue}
          onChange={(e) => setTenant(e.target.value)}
          placeholder="Your tenant"
          aria-describedby="channel-tenant-hint"
          data-testid="channel-tenant"
        />
        <span id="channel-tenant-hint" className="mut">
          Leave as is for your own tenant. Required when you are signed in at the root.
        </span>
      </div>
      {error !== null && (
        <span className="wf-form-error" role="alert" data-testid="channel-create-error">
          {error}
        </span>
      )}
      <button type="submit" className="wf-btn-primary" disabled={pending} data-testid="channel-create-btn">
        {pending ? 'Saving…' : 'Register channel'}
      </button>
    </form>
  )
}

function ChannelRow({
  channel,
  confirming,
  busy,
  removing,
  error,
  onAskRemove,
  onKeep,
  onConfirm,
}: {
  channel: NotifyChannel
  confirming: boolean
  /** This row's remove is in flight. */
  busy: boolean
  /** Some row's remove is in flight: every Remove button waits. */
  removing: boolean
  error: string | null
  onAskRemove: () => void
  onKeep: () => void
  onConfirm: () => void
}) {
  return (
    <>
      <tr data-testid={`channel-row-${channel.id}`}>
        <td style={wrapCell} data-testid="channel-name-cell">{channel.name}</td>
        <td className="mono2" style={wrapCell} data-testid="channel-display-cell">{channel.display}</td>
        <td className="mono2" style={wrapCell}>{channel.tenant_id}</td>
        <td style={wrapCell}>{channel.created_by}</td>
        <td>
          <time dateTime={channel.created_at}>{channel.created_at}</time>
        </td>
        <td>
          {!confirming && (
            <button
              type="button"
              className="wf-btn-sm-danger"
              disabled={removing}
              onClick={onAskRemove}
              aria-label={`Remove ${channel.name}`}
              data-testid={`channel-remove-btn-${channel.id}`}
            >
              Remove
            </button>
          )}
        </td>
      </tr>
      {confirming && (
        <tr data-testid="channel-confirm-row">
          <td colSpan={6}>
            <b>Remove this channel?</b>{' '}
            <button
              type="button"
              className="wf-btn-sm"
              disabled={busy}
              onClick={onKeep}
              aria-label={`Cancel removing ${channel.name}`}
              data-testid="channel-cancel-btn"
            >
              Cancel
            </button>
            <button
              type="button"
              className="wf-btn-sm-danger"
              disabled={busy}
              onClick={onConfirm}
              aria-label={busy ? `Removing… ${channel.name}` : `Confirm removing ${channel.name}`}
              data-testid="channel-confirm-btn"
            >
              {busy ? 'Removing…' : 'Confirm'}
            </button>
            {error !== null && (
              <span className="wf-form-error" role="alert" data-testid="channel-remove-error">
                {error}
              </span>
            )}
          </td>
        </tr>
      )}
    </>
  )
}

export default function NotifyChannelsView() {
  const { channels, loading, error, retry } = useNotifyChannelList()
  const [confirming, setConfirming] = useState<string | null>(null)
  // The id whose remove is in flight; an error belongs to the id that failed.
  const [removingId, setRemovingId] = useState<string | null>(null)
  const [removeError, setRemoveError] = useState<{ id: string; message: string } | null>(null)

  async function confirmRemove(id: string) {
    if (removingId !== null) return
    setRemovingId(id)
    setRemoveError(null)
    try {
      await removeNotifyChannel(id)
      setConfirming(null)
      retry()
    } catch (cause: unknown) {
      if (cause instanceof NotifyChannelError && cause.notFound) {
        // The channel is already gone: show the list as it is now.
        setConfirming(null)
        retry()
      } else {
        setRemoveError({
          id,
          message: cause instanceof NotifyChannelError ? cause.message : 'Remove failed. Nothing was removed.',
        })
      }
    } finally {
      setRemovingId(null)
    }
  }

  return (
    <>
      <div className="htitle">
        <h1>Notify channels</h1>
        <p>
          Register, list and remove the destinations a tenant&apos;s automation-grant workflow runs may notify. A
          run started by an automation grant may send notify steps only to a channel registered for the run&apos;s
          own tenant. A failed delivery reports only the host, and removing a channel takes effect on the next run.
        </p>
      </div>

      {loading ? (
        <div data-testid="channels-loading" role="status" aria-label="Loading notify channels">
          {Array.from({ length: 3 }, (_, i) => (
            <div className="skrow" key={i}>
              <span className="skel" style={{ width: '30%' }} />
              <span className="skel" style={{ width: '40%' }} />
              <span className="skel" style={{ width: '20%' }} />
            </div>
          ))}
        </div>
      ) : error !== null ? (
        <ErrorCard heading="Couldn't load notify channels" detail={error} onRetry={retry} />
      ) : channels.length === 0 ? (
        <div className="notice empty" data-testid="channels-empty">
          <div className="ic">◍</div>
          <h3>No notify channels</h3>
          <p>Channels registered for this tenant will appear here.</p>
        </div>
      ) : (
        <section className="panel">
          <table className="tbl" aria-label="Notify channels" data-testid="channels-table">
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Destination</th>
                <th scope="col">Tenant</th>
                <th scope="col">Created by</th>
                <th scope="col">Created</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {channels.map((channel) => (
                <ChannelRow
                  key={channel.id}
                  channel={channel}
                  confirming={confirming === channel.id}
                  busy={removingId === channel.id}
                  removing={removingId !== null}
                  error={removeError?.id === channel.id ? removeError.message : null}
                  onAskRemove={() => {
                    setRemoveError(null)
                    setConfirming(channel.id)
                  }}
                  onKeep={() => setConfirming(null)}
                  onConfirm={() => void confirmRemove(channel.id)}
                />
              ))}
            </tbody>
          </table>
        </section>
      )}

      <section className="panel">
        <CreateForm onCreated={retry} />
      </section>
    </>
  )
}
