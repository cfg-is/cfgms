// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * "Never connected" section, shared by the asset page and the drawer: since
 * when a registered steward has had no control connection, and why.
 *
 * Every value is untrusted wire data and is rendered as a text node only
 * (security A9.1). Reason codes and messages are shown as received.
 */
import {
  formatAbsoluteTime,
  formatAge,
  type HealthReason,
  type NeverConnected,
} from './health.ts'

export function HealthReasonList({ reasons }: { reasons: HealthReason[] }) {
  return (
    <ul>
      {reasons.map((r, i) => (
        <li key={`${r.component}:${r.code}:${i}`}>
          <span className="mono2">{r.component}</span> <strong>{r.code}</strong>
          {r.message ? <> — {r.message}</> : null}
        </li>
      ))}
    </ul>
  )
}

/** `reasons` is passed where the view has no separate health reason list. */
export default function NeverConnectedSection({
  neverConnected,
  reasons = [],
}: {
  neverConnected: NeverConnected
  reasons?: HealthReason[]
}) {
  const { registered_at, waiting_seconds, last_attempt_at } = neverConnected
  return (
    <section data-testid="never-connected-block" aria-label="Never connected">
      <h2>Never connected</h2>
      <dl>
        <dt>Registered</dt>
        <dd className="mono2">{formatAbsoluteTime(registered_at)}</dd>
        <dt>Waiting</dt>
        <dd className="mono2">{formatAge(waiting_seconds * 1000)}</dd>
        <dt>Last attempt</dt>
        <dd className="mono2">
          {last_attempt_at ? formatAbsoluteTime(last_attempt_at) : 'unknown'}
        </dd>
      </dl>
      {reasons.length > 0 && <HealthReasonList reasons={reasons} />}
    </section>
  )
}
