// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Registration console tab shell (Story #2934, #2935, #2971, #3723).
 * Renders the /registration route with a tab strip:
 *   Pending             — list + deny (Story #2934)
 *   Tokens              — read-only token lifecycle view (Story #2935)
 *   IP Trust            — add/revoke behind step-up (Story #2936 layout, #2971 actions)
 *   Credential Requests — browser-authenticated CLI enrolment approval (Story #3723)
 *   Enrolment tokens    — list, mint, revoke, revoke issued credentials (Story #5451)
 *   Orphaned            — list and revoke orphaned credentials (Story #5455)
 *
 * The tabs are those of shell/TabStrip.tsx; only the active panel is rendered.
 */
import { type ComponentType, useEffect, useState } from 'react'
import { apiFetch } from '../api/client.ts'
import TabStrip, { tabPanelProps } from '../shell/TabStrip.tsx'
import CredentialRequestsTab from './CredentialRequestsTab.tsx'
import EnrolmentTokensTab from './EnrolmentTokensTab.tsx'
import IPTrustTab from './IPTrustTab.tsx'
import OrphanedCredentialsTab from './OrphanedCredentialsTab.tsx'
import PendingQueueTab, { parsePendingRegistrations } from './PendingQueueTab.tsx'
import TokensTab from './TokensTab.tsx'

type TabKey = 'pending' | 'tokens' | 'ip-trust' | 'credential-requests' | 'enrolment-tokens' | 'orphaned'

interface TabSpec {
  key: TabKey
  label: string
  soon: boolean
  Panel?: ComponentType
}

function SoonPanel({ label }: { label: string }) {
  return (
    <div className="notice">
      <span className="tag">soon</span>
      <p>{label} is not yet available.</p>
    </div>
  )
}

function PanelContent({ spec }: { spec: TabSpec }) {
  const Panel = spec.Panel
  return Panel ? <Panel /> : <SoonPanel label={spec.label} />
}

export const TABS: readonly TabSpec[] = [
  { key: 'pending', label: 'Pending', soon: false, Panel: PendingQueueTab },
  { key: 'tokens', label: 'Tokens', soon: false, Panel: TokensTab },
  { key: 'ip-trust', label: 'IP Trust', soon: false, Panel: IPTrustTab },
  { key: 'credential-requests', label: 'Credential Requests', soon: false, Panel: CredentialRequestsTab },
  { key: 'enrolment-tokens', label: 'Enrolment tokens', soon: false, Panel: EnrolmentTokensTab },
  { key: 'orphaned', label: 'Orphaned', soon: false, Panel: OrphanedCredentialsTab },
]

export default function RegistrationConsolePage() {
  const [activeTab, setActiveTab] = useState<TabKey>('pending')
  const [pendingCount, setPendingCount] = useState<number | null>(null)

  // Independent of tab selection so the badge is visible without navigating
  // into the Pending tab (Issue #3786). Uses the same registration:list-pending
  // -gated endpoint as PendingQueueTab: a principal who cannot see the tab
  // (403) does not see the badge either — failures are silently ignored.
  useEffect(() => {
    let cancelled = false
    apiFetch('/api/v1/registration/pending')
      .then(async (response) => {
        if (!response.ok) return
        const body: unknown = await response.json()
        const entries = parsePendingRegistrations(body)
        if (!cancelled) setPendingCount(entries.length)
      })
      .catch(() => {
        // Best-effort: no badge on failure, no error surfaced.
      })
    return () => {
      cancelled = true
    }
  }, [])

  const activeSpec = (TABS.find((t) => t.key === activeTab) ?? TABS[0])!
  const pendingBadge = pendingCount !== null && pendingCount > 0 && (
    <span className="count-badge" data-testid="pending-count-badge">
      {pendingCount}
    </span>
  )

  return (
    <div className="asset-page">
      <div className="htitle">
        <h1>Registration</h1>
      </div>

      <TabStrip
        label="Registration sections"
        idPrefix="reg"
        tabs={TABS.map((tab) => (tab.key === 'pending' ? { ...tab, extra: pendingBadge } : tab))}
        active={activeTab}
        onActivate={setActiveTab}
      />

      <div {...tabPanelProps('reg', activeTab)}>
        <PanelContent spec={activeSpec} />
      </div>
    </div>
  )
}
