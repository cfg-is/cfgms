// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * StewardDrawer (Story #2917) — overlay drawer shown when a fleet row is
 * clicked. Renders the asset tab strip (DNA, Config, Shell, Live Activity)
 * over the still-visible fleet list, without changing the URL.
 *
 * Expand toggle: promotes the 400px side drawer to full-width in-place view
 * and collapses back. ESC and the scrim close the drawer.
 *
 * The deep-link / new-tab path (`/stewards/:id`) continues to render the full
 * StewardAssetPage — this drawer is only the in-app overlay.
 */
import { useEffect, useRef, useState } from 'react'
import DnaDrawer, { useStewardDna, type StewardDnaState } from './DnaDrawer.tsx'
import ShellTab from './ShellTab.tsx'
import LiveActivityTab from './LiveActivityTab.tsx'
import RebootWindowEditor from './RebootWindowEditor.tsx'
import NeverConnectedSection from './NeverConnectedSection.tsx'
import type { Steward } from './columns.ts'

type DrawerTabKey = 'dna' | 'config' | 'shell' | 'live'

interface DrawerTabSpec {
  key: DrawerTabKey
  label: string
  soon: boolean
}

const DRAWER_TABS: readonly DrawerTabSpec[] = [
  { key: 'dna', label: 'DNA', soon: false },
  { key: 'config', label: 'Config', soon: true },
  { key: 'shell', label: 'Shell', soon: false },
  { key: 'live', label: 'Live Activity', soon: false },
]

function SoonPanel({ label }: { label: string }) {
  return (
    <div className="notice">
      <span className="tag">soon</span>
      <p>{label} is not yet available.</p>
    </div>
  )
}

function DrawerTabPanel({
  tabKey,
  stewardId,
  dnaState,
  onViewDna,
}: {
  tabKey: DrawerTabKey
  stewardId: string
  dnaState: StewardDnaState
  onViewDna: () => void
}) {
  if (tabKey === 'dna') return <DnaDrawer stewardId={stewardId} state={dnaState} />
  if (tabKey === 'live') return <LiveActivityTab stewardId={stewardId} onViewDna={onViewDna} />
  if (tabKey === 'config') return <SoonPanel label="Config" />
  // Mounted only while the Shell tab is active, so no WebSocket opens earlier.
  return <ShellTab stewardId={stewardId} />
}

/** Client-side download of the already-fetched DNA; nothing is sent anywhere. */
function downloadJson(filename: string, value: unknown): void {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

export default function StewardDrawer({
  stewardId,
  steward,
  onClose,
}: {
  stewardId: string
  /** The steward's row in the loaded fleet page, when it is on that page. */
  steward?: Steward
  onClose: () => void
}) {
  const [expanded, setExpanded] = useState(false)
  const [activeTab, setActiveTab] = useState<DrawerTabKey>('dna')
  const dnaState = useStewardDna(stewardId)
  const exportDna = dnaState.current?.dna
  const exportDisabledReason =
    dnaState.current === null
      ? 'DNA is still loading'
      : exportDna === undefined
        ? 'DNA is unavailable for this steward'
        : undefined
  const tabRefs = useRef<Map<DrawerTabKey, HTMLButtonElement>>(new Map())

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [onClose])

  function activateTab(key: DrawerTabKey) {
    setActiveTab(key)
    tabRefs.current.get(key)?.focus()
  }

  function onTabKeyDown(e: React.KeyboardEvent) {
    const keys = DRAWER_TABS.map((t) => t.key)
    const idx = keys.indexOf(activeTab)
    if (e.key === 'ArrowRight') {
      activateTab(keys[(idx + 1) % keys.length]!)
      e.preventDefault()
    } else if (e.key === 'ArrowLeft') {
      activateTab(keys[(idx - 1 + keys.length) % keys.length]!)
      e.preventDefault()
    }
  }

  return (
    <>
      {/* Scrim closes drawer on click */}
      <div
        className="scrim det-scrim"
        data-testid="drawer-scrim"
        onClick={onClose}
        aria-hidden="true"
      />

      <aside
        className={`det${expanded ? ' det-expanded' : ''}`}
        data-testid="steward-drawer"
        role="dialog"
        aria-label={`Asset details: ${stewardId}`}
      >
        {/* Drawer header */}
        <div className="dh">
          <span className="nm">{stewardId}</span>

          <button
            type="button"
            className="btn"
            style={{ marginLeft: 'auto' }}
            data-testid="drawer-export-dna"
            disabled={exportDisabledReason !== undefined}
            title={exportDisabledReason ?? 'Download this steward\u2019s DNA as JSON'}
            onClick={() => {
              if (exportDna !== undefined) downloadJson(`${stewardId}-dna.json`, exportDna)
            }}
          >
            Export DNA
          </button>

          <button
            type="button"
            className="icobtn"
            style={{ width: 30, height: 30 }}
            aria-label={expanded ? 'Collapse drawer' : 'Expand drawer'}
            data-testid="drawer-expand-toggle"
            onClick={() => setExpanded((e) => !e)}
          >
            {expanded ? (
              /* collapse arrows */
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                <path
                  d="M15 9l-6 6M9 9l6 6"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                />
              </svg>
            ) : (
              /* expand arrows */
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                <path
                  d="M3 9V3h6M21 9V3h-6M3 15v6h6M21 15v6h-6"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            )}
          </button>

          <button
            type="button"
            className="icobtn x"
            style={{ width: 30, height: 30 }}
            aria-label="Close drawer"
            data-testid="drawer-close"
            onClick={onClose}
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path
                d="M6 6l12 12M18 6L6 18"
                stroke="currentColor"
                strokeWidth="1.8"
                strokeLinecap="round"
              />
            </svg>
          </button>
        </div>

        {steward?.never_connected && (
          <div className="db">
            <NeverConnectedSection
              neverConnected={steward.never_connected}
              reasons={steward.health_reasons ?? []}
            />
          </div>
        )}

        {/* Tab strip */}
        <div role="tablist" aria-label="Asset sections" onKeyDown={onTabKeyDown}>
          {DRAWER_TABS.map((tab) => (
            <button
              key={tab.key}
              role="tab"
              id={`drawer-tab-${tab.key}`}
              type="button"
              tabIndex={activeTab === tab.key ? 0 : -1}
              aria-selected={activeTab === tab.key}
              ref={(el) => {
                if (el) tabRefs.current.set(tab.key, el)
                else tabRefs.current.delete(tab.key)
              }}
              className={[
                'asset-tab',
                activeTab === tab.key ? 'active' : '',
                tab.soon ? 'soon' : '',
              ]
                .filter(Boolean)
                .join(' ')}
              onClick={() => activateTab(tab.key)}
            >
              {tab.label}
              {tab.soon && <span className="tag">soon</span>}
            </button>
          ))}
        </div>

        {/* Tab panel */}
        <div
          id={`drawer-panel-${activeTab}`}
          role="tabpanel"
          aria-labelledby={`drawer-tab-${activeTab}`}
          className="db"
          style={{ flex: 1, overflow: 'auto' }}
        >
          <DrawerTabPanel
            tabKey={activeTab}
            stewardId={stewardId}
            dnaState={dnaState}
            onViewDna={() => setActiveTab('dna')}
          />
        </div>

        <div className="db" style={{ overflow: 'auto' }}>
          <RebootWindowEditor scope="stewards" id={stewardId} />
        </div>
      </aside>
    </>
  )
}
