// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The tab strip of a page with panels: one tab stop, ArrowLeft and ArrowRight go to the
 * tab beside the active one and open it. A tab has the class asset-tab; the style of the
 * strip itself in FleetOverview.css needs an .asset-page around it. The page renders the
 * panel, with tabPanelProps.
 */
import { useRef, type KeyboardEvent, type ReactNode } from 'react'

export interface Tab<K extends string> {
  key: K
  label: string
  soon?: boolean
  /** Shown after the label. */
  extra?: ReactNode
}

export function tabPanelProps(idPrefix: string, key: string) {
  return { id: `${idPrefix}-panel-${key}`, role: 'tabpanel', 'aria-labelledby': `${idPrefix}-tab-${key}` } as const
}

export default function TabStrip<K extends string>({
  label,
  idPrefix,
  tabs,
  active,
  onActivate,
}: {
  label: string
  idPrefix: string
  tabs: readonly Tab<K>[]
  active: K
  onActivate: (key: K) => void
}) {
  const buttons = useRef(new Map<K, HTMLButtonElement>())

  function activate(key: K) {
    onActivate(key)
    buttons.current.get(key)?.focus()
  }

  function onKeyDown(event: KeyboardEvent) {
    const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0
    if (step === 0) return
    const at = tabs.findIndex((tab) => tab.key === active)
    activate(tabs[(at + step + tabs.length) % tabs.length]!.key)
    event.preventDefault()
  }

  return (
    <div role="tablist" aria-label={label} onKeyDown={onKeyDown}>
      {tabs.map((tab) => (
        <button
          key={tab.key}
          role="tab"
          id={`${idPrefix}-tab-${tab.key}`}
          data-testid={`tab-${tab.key}`}
          type="button"
          tabIndex={active === tab.key ? 0 : -1}
          aria-selected={active === tab.key}
          ref={(button) => {
            if (button) buttons.current.set(tab.key, button)
            else buttons.current.delete(tab.key)
          }}
          className={['asset-tab', active === tab.key && 'active', tab.soon && 'soon'].filter(Boolean).join(' ')}
          onClick={() => activate(tab.key)}
        >
          {tab.label}
          {tab.soon && <span className="tag asset-tab-soon">soon</span>}
          {tab.extra}
        </button>
      ))}
    </div>
  )
}
