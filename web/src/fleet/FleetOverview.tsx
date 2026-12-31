// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Fleet overview (Story #2497) — the first real occupant of the app shell's
 * content area. Renders one server page of stewards (pagination + total are
 * the server's, per the #2489 contract) with client-side live filter, column
 * sort, and a selectable device-DNA column set — fixed epic semantics: the
 * filter and sort operate on the displayed page's rows, not the whole fleet.
 *
 * The live-filter input is the shell's global search box (#2496 chrome);
 * its value and setter arrive via useOutletContext from AppShell (Story
 * #2723). Tenant scope (#2496 context) is a display convenience narrowing
 * displayed rows — server-side tenant scoping on the API is the only
 * enforcement (security A8.1); it is session chrome, never captured by a
 * saved view.
 *
 * Story #2498 adds saved views (SavedViews.tsx) and the row drill-in
 * asset-DNA drawer (DnaDrawer.tsx). Story #2723 converts the row drill-in
 * from component state to a real route. Story #2917 restores the overlay
 * drawer pattern: clicking a row opens StewardDrawer over the list (no URL
 * change); middle-click/Ctrl+click on the name-cell anchor opens the full
 * page at /stewards/:id in a new tab.
 */
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useOutletContext } from 'react-router'
import { apiFetch } from '../api/client.ts'
import { useTenantScope } from '../shell/TenantScopeContext.tsx'
import StewardDrawer from './StewardDrawer.tsx'
import {
  COLUMNS,
  DEFAULT_VISIBLE,
  loadColumnPrefs,
  saveColumnPrefs,
  type ColumnKey,
  type Steward,
} from './columns.ts'

import { fetchFleetHealth, parseLastSeen, stewardHealth, type FleetHealth } from './health.ts'
import BulkActionBar from './BulkActionBar.tsx'
import ColumnPicker from './ColumnPicker.tsx'
import FleetTable, { type SortState } from './FleetTable.tsx'
import { ErrorNotice, FleetEmpty, LoadingRows, NoMatch } from './FleetStates.tsx'
import SavedViews, {
  DEFAULT_PAGE_SIZE,
  PAGE_SIZES,
  type ViewConfig,
} from './SavedViews.tsx'
import { useStewards } from './useStewards.ts'
import './FleetOverview.css'

const formatCount = new Intl.NumberFormat('en-US')

/** Page-number strip: current ±1, first, last, with ellipsis gaps. */
export function buildPageList(current: number, pages: number): (number | '…')[] {
  const wanted = new Set<number>([1, current - 1, current, current + 1, pages])
  const ordered = [...wanted]
    .filter((n) => n >= 1 && n <= pages)
    .sort((a, b) => a - b)
  const result: (number | '…')[] = []
  let previous = 0
  for (const n of ordered) {
    if (previous !== 0 && n - previous > 1) result.push('…')
    result.push(n)
    previous = n
  }
  return result
}

function sortValue(key: ColumnKey, steward: Steward, nowMs: number): string | number {
  if (key === 'seen') {
    // last_seen of a steward that never connected is its registration time.
    if (steward.never_connected) return Number.NEGATIVE_INFINITY
    return parseLastSeen(steward.last_seen) ?? Number.NEGATIVE_INFINITY
  }
  if (key === 'health') return stewardHealth(steward, nowMs).label
  const column = COLUMNS.find((c) => c.key === key)
  return column ? column.value(steward).toLowerCase() : ''
}


export default function FleetOverview() {
  const { search, onSearchChange } = useOutletContext<{
    search: string
    onSearchChange: (value: string) => void
  }>()
  const { scope, rootPath } = useTenantScope()
  const [drawerStewardId, setDrawerStewardId] = useState<string | null>(null)
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE)
  const [pageIndex, setPageIndex] = useState(0)
  const [sort, setSort] = useState<SortState | null>(null)
  const [visible, setVisible] = useState<ReadonlySet<ColumnKey>>(
    () => new Set(loadColumnPrefs() ?? DEFAULT_VISIBLE),
  )
  const [selectedIds, setSelectedIds] = useState<ReadonlySet<string>>(new Set())

  const [fleetHealth, setFleetHealth] = useState<FleetHealth | null>(null)
  const [showHidden, setShowHidden] = useState(false)

  useEffect(() => {
    let cancelled = false
    fetchFleetHealth()
      .then((h) => { if (!cancelled) setFleetHealth(h) })
      .catch(() => { /* tiles are best-effort; errors are non-blocking */ })
    return () => { cancelled = true }
  }, [])

  // Reset to page 0 whenever the selector changes so stale pages are not shown.
  // Adjusted during render rather than in an effect: this way the first render
  // after a selector change already requests offset 0, instead of fetching a
  // stale page and refetching once the effect lands.
  const [prevSearch, setPrevSearch] = useState(search)
  if (search !== prevSearch) {
    setPrevSearch(search)
    setPageIndex(0)
  }

  // Reset selection when the displayed row set changes (page, filter, sort, page size).
  // Stale selections across a different row set are a correctness hazard — AC requirement.
  const sortKey = sort !== null ? `${sort.key}:${sort.direction}` : ''
  const selResetKey = `${pageIndex}:${search}:${sortKey}:${pageSize}`
  const [prevSelResetKey, setPrevSelResetKey] = useState(selResetKey)
  if (selResetKey !== prevSelResetKey) {
    setPrevSelResetKey(selResetKey)
    setSelectedIds(new Set())
  }

  const { page, loading, error, fetchedAtMs, retry } = useStewards(
    pageSize,
    pageIndex * pageSize,
    search,
    showHidden,
  )

  // Relative times and staleness anchor at fetch time — the moment the data
  // was true — so the render itself stays pure.
  const nowMs = fetchedAtMs
  const scoped = scope !== rootPath

  const displayRows = useMemo(() => {
    if (page === null) return []
    let rows = page.stewards
    // Issue #2919: client-side tenant filtering removed. Tenant scope narrowing
    // is now server-side via the ?q=<scope>/all selector in useStewards; the server
    // enforces TenantSubtree filtering, so every row returned already belongs to the
    // selected scope.
    if (sort !== null) {
      const key = sort.key as ColumnKey
      rows = [...rows].sort((a, b) => {
        const av = sortValue(key, a, nowMs)
        const bv = sortValue(key, b, nowMs)
        if (typeof av === 'number' && typeof bv === 'number') {
          return (av - bv) * sort.direction
        }
        return String(av).localeCompare(String(bv)) * sort.direction
      })
    }
    return rows
  }, [page, sort, nowMs])

  function onSort(key: string) {
    setSort((was) =>
      was?.key === key
        ? { key, direction: was.direction === 1 ? -1 : 1 }
        : { key, direction: 1 },
    )
  }

  function toggleRow(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const onToggleVisibility = useCallback((steward: Steward) => {
    const newHidden = !steward.hidden
    apiFetch(`/api/v1/stewards/${encodeURIComponent(steward.id)}/visibility`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hidden: newHidden }),
    }).then((resp) => {
      if (resp.ok) retry()
    }).catch(() => { /* best-effort; user can retry */ })
  }, [retry])

  function toggleAll() {
    const allIds = displayRows.map((s) => s.id)
    const allSelected = allIds.length > 0 && allIds.every((id) => selectedIds.has(id))
    setSelectedIds(allSelected ? new Set() : new Set(allIds))
  }

  function onToggleColumn(key: ColumnKey) {
    setVisible((was) => {
      const next = new Set(was)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      next.add('name')
      saveColumnPrefs([...next])
      return next
    })
  }

  function onPageSize(next: number) {
    setPageSize(next)
    setPageIndex(0)
  }

  /* The saved-view contract: exactly filter text, sort, visible column set,
   * and page size — tenant scope is deliberately absent. */
  const currentConfig = useMemo<ViewConfig>(
    () => ({
      filter: search,
      sort:
        sort === null
          ? null
          : { key: sort.key as ColumnKey, direction: sort.direction },
      columns: COLUMNS.filter((c) => visible.has(c.key)).map((c) => c.key),
      pageSize,
    }),
    [search, sort, visible, pageSize],
  )

  function applyView(config: ViewConfig) {
    onSearchChange(config.filter)
    setSort(config.sort)
    setVisible(new Set(config.columns))
    setPageSize(config.pageSize)
    setPageIndex(0)
  }

  const columns = COLUMNS.filter((column) => visible.has(column.key))
  const total = page?.total ?? 0
  const pages = Math.max(1, Math.ceil(total / pageSize))
  const current = pageIndex + 1
  // narrowed: only tenant scope creates a "X of total" count display.
  // Search is server-side — total already reflects the selector filter.
  const narrowed = scoped
  const pageRowCount = page?.stewards.length ?? 0
  const from = total === 0 ? 0 : pageIndex * pageSize + 1
  const to = pageIndex * pageSize + pageRowCount

  // Issue #2919: tenant scope narrows are now server-side, so total already reflects
  // the filtered count. Show "X stewards in <scope>" when narrowed.
  const countText = narrowed
    ? `${formatCount.format(total)} stewards in ${scope || 'root'}`
    : `${formatCount.format(total)} stewards`

  return (
    <>
      <div className="htitle">
        <h1>Fleet</h1>
        <p>Stewards enrolled to this controller, with the device DNA you choose.</p>
      </div>

      {fleetHealth !== null && (
        <div className="health-tiles" data-testid="fleet-health-tiles">
          <div className="ht ok" data-testid="health-tile-healthy">
            <span className="ht-count">{formatCount.format(fleetHealth.healthy)}</span>
            <span className="ht-label">Healthy</span>
          </div>
          <div className="ht warn" data-testid="health-tile-degraded">
            <span className="ht-count">{formatCount.format(fleetHealth.degraded)}</span>
            <span className="ht-label">Degraded</span>
          </div>
          <div className="ht crit" data-testid="health-tile-unreachable">
            <span className="ht-count">{formatCount.format(fleetHealth.unreachable)}</span>
            <span className="ht-label">Unreachable</span>
          </div>
          {fleetHealth.hidden > 0 && (
            <div className="ht neutral" data-testid="health-tile-hidden">
              <span className="ht-count">{formatCount.format(fleetHealth.hidden)}</span>
              <span className="ht-label">Hidden</span>
            </div>
          )}
        </div>
      )}

      <section className="panel">
        <div className="ptool">
          <SavedViews current={currentConfig} onApply={applyView} />
          <ColumnPicker visible={visible} onToggle={onToggleColumn} />
          <label className="hidden-toggle" data-testid="hidden-toggle-label">
            <input
              type="checkbox"
              data-testid="hidden-toggle"
              checked={showHidden}
              onChange={(e) => setShowHidden(e.target.checked)}
            />
            {' '}Show hidden / quarantined
          </label>
          {fleetHealth !== null && !showHidden && fleetHealth.hidden > 0 && (
            <span className="hidden-count" data-testid="hidden-count">
              ({formatCount.format(fleetHealth.hidden)} hidden)
            </span>
          )}
          <span className="cnt" data-testid="fleet-count">
            {page === null ? '' : countText}
          </span>
        </div>

        {loading ? (
          <LoadingRows />
        ) : error !== null ? (
          <ErrorNotice detail={error} onRetry={retry} />
        ) : page === null || (total === 0 && !scoped && search.trim() === '') ? (
          <FleetEmpty />
        ) : total === 0 ? (
          // Issue #2919: scoped → tenant subtree returned nothing; unscoped + search → no text match.
          <NoMatch scopeOnly={scoped} />
        ) : displayRows.length === 0 ? (
          <NoMatch scopeOnly={false} />
        ) : (
          <>
            {selectedIds.size > 0 && (
              <BulkActionBar
                selectedIds={selectedIds}
                onClear={() => setSelectedIds(new Set())}
              />
            )}
            <FleetTable
              stewards={displayRows}
              columns={columns}
              sort={sort}
              onSort={onSort}
              nowMs={nowMs}
              onRowSelect={(steward) => setDrawerStewardId(steward.id)}
              selectedIds={selectedIds}
              onToggleRow={toggleRow}
              onToggleAll={toggleAll}
              onToggleVisibility={onToggleVisibility}
            />
          </>
        )}

        {page !== null && error === null && total > 0 && (
          <div className="pager" data-testid="fleet-pager">
            <span>
              Showing <b>{formatCount.format(from)}</b>–<b>{formatCount.format(to)}</b> of{' '}
              <b>{formatCount.format(total)}</b> stewards
            </span>
            <label className="sz">
              <select
                aria-label="Stewards per page"
                value={pageSize}
                onChange={(event) => onPageSize(Number(event.target.value))}
              >
                {PAGE_SIZES.map((size) => (
                  <option key={size} value={size}>
                    {size} / page
                  </option>
                ))}
              </select>
            </label>
            <div className="pg">
              <button
                type="button"
                aria-label="Previous page"
                disabled={current <= 1}
                onClick={() => setPageIndex((i) => Math.max(0, i - 1))}
              >
                ‹
              </button>
              {buildPageList(current, pages).map((entry, index) =>
                entry === '…' ? (
                  <button type="button" key={`gap-${index}`} disabled>
                    …
                  </button>
                ) : (
                  <button
                    type="button"
                    key={entry}
                    className={entry === current ? 'on' : ''}
                    aria-current={entry === current ? 'page' : undefined}
                    onClick={() => setPageIndex(entry - 1)}
                  >
                    {formatCount.format(entry)}
                  </button>
                ),
              )}
              <button
                type="button"
                aria-label="Next page"
                disabled={current >= pages}
                onClick={() => setPageIndex((i) => Math.min(pages - 1, i + 1))}
              >
                ›
              </button>
            </div>
          </div>
        )}
      </section>

      {drawerStewardId !== null && (
        <StewardDrawer
          stewardId={drawerStewardId}
          steward={page?.stewards.find((s) => s.id === drawerStewardId)}
          onClose={() => setDrawerStewardId(null)}
        />
      )}
    </>
  )
}
