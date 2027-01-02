// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Notice for stewards a fleet selection left out because their stored DNA or their
 * tags cannot be read (X-Stewards-Undecided, X-Stewards-Undecided-Tags). The reports of
 * one answer are shown together until the operator dismisses them or a later report
 * replaces them. The report of an
 * action is always shown, also when the same stewards were dismissed before, and a read
 * never takes its place. The report of a read (a list that is read again and again) is
 * not shown when it was dismissed before. Styled as the elevation banner; every server
 * string renders as a JSX text node.
 */
import { useEffect, useRef, useState } from 'react'
import { onStewardsUndecided, type UndecidedStewards } from '../api/client.ts'
import './ElevationBanner.css'

const maxShownIds = 5

function noticeText({ reason, count, stewardIds }: UndecidedStewards): string {
  const unread = reason === 'tags_unreadable' ? 'tags' : 'stored DNA'
  const subject =
    count === 1
      ? `1 steward was left out because its ${unread} cannot be read`
      : `${count} stewards were left out because their ${unread} cannot be read`
  const shown = stewardIds.slice(0, maxShownIds)
  if (shown.length === 0) return subject
  const more = count - shown.length
  return `${subject}: ${shown.join(', ')}${more > 0 ? ` and ${more} more` : ''}`
}

function reportKey({ reason, count, stewardIds }: UndecidedStewards): string {
  return JSON.stringify([reason, count, stewardIds])
}

export default function StewardsUndecidedNotice() {
  const [shown, setShown] = useState<{ reports: UndecidedStewards[]; isAction: boolean } | null>(null)
  const dismissed = useRef(new Set<string>())

  useEffect(() => {
    onStewardsUndecided((undecided, isAction) => {
      const reports = isAction ? undecided : undecided.filter((report) => !dismissed.current.has(reportKey(report)))
      if (reports.length === 0) return
      setShown((current) => (current?.isAction && !isAction ? current : { reports, isAction }))
    })
    return () => onStewardsUndecided(null)
  }, [])

  if (shown === null) return null

  const dismiss = () => {
    for (const report of shown.reports) dismissed.current.add(reportKey(report))
    setShown(null)
  }

  return (
    <div className="elevbanner" role="status" data-testid="undecided-notice">
      <div className="elevbanner-row">
        <span className="elevbanner-text">{shown.reports.map(noticeText).join('. ')}</span>
        <button
          type="button"
          className="elevbanner-end"
          onClick={dismiss}
          data-testid="undecided-dismiss-btn"
        >
          Dismiss
        </button>
      </div>
    </div>
  )
}
