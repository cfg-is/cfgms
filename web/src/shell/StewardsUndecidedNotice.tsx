// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Notice for stewards a fleet selection left out because their stored DNA cannot
 * be read (X-Stewards-Undecided). It shows the latest report until the operator
 * dismisses it. A dismissed report is not shown again while the app shell stays
 * mounted. Styled as the elevation banner; every server string renders as a
 * JSX text node.
 */
import { useEffect, useRef, useState } from 'react'
import { onStewardsUndecided, type UndecidedStewards } from '../api/client.ts'
import './ElevationBanner.css'

const maxShownIds = 5

function noticeText({ count, stewardIds }: UndecidedStewards): string {
  const subject =
    count === 1
      ? '1 steward was left out because its stored DNA cannot be read'
      : `${count} stewards were left out because their stored DNA cannot be read`
  const shown = stewardIds.slice(0, maxShownIds)
  if (shown.length === 0) return subject
  const more = count - shown.length
  return `${subject}: ${shown.join(', ')}${more > 0 ? ` and ${more} more` : ''}`
}

function reportKey({ count, stewardIds }: UndecidedStewards): string {
  return JSON.stringify([count, stewardIds])
}

export default function StewardsUndecidedNotice() {
  const [shown, setShown] = useState<UndecidedStewards | null>(null)
  const dismissed = useRef(new Set<string>())

  useEffect(() => {
    onStewardsUndecided((report) => {
      if (!dismissed.current.has(reportKey(report))) setShown(report)
    })
    return () => onStewardsUndecided(null)
  }, [])

  if (shown === null) return null

  const dismiss = () => {
    dismissed.current.add(reportKey(shown))
    setShown(null)
  }

  return (
    <div className="elevbanner" role="status" data-testid="undecided-notice">
      <div className="elevbanner-row">
        <span className="elevbanner-text">{noticeText(shown)}</span>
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
