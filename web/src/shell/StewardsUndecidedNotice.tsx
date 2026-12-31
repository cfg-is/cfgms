// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Notice for stewards a fleet selection left out because their stored DNA cannot
 * be read (X-Stewards-Undecided). It stays until the operator dismisses it; a
 * later answer that names the same stewards does not bring it back. Styled as the
 * elevation banner; every server string renders as a JSX text node.
 */
import { useEffect, useState } from 'react'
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

export default function StewardsUndecidedNotice() {
  const [latest, setLatest] = useState<UndecidedStewards | null>(null)
  const [dismissed, setDismissed] = useState('')

  useEffect(() => {
    onStewardsUndecided(setLatest)
    return () => onStewardsUndecided(null)
  }, [])

  if (latest === null) return null
  const key = JSON.stringify([latest.count, latest.stewardIds])
  if (key === dismissed) return null

  return (
    <div className="elevbanner" role="status" data-testid="undecided-notice">
      <div className="elevbanner-row">
        <span className="elevbanner-text">{noticeText(latest)}</span>
        <button
          type="button"
          className="elevbanner-end"
          onClick={() => setDismissed(key)}
          data-testid="undecided-dismiss-btn"
        >
          Dismiss
        </button>
      </div>
    </div>
  )
}
