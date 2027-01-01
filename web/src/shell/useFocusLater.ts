// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Moves the focus after the next render (Issue #6542), so the target can be an
 * element that the same state change adds or makes active again.
 */
import { useCallback, useEffect, useState } from 'react'

type Find = () => HTMLElement | null | undefined

export function useFocusLater(): (find: Find) => void {
  const [wanted, setWanted] = useState<{ find: Find } | null>(null)
  useEffect(() => {
    wanted?.find()?.focus()
  }, [wanted])
  return useCallback((find: Find) => setWanted({ find }), [])
}
