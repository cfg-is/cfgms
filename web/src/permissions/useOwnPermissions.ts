// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * What the signed-in account may do, so that a view offers no button the
 * controller refuses (Issue #6542). A root-scope web account holds every
 * permission. Any other account holds the list of its own record
 * (GET /api/v1/accounts/{username}). When that record cannot be read, nothing is
 * held and `unreadable` is true. The controller still decides each request.
 */
import { useEffect, useState } from 'react'
import { getWebAccount } from '../accounts/useAccounts.ts'
import { useAuth } from '../auth/AuthContext.tsx'

export interface OwnPermissions {
  may: (permission: string) => boolean
  loading: boolean
  unreadable: boolean
}

export function useOwnPermissions(): OwnPermissions {
  const { principal } = useAuth()
  const root = principal?.rootScope === true
  const username = principal?.username ?? ''
  const [read, setRead] = useState<{ username: string; permissions: string[] | null } | null>(null)

  useEffect(() => {
    if (root || username === '') return
    let cancelled = false
    getWebAccount(username).then(
      (account) => {
        if (!cancelled) setRead({ username, permissions: account.permissions })
      },
      () => {
        if (!cancelled) setRead({ username, permissions: null })
      },
    )
    return () => {
      cancelled = true
    }
  }, [root, username])

  const current = read?.username === username ? read : null
  return {
    may: (permission) => root || (current?.permissions?.includes(permission) ?? false),
    loading: !root && username !== '' && current === null,
    unreadable: !root && current !== null && current.permissions === null,
  }
}
