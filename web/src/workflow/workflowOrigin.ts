// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Origin line of a workflow list entry (Issue #6490): where the entry comes
 * from when that is not simply "this tenant's own workflow".
 *
 * - An entry an ancestor shares (read-only, pinned): "Shared by <tenant> · v<version> · read-only".
 * - The owner's own entry while it is shared: "Shared with tenants below · v<version>".
 * - Anything else (including the own entry of a name that is also shared from
 *   above, which carries origin_tenant only to tell the two apart): null.
 *
 * `origin_tenant` is the holder's tenant ID; the console shows the ID the API
 * returns.
 */
import type { VersionedWorkflow } from './useWorkflows.ts'

export function originLabel(w: VersionedWorkflow): string | null {
  if (w.read_only || w.inherited) {
    const by = w.origin_tenant ?? 'a parent tenant'
    const version = w.shared_version ?? w.version
    return `Shared by ${by}${version ? ` · v${version}` : ''}${w.read_only ? ' · read-only' : ''}`
  }
  if (w.shared !== undefined) return `Shared with tenants below · v${w.shared.version}`
  return null
}
