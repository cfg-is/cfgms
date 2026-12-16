// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The permission list of one workflow version (Epic #6900).
 *
 *   GET /api/v1/workflows/{name}/versions/{version}/permissions   workflow:read, no tap
 *   PUT /api/v1/workflows/{name}/versions/{version}/permissions   workflow:write, presence tap
 *
 * The GET reads a version the caller sees, a shared-down one included (?origin=
 * names the holder); only the owner tenant sets a list. A run of the version
 * never does more than its list.
 */
import {
  fetchVersionPermissions,
  parseVersionPermissionsCore,
  putVersionPermissions,
  type SetVersionPermissionsBody,
  type VersionPermissionsCore,
} from '../permissions/versionPermissions.ts'
import { workflowQuery, type WorkflowTarget } from './useWorkflows.ts'

/** The permission list of one workflow version; content_hash is the body it is bound to. */
export interface WorkflowVersionPermissions extends VersionPermissionsCore {
  workflow_id: string
  content_hash: string
  /** The caller may set this list: its own tenant's version, and workflow:write held. */
  editable: boolean
}

/** Validates the record; null when any required field is malformed. */
export function parseWorkflowVersionPermissions(value: unknown): WorkflowVersionPermissions | null {
  if (typeof value !== 'object' || value === null) return null
  const r = value as Record<string, unknown>
  if (typeof r.workflow_id !== 'string' || typeof r.content_hash !== 'string') return null
  if (r.editable !== undefined && typeof r.editable !== 'boolean') return null
  const core = parseVersionPermissionsCore(r)
  return core === null
    ? null
    : {
        workflow_id: r.workflow_id,
        content_hash: r.content_hash,
        editable: r.editable === true,
        ...core,
      }
}

function permissionsPath(name: string, version: string, target?: WorkflowTarget): string {
  return `/api/v1/workflows/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}/permissions${workflowQuery(target)}`
}

export async function getWorkflowPermissions(
  name: string,
  version: string,
  target?: WorkflowTarget,
): Promise<WorkflowVersionPermissions> {
  return fetchVersionPermissions(
    permissionsPath(name, version, target),
    parseWorkflowVersionPermissions,
  )
}

export async function setWorkflowPermissions(
  name: string,
  version: string,
  body: SetVersionPermissionsBody,
  target?: WorkflowTarget,
): Promise<WorkflowVersionPermissions> {
  return putVersionPermissions(
    permissionsPath(name, version, target),
    body,
    parseWorkflowVersionPermissions,
  )
}

/** What each step kind needs, as the controller enforces it (features/workflow/step_permissions.go). */
export const STEP_PERMISSION_RULES: ReadonlyArray<{ steps: string; needs: string }> = [
  { steps: 'set_ha_role', needs: 'steward:write-config' },
  { steps: 'move_resource_to_cluster', needs: 'steward:write-config and cluster:write-policy' },
  {
    steps: 'workflow, composite, error_workflow',
    needs: 'workflow:execute (the child runs under its own list)',
  },
  { steps: 'query_ring_health', needs: 'steward:list' },
  { steps: 'task', needs: 'workflow:run-module' },
  { steps: 'http, api, webhook', needs: 'workflow:call-external' },
  { steps: 'notify', needs: 'workflow:notify' },
  { steps: 'approval', needs: 'workflow:create-approval' },
  { steps: 'script and control flow', needs: 'nothing' },
]
