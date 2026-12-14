// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * WorkflowPermissionsPanel (Epic #6900) — the permission list of the workflow
 * version the drawer shows: state (edited or received), the items a person set,
 * who set it, the content hash it is bound to, and what each step kind needs.
 * The owner tenant edits it (the tap is the central apiFetch step-up); a
 * version an ancestor shares down shows its owner's list read-only.
 *
 * Security A9.1: names, permission ids and set_by render as JSX text only.
 */
import { useCallback } from 'react'
import { VersionPermissionsSection } from '../permissions/VersionPermissionsSection.tsx'
import type { SetVersionPermissionsBody } from '../permissions/versionPermissions.ts'
import type { WorkflowTarget } from './useWorkflows.ts'
import {
  getWorkflowPermissions,
  setWorkflowPermissions,
  STEP_PERMISSION_RULES,
  type WorkflowVersionPermissions,
} from './workflowPermissions.ts'

export interface WorkflowPermissionsPanelProps {
  workflowName: string
  version: string
  /** The holder of the name, for a version listed with an origin. */
  target?: WorkflowTarget
  /** A version an ancestor shares down: its list is read, never set, here. */
  readOnly: boolean
}

function ContentHash(rec: WorkflowVersionPermissions) {
  return (
    <div>
      <span className="cfg-push-label">Content hash</span>{' '}
      <span className="mono2" data-testid="permissions-content-hash">
        {rec.content_hash}
      </span>
    </div>
  )
}

// Only a caller the controller says may set the list gets the editor.
function isEditable(rec: WorkflowVersionPermissions): boolean {
  return rec.editable
}

export default function WorkflowPermissionsPanel({
  workflowName,
  version,
  target,
  readOnly,
}: WorkflowPermissionsPanelProps) {
  const origin = target?.origin ?? ''
  const tenant = target?.tenant ?? ''
  const load = useCallback(
    (v: string) => getWorkflowPermissions(workflowName, v, { origin, tenant }),
    [workflowName, origin, tenant],
  )
  const save = useCallback(
    (v: string, body: SetVersionPermissionsBody) =>
      setWorkflowPermissions(workflowName, v, body, { origin, tenant }),
    [workflowName, origin, tenant],
  )
  return (
    <div className="cfg-push-panel" data-testid="workflow-permissions-panel">
      <div className="cfg-push-form">
        <div className="cfg-push-field">
          <span className="mut">
            A run of this version never does more than its list. A version whose list no person set
            runs only script steps and control flow. A script step reaches the API only with the items on
            both this list and the script version&apos;s list, plus the script basic set.
            {readOnly && ' This version is shared down to you: its owner sets the list.'}
          </span>
          <ul className="mut" data-testid="permissions-step-rules">
            {STEP_PERMISSION_RULES.map((r) => (
              <li key={r.steps}>
                {r.steps}: {r.needs}
              </li>
            ))}
          </ul>
        </div>
        <VersionPermissionsSection
          title={`Permissions for v${version}`}
          versionLabel="Workflow version"
          defaultVersion={version}
          versionEditable={false}
          readOnly={readOnly}
          canEdit={isEditable}
          load={load}
          save={save}
          renderExtra={ContentHash}
        />
      </div>
    </div>
  )
}
