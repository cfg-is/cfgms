// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * The result step of the publish form: what was published, what it may do and
 * what it needs before it runs, with the permission editor opened on the
 * published version on request.
 */
import { useState } from 'react'
import { OwnTenant, PublishTexts } from './PublishReview.tsx'
import { ScriptPermissionsSection } from './ScriptPrivilegePanel.tsx'
import type { PublishResult as Result } from './publishScript.ts'

export default function PublishResult({
  result,
  signed,
  tenantLabel,
}: {
  result: Result
  signed: boolean
  tenantLabel: string
}) {
  const [showPermissions, setShowPermissions] = useState(false)
  return (
    <div data-testid="publish-result">
      <p role="status">
        {result.created
          ? `Published script ${result.script_id} version ${result.version}.`
          : `Script ${result.script_id} version ${result.version} was already published. Nothing changed.`}
      </p>
      <dl className="publish-facts">
        <dt className="cfg-push-label">Script id</dt>
        <dd className="mono2">{result.script_id}</dd>
        <dt className="cfg-push-label">Version</dt>
        <dd className="mono2">{result.version}</dd>
        <dt className="cfg-push-label">Content hash</dt>
        <dd className="mono2">{result.content_hash}</dd>
        <dt className="cfg-push-label">Approval hash</dt>
        <dd className="mono2">{result.approval_hash}</dd>
      </dl>
      <OwnTenant label={tenantLabel} />
      <PublishTexts signed={signed} />
      {!result.created && <p>API permissions already set on this stored version still apply.</p>}
      {showPermissions ? (
        <div className="cfg-push-field">
          <ScriptPermissionsSection scriptId={result.script_id} version={result.version} />
        </div>
      ) : (
        <div className="cfg-push-actions">
          <button type="button" className="cfg-btn-secondary" onClick={() => setShowPermissions(true)}>
            API permissions of this version
          </button>
        </div>
      )}
    </div>
  )
}
