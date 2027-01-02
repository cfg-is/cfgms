// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Scripts view (Issue #2988) — the /scripts route entry point.
 * Fetches GET /api/v1/scripts, renders a library table, and opens RunPanel
 * when an operator selects a script row.
 *
 * The Approvals toggle opens the library mode, pending changes and per-version
 * approvals below the table (Issue #5856).
 *
 * Security A9.1: script names and descriptions are untrusted-origin data.
 * Every value reaches the DOM as a JSX text node — never dangerouslySetInnerHTML.
 *
 * "Publish a script version" opens PublishPanel above the list, whatever the list
 * answered: script:publish does not include reading the library.
 */
import { useState } from 'react'
import { formatScriptVersion, useScriptList, type ScriptMetadata } from './useScripts.ts'
import RunPanel from './RunPanel.tsx'
import PublishPanel from './PublishPanel.tsx'
import ScriptPrivilegePanel from './ScriptPrivilegePanel.tsx'
import ScriptApprovalPanel from './ScriptApprovalPanel.tsx'
import LibraryModePanel from './LibraryModePanel.tsx'
import { useScriptApprovals } from './useScriptApprovals.ts'
import RunsView from './RunsView.tsx'
import ErrorCard from '../shell/ErrorCard.tsx'

function LoadingRows() {
  return (
    <div data-testid="scripts-loading" aria-label="Loading scripts">
      {Array.from({ length: 4 }, (_, i) => (
        <div className="skrow" key={i}>
          <span className="skel" style={{ width: '45%' }} />
          <span className="skel" style={{ width: '20%' }} />
          <span className="skel" style={{ width: '55%' }} />
        </div>
      ))}
    </div>
  )
}

function ScriptsEmpty() {
  return (
    <div className="notice empty" data-testid="scripts-empty">
      <div className="ic">◍</div>
      <h3>No scripts in the library</h3>
      <p>The script library is empty. Add a script with “Publish a script version” on the Scripts page.</p>
    </div>
  )
}

function ScriptRow({
  script,
  selected,
  onClick,
}: {
  script: ScriptMetadata
  selected: boolean
  onClick: () => void
}) {
  return (
    <tr
      className={selected ? 'selected' : ''}
      onClick={onClick}
      data-testid="script-row"
    >
      <td>
        <span className="nm">{script.name}</span>
      </td>
      <td>
        <span className="mono2">{formatScriptVersion(script.version) ?? '—'}</span>
      </td>
      <td>
        <span className="mut">{script.description || '—'}</span>
      </td>
      <td>
        <span className="mono2">{script.shell || '—'}</span>
      </td>
      <td className="c-spacer" />
    </tr>
  )
}

// Mounted only while the approvals toggle is on, so the library mode and the
// approval lists are fetched when an admin asks for them.
function ApprovalsSection({ scriptId }: { scriptId: string | null }) {
  const approvals = useScriptApprovals()
  return (
    <>
      <LibraryModePanel kind="script" onChanged={approvals.retry} />
      <ScriptApprovalPanel approvals={approvals} scriptId={scriptId} />
    </>
  )
}

export default function ScriptsView() {
  const { scripts, loading, error, refreshError, retry, refresh } = useScriptList()
  // The selected script is read from the current list, so the panels get a new version.
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const selectedScript = scripts.find((s) => s.id === selectedId) ?? null
  // The publish form while it is open; `from` is the script it opens a new version of.
  const [publishForm, setPublishForm] = useState<{ from: ScriptMetadata | null } | null>(null)
  // How often each script was published here, or may have been. The run panel reads its state again when it rises.
  const [publishes, setPublishes] = useState<ReadonlyMap<string, number>>(new Map())
  // The version the open publish form's script has in the list now.
  const source = publishForm?.from ?? null
  const sourceVersion =
    source === null
      ? null
      : formatScriptVersion(scripts.find((s) => s.id === source.id)?.version ?? source.version)
  const [showHistory, setShowHistory] = useState(false)
  // The tenant of the last run started here: Run history opens on it.
  const [lastRunTenant, setLastRunTenant] = useState('')
  const [showApprovals, setShowApprovals] = useState(false)
  // A person with workflow:execute and not script:admin reads the run-pick view: they pick and run a
  // script, and the administrator's panels (approvals, privilege and permission list) are not offered.
  const runPickOnly = scripts.some((s) => s.run_pick)

  function handleRowClick(script: ScriptMetadata) {
    setSelectedId((prev) => (prev === script.id ? null : script.id))
    setShowHistory(false)
  }

  function handlePublished(id: string) {
    // Counted by id: the selection may have changed while the publish was under way.
    setPublishes((prev) => new Map(prev).set(id, (prev.get(id) ?? 0) + 1))
    refresh()
  }

  return (
    <>
      <div className="htitle">
        <h1>Scripts</h1>
        <p>Browse the script library and run scripts against stewards or fleet selections.</p>
      </div>

      <section className="panel">
        <div className="ptool">
          <button
            type="button"
            className={showHistory ? 'wf-btn' : 'wf-btn-secondary'}
            onClick={() => {
              setShowHistory((v) => !v)
              setSelectedId(null)
            }}
            data-testid="toggle-history-btn"
          >
            {showHistory ? 'Close history' : 'Run history'}
          </button>
          <button
            type="button"
            className="wf-btn-secondary"
            disabled={publishForm !== null}
            onClick={() => setPublishForm({ from: null })}
          >
            Publish a script version
          </button>
          {selectedScript !== null && publishForm === null && (
            <button
              type="button"
              className="wf-btn-secondary"
              onClick={() => setPublishForm({ from: selectedScript })}
            >
              Publish a new version of {selectedScript.name}
            </button>
          )}
          {!runPickOnly && (
            <button
              type="button"
              className={showApprovals ? 'wf-btn' : 'wf-btn-secondary'}
              onClick={() => setShowApprovals((v) => !v)}
              data-testid="toggle-approvals-btn"
            >
              {showApprovals ? 'Close approvals' : 'Approvals'}
            </button>
          )}
          {!loading && error === null && (
            <span className="cnt" data-testid="script-count">
              {scripts.length} script{scripts.length !== 1 ? 's' : ''}
            </span>
          )}
        </div>

        {publishForm !== null && (
          <PublishPanel
            from={publishForm.from}
            listedVersion={sourceVersion}
            onClose={() => setPublishForm(null)}
            onPublished={handlePublished}
          />
        )}

        {showHistory && <RunsView initialTenant={lastRunTenant} />}

        {refreshError !== null && (
          <div className="ptool" role="alert" data-testid="scripts-refresh-error">
            <span className="cfg-validation-err">
              The list could not be read again, so it may be out of date: {refreshError}
            </span>
            <button type="button" className="wf-btn-secondary" onClick={refresh}>
              Try again
            </button>
          </div>
        )}

        {loading ? (
          <LoadingRows />
        ) : error !== null ? (
          <ErrorCard heading="Couldn't load scripts" detail={error} onRetry={retry} />
        ) : scripts.length === 0 ? (
          <ScriptsEmpty />
        ) : (
          <table className="tbl" data-testid="scripts-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Version</th>
                <th>Description</th>
                <th>Shell</th>
                <th className="c-spacer" aria-hidden="true" />
              </tr>
            </thead>
            <tbody>
              {scripts.map((s) => (
                <ScriptRow
                  key={s.id}
                  script={s}
                  selected={selectedId === s.id}
                  onClick={() => handleRowClick(s)}
                />
              ))}
            </tbody>
          </table>
        )}
      </section>

      {selectedScript !== null && (
        <RunPanel
          script={selectedScript}
          publishSeq={publishes.get(selectedScript.id) ?? 0}
          onClose={() => setSelectedId(null)}
          onStarted={setLastRunTenant}
        />
      )}

      {selectedScript !== null && !selectedScript.run_pick && (
        <ScriptPrivilegePanel key={selectedScript.id} script={selectedScript} />
      )}

      {showApprovals && !runPickOnly && <ApprovalsSection scriptId={selectedScript?.id ?? null} />}
    </>
  )
}
