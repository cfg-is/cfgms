// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

/*
 * Triggers page (/workflows/triggers, Issue #6490): TriggerPanel over every trigger of the
 * person's tenant. A workflow's Schedule tab needs a row in the workflow list; the triggers
 * of a library script (workflow script-run-<id>) and of a deleted workflow have none, so
 * this page is where they are managed.
 */
import { useNavigate } from 'react-router'
import { useRunTenant } from '../scripts/runTenant.ts'
import TriggerPanel from './TriggerPanel.tsx'
import './Workflow.css'

export default function TriggersView() {
  const navigate = useNavigate()
  const tenants = useRunTenant('')
  return (
    <>
      <div className="htitle">
        <h1>Triggers</h1>
        <p>
          All schedules and event triggers of your tenant, also those of library scripts and of workflows that are no
          longer in the list. To set up a new trigger of a library script, use Schedule or On event in the script&apos;s run panel.
        </p>
      </div>
      <section className="panel">
        <TriggerPanel
          tenantOptions={tenants.options}
          tenantsLoading={tenants.loading}
          tenantsError={tenants.error}
          rootOnly={tenants.rootOnly}
          onClose={() => {
            void navigate('/workflows')
          }}
        />
      </section>
    </>
  )
}
