-- SPDX-License-Identifier: AGPL-3.0-only
-- Migration 020: durable fleet rolling-batch jobs (Epic #6568).
--
-- A fleet rolling-batch job (its resolved targets, its status and each step's
-- stewards, timestamps, failures and rollback reference) is kept in
-- cfgms_batch_jobs and cfgms_batch_job_steps so the job survives a controller
-- restart and is visible from every node of a cluster: a job created on one
-- node can be read and listed from another.
--
-- config holds the job's BatchJobConfig as JSON; targets, steward_ids and
-- failed_ids are JSON arrays of steward IDs (an empty list is stored as []).
-- pause_reason says who paused a paused job ('operator' or 'step_failed', empty
-- otherwise); control_actions is the JSON array of operator control actions
-- (action, actor, time), oldest first.
-- A step row carries its job's tenant_id, so the same tenant policies apply to
-- step rows as to job rows. There is no foreign key between the two tables:
-- the store writes a job and its steps in one transaction.
--
-- RLS on both tables follows cfgms_upgrade_records: reads are permissive
-- without a tenant context (by-ID lookup and the all-tenant admin listing,
-- using the NULL-safe form from migration 010) and filtered when one is set;
-- writes require the caller's tenant and fail closed otherwise.
--
-- The two listing indexes are the unique constraints of cfgms_batch_jobs,
-- (tenant_id, created_at, id) and (created_at, id). id is the primary key, so
-- both always hold; PostgreSQL builds their indexes together with the table.
-- A backward scan of each serves the newest-first listing (ORDER BY
-- created_at DESC, id DESC), per tenant and across tenants.
--
-- Applied in code by DatabaseSchemas.CreateBatchJobTables, called from
-- NewDatabaseBatchJobStore on every startup (every statement is idempotent).
-- This file documents the change for operators; it is not executed by a
-- migration runner.

CREATE TABLE IF NOT EXISTS cfgms_batch_jobs (
    id           TEXT NOT NULL PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    selector     TEXT NOT NULL,
    config       JSONB NOT NULL,
    targets      JSONB NOT NULL DEFAULT '[]',
    status       TEXT NOT NULL,
    pause_reason TEXT NOT NULL DEFAULT '',
    control_actions JSONB NOT NULL DEFAULT '[]',
    created_at   TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at   TIMESTAMP WITH TIME ZONE NOT NULL,
    initiated_by TEXT NOT NULL DEFAULT '',
    CONSTRAINT cfgms_batch_jobs_tenant_created_key UNIQUE (tenant_id, created_at, id),
    CONSTRAINT cfgms_batch_jobs_created_key UNIQUE (created_at, id)
);

-- A table created before pause_reason and control_actions existed gains them
-- here; both have defaults, so code that does not name them keeps working.
ALTER TABLE cfgms_batch_jobs ADD COLUMN IF NOT EXISTS pause_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE cfgms_batch_jobs ADD COLUMN IF NOT EXISTS control_actions JSONB NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS cfgms_batch_job_steps (
    job_id          TEXT NOT NULL,
    tenant_id       TEXT NOT NULL,
    step_index      INTEGER NOT NULL,
    status          TEXT NOT NULL,
    steward_ids     JSONB NOT NULL DEFAULT '[]',
    started_at      TIMESTAMP WITH TIME ZONE,
    completed_at    TIMESTAMP WITH TIME ZONE,
    failed_ids      JSONB NOT NULL DEFAULT '[]',
    rollback_job_id TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (job_id, step_index)
);

ALTER TABLE cfgms_batch_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE cfgms_batch_jobs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_read   ON cfgms_batch_jobs;
DROP POLICY IF EXISTS rls_write  ON cfgms_batch_jobs;
DROP POLICY IF EXISTS rls_update ON cfgms_batch_jobs;
DROP POLICY IF EXISTS rls_delete ON cfgms_batch_jobs;

CREATE POLICY rls_read ON cfgms_batch_jobs FOR SELECT USING (
    coalesce(current_setting('app.current_tenant', true), '') = ''
    OR tenant_id = current_setting('app.current_tenant', true)
);
CREATE POLICY rls_write ON cfgms_batch_jobs FOR INSERT WITH CHECK (
    tenant_id = current_setting('app.current_tenant', true)
);
CREATE POLICY rls_update ON cfgms_batch_jobs FOR UPDATE
    USING (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
CREATE POLICY rls_delete ON cfgms_batch_jobs FOR DELETE
    USING (tenant_id = current_setting('app.current_tenant', true));

ALTER TABLE cfgms_batch_job_steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE cfgms_batch_job_steps FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_read   ON cfgms_batch_job_steps;
DROP POLICY IF EXISTS rls_write  ON cfgms_batch_job_steps;
DROP POLICY IF EXISTS rls_update ON cfgms_batch_job_steps;
DROP POLICY IF EXISTS rls_delete ON cfgms_batch_job_steps;

CREATE POLICY rls_read ON cfgms_batch_job_steps FOR SELECT USING (
    coalesce(current_setting('app.current_tenant', true), '') = ''
    OR tenant_id = current_setting('app.current_tenant', true)
);
CREATE POLICY rls_write ON cfgms_batch_job_steps FOR INSERT WITH CHECK (
    tenant_id = current_setting('app.current_tenant', true)
);
CREATE POLICY rls_update ON cfgms_batch_job_steps FOR UPDATE
    USING (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
CREATE POLICY rls_delete ON cfgms_batch_job_steps FOR DELETE
    USING (tenant_id = current_setting('app.current_tenant', true));
