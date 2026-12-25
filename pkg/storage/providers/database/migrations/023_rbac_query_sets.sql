-- SPDX-License-Identifier: AGPL-3.0-only
-- Migration 023: query sets and the query set of a role.
--
-- A role names the query set of its holders in rbac_roles.query_set_id. The
-- column has a default, so existing rows get 'minimal-technician' when it is
-- added. Custom query sets are rows of rbac_query_sets; the shipped sets are
-- defined in code and are never rows. fact_kinds and table_names are JSON
-- arrays. version rises with each change and guards against a lost update. A
-- name is unique in its tenant, ignoring letter case.
--
-- RLS on rbac_query_sets follows cfgms_upgrade_records: reads are permissive
-- without a tenant context and filtered when one is set; writes require the
-- tenant of the row and fail closed otherwise.
--
-- Applied in code by DatabaseSchemas.CreateRBACTables, called on every startup
-- (every statement is idempotent). This file documents the change for
-- operators; it is not executed by a migration runner.
--
-- Expand-only. A node of the previous version never names the new column or
-- table: its role inserts take the default and its role updates leave the
-- column as it is.

ALTER TABLE rbac_roles ADD COLUMN IF NOT EXISTS query_set_id VARCHAR(255) NOT NULL DEFAULT 'minimal-technician';

CREATE TABLE IF NOT EXISTS rbac_query_sets (
    id          TEXT NOT NULL PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    fact_kinds  JSONB NOT NULL DEFAULT '[]',
    table_names JSONB NOT NULL DEFAULT '[]',
    allow_raw   BOOLEAN NOT NULL DEFAULT FALSE,
    version     BIGINT NOT NULL,
    created_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT rbac_query_sets_tenant_key UNIQUE (tenant_id, id)
);

-- schema:new-table rbac_query_sets since=5
CREATE UNIQUE INDEX IF NOT EXISTS idx_rbac_query_sets_tenant_name ON rbac_query_sets (tenant_id, lower(name));

ALTER TABLE rbac_query_sets ENABLE ROW LEVEL SECURITY;
ALTER TABLE rbac_query_sets FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_read   ON rbac_query_sets;
DROP POLICY IF EXISTS rls_write  ON rbac_query_sets;
DROP POLICY IF EXISTS rls_update ON rbac_query_sets;
DROP POLICY IF EXISTS rls_delete ON rbac_query_sets;

CREATE POLICY rls_read ON rbac_query_sets FOR SELECT USING (
    coalesce(current_setting('app.current_tenant', true), '') = ''
    OR tenant_id = current_setting('app.current_tenant', true)
);
CREATE POLICY rls_write ON rbac_query_sets FOR INSERT WITH CHECK (
    tenant_id = current_setting('app.current_tenant', true)
);
CREATE POLICY rls_update ON rbac_query_sets FOR UPDATE
    USING (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
CREATE POLICY rls_delete ON rbac_query_sets FOR DELETE
    USING (tenant_id = current_setting('app.current_tenant', true));
