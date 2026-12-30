-- SPDX-License-Identifier: AGPL-3.0-only
-- Migration 024: openings of a query set.
--
-- rbac_query_sets.openings is a JSON array of the signed decisions that let a set
-- read a risky osquery table. The column has a default, so existing rows have no
-- opening when it is added.
--
-- Applied in code by DatabaseSchemas.CreateRBACTables, called on every startup
-- (the statement is idempotent). This file documents the change for operators; it
-- is not executed by a migration runner.
--
-- Expand-only. A node of the previous version never names the column: its inserts
-- take the default and its updates leave the column as it is.

ALTER TABLE rbac_query_sets ADD COLUMN IF NOT EXISTS openings JSONB NOT NULL DEFAULT '[]';
