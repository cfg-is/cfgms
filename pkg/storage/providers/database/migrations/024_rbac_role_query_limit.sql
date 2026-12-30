-- SPDX-License-Identifier: AGPL-3.0-only
-- Migration 024: the query limit of a role.
--
-- A role names in rbac_roles.query_limit how many fleet questions one holder may
-- ask in a minute. The column has a default, so existing rows get 60 when it is
-- added.
--
-- Applied in code by DatabaseSchemas.CreateRBACTables, called on every startup
-- (the statement is idempotent). This file documents the change for operators;
-- it is not executed by a migration runner.
--
-- Expand-only. A node of the previous version never names the new column: its
-- role inserts take the default and its role updates leave the column as it is.

ALTER TABLE rbac_roles ADD COLUMN IF NOT EXISTS query_limit INTEGER NOT NULL DEFAULT 60;
