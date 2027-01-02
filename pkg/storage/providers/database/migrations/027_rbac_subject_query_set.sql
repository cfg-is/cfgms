-- SPDX-License-Identifier: AGPL-3.0-only
-- Migration 027: the own query set of a subject.
--
-- The subject of an account names in rbac_subjects.query_set_id the query set
-- that decides what the account may ask, in place of the sets of its roles. The
-- column has an empty default, which is no set, so existing rows keep the sets
-- of their roles.
--
-- Applied in code by DatabaseSchemas.CreateRBACTables, called on every startup
-- (the statement is idempotent). This file documents the change for operators;
-- it is not executed by a migration runner.
--
-- Expand-only. A node of the previous version never names the new column: its
-- subject inserts take the default and its subject updates leave the column as it
-- is. Such a node does not apply the own set when it answers a question.

ALTER TABLE rbac_subjects ADD COLUMN IF NOT EXISTS query_set_id TEXT NOT NULL DEFAULT '';
