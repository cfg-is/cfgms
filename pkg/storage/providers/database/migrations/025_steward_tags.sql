-- SPDX-License-Identifier: AGPL-3.0-only
-- Migration 025: operator-assigned steward tags (Issue #7477).
--
-- cfgms_steward_tags holds the tags of one steward as a JSON array, shared by every
-- controller node. cfgms_steward_tag_carryovers records each source whose tags were
-- carried over into the table, so that a source is carried over only once. Neither table
-- has a tenant column or row-level security: an entry is keyed by steward ID, and
-- code that shows or changes one for a user authorizes that user for the steward first.
--
-- A controller in cluster mode applies the same statements at startup via
-- DatabaseSchemas.CreateStewardTagTables (schemas.go). This file is for operators who
-- provision schema out-of-band. Every statement is idempotent.
--
-- Expand-only. A node of the previous version never names either table.

CREATE TABLE IF NOT EXISTS cfgms_steward_tags (
    steward_id TEXT NOT NULL PRIMARY KEY,
    tags       JSONB NOT NULL DEFAULT '[]',
    changed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS cfgms_steward_tag_carryovers (
    source     TEXT NOT NULL PRIMARY KEY,
    steward_id TEXT NOT NULL,
    carried_at TIMESTAMPTZ NOT NULL
);
