-- SPDX-License-Identifier: AGPL-3.0-only
-- Migration 022: claims of schedule due times (Issue #6490).
--
-- Every controller node arms every schedule and the holder of the scheduler lease fires.
-- claimed_through_us is the time, in Unix microseconds, through which the due times of a
-- trigger's schedule are claimed: a node claims a due time in one statement before it
-- fires, so a node that takes the lease later does not fire it again. The row is removed
-- with its trigger. The table holds no tenant data and has no row-level security.
--
-- The controller applies the same statement at startup via
-- DatabaseSchemas.CreateTriggerScheduleClaimsTable (schemas.go). This file is for
-- operators who provision schema out-of-band. The statement is idempotent.
--
-- Expand-only. A node of the previous version never names the table: it fires without a
-- claim, so a takeover between the two versions can fire the last due time again, and a
-- trigger it deletes leaves its row behind, which no later trigger is held back by.

CREATE TABLE IF NOT EXISTS cfgms_trigger_schedule_claims (
    trigger_id         TEXT NOT NULL PRIMARY KEY,
    claimed_through_us BIGINT NOT NULL
);
