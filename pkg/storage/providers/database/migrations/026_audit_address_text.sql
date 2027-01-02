-- SPDX-License-Identifier: AGPL-3.0-only
-- Migration 026: the text of the address of an audit entry.
--
-- audit_entries.ip_address holds an address, and PostgreSQL gives it back in one
-- spelling. The checksum of an entry covers the text. ip_address_text holds that
-- text when it is no address or is in another spelling, and is NULL otherwise, also when
-- the entry has no address.
--
-- Applied in code by DatabaseSchemas.CreateAuditEntriesTable, called on every
-- startup (the statement is idempotent). This file documents the change for
-- operators; it is not executed by a migration runner.
--
-- Expand-only. A node of the previous version never names the new column: its
-- inserts leave it NULL, and it reads the address from ip_address.

ALTER TABLE audit_entries ADD COLUMN IF NOT EXISTS ip_address_text TEXT;
