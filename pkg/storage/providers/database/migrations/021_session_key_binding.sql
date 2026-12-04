-- SPDX-License-Identifier: AGPL-3.0-only
-- Migration 021: device key binding for sessions (ADR-014 Amendment 1, Issue #6648).
--
-- key_thumbprint and key_algorithm on session_token_store record the device key a
-- session is bound to (the thumbprint of the public key and its algorithm name), set
-- once when the session is issued and never changed. session_proof_ids records the
-- one-time proof IDs the controller has accepted: proof_id is an opaque digest and
-- expires_at the time until which the id counts as used. A reservation inserts the id,
-- or takes over a row whose expiry has passed, in one statement, so of two requests
-- carrying the same proof on any node exactly one succeeds. Expired rows are removed
-- by the store itself. The table holds no tenant data and has no row-level security.
--
-- The controller applies the same statements at startup via
-- DatabaseSchemas.BackfillSessionTokenStoreContinuity and
-- DatabaseSchemas.CreateSessionProofIDsTable (schemas.go). This file is for operators
-- who provision schema out-of-band. Every statement is idempotent.
--
-- Expand-only. A node of the previous version never names the two columns: its updates
-- leave them untouched, but a token rotation it performs writes the new row without the
-- key, and it never asks for a proof. A session with a key is therefore only protected
-- once every node runs this version; a node of this version refuses a session whose
-- stored key differs from the one it holds in memory. Rows without a key read as ''.

ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS key_thumbprint TEXT NOT NULL DEFAULT '';
ALTER TABLE session_token_store ADD COLUMN IF NOT EXISTS key_algorithm TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS session_proof_ids (
    proof_id   TEXT NOT NULL PRIMARY KEY,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);
