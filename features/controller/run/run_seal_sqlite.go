// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"fmt"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// SealedTextAllowed implements business.ScriptRunTextUpgradeStore: one controller owns the database.
func (s *RunStoreSQL) SealedTextAllowed(context.Context) (bool, error) { return true, nil }

// AllowSealedText implements business.ScriptRunTextUpgradeStore.
func (s *RunStoreSQL) AllowSealedText(context.Context) (bool, error) { return true, nil }

// ListUnsealedText implements business.ScriptRunTextUpgradeStore.
func (s *RunStoreSQL) ListUnsealedText(ctx context.Context, afterRunID string, limit int) ([]business.ScriptRunText, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT run_id, tenant_id, inline_content FROM script_runs
		WHERE run_id > ? AND inline_content <> '' AND substr(inline_content, 1, ?) <> ?
		ORDER BY run_id LIMIT ?`, afterRunID, len(business.SealedScriptRunTextPrefix), business.SealedScriptRunTextPrefix, limit)
	if err != nil {
		return nil, fmt.Errorf("run store: list command texts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var texts []business.ScriptRunText
	for rows.Next() {
		var t business.ScriptRunText
		if err := rows.Scan(&t.RunID, &t.TenantID, &t.Text); err != nil {
			return nil, fmt.Errorf("run store: scan command text: %w", err)
		}
		texts = append(texts, t)
	}
	return texts, rows.Err()
}

// ReplaceText implements business.ScriptRunTextUpgradeStore. Like every write that
// replaces a text that is not encrypted, it leaves the database file to be compacted
// (sqlitefile.EraseTriggersDDL).
func (s *RunStoreSQL) ReplaceText(ctx context.Context, runID, old, sealed string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE script_runs SET inline_content = ?
		WHERE run_id = ? AND inline_content = ?`, sealed, runID, old); err != nil {
		return fmt.Errorf("run store: replace command text: %w", err)
	}
	return nil
}
