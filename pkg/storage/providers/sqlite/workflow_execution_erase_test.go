// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Every statement that changes or deletes a payload with a run signature leaves the file
// to be compacted. A write that brings the stored payload again, and one of a payload
// without a signature, does not.
func TestWorkflowExecutions_ReplacedSignaturesMarkTheFileForCompaction(t *testing.T) {
	ctx := context.Background()
	db, err := openAndInit(filepath.Join(t.TempDir(), "business.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := &SQLiteWorkflowExecutionStore{db: db}
	signed := []byte(`{"run_origin":{` + business.StoredRunSignatureMarker + `:{}}}`)
	nested := []byte(`{"run_origin":{"by":{"by":{` + business.StoredRunSignatureMarker + `:{}}}}}`)
	damaged := []byte(`{"run_origin":{` + business.StoredRunSignatureMarker + `:{`)
	plain := []byte(`{"run_origin":{}}`)
	var stored []byte // what "replace" expects to be stored
	key := business.WorkflowExecutionKey{TenantID: "tenant-x", ExecutionID: "e"}
	save := func(status string, payload []byte) {
		t.Helper()
		require.NoError(t, store.Save(ctx, &business.WorkflowExecutionRecord{
			TenantID: key.TenantID, ExecutionID: key.ExecutionID, Status: status, StartTime: time.Now(), Payload: payload,
		}))
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.Exec(query, args...)
		require.NoError(t, err)
	}
	marked := func() bool {
		t.Helper()
		n := compactionMarks(t, db)
		exec(`DELETE FROM script_run_text_erase`)
		return n == 1
	}

	for name, write := range map[string]func(){
		"save":   func() { save("running", plain) },
		"update": func() { exec(`UPDATE workflow_executions SET payload = ?`, plain) },
		"replace": func() {
			require.NoError(t, store.ReplaceExecutionPayload(ctx, key, stored, plain))
		},
		"insert or replace": func() {
			exec(`INSERT OR REPLACE INTO workflow_executions (tenant_id, execution_id, payload) VALUES (?, ?, ?)`,
				key.TenantID, key.ExecutionID, plain)
		},
		"delete": func() { exec(`DELETE FROM workflow_executions`) },
		"prune": func() {
			exec(`UPDATE workflow_executions SET status = 'completed'`)
			require.False(t, marked(), "the payload stays as it is")
			_, err := store.Prune(ctx, key.TenantID, 0)
			require.NoError(t, err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			exec(`DELETE FROM workflow_executions`)
			marked()
			for _, old := range [][]byte{nested, damaged, signed} {
				stored = old
				save("running", old)
				require.False(t, marked(), "a new record replaces nothing")
				save("running", old)
				require.False(t, marked(), "the payload stays as it is")
				write()
				assert.True(t, marked(), "%s", old)
				exec(`DELETE FROM workflow_executions`)
				marked()
			}
			for _, unsigned := range []string{
				`{"error":"older"}`,
				`{"run_origin":{"kind":"person"},"step_results":{"run_signature":{"output":{"run_signature":"x"}}}}`,
				`{"current_step":"run_signature"}`,
			} {
				save("running", []byte(unsigned))
				write()
				assert.False(t, marked(), "no signature was replaced: %s", unsigned)
				exec(`DELETE FROM workflow_executions`)
				marked()
			}
		})
	}
}
