// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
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
	const marker = business.StoredRunSignatureMarker
	testReplacedPayloadsMarkTheFile(t, []string{
		`{"run_origin":{"by":{"by":{` + marker + `:{}}}}}`,
		`{"run_origin":{` + marker + `:{`,
		`{"run_origin":{` + marker + `:{}}}`,
	}, []string{
		`{"error":"older"}`,
		`{"run_origin":{"kind":"person"},"step_results":{"run_signature":{"output":{"run_signature":"x"}}}}`,
		`{"current_step":"run_signature"}`,
	})
}

// The same holds for a payload with an older error text, in any field that the background
// cleanup shortens.
// The triggers of all the markers are the same but for their marker, and all of them are
// in the database together. So one marker takes every payload, and each other one takes one
// payload of each kind.
func TestWorkflowExecutions_ReplacedErrorTextsMarkTheFileForCompaction(t *testing.T) {
	for i, marker := range business.StoredErrorValueMarkers {
		t.Run(marker, func(t *testing.T) {
			marking := []string{
				`{"step_results":{"a":{"output":1},"b":{"error":"` + marker + `x"}}}`,
				`{"error":"step a: ` + marker + `x"}`,
				`{"error_details":{"child_errors":[{"cause_message":"` + marker + `x"}]}}`,
				`{"step_results":{"b":{"error_details":{"details":{"try_catch_error":"` + marker + `x"}}}}}`,
				`{"step_results":{"b":{"retry_attempts":[{"error":null},{"error":{"message":"` + marker + `x"}}]}}}`,
				`{"error":"` + marker + `x`,
			}
			others := []string{
				`{"step_results":{"a":{"output":{"error":"` + marker + `x"}}}}`,
				`{"step_results":{"a":"` + marker + `x"}}`,
				`{"current_step":"` + marker + `"}`,
				`{"error":"unable to parse expression as written: x"}`,
				`{"error":"template render error in step text: x"}`,
				`{"error":"API operation failed, reason: x; invalid HTTP method (want x)"}`,
				`{"error":"set_ha_role in step x; move_resource_to_cluster in step x"}`,
				`{"error":"tenant_id is not the execution's authenticated tenant x"}`,
				`{"error":"the targets name a device x; the targets input is not a device selector (x)"}`,
				`{"error":null,"step_results":null}`,
			}
			if i > 0 {
				marking, others = marking[:1], others[:1]
			}
			testReplacedPayloadsMarkTheFile(t, marking, others)
		})
	}
}

// testReplacedPayloadsMarkTheFile runs each statement that changes or deletes a stored
// payload over each of marking, which leaves the file to be compacted, and each of
// others, which does not.
func testReplacedPayloadsMarkTheFile(t *testing.T, marking, others []string) {
	t.Helper()
	ctx := context.Background()
	// The triggers are the same in memory, and thousands of commits to a file take minutes.
	db, err := openAndInit(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := &SQLiteWorkflowExecutionStore{db: db}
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

	reset := func() {
		t.Helper()
		exec(`DELETE FROM workflow_executions`)
		exec(`DELETE FROM script_run_text_erase`)
	}

	t.Run("nothing replaced", func(t *testing.T) {
		reset()
		for _, payload := range marking {
			save("running", []byte(payload))
			require.False(t, marked(), "a new record replaces nothing: %s", payload)
			save("running", []byte(payload))
			require.False(t, marked(), "the payload stays as it is: %s", payload)
			reset()
		}
	})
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
			reset()
			for _, payload := range marking {
				stored = []byte(payload)
				save("running", stored)
				write()
				assert.True(t, marked(), "%s", payload)
				reset()
			}
			for _, payload := range others {
				stored = []byte(payload)
				save("running", stored)
				write()
				assert.False(t, marked(), "nothing to erase was replaced: %s", payload)
				reset()
			}
		})
	}
}
