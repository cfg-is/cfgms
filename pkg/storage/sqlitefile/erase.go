// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlitefile

import "fmt"

// EraseTablesDDL creates two tables of at most one row. script_run_text_erase has its row
// while the database file still has to be compacted, so that nothing is left of replaced
// values in the space SQLite no longer uses. The previous version of the controller reads
// compacted as a boolean: it is 0 or 1. script_run_text_replaced has its row when a value
// was replaced since the last compaction began. Every store that marks the file or compacts
// it creates the tables, because any of them may open the file first or alone.
const EraseTablesDDL = `CREATE TABLE IF NOT EXISTS script_run_text_erase (
	id        INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
	compacted INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS script_run_text_replaced (
	id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1)
)`

// MarkForCompaction records that the database file has to be compacted. It has no conflict
// clause, because in a trigger that of the outer statement would take its place.
const MarkForCompaction = `UPDATE script_run_text_erase SET compacted = 0;
	INSERT INTO script_run_text_erase (id, compacted)
		SELECT 1, 0 WHERE NOT EXISTS (SELECT 1 FROM script_run_text_erase);
	INSERT INTO script_run_text_replaced (id)
		SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM script_run_text_replaced);`

// EraseTriggersDDL returns the SQL triggers that run MarkForCompaction when a value of
// column that is neither empty nor starts with sealedPrefix is replaced or deleted, by
// whatever statement. INSERT OR REPLACE runs no delete trigger, so replacing a row that way
// has its own. The arguments go into the statements as they are: constants only.
func EraseTriggersDDL(table, idColumn, column, sealedPrefix string) []string {
	unsealed := func(value string) string {
		return fmt.Sprintf("length(%[1]s) > 0 AND substr(CAST(%[1]s AS BLOB), 1, %[2]d) <> CAST('%[3]s' AS BLOB)",
			value, len(sealedPrefix), sealedPrefix)
	}
	body := "\nBEGIN\n\t" + MarkForCompaction + "\nEND"
	return []string{
		fmt.Sprintf("CREATE TRIGGER IF NOT EXISTS %[1]s_erase_on_update AFTER UPDATE OF %[2]s ON %[1]s\nWHEN ", table, column) +
			unsealed("OLD."+column) + body,
		fmt.Sprintf("CREATE TRIGGER IF NOT EXISTS %[1]s_erase_on_replace BEFORE INSERT ON %[1]s\n"+
			"WHEN EXISTS (SELECT 1 FROM %[1]s WHERE %[2]s = NEW.%[2]s AND ", table, idColumn) + unsealed(column) + ")" + body,
		fmt.Sprintf("CREATE TRIGGER IF NOT EXISTS %[1]s_erase_on_delete AFTER DELETE ON %[1]s\nWHEN ", table) +
			unsealed("OLD."+column) + body,
	}
}
