// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlitefile

import (
	"fmt"
	"strings"
)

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
// column that is neither empty nor starts with sealedPrefix is replaced or deleted, unless
// a statement moves a row over another one by changing its key. INSERT OR REPLACE runs no
// delete trigger, so replacing a row that way has its own. The arguments go into the
// statements as they are: constants only.
func EraseTriggersDDL(table, idColumn, column, sealedPrefix string) []string {
	unsealed := func(value string) string {
		return fmt.Sprintf("length(%[1]s) > 0 AND substr(CAST(%[1]s AS BLOB), 1, %[2]d) <> CAST('%[3]s' AS BLOB)",
			value, len(sealedPrefix), sealedPrefix)
	}
	return eraseTriggers(table, table, column, idColumn+" = NEW."+idColumn,
		unsealed("OLD."+column), unsealed(column), unsealed("OLD."+column))
}

// EraseMarkedTriggersDDL returns the SQL triggers that run MarkForCompaction when a value
// of column that contains the bytes of marker inside the part of its JSON that within
// selects is changed or deleted. The rest of the value may contain marker without a mark,
// else a file would be compacted for it again and again; a value that is no JSON is looked
// at as a whole. An update that leaves the value as it is marks nothing, nor does an insert
// that brings the stored value again; an insert with another value marks the file also when
// its conflict clause then keeps the row. name starts the names of the triggers, so that a
// table can have more than one set. keyColumns are the primary key of the table; a
// statement that moves a row over another one by changing its key is not seen. The
// arguments go into the statements as they are: constants only.
func EraseMarkedTriggersDDL(name, table string, keyColumns []string, column, marker string, within func(json string) string) []string {
	holds := func(value string) string {
		contains := "instr(CAST(%s AS BLOB), CAST('" + marker + "' AS BLOB)) > 0"
		return "(CASE WHEN NOT " + fmt.Sprintf(contains, value) + " THEN 0" +
			" WHEN json_valid(CAST(" + value + " AS TEXT)) THEN " +
			fmt.Sprintf(contains, "("+within("CAST("+value+" AS TEXT)")+")") +
			" ELSE 1 END)"
	}
	differs := func(old string) string {
		return fmt.Sprintf("CAST(%s AS BLOB) IS NOT CAST(NEW.%s AS BLOB)", old, column)
	}
	match := make([]string, len(keyColumns))
	for i, key := range keyColumns {
		match[i] = key + " = NEW." + key
	}
	return eraseTriggers(name, table, column, strings.Join(match, " AND "),
		holds("OLD."+column)+" AND "+differs("OLD."+column),
		holds(column)+" AND "+differs(column),
		holds("OLD."+column))
}

// JSONFields returns the SQL expression for the texts of the given top-level fields of the
// JSON object json, one after the other. A field that is missing is empty.
func JSONFields(json string, fields ...string) string {
	texts := make([]string, len(fields))
	for i, field := range fields {
		texts[i] = "coalesce(json_extract(" + json + ", '$." + field + "'), '')"
	}
	return strings.Join(texts, " || ")
}

// eraseTriggers returns the triggers, their names starting with name, that run
// MarkForCompaction on an update of column when updated holds, on an insert over a row
// (one that sameRow selects) for which replaced holds, and on the delete of a row when
// deleted holds.
func eraseTriggers(name, table, column, sameRow, updated, replaced, deleted string) []string {
	body := "\nBEGIN\n\t" + MarkForCompaction + "\nEND"
	return []string{
		fmt.Sprintf("CREATE TRIGGER IF NOT EXISTS %[3]s_erase_on_update AFTER UPDATE OF %[2]s ON %[1]s\nWHEN ", table, column, name) +
			updated + body,
		fmt.Sprintf("CREATE TRIGGER IF NOT EXISTS %[3]s_erase_on_replace BEFORE INSERT ON %[1]s\n"+
			"WHEN EXISTS (SELECT 1 FROM %[1]s WHERE %[2]s AND ", table, sameRow, name) + replaced + ")" + body,
		fmt.Sprintf("CREATE TRIGGER IF NOT EXISTS %[2]s_erase_on_delete AFTER DELETE ON %[1]s\nWHEN ", table, name) +
			deleted + body,
	}
}
