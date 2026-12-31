// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package interfaces

import "context"

// StoredEntryEdit changes entries that a provider has stored.
//
// Both functions may be called more than once for the same entry, also when the
// entry is not rewritten in the end, so they must only depend on their argument.
// A nil function changes nothing.
type StoredEntryEdit struct {
	// Entry changes entry.Message and entry.Fields in place and reports whether
	// it did. Changes to other parts of the entry are not stored. Numbers in
	// Fields are json.Number.
	Entry func(entry *LogEntry) (changed bool)
	// Damaged returns the changed text of a stored line that is no readable
	// entry, such as one cut off when the process ended.
	Damaged func(line string) (edited string, changed bool)
}

// StoredEntryEditor is implemented by a LoggingProvider that can change stored
// entries.
type StoredEntryEditor interface {
	// EditStored returns a function that makes one pass over the stored entries
	// and returns how many it changed. A later call of that function leaves out
	// files that have not changed since an earlier call completed them.
	//
	// The count is valid also when err is not nil: a pass goes on after a file
	// that fails, and err joins the errors of all such files. A pass ends early,
	// with an error, when ctx ends or the provider is closed. The function is
	// safe for concurrent use; its passes run one after another.
	EditStored(edit StoredEntryEdit) (pass func(ctx context.Context) (changed int, err error))
}
