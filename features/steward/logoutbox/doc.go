// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package logoutbox is a bounded store of log entries with one writer and one
// reader. The disk form (OpenWriter, OpenReader) lets the two live in different
// processes; the memory form (NewMemory) is for a process that may not write to
// disk. The launcher imports this package, so it stays small: standard library
// and pkg/atomicfile only. It does not redact: the caller does that first.
//
// On disk the directory holds append-only segment files named by a rising
// 16-digit number, one JSON object per line, and three small files:
//   - cursor.json, the reader's position;
//   - owner, whose log this is. For another owner the reader discards what is
//     stored (Bind);
//   - drops, the last entry that was lost, and when the store was created. It has
//     a fixed size and is overwritten in place, which also works on a full disk.
//
// The writer evicts the oldest segments, read or not, so that the directory never
// exceeds Limits.MaxBytes. Every entry has a sequence number, also one that was
// dropped, so the reader reports what is missing as a Gap. With the drops file it
// does so also when no entry follows the lost one.
//
// One Next reads a bounded amount, whatever lies in the directory, and Batch.More
// says whether the store was read to its end. Files that are deleted while a writer
// uses them are noticed within about a second of logging: the writer starts a new
// segment, and the reader reports the loss, or an error until there is one.
//
// On Unix the directory and its files must belong to the user of the process.
// Numbers from files that leave no room to continue are not used.
//
// Nothing is fsynced per entry. After a power loss the last lines may be
// missing; that is not reported as a gap.
//
// On Windows the directory inherits the access rules of its parent, which the
// caller must already have restricted; this package changes no ACL.
package logoutbox
