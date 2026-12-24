// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package logoutbox is a bounded store of log entries with one writer and one
// reader. The disk form (OpenWriter, OpenReader) lets the two live in different
// processes; the memory form (NewMemory) is for a process that may not write to
// disk. The launcher imports this package, so it stays small: standard library
// and pkg/atomicfile only. It does not redact: the caller does that first.
//
// On disk the directory holds append-only segment files named by a rising
// 16-digit number, one JSON object per line, and cursor.json, the reader's
// position. The writer evicts the oldest segments, read or not, so that the
// directory never exceeds Limits.MaxBytes. Every entry has a sequence number,
// also one that was dropped, so the reader reports what is missing as a Gap.
//
// Nothing is fsynced per entry. After a power loss the last lines may be
// missing; that is not reported as a gap.
//
// On Windows the directory inherits the access rules of its parent, which the
// caller must already have restricted; this package changes no ACL.
package logoutbox
