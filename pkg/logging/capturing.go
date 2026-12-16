// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package logging

import (
	"context"
	"sync"
)

// LogEntry records the key-value pairs emitted by a single captured log call.
type LogEntry map[string]interface{}

// WarnEntry is the key-value record of a single Warn or WarnCtx call.
type WarnEntry = LogEntry

// InfoEntry is the key-value record of a single Info or InfoCtx call.
type InfoEntry = LogEntry

// DebugEntry is the key-value record of a single Debug or DebugCtx call.
type DebugEntry = LogEntry

// ErrorEntry is the key-value record of a single Error or ErrorCtx call.
type ErrorEntry = LogEntry

// CapturingLogger is a Logger that records Error/ErrorCtx, Warn/WarnCtx, Info/InfoCtx and
// Debug/DebugCtx calls for inspection in tests. Fatal calls are silently discarded.
// Thread-safe; safe to share across goroutines in parallel tests.
type CapturingLogger struct {
	mu           sync.Mutex
	WarnEntries  []WarnEntry // KV fields per Warn call
	WarnMessages []string    // message text per Warn call (parallel slice to WarnEntries)
	InfoEntries  []InfoEntry // KV fields per Info call
	InfoMessages []string    // message text per Info call (parallel slice to InfoEntries)

	DebugEntries  []DebugEntry // KV fields per Debug call
	DebugMessages []string     // message text per Debug call (parallel slice to DebugEntries)

	ErrorEntries  []ErrorEntry // KV fields per Error call
	ErrorMessages []string     // message text per Error call (parallel slice to ErrorEntries)
}

// NewCapturingLogger returns a Logger that records Error/ErrorCtx, Warn/WarnCtx,
// Info/InfoCtx and Debug/DebugCtx calls.
func NewCapturingLogger() *CapturingLogger {
	return &CapturingLogger{}
}

// toEntry converts a variadic key-value list into a LogEntry, dropping any pair
// whose key is not a string.
func toEntry(kv []interface{}) LogEntry {
	entry := make(LogEntry, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		if key, ok := kv[i].(string); ok {
			entry[key] = kv[i+1]
		}
	}
	return entry
}

func (l *CapturingLogger) record(msg string, kv []interface{}) {
	entry := toEntry(kv)
	l.mu.Lock()
	l.WarnEntries = append(l.WarnEntries, entry)
	l.WarnMessages = append(l.WarnMessages, msg)
	l.mu.Unlock()
}

func (l *CapturingLogger) recordInfo(msg string, kv []interface{}) {
	entry := toEntry(kv)
	l.mu.Lock()
	l.InfoEntries = append(l.InfoEntries, entry)
	l.InfoMessages = append(l.InfoMessages, msg)
	l.mu.Unlock()
}

func (l *CapturingLogger) recordDebug(msg string, kv []interface{}) {
	entry := toEntry(kv)
	l.mu.Lock()
	l.DebugEntries = append(l.DebugEntries, entry)
	l.DebugMessages = append(l.DebugMessages, msg)
	l.mu.Unlock()
}

func (l *CapturingLogger) recordError(msg string, kv []interface{}) {
	entry := toEntry(kv)
	l.mu.Lock()
	l.ErrorEntries = append(l.ErrorEntries, entry)
	l.ErrorMessages = append(l.ErrorMessages, msg)
	l.mu.Unlock()
}

// FindError returns the fields of the first Error/ErrorCtx call whose message
// equals msg (case-sensitive), and whether such a call was recorded.
func (l *CapturingLogger) FindError(msg string) (LogEntry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return findEntry(l.ErrorMessages, l.ErrorEntries, msg)
}

// ErrorCount returns the number of Error/ErrorCtx calls recorded so far.
func (l *CapturingLogger) ErrorCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.ErrorMessages)
}

// FindWarn returns the fields of the first Warn/WarnCtx call whose message
// equals msg (case-sensitive), and whether such a call was recorded.
func (l *CapturingLogger) FindWarn(msg string) (LogEntry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return findEntry(l.WarnMessages, l.WarnEntries, msg)
}

// FindInfo returns the fields of the first Info/InfoCtx call whose message
// equals msg (case-sensitive), and whether such a call was recorded.
func (l *CapturingLogger) FindInfo(msg string) (LogEntry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return findEntry(l.InfoMessages, l.InfoEntries, msg)
}

// FindDebug returns the fields of the first Debug/DebugCtx call whose message
// equals msg (case-sensitive), and whether such a call was recorded.
func (l *CapturingLogger) FindDebug(msg string) (LogEntry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return findEntry(l.DebugMessages, l.DebugEntries, msg)
}

// InfoCount returns the number of Info/InfoCtx calls recorded so far.
func (l *CapturingLogger) InfoCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.InfoMessages)
}

// WarnCount returns the number of Warn/WarnCtx calls recorded so far.
func (l *CapturingLogger) WarnCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.WarnMessages)
}

// DebugCount returns the number of Debug/DebugCtx calls recorded so far.
func (l *CapturingLogger) DebugCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.DebugMessages)
}

// findEntry locates msg in parallel message/entry slices. Callers hold the lock.
func findEntry(messages []string, entries []LogEntry, msg string) (LogEntry, bool) {
	for i, m := range messages {
		if m == msg {
			return entries[i], true
		}
	}
	return nil, false
}

func (l *CapturingLogger) Debug(msg string, kv ...interface{}) { l.recordDebug(msg, kv) }
func (l *CapturingLogger) Info(msg string, kv ...interface{})  { l.recordInfo(msg, kv) }
func (l *CapturingLogger) Warn(msg string, kv ...interface{})  { l.record(msg, kv) }
func (l *CapturingLogger) Error(msg string, kv ...interface{}) { l.recordError(msg, kv) }
func (l *CapturingLogger) Fatal(_ string, _ ...interface{})    {}
func (l *CapturingLogger) DebugCtx(_ context.Context, msg string, kv ...interface{}) {
	l.recordDebug(msg, kv)
}
func (l *CapturingLogger) InfoCtx(_ context.Context, msg string, kv ...interface{}) {
	l.recordInfo(msg, kv)
}
func (l *CapturingLogger) WarnCtx(_ context.Context, msg string, kv ...interface{}) {
	l.record(msg, kv)
}
func (l *CapturingLogger) ErrorCtx(_ context.Context, msg string, kv ...interface{}) {
	l.recordError(msg, kv)
}
func (l *CapturingLogger) FatalCtx(_ context.Context, _ string, _ ...interface{}) {}
