// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package diskspace reports the size and the free space of the file system that
// holds a directory, on Linux, macOS and Windows. It is stateless.
package diskspace

// Usage is the space of one file system, in bytes.
type Usage struct {
	Total     uint64
	Used      uint64
	Available uint64 // what this process may still use, without space kept for others
}

// UsedPercent returns the used share of the file system from 0 to 100, and 0 for one
// without a size.
func (u Usage) UsedPercent() float64 {
	if u.Total == 0 {
		return 0
	}
	return float64(u.Used) / float64(u.Total) * 100.0
}
