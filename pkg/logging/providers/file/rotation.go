// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package file - Log rotation and file management for the file-based logging provider
package file

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/logging/interfaces"
)

// logFileTimeFormat is the start time in the name of a log file.
const logFileTimeFormat = "2006-01-02-15-04-05"

// needsRotation checks if the current log file needs to be rotated
func (p *FileProvider) needsRotation() bool {
	if p.currentFile == nil {
		return true
	}

	// Check file size
	if info, err := p.currentFile.Stat(); err == nil {
		if info.Size() >= p.config.MaxFileSize {
			return true
		}
	}

	return false
}

// rotateLogFile rotates the current log file and creates a new one.
// Note: This function expects the caller to hold p.mutex.
//
// It refuses to run on a closed provider. This is the enforcement point for
// Issue #4145: opening a log file is the only way this provider acquires a
// handle, so gating it on p.initialized — checked under the same lock that
// Close() uses to clear that flag — makes "a closed provider holds no file
// handle" a structural property rather than something every caller has to get
// right. Initialize() sets p.initialized before its first call here, which is
// the one legitimate open on a provider that is not yet serving writes.
func (p *FileProvider) rotateLogFile() error {
	if !p.initialized {
		return fmt.Errorf("cannot rotate log file: provider is closed")
	}

	// Flush, sync and close the current file. A failure does not stop the
	// rotation; flushLocked counts it, so no caller takes the entries as durable.
	if p.currentFile != nil {
		if err := p.flushLocked(); err != nil {
			fmt.Printf("Warning: rotated log file may be incomplete: %v\n", err)
		}
		_ = p.currentFile.Close() // Ignore close error during rotation
		p.currentFile = nil
	}
	p.writer = nil

	// Create new log file with timestamp
	timestamp := time.Now().Format(logFileTimeFormat)
	filename := fmt.Sprintf("%s-%s.log", p.config.FilePrefix, timestamp)

	// Build secure file path
	filepath, err := p.buildSecureFilePath(filename)
	if err != nil {
		return fmt.Errorf("failed to build secure file path: %w", err)
	}

	// Open new file
	// #nosec G304 - filepath is validated via buildSecureFilePath above
	file, err := os.OpenFile(filepath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, p.config.FileMode)
	if err != nil {
		return fmt.Errorf("failed to open log file %s: %w", filepath, err)
	}

	p.currentFile = file
	p.writer = bufio.NewWriterSize(file, p.config.BufferSize)

	// Start compression of old files in background (pass needed config to avoid race).
	// Tracked in p.bgWg, the same way backgroundMaintenance is, so Close()'s
	// p.bgWg.Wait() guarantees this goroutine has exited -- and released any file
	// handle compressFile opened -- before Close() returns. That is required by
	// AC2 (a closed provider has no in-flight file work) whenever compression is
	// enabled; it is not the cause of the Issue #4145 failure, whose logging
	// config sets compress_rotated: false, so this goroutine returns immediately
	// without touching the filesystem. See WriteEntry and the p.initialized gate
	// above for that root cause.
	//
	// Adding to the WaitGroup here is safe against Close()'s Wait(): the caller
	// holds p.mutex and p.initialized is true (checked above), while Close()
	// clears p.initialized under the same lock before it calls Wait(). So every
	// Add happens-before the Wait that must observe it.
	//
	// The three config values are captured into locals here, under p.mutex,
	// rather than read from p.config inside the goroutine: p.config is a
	// pointer Initialize() can replace wholesale on a later re-Initialize, so
	// reading through it from an unlocked goroutine would race that reassignment.
	compressRotated, directory, filePrefix := p.config.CompressRotated, p.config.Directory, p.config.FilePrefix
	p.bgWg.Add(1)
	go func() {
		defer p.bgWg.Done()
		p.compressOldFiles(compressRotated, directory, filePrefix)
	}()

	return nil
}

// compressOldFiles compresses rotated log files to save space.
//
// Serialized on p.compressMu: rotateLogFile spawns a new call to this function
// on every rotation and backgroundMaintenance runs one on every tick, so two
// passes can otherwise run concurrently. Both would glob the same directory,
// pick the same eligible file, and race to os.Open/os.Create/os.Remove it --
// on Windows the loser's os.Remove fails with "The process cannot access the
// file because it is being used by another process", because the winner still
// holds a read handle on that path. The mutex makes overlapping passes run one
// after another instead of racing.
func (p *FileProvider) compressOldFiles(compressRotated bool, directory, filePrefix string) {
	if !compressRotated {
		return
	}

	p.compressMu.Lock()
	defer p.compressMu.Unlock()

	pattern := filepath.Join(directory, filePrefix+"*.log")
	files, err := filepath.Glob(pattern)
	if err != nil {
		return
	}

	// Get current file name safely
	p.mutex.RLock()
	var currentFileName string
	if p.currentFile != nil {
		currentFileName = p.currentFile.Name()
	}
	p.mutex.RUnlock()

	for _, filename := range files {
		// Skip current log file
		if currentFileName != "" && filename == currentFileName {
			continue
		}

		// Skip already compressed files
		if strings.HasSuffix(filename, ".gz") {
			continue
		}

		// Check if file is old enough to compress (e.g., more than 1 hour old)
		if info, err := os.Stat(filename); err == nil {
			if time.Since(info.ModTime()) < time.Hour {
				continue
			}
		}

		if err := p.compressFile(filename); err != nil {
			fmt.Printf("Warning: failed to compress log file %s: %v\n", filename, err)
		}
	}
}

// keepModTime gives to the modification time of from. Queries and the cleanup of
// old files go by it.
func keepModTime(from, to string) {
	if info, err := os.Stat(from); err == nil {
		_ = os.Chtimes(to, info.ModTime(), info.ModTime())
	}
}

// compressFile compresses a single log file using GZIP
// #nosec G304 - Filename parameter is from controlled directory scan
func (p *FileProvider) compressFile(filename string) error {
	// Get config values with proper synchronization
	p.mutex.RLock()
	directory := p.config.Directory
	compressionLevel := p.config.CompressionLevel
	p.mutex.RUnlock()

	// Validate the file path is within our directory
	if err := validateFilePath(directory, filename); err != nil {
		return fmt.Errorf("invalid file path for compression: %w", err)
	}

	// Open source file
	src, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("failed to open source file: %w", err)
	}
	// No deferred close: src must be explicitly closed before os.Remove(filename)
	// below, not merely by the time this function returns. Go opens files on
	// Windows without FILE_SHARE_DELETE, so deleting a path that still has an
	// open handle -- including a read-only one whose defer has not fired yet --
	// fails with "The process cannot access the file because it is being used by
	// another process", leaving the uncompressed original behind next to its .gz.
	// This is a separate defect from Issue #4145's handle leak (it needs
	// compression enabled, which that failure does not have), found while
	// auditing this file's handle lifecycle for AC2.

	// Create compressed file
	compressedFilename := filename + ".gz"
	dst, err := os.Create(compressedFilename)
	if err != nil {
		_ = src.Close()
		return fmt.Errorf("failed to create compressed file: %w", err)
	}
	defer func() { _ = dst.Close() }()

	// Create GZIP writer
	gzWriter, err := gzip.NewWriterLevel(dst, compressionLevel)
	if err != nil {
		_ = src.Close()
		return fmt.Errorf("failed to create gzip writer: %w", err)
	}
	defer func() { _ = gzWriter.Close() }()

	// Copy data
	_, copyErr := io.Copy(gzWriter, src)
	closeErr := src.Close()
	if copyErr != nil {
		return fmt.Errorf("failed to compress data: %w", copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("failed to close source file: %w", closeErr)
	}

	if err := gzWriter.Close(); err != nil {
		return fmt.Errorf("failed to close gzip writer: %w", err)
	}

	if err := dst.Close(); err != nil {
		return fmt.Errorf("failed to close compressed file: %w", err)
	}

	keepModTime(filename, compressedFilename)

	// Remove original file after successful compression. src is guaranteed
	// closed by this point (explicitly, above -- not via a still-pending defer).
	if err := os.Remove(filename); err != nil {
		fmt.Printf("Warning: failed to remove original file %s after compression: %v\n", filename, err)
	} else {
		fmt.Printf("Compressed log file: %s -> %s\n", filename, compressedFilename)
	}

	return nil
}

// findRelevantLogFiles finds log files that might contain entries within the time range
func (p *FileProvider) findRelevantLogFiles(startTime, endTime time.Time) ([]string, error) {
	pattern := filepath.Join(p.config.Directory, p.config.FilePrefix+"*")
	allFiles, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("failed to find log files: %w", err)
	}

	var relevantFiles []string
	modTimes := make(map[string]time.Time, len(allFiles))

	for _, filename := range allFiles {
		// While a file is compressed both forms exist; the original is complete.
		if original, ok := strings.CutSuffix(filename, ".gz"); ok && slices.Contains(allFiles, original) {
			continue
		}

		// Get file modification time as a proxy for content time range
		modTime, err := logFileModTime(filename)
		if err != nil {
			continue
		}

		// Include file if it was modified during or after the start time
		// This is a conservative approach - we may include some files that don't contain relevant entries
		if modTime.After(startTime.Add(-24 * time.Hour)) { // Include files from 24h before start time
			relevantFiles = append(relevantFiles, filename)
			modTimes[filename] = modTime
		}
	}

	// Sort files by modification time (newest first for better performance on recent queries)
	sort.Slice(relevantFiles, func(i, j int) bool {
		return modTimes[relevantFiles[i]].After(modTimes[relevantFiles[j]])
	})

	return relevantFiles, nil
}

// logFileModTime is the modification time of a log file, which may have been
// compressed since it was listed.
func logFileModTime(filename string) (time.Time, error) {
	info, err := os.Stat(filename)
	if os.IsNotExist(err) && !strings.HasSuffix(filename, ".gz") {
		info, err = os.Stat(filename + ".gz")
	}
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}

// HeldSince implements interfaces.HeldSinceReporter: the oldest log file was
// started then. The start time is part of the file name; a file named otherwise
// counts with its modification time.
func (p *FileProvider) HeldSince() (time.Time, error) {
	p.mutex.RLock()
	directory, prefix := p.config.Directory, p.config.FilePrefix
	p.mutex.RUnlock()

	files, err := filepath.Glob(filepath.Join(directory, prefix+"*"))
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to find log files: %w", err)
	}
	var oldest time.Time
	for _, filename := range files {
		stamp, _, _ := strings.Cut(strings.TrimPrefix(filepath.Base(filename), prefix+"-"), ".")
		started, err := time.ParseInLocation(logFileTimeFormat, stamp, time.Local)
		if err != nil {
			info, statErr := os.Stat(filename)
			if statErr != nil {
				continue // removed since it was listed
			}
			started = info.ModTime()
		}
		if oldest.IsZero() || started.Before(oldest) {
			oldest = started
		}
	}
	return oldest, nil
}

// openLogFile opens a log file, compressed or not, for reading. The caller has
// validated filename. A file that was compressed since it was listed is read in
// its compressed form.
// #nosec G304 - Filename parameter is from controlled directory scan
func openLogFile(filename string) (io.Reader, func(), error) {
	file, err := os.Open(filename)
	if os.IsNotExist(err) && !strings.HasSuffix(filename, ".gz") {
		filename += ".gz"
		file, err = os.Open(filename)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open file: %w", err)
	}
	if !strings.HasSuffix(filename, ".gz") {
		return file, func() { _ = file.Close() }, nil
	}

	gzReader, err := gzip.NewReader(file)
	if err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("failed to create gzip reader: %w", err)
	}
	return gzReader, func() {
		_ = gzReader.Close()
		_ = file.Close()
	}, nil
}

// parseLogFile parses a log file and returns entries matching the query
// #nosec G304 - Filename parameter is from controlled directory scan
func (p *FileProvider) parseLogFile(filename string, query interfaces.TimeRangeQuery) ([]interfaces.LogEntry, error) {
	// Validate the file path is within our directory
	if err := validateFilePath(p.config.Directory, filename); err != nil {
		return nil, fmt.Errorf("invalid file path for parsing: %w", err)
	}

	reader, closeReader, err := openLogFile(filename)
	if err != nil {
		return nil, err
	}
	defer closeReader()

	newest := wantsNewest(query)

	var entries []interfaces.LogEntry
	scanner := bufio.NewScanner(reader)

	// Increase scanner buffer size for large log entries
	const maxCapacity = 512 * 1024 // 512KB max line size
	buf := make([]byte, maxCapacity)
	scanner.Buffer(buf, maxCapacity)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var entry interfaces.LogEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			// Skip malformed entries rather than failing the entire query
			continue
		}

		// Apply time filter
		if entry.Timestamp.Before(query.StartTime) || entry.Timestamp.After(query.EndTime) {
			continue
		}

		// Apply field filters
		if !p.matchesFilters(entry, query.Filters) {
			continue
		}

		entries = append(entries, entry)

		// Check limit
		if newest {
			entries = trimToNewest(entries, query.Limit)
		} else if query.Limit > 0 && len(entries) >= query.Limit {
			break
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error scanning file: %w", err)
	}

	return entries, nil
}

// matchesFilters checks if a log entry matches the given filters
func (p *FileProvider) matchesFilters(entry interfaces.LogEntry, filters map[string]interface{}) bool {
	if len(filters) == 0 {
		return true
	}

	for key, expectedValue := range filters {
		var actualValue interface{}

		// Map filter keys to log entry fields
		switch key {
		case "level":
			actualValue = entry.Level
		case "service_name":
			actualValue = entry.ServiceName
		case "component":
			actualValue = entry.Component
		case "tenant_id":
			actualValue = entry.TenantID
		case "session_id":
			actualValue = entry.SessionID
		case "correlation_id":
			actualValue = entry.CorrelationID
		case "trace_id":
			actualValue = entry.TraceID
		case "span_id":
			actualValue = entry.SpanID
		case "message":
			actualValue = entry.Message
		default:
			// Check in Fields map
			if entry.Fields != nil {
				actualValue = entry.Fields[key]
			}
		}

		// Handle different filter types
		switch expected := expectedValue.(type) {
		case string:
			if actualStr, ok := actualValue.(string); !ok || actualStr != expected {
				return false
			}
		case []string:
			// For multiple values (e.g., levels), check if actual value is in the list
			actualStr, ok := actualValue.(string)
			if !ok {
				return false
			}
			found := false
			for _, val := range expected {
				if actualStr == val {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		case []interface{}:
			// Handle generic slice of interfaces
			actualStr, ok := actualValue.(string)
			if !ok {
				return false
			}
			found := false
			for _, val := range expected {
				if valStr, ok := val.(string); ok && actualStr == valStr {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		default:
			// Direct comparison for other types
			if actualValue != expectedValue {
				return false
			}
		}
	}

	return true
}

// backgroundMaintenance runs periodic maintenance tasks
func (p *FileProvider) backgroundMaintenance(flushInterval time.Duration) {
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		// Check if still initialized and get stop channel safely
		p.mutex.RLock()
		initialized := p.initialized
		stopChan := p.stopRotation
		p.mutex.RUnlock()

		if !initialized || stopChan == nil {
			return
		}

		select {
		case <-ticker.C:
			// Check again if still initialized before doing work
			p.mutex.RLock()
			stillInitialized := p.initialized
			compressRotated := p.config.CompressRotated
			directory := p.config.Directory
			filePrefix := p.config.FilePrefix
			p.mutex.RUnlock()

			if !stillInitialized {
				return
			}

			// Periodic flush
			if err := p.Flush(context.TODO()); err != nil {
				fmt.Printf("Warning: periodic flush failed: %v\n", err)
			}

			// Compress old files
			p.compressOldFiles(compressRotated, directory, filePrefix)

			// Clean up old files based on max files limit
			p.cleanupOldFiles()

		case <-stopChan:
			return
		}
	}
}

// cleanupOldFiles removes excess log files beyond MaxFiles limit
func (p *FileProvider) cleanupOldFiles() {
	if p.config.MaxFiles <= 0 {
		return
	}

	pattern := filepath.Join(p.config.Directory, p.config.FilePrefix+"*")
	files, err := filepath.Glob(pattern)
	if err != nil {
		return
	}

	// Sort files by modification time (oldest first)
	sort.Slice(files, func(i, j int) bool {
		infoI, errI := os.Stat(files[i])
		infoJ, errJ := os.Stat(files[j])
		if errI != nil || errJ != nil {
			return false
		}
		return infoI.ModTime().Before(infoJ.ModTime())
	})

	// Remove excess files
	if len(files) > p.config.MaxFiles {
		// Get current file name safely
		p.mutex.RLock()
		var currentFileName string
		if p.currentFile != nil {
			currentFileName = p.currentFile.Name()
		}
		p.mutex.RUnlock()

		excessFiles := files[:len(files)-p.config.MaxFiles]
		for _, filename := range excessFiles {
			// Skip current log file
			if currentFileName != "" && filename == currentFileName {
				continue
			}

			if err := os.Remove(filename); err != nil {
				fmt.Printf("Warning: failed to remove excess log file %s: %v\n", filename, err)
			} else {
				fmt.Printf("Removed excess log file: %s\n", filename)
			}
		}
	}
}

// calculateTotalStorageSize calculates total storage used by log files
func (p *FileProvider) calculateTotalStorageSize() (int64, error) {
	pattern := filepath.Join(p.config.Directory, p.config.FilePrefix+"*")
	files, err := filepath.Glob(pattern)
	if err != nil {
		return 0, fmt.Errorf("failed to find log files: %w", err)
	}

	var totalSize int64
	for _, filename := range files {
		info, err := os.Stat(filename)
		if err != nil {
			continue
		}
		totalSize += info.Size()
	}

	return totalSize, nil
}

// calculateDiskUsage is implemented in platform-specific files:
// - rotation_unix.go for Linux/macOS/BSD
// - rotation_windows.go for Windows

// updateStatsLocked updates provider statistics. The caller must already hold
// p.mutex for writing: the write paths check p.initialized, perform the write,
// and record their stats under a single lock acquisition, because releasing the
// lock between those steps is what let a write race Close() (Issue #4145).
func (p *FileProvider) updateStatsLocked(entriesWritten int, latency time.Duration) {
	p.stats.TotalEntries += int64(entriesWritten)
	p.stats.LatestEntry = time.Now()

	// Update rolling average for write latency
	newLatencyMs := float64(latency.Milliseconds())
	p.stats.WriteLatencyMs = (p.stats.WriteLatencyMs * 0.9) + (newLatencyMs * 0.1)

	// Design decision: hourly/daily counters use simple time-window comparison; accurate cross-boundary counting requires a ring buffer, which is deferred.
	now := time.Now()
	if now.Sub(p.stats.LatestEntry) < time.Hour {
		p.stats.EntriesLastHour += int64(entriesWritten)
	}
	if now.Sub(p.stats.LatestEntry) < 24*time.Hour {
		p.stats.EntriesLastDay += int64(entriesWritten)
	}
}
