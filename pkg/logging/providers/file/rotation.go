// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package file - Log rotation and file management for the file-based logging provider
package file

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/logging/interfaces"
)

// closedFileAge is how long a log file must be unchanged before it is compressed
// or edited: a file that changed more recently may still be written to by
// another process.
const closedFileAge = time.Hour

// changedRecently reports whether info's file may still be written to.
func changedRecently(info os.FileInfo) bool {
	return time.Since(info.ModTime()) < closedFileAge
}

// logFileName returns the name of a log file that is opened at t.
func logFileName(prefix string, t time.Time) string {
	return fmt.Sprintf("%s-%s.log", prefix, t.Format("2006-01-02-15-04-05"))
}

// logFilePattern matches the names of the log files with exactly this prefix,
// compressed ones too. It does not match those of another writer whose prefix
// begins with the same text.
func logFilePattern(prefix string) (*regexp.Regexp, error) {
	pattern, err := regexp.Compile(`^` + regexp.QuoteMeta(prefix) + `-\d{4}(-\d{2}){5}\.log(\.gz)?$`)
	if err != nil {
		return nil, errors.New("the log file prefix is not valid text")
	}
	return pattern, nil
}

// listLogFiles returns the paths of the log files that have one of the prefixes
// in directory. A prefix can begin with the path of a directory below it, as in
// the name of a new log file. A directory that does not exist has no files.
func listLogFiles(directory string, prefixes ...string) ([]string, error) {
	var files []string
	for _, prefix := range prefixes {
		// Dir, not Split: it gives "." for the current directory, not "".
		start := filepath.Join(directory, prefix+"-")
		dir := filepath.Dir(start)
		pattern, err := logFilePattern(strings.TrimSuffix(filepath.Base(start), "-"))
		if err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.IsDir() && pattern.MatchString(entry.Name()) {
				files = append(files, filepath.Join(dir, entry.Name()))
			}
		}
	}
	return files, nil
}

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

	// Flush and close current file
	if p.writer != nil {
		_ = p.writer.Flush() // Ignore flush error during rotation
		p.writer = nil
	}

	if p.currentFile != nil {
		_ = p.currentFile.Close() // Ignore close error during rotation
		p.currentFile = nil
	}

	// Create new log file with timestamp
	filename := logFileName(p.config.FilePrefix, time.Now())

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

	p.currentFile, p.sizeAtOpen = file, 0
	if info, err := file.Stat(); err == nil {
		p.sizeAtOpen = info.Size()
	}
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

	files, err := listLogFiles(directory, filePrefix)
	if err != nil {
		return
	}

	currentFileName := p.currentFileName()
	for _, filename := range files {
		// Skip compressed files and the file this provider writes to
		if strings.HasSuffix(filename, ".gz") || filename == currentFileName {
			continue
		}

		if info, err := os.Stat(filename); err == nil && changedRecently(info) {
			continue
		}

		if err := p.compressFile(filename); err != nil {
			fmt.Printf("Warning: failed to compress log file %s: %v\n", filename, err)
		}
	}
}

// currentFileName returns the path of the file this provider writes to, or ""
// when it has none.
func (p *FileProvider) currentFileName() string {
	p.mutex.RLock()
	defer p.mutex.RUnlock()
	if p.currentFile == nil {
		return ""
	}
	return p.currentFile.Name()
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

	if err := finishCompressed(gzWriter, dst, filename); err != nil {
		return err
	}

	// Remove original file after successful compression. src is guaranteed
	// closed by this point (explicitly, above -- not via a still-pending defer).
	if err := os.Remove(filename); err != nil {
		fmt.Printf("Warning: failed to remove original file %s after compression: %v\n", filename, err)
	} else {
		fmt.Printf("Compressed log file: %s -> %s\n", filename, compressedFilename)
	}

	return nil
}

// finishCompressed closes the compressed file dst of source and makes it as old
// as its entries: retention, queries and changedRecently go by the mod time.
func finishCompressed(gzWriter *gzip.Writer, dst *os.File, source string) error {
	if err := gzWriter.Close(); err != nil {
		return fmt.Errorf("failed to close gzip writer: %w", err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("failed to close compressed file: %w", err)
	}
	// The entries are complete without it, so a failure does not fail the compression.
	if err := copyModTime(dst.Name(), source); err != nil {
		fmt.Printf("Warning: failed to set the time of compressed log file %s: %v\n", dst.Name(), err)
	}
	return nil
}

func copyModTime(path, source string) error {
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	return os.Chtimes(path, time.Time{}, info.ModTime())
}

// findRelevantLogFiles finds log files that might contain entries within the time range
func (p *FileProvider) findRelevantLogFiles(startTime, endTime time.Time) ([]string, error) {
	prefixes := []string{p.config.FilePrefix}
	for _, prefix := range p.config.ReadPrefixes {
		if !slices.Contains(prefixes, prefix) {
			prefixes = append(prefixes, prefix)
		}
	}
	allFiles, err := listLogFiles(p.config.Directory, prefixes...)
	if err != nil {
		return nil, fmt.Errorf("failed to find log files: %w", err)
	}

	var relevantFiles []string

	for _, filename := range allFiles {
		// Get file modification time as a proxy for content time range
		info, err := os.Stat(filename)
		if err != nil {
			continue
		}

		// Include file if it was modified during or after the start time
		// This is a conservative approach - we may include some files that don't contain relevant entries
		if info.ModTime().After(startTime.Add(-24 * time.Hour)) { // Include files from 24h before start time
			relevantFiles = append(relevantFiles, filename)
		}
	}

	// Sort files by modification time (newest first for better performance on recent queries)
	sort.Slice(relevantFiles, func(i, j int) bool {
		infoI, errI := os.Stat(relevantFiles[i])
		infoJ, errJ := os.Stat(relevantFiles[j])
		if errI != nil || errJ != nil {
			return false
		}
		return infoI.ModTime().After(infoJ.ModTime())
	})

	return relevantFiles, nil
}

// parseLogFile parses a log file and returns entries matching the query
// #nosec G304 - Filename parameter is from controlled directory scan
func (p *FileProvider) parseLogFile(filename string, query interfaces.TimeRangeQuery) ([]interfaces.LogEntry, error) {
	// Validate the file path is within our directory
	if err := validateFilePath(p.config.Directory, filename); err != nil {
		return nil, fmt.Errorf("invalid file path for parsing: %w", err)
	}

	var reader io.Reader

	// Open file (handle compressed files)
	if strings.HasSuffix(filename, ".gz") {
		file, err := os.Open(filename)
		if err != nil {
			return nil, fmt.Errorf("failed to open compressed file: %w", err)
		}
		defer func() { _ = file.Close() }()

		gzReader, err := gzip.NewReader(file)
		if err != nil {
			return nil, fmt.Errorf("failed to create gzip reader: %w", err)
		}
		defer func() { _ = gzReader.Close() }()

		reader = gzReader
	} else {
		file, err := os.Open(filename)
		if err != nil {
			return nil, fmt.Errorf("failed to open file: %w", err)
		}
		defer func() { _ = file.Close() }()

		reader = file
	}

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
		if query.Limit > 0 && len(entries) >= query.Limit {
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

	files, err := listLogFiles(p.config.Directory, p.config.FilePrefix)
	if err != nil {
		return
	}

	if len(files) <= p.config.MaxFiles {
		return
	}

	sortOldestFirst(files)
	currentFileName := p.currentFileName()
	for _, filename := range files[:len(files)-p.config.MaxFiles] {
		// Skip current log file
		if filename == currentFileName {
			continue
		}

		if err := os.Remove(filename); err != nil {
			fmt.Printf("Warning: failed to remove excess log file %s: %v\n", filename, err)
		} else {
			fmt.Printf("Removed excess log file: %s\n", filename)
		}
	}
}

// sortOldestFirst sorts files by modification time.
func sortOldestFirst(files []string) {
	sort.Slice(files, func(i, j int) bool {
		infoI, errI := os.Stat(files[i])
		infoJ, errJ := os.Stat(files[j])
		if errI != nil || errJ != nil {
			return false
		}
		return infoI.ModTime().Before(infoJ.ModTime())
	})
}

// calculateTotalStorageSize calculates total storage used by log files
func (p *FileProvider) calculateTotalStorageSize() (int64, error) {
	files, err := listLogFiles(p.config.Directory, p.config.FilePrefix)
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
