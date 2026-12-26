// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// #nosec G304 - Terminal recorder requires file access for session recording and playback
package terminal

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsInterfaces "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// recordingMeta is the JSON structure written to <sessionID>.rec.meta.
// It captures chain integrity anchors (first/last checksum, event count) alongside
// session metadata so GetRecording and VerifyRecording can reconstruct the session.
type recordingMeta struct {
	SessionID     string            `json:"session_id"`
	StewardID     string            `json:"steward_id,omitempty"`
	UserID        string            `json:"user_id,omitempty"`
	Shell         string            `json:"shell,omitempty"`
	Environment   map[string]string `json:"environment,omitempty"`
	FirstChecksum string            `json:"first_checksum"`
	LastChecksum  string            `json:"last_checksum"`
	EventCount    int64             `json:"event_count"`
	StartedAt     time.Time         `json:"started_at"`
	EndedAt       *time.Time        `json:"ended_at,omitempty"`
	Compression   bool              `json:"compression"`
}

// RecorderOption is a functional option for NewSessionRecorder.
type RecorderOption func(*DefaultSessionRecorder, context.Context) error

// WithSecretsStore configures the recorder to load its HMAC signing key from
// the provided secrets store (slot: "terminal/recording-hmac-key"). If the key
// is absent it is generated and stored. Without this option an ephemeral random
// key is used — per-event integrity is preserved within the process run but the
// key does not survive restarts.
func WithSecretsStore(store secretsInterfaces.SecretStore) RecorderOption {
	return func(r *DefaultSessionRecorder, ctx context.Context) error {
		const keyName = "terminal/recording-hmac-key"
		secret, err := store.GetSecret(ctx, keyName)
		if err == nil && secret != nil && len(secret.Value) > 0 {
			raw, decodeErr := hex.DecodeString(secret.Value)
			if decodeErr == nil && len(raw) == 32 {
				r.hmacKey = raw
				return nil
			}
		}
		// Only a confirmed absent key may be replaced; a transient store or
		// decryption failure must not overwrite the key earlier recordings use.
		if err != nil && !errors.Is(err, secretsInterfaces.ErrSecretNotFound) {
			return fmt.Errorf("load recording HMAC key: %w", err)
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return fmt.Errorf("failed to generate recording HMAC key: %w", err)
		}
		if err := store.StoreSecret(ctx, &secretsInterfaces.SecretRequest{
			// The store addresses slots as "<tenant>/<key>", so the slot
			// terminal/recording-hmac-key is tenant "terminal", key "recording-hmac-key".
			Key:         "recording-hmac-key",
			TenantID:    "terminal",
			CreatedBy:   "controller",
			Value:       hex.EncodeToString(key),
			Description: "HMAC signing key for session recording chain integrity",
		}); err != nil {
			r.logger.Warn("failed to persist recording HMAC key; using in-process key",
				"error", logging.SanitizeLogValue(err.Error()))
		}
		r.hmacKey = key
		return nil
	}
}

// DefaultSessionRecorder implements the Recorder interface.
type DefaultSessionRecorder struct {
	mu           sync.RWMutex
	config       *RecorderConfig
	logger       logging.Logger
	activeWrites map[string]*recordingWriter
	storagePath  string
	hmacKey      []byte
}

// recordQueueDepth bounds the per-session in-flight recording backlog. Frames
// are copied into this buffer by RecordData (a non-blocking channel send) and
// drained to disk by a dedicated writer goroutine. The depth is large enough to
// absorb realistic output bursts without applying backpressure to the terminal
// output path; if a burst still overruns it, the newest frame is dropped with a
// warning rather than blocking output relay.
const recordQueueDepth = 4096

// recordingSessionIDPattern permits only the opaque identifier alphabet emitted
// by the terminal session manager. Recording IDs become filenames, so path
// separators and dot components must never reach filesystem operations.
var recordingSessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// recordChunk is one queued recording frame awaiting durable write. The data is
// an owned copy, so the caller may reuse its buffer immediately after enqueue.
//
// A chunk with a non-nil barrier carries no data: it is an ordering marker the
// pump closes once every frame queued ahead of it has reached disk. See flush.
type recordChunk struct {
	data      []byte
	direction DataDirection
	barrier   chan struct{}
}

// recordingWriter manages writing data for a single session in the binary
// length-prefixed format: [4-byte content len][content][32-byte HMAC].
//
// Disk I/O is decoupled from callers: enqueue performs a non-blocking channel
// send and a dedicated pump goroutine performs the HMAC compute and file writes.
// This keeps Session.HandleOutput (and WriteData) off the synchronous disk path
// so a slow disk or an active recorder can never stall terminal output.
type recordingWriter struct {
	sessionID        string
	logger           logging.Logger
	file             *os.File
	useCompression   bool
	hmacKey          []byte
	sequence         int64
	previousChecksum []byte // all-zero for first event
	firstChecksum    []byte
	eventCount       int64
	events           []RecordEvent
	metadata         *SessionMetadata
	startTime        time.Time
	size             int64
	maxSize          int64
	mu               sync.Mutex

	// acceptMu orders the acceptance of a frame against the end of the recording.
	// enqueue checks refusal and sends to queue under the read lock; close sets
	// refusal under the write lock before it closes stop. Every accepted frame is
	// therefore in queue before the pump starts its final drain. Never held over
	// disk I/O.
	acceptMu sync.RWMutex
	refusal  error // why further frames are refused; nil while the recording accepts
	// acceptHook, if non-nil, is called by enqueue between the refusal check and the
	// send. Used in tests to end the recording at exactly that point.
	acceptHook func()

	queue     chan recordChunk // buffered backlog of frames pending durable write
	stop      chan struct{}    // closed by close() to signal the pump to drain and exit
	drained   chan struct{}    // closed by the pump once every queued frame is written
	closeOnce sync.Once
	closeErr  error

	// Owned by the pump goroutine, and by close once the pump has exited.
	fileSize    int64 // bytes of complete frames in file
	writeFailed bool  // a write has failed; nothing is written after it
	lostFrames  int   // accepted frames that the failed write kept off the disk
}

// recordingFileMode is the mode for recording and metadata files. Recordings hold
// every keystroke and output byte of a privileged shell (credentials, tokens, key
// material), so they are owner-read/write only and never group- or world-readable.
const recordingFileMode = 0o600

// recordingDirMode is the mode for the recording storage directory: owner-only, so
// no other local account can list or read session recordings.
const recordingDirMode = 0o700

// createRecordingFile creates a recording artifact at path with owner-only
// permissions, failing if the path already exists. O_EXCL is required, not
// cosmetic: os.Create follows symlinks and truncates, so a local user able to
// pre-create <session>.rec (or its .meta) as a symlink could otherwise have the
// controller truncate an arbitrary file it can write. O_EXCL also guarantees a
// completed recording is never silently overwritten by a session ID collision.
// The file is created through an *os.Root rather than by absolute path, so a
// name derived from a session ID cannot resolve outside the storage directory
// even if the ID pattern is later loosened. O_EXCL and the root confinement
// cover different attacks and are both required: the root stops traversal out
// of the directory, O_EXCL stops clobbering or following anything already
// sitting at that name inside it.
func createRecordingFile(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, recordingFileMode)
}

// ensureSecureRecordingDir creates the recording storage directory and asserts it
// is a real, owner-only directory owned by this process's user.
//
// os.MkdirAll returns nil for a pre-existing path without re-applying the mode, so
// on a shared or predictable parent directory an unprivileged local user can
// pre-create the storage directory world-readable (harvesting every recording) or
// as a symlink into a directory it controls. Lstat rejects the symlink case, and
// Chmod re-asserts owner-only permissions — it fails with EPERM when the directory
// belongs to another user, which surfaces the pre-creation attack as a hard error.
func ensureSecureRecordingDir(path string) error {
	if err := os.MkdirAll(path, recordingDirMode); err != nil {
		return fmt.Errorf("failed to create storage directory: %w", err)
	}

	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("failed to inspect storage directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("recording storage path is a symlink, refusing to use it: %s", path)
	}
	if !info.IsDir() {
		return fmt.Errorf("recording storage path is not a directory: %s", path)
	}

	// Windows permission bits are synthetic and Chmod there only toggles the
	// read-only attribute, so the comparison would never converge.
	if runtime.GOOS != "windows" && info.Mode().Perm() != recordingDirMode {
		// #nosec G302 -- path is verified to be a directory above (info.IsDir) and
		// recordingDirMode is 0o700; a directory needs the owner execute bit.
		if err := os.Chmod(path, recordingDirMode); err != nil {
			return fmt.Errorf("failed to restrict permissions on storage directory: %w", err)
		}
	}

	return nil
}

// computeEventChecksum binds (sequence, previous, content) under the HMAC key.
func computeEventChecksum(key []byte, sequence int64, previous []byte, content []byte) []byte {
	mac := hmac.New(sha256.New, key)
	seqBytes := make([]byte, 8)
	// #nosec G115 -- sequence is a monotonic, 1-based counter; the conversion
	// preserves its non-negative value for the checksum wire encoding.
	binary.BigEndian.PutUint64(seqBytes, uint64(sequence))
	mac.Write(seqBytes)
	mac.Write(previous)
	mac.Write(content)
	return mac.Sum(nil)
}

// NewSessionRecorder creates a new session recorder. Legacy .rec files without
// HMAC chain metadata are removed at startup.
func NewSessionRecorder(config *RecorderConfig, logger logging.Logger, opts ...RecorderOption) (*DefaultSessionRecorder, error) {
	if config == nil {
		return nil, fmt.Errorf("recorder config cannot be nil")
	}
	if config.StoragePath == "" {
		return nil, fmt.Errorf("storage path cannot be empty")
	}
	if config.MaxRecordingMB <= 0 {
		config.MaxRecordingMB = 100
	}
	if int64(config.MaxRecordingMB) > math.MaxUint32/(1024*1024) {
		return nil, fmt.Errorf("max recording size exceeds uint32 frame format")
	}
	// ensureSecureRecordingDir supersedes a plain MkdirAll: it also rejects a
	// symlinked storage path and re-asserts owner-only permissions, which a
	// pre-created directory would otherwise keep.
	if err := ensureSecureRecordingDir(config.StoragePath); err != nil {
		return nil, err
	}

	recorder := &DefaultSessionRecorder{
		config:       config,
		logger:       logger,
		activeWrites: make(map[string]*recordingWriter),
		storagePath:  config.StoragePath,
	}

	ctx := context.Background()
	for _, opt := range opts {
		if err := opt(recorder, ctx); err != nil {
			return nil, fmt.Errorf("failed to apply recorder option: %w", err)
		}
	}

	if recorder.hmacKey == nil {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("failed to generate ephemeral recording HMAC key: %w", err)
		}
		recorder.hmacKey = key
		logger.Warn("recording HMAC key is ephemeral; use WithSecretsStore for cross-restart integrity")
	}

	recorder.cleanupLegacyFiles()

	logger.Info("Session recorder initialized",
		"storage_path", config.StoragePath,
		"max_recording_mb", config.MaxRecordingMB,
		"compression", config.Compression)

	return recorder, nil
}

// StartRecording starts recording a new session.
func (r *DefaultSessionRecorder) StartRecording(sessionID string, metadata *SessionMetadata) error {
	if !recordingSessionIDPattern.MatchString(sessionID) {
		return fmt.Errorf("invalid recording session ID")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.activeWrites[sessionID]; exists {
		return fmt.Errorf("recording already active for session: %s", sessionID)
	}

	filename := fmt.Sprintf("%s.rec", sessionID)
	filePath := filepath.Join(r.storagePath, filename)

	recordingRoot, err := os.OpenRoot(r.storagePath)
	if err != nil {
		return fmt.Errorf("failed to open recording root: %w", err)
	}
	defer func() { _ = recordingRoot.Close() }()

	file, err := createRecordingFile(recordingRoot, filename)
	if err != nil {
		return fmt.Errorf("failed to create recording file: %w", err)
	}

	writer := &recordingWriter{
		sessionID:        sessionID,
		logger:           r.logger,
		file:             file,
		useCompression:   r.config.Compression,
		hmacKey:          r.hmacKey,
		previousChecksum: make([]byte, 32), // all-zero sentinel for first event
		events:           make([]RecordEvent, 0),
		metadata:         metadata,
		startTime:        time.Now(),
		maxSize:          int64(r.config.MaxRecordingMB) * 1024 * 1024,
		queue:            make(chan recordChunk, recordQueueDepth),
		stop:             make(chan struct{}),
		drained:          make(chan struct{}),
	}

	go writer.pump()

	r.activeWrites[sessionID] = writer

	// sessionID is already rejected above unless it matches
	// recordingSessionIDPattern, and filePath is derived from it, so neither
	// can carry a CR/LF payload here. Wrapped anyway: the guard lives 45 lines
	// up and a later refactor that moves or relaxes it would silently turn
	// these two into real findings. Defence in depth, not a bug fix.
	r.logger.Info("Started recording session",
		"session_id", logging.SanitizeLogValue(sessionID),
		"file", logging.SanitizeLogValue(filePath),
		"compression", r.config.Compression)

	return nil
}

// ErrNoActiveRecording reports that a session has no in-flight recording: it was
// already finalized, or never started. RecordData returns it for a frame it
// refuses, and EndRecording when there is nothing to finalize. Use errors.Is to
// tell this case from a genuine recording failure.
var ErrNoActiveRecording = errors.New("no active recording for session")

// ErrRecordingWriteFailed reports that an earlier frame of the recording could not be
// written to disk. It does not carry the cause: callers send it to peers that must not
// learn the storage path or the state of the disk. The cause is in the log.
var ErrRecordingWriteFailed = errors.New("recording can no longer be written")

// RecordData hands one frame to the active recording of a session. It never starts
// a recording: a frame for a session whose recording has ended, or was never
// started, is refused with ErrNoActiveRecording, and a frame that follows a failed
// disk write is refused with ErrRecordingWriteFailed. A frame that meets a full backlog is dropped
// with a warning and a nil error, so a slow disk never ends a session.
func (r *DefaultSessionRecorder) RecordData(sessionID string, data []byte, direction DataDirection) error {
	r.mu.RLock()
	writer, exists := r.activeWrites[sessionID]
	r.mu.RUnlock()

	if !exists {
		return ErrNoActiveRecording
	}

	if writer.enqueue(data, direction) {
		return nil
	}
	if err := writer.refusalReason(); err != nil {
		return err
	}
	r.logger.Warn("Terminal recording frame dropped; disk writer is not draining fast enough",
		"session_id", logging.RedactedID(sessionID))
	return nil
}

// EndRecording ends recording for a session.
func (r *DefaultSessionRecorder) EndRecording(sessionID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	writer, exists := r.activeWrites[sessionID]
	if !exists {
		return fmt.Errorf("%w: %s", ErrNoActiveRecording, sessionID)
	}

	if err := writer.close(); err != nil {
		r.logger.Warn("Error closing recording writer", "session_id", logging.SanitizeLogValue(sessionID), "error", logging.SanitizeLogValue(err.Error()))
	}

	delete(r.activeWrites, sessionID)

	r.logger.Info("Ended recording session",
		"session_id", sessionID,
		"duration", time.Since(writer.startTime),
		"size_bytes", writer.size)

	return nil
}

// isShortRead reports whether err is io.ReadFull signalling that the file ended
// before the requested bytes were available: io.EOF when nothing at all was
// read, io.ErrUnexpectedEOF when the read stopped part-way through.
func isShortRead(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// GetRecording retrieves a session recording. It decodes the binary format,
// stripping length prefixes and HMACs, and returns only the content bytes.
//
// A recording that is still in progress can be retrieved: the returned data is
// everything recorded as of the call. The writer's pump goroutine is drained
// first so the file is read at a frame boundary, and a frame the pump appends
// while the read is under way is treated as end-of-data rather than an error —
// an in-flight append can only truncate the tail, never invalidate the frames
// that precede it.
func (r *DefaultSessionRecorder) GetRecording(sessionID string) (*SessionRecording, error) {
	r.mu.RLock()
	writer, recordingActive := r.activeWrites[sessionID]
	r.mu.RUnlock()
	if recordingActive {
		writer.flush()
	}

	recPath := filepath.Join(r.storagePath, fmt.Sprintf("%s.rec", sessionID))

	if _, err := os.Stat(recPath); os.IsNotExist(err) {
		return nil, fmt.Errorf("recording not found for session: %s", sessionID)
	}

	// Read metadata (best-effort; fields default to zero values if absent).
	metaPath := recPath + ".meta"
	var meta recordingMeta
	if metaBytes, err := os.ReadFile(metaPath); err == nil {
		_ = json.Unmarshal(metaBytes, &meta)
	}

	file, err := os.Open(recPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open recording file: %w", err)
	}
	defer func() { _ = file.Close() }()

	allContent := make([]byte, 0)
	events := make([]RecordEvent, 0)

	for {
		var lenBuf [4]byte
		if _, err := io.ReadFull(file, lenBuf[:]); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if recordingActive && errors.Is(err, io.ErrUnexpectedEOF) {
				break // partial length prefix from a concurrent append
			}
			return nil, fmt.Errorf("failed to read event length: %w", err)
		}

		contentLen := binary.BigEndian.Uint32(lenBuf[:])
		frameContent := make([]byte, contentLen)
		if _, err := io.ReadFull(file, frameContent); err != nil {
			if recordingActive && isShortRead(err) {
				break // frame still being appended
			}
			return nil, fmt.Errorf("failed to read event content: %w", err)
		}

		// Skip the 32-byte HMAC — callers get only the content bytes.
		if _, err := io.ReadFull(file, make([]byte, 32)); err != nil {
			if recordingActive && isShortRead(err) {
				break // frame still being appended
			}
			return nil, fmt.Errorf("failed to read event HMAC: %w", err)
		}

		rawContent, err := maybeDecompress(frameContent, meta.Compression)
		if err != nil {
			return nil, fmt.Errorf("failed to decompress event: %w", err)
		}

		allContent = append(allContent, rawContent...)
		events = append(events, RecordEvent{
			Data: rawContent,
			Size: len(rawContent),
		})
	}

	stat, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to get file stats: %w", err)
	}

	sessionMeta := SessionMetadata{
		SessionID:   meta.SessionID,
		StewardID:   meta.StewardID,
		UserID:      meta.UserID,
		Shell:       meta.Shell,
		CreatedAt:   meta.StartedAt,
		EndedAt:     meta.EndedAt,
		Environment: meta.Environment,
	}

	return &SessionRecording{
		SessionID: sessionID,
		Metadata:  sessionMeta,
		StartTime: meta.StartedAt,
		EndTime:   stat.ModTime(),
		Data:      allContent,
		Events:    events,
		Size:      stat.Size(),
	}, nil
}

// VerifyRecording walks the .rec file, recomputes each event's HMAC, and
// confirms the chain against the first/last checksums stored in metadata.
// Returns (true, nil) for an intact recording, (false, error) otherwise.
func (r *DefaultSessionRecorder) VerifyRecording(sessionID string) (bool, error) {
	metaPath := filepath.Join(r.storagePath, sessionID+".rec.meta")
	metaBytes, err := os.ReadFile(metaPath)
	if err != nil {
		return false, fmt.Errorf("failed to read recording metadata: %w", err)
	}

	var meta recordingMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return false, fmt.Errorf("failed to parse recording metadata: %w", err)
	}

	expectedFirst, err := hex.DecodeString(meta.FirstChecksum)
	if err != nil || len(expectedFirst) != 32 {
		return false, fmt.Errorf("invalid first_checksum in metadata")
	}
	expectedLast, err := hex.DecodeString(meta.LastChecksum)
	if err != nil || len(expectedLast) != 32 {
		return false, fmt.Errorf("invalid last_checksum in metadata")
	}

	recPath := filepath.Join(r.storagePath, sessionID+".rec")
	file, err := os.Open(recPath)
	if err != nil {
		return false, fmt.Errorf("failed to open recording: %w", err)
	}
	defer func() { _ = file.Close() }()

	var (
		sequence      int64
		prevChecksum  = make([]byte, 32) // all-zero sentinel matches first event
		firstComputed []byte
		lastComputed  []byte
		eventCount    int64
	)

	for {
		var lenBuf [4]byte
		if _, err := io.ReadFull(file, lenBuf[:]); err != nil {
			if err == io.EOF {
				break
			}
			return false, fmt.Errorf("failed to read event length at event %d: %w", sequence+1, err)
		}

		contentLen := binary.BigEndian.Uint32(lenBuf[:])
		content := make([]byte, contentLen)
		if _, err := io.ReadFull(file, content); err != nil {
			return false, fmt.Errorf("failed to read event content at event %d: %w", sequence+1, err)
		}

		storedHMAC := make([]byte, 32)
		if _, err := io.ReadFull(file, storedHMAC); err != nil {
			return false, fmt.Errorf("failed to read event HMAC at event %d: %w", sequence+1, err)
		}

		sequence++
		computed := computeEventChecksum(r.hmacKey, sequence, prevChecksum, content)

		if !hmac.Equal(computed, storedHMAC) {
			return false, fmt.Errorf("HMAC mismatch at event %d: recording has been tampered", sequence)
		}

		if sequence == 1 {
			firstComputed = computed
		}
		lastComputed = computed
		prevChecksum = computed
		eventCount++
	}

	if eventCount != meta.EventCount {
		return false, fmt.Errorf("event count mismatch: file has %d events, metadata says %d", eventCount, meta.EventCount)
	}

	if eventCount > 0 {
		if !hmac.Equal(firstComputed, expectedFirst) {
			return false, fmt.Errorf("first checksum mismatch: metadata has been tampered")
		}
		if !hmac.Equal(lastComputed, expectedLast) {
			return false, fmt.Errorf("last checksum mismatch: metadata has been tampered")
		}
	}

	return true, nil
}

// DeleteRecording deletes a session recording.
func (r *DefaultSessionRecorder) DeleteRecording(sessionID string) error {
	recPath := filepath.Join(r.storagePath, fmt.Sprintf("%s.rec", sessionID))
	metaPath := recPath + ".meta"

	if err := os.Remove(recPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to delete recording file: %w", err)
	}
	if err := os.Remove(metaPath); err != nil && !os.IsNotExist(err) {
		r.logger.Warn("Failed to delete metadata file", "path", metaPath, "error", err)
	}

	r.logger.Info("Deleted recording", "session_id", sessionID)
	return nil
}

// Close closes the recorder and cleans up resources.
func (r *DefaultSessionRecorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	for sessionID, writer := range r.activeWrites {
		if err := writer.close(); err != nil {
			r.logger.Warn("Error closing writer during recorder shutdown",
				"session_id", logging.SanitizeLogValue(sessionID), "error", logging.SanitizeLogValue(err.Error()))
		}
	}

	r.activeWrites = make(map[string]*recordingWriter)
	r.logger.Info("Session recorder closed")
	return nil
}

// cleanupLegacyFiles removes the recordings that were written before recordings had an
// HMAC chain. Their sidecar is readable and has no first_checksum. A recording with a
// missing or unreadable sidecar is not known to be one of them, so it is kept.
func (r *DefaultSessionRecorder) cleanupLegacyFiles() {
	entries, err := os.ReadDir(r.storagePath)
	if err != nil {
		return
	}
	withoutSidecar := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".rec" {
			continue
		}
		recPath := filepath.Join(r.storagePath, entry.Name())
		metaPath := recPath + ".meta"

		var meta recordingMeta
		metaBytes, err := os.ReadFile(metaPath)
		if err != nil || json.Unmarshal(metaBytes, &meta) != nil {
			withoutSidecar++
			continue
		}
		if meta.FirstChecksum != "" {
			continue
		}

		r.logger.Info("Removing legacy recording without HMAC chain", "file", recPath)
		_ = os.Remove(recPath)
		_ = os.Remove(metaPath)
	}
	if withoutSidecar > 0 {
		r.logger.Warn("Terminal recordings without a readable metadata file are kept; they cannot be verified",
			"count", withoutSidecar)
	}
}

// enqueue copies data and hands it to the pump goroutine via a non-blocking
// channel send, so callers on the terminal output path never block on disk I/O. It
// returns true when the frame is accepted: it is in the queue, and the pump writes it
// before close returns. The exceptions are a frame that does not fit under maxSize, and
// the failed frame and all frames behind it when a disk write fails (see abandon).
// It returns false when the recording refuses frames or the backlog is full.
func (w *recordingWriter) enqueue(data []byte, direction DataDirection) bool {
	// Own a copy: the caller may reuse its buffer as soon as this returns.
	buf := make([]byte, len(data))
	copy(buf, data)

	w.acceptMu.RLock()
	defer w.acceptMu.RUnlock()
	if w.refusal != nil {
		return false
	}
	if w.acceptHook != nil {
		w.acceptHook()
	}
	select {
	case w.queue <- recordChunk{data: buf, direction: direction}:
		return true
	default:
		return false
	}
}

// refusalReason returns the error that further frames are refused with, or nil while
// the recording accepts frames.
func (w *recordingWriter) refusalReason() error {
	w.acceptMu.RLock()
	defer w.acceptMu.RUnlock()
	return w.refusal
}

// refuseFrames makes the recording refuse every further frame with reason. The end of
// the recording is final: a write that fails in the last drain does not replace it.
func (w *recordingWriter) refuseFrames(reason error) {
	w.acceptMu.Lock()
	defer w.acceptMu.Unlock()
	if !errors.Is(w.refusal, ErrNoActiveRecording) {
		w.refusal = reason
	}
}

// flush blocks until every frame enqueued before the call has been written to
// disk, leaving the recording file at a whole-frame boundary.
//
// Readers need this because a frame is persisted as three separate writes
// ([length][content][HMAC]) by the pump goroutine: a reader that opens the file
// while an append is in flight can observe a length prefix whose content bytes
// have not landed yet and fail with a short read. Enqueuing an ordering marker
// behind the pending frames — rather than sampling a "queue empty" flag — is
// what makes the wait exact: the marker is released only after the write that
// preceded it returned.
//
// Frames enqueued after flush returns are not covered; the reader's snapshot is
// "everything recorded as of the call". It never blocks the recording path and
// returns immediately once the writer is finalized.
func (w *recordingWriter) flush() {
	barrier := make(chan struct{})

	// The send blocks while the backlog is full, which is correct — the pump is
	// draining it. w.drained covers the finalized writer, whose pump has exited
	// and will never observe the marker.
	select {
	case w.queue <- recordChunk{barrier: barrier}:
	case <-w.drained:
		return
	}

	select {
	case <-barrier:
	case <-w.drained:
	}
}

// pump drains queued frames to disk on a dedicated goroutine, preserving
// per-session ordering. On stop it flushes every remaining buffered frame before
// signaling drained, so EndRecording/Close observe a complete recording.
func (w *recordingWriter) pump() {
	defer close(w.drained)
	for {
		select {
		case chunk := <-w.queue:
			w.writeChunk(chunk)
		case <-w.stop:
			for {
				select {
				case chunk := <-w.queue:
					w.writeChunk(chunk)
				default:
					return
				}
			}
		}
	}
}

// writeChunk persists a single frame. A failed write abandons the recording. The pump
// itself stays alive, so flush and close never wait for a goroutine that has gone.
func (w *recordingWriter) writeChunk(chunk recordChunk) {
	if chunk.barrier != nil {
		// Ordering marker, not data: every frame queued before it has now been
		// written, so release the waiter in flush.
		close(chunk.barrier)
		return
	}
	if w.writeFailed {
		w.lostFrames++
		return
	}
	err := w.writeData(chunk.data, chunk.direction)
	switch {
	case err == nil:
	case errors.Is(err, errRecordingSizeLimit):
		w.logger.Warn("Failed to persist terminal recording frame",
			"session_id", logging.RedactedID(w.sessionID), "error", logging.SanitizeLogValue(err.Error()))
	default:
		w.abandon(err)
	}
}

// abandon ends the recording after a failed write. Further frames are refused, and the
// first refused frame terminates the session. Frames that are already queued are
// counted, not written: the HMAC chain would hide that a frame before them is missing.
// The incomplete frame is cut off, so the frames before it stay readable and verifiable.
func (w *recordingWriter) abandon(cause error) {
	w.writeFailed = true
	w.lostFrames++
	w.refuseFrames(ErrRecordingWriteFailed)

	w.logger.Error("Terminal recording write failed; the recording stops here",
		"session_id", logging.RedactedID(w.sessionID), "error", logging.SanitizeLogValue(withoutPath(cause).Error()))

	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.file.Truncate(w.fileSize); err != nil {
		w.logger.Warn("Failed to cut the incomplete frame off a terminal recording",
			"session_id", logging.RedactedID(w.sessionID), "error", logging.SanitizeLogValue(withoutPath(err).Error()))
	}
}

// withoutPath drops the file name from an *os.PathError. The name of a recording file is
// the full session ID, which the log has only in its redacted form.
func withoutPath(err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return fmt.Errorf("%s: %w", pathErr.Op, pathErr.Err)
	}
	return err
}

// errRecordingSizeLimit reports a frame that does not fit under the configured maximum
// size of a recording.
var errRecordingSizeLimit = errors.New("recording size limit exceeded")

// writeData writes one event in the binary length-prefixed format:
// [4-byte content length][content bytes][32-byte HMAC].
// HMAC is computed over the post-compression bytes that land on disk.
func (w *recordingWriter) writeData(data []byte, direction DataDirection) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.size+int64(len(data)) > w.maxSize {
		return errRecordingSizeLimit
	}

	content, err := maybeCompress(data, w.useCompression)
	if err != nil {
		return fmt.Errorf("failed to compress event: %w", err)
	}
	if len(content) > math.MaxUint32 {
		return fmt.Errorf("recording frame exceeds uint32 length prefix")
	}

	sequence := w.sequence + 1 // 1-based
	checksum := computeEventChecksum(w.hmacKey, sequence, w.previousChecksum, content)

	var lenBuf [4]byte
	// #nosec G115 -- content length is explicitly bounded by MaxUint32 above.
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(content)))

	if _, err := w.file.Write(lenBuf[:]); err != nil {
		return fmt.Errorf("failed to write length prefix: %w", err)
	}
	if _, err := w.file.Write(content); err != nil {
		return fmt.Errorf("failed to write event content: %w", err)
	}
	if _, err := w.file.Write(checksum); err != nil {
		return fmt.Errorf("failed to write event checksum: %w", err)
	}

	w.sequence = sequence
	w.fileSize += int64(len(lenBuf) + len(content) + len(checksum))
	if w.sequence == 1 {
		w.firstChecksum = checksum
	}
	w.previousChecksum = checksum
	w.eventCount++
	w.size += int64(len(data))

	w.events = append(w.events, RecordEvent{
		Timestamp: time.Now(),
		Direction: direction,
		Data:      data,
		Size:      len(data),
	})

	return nil
}

// close refuses further frames, waits until the pump has handled every accepted frame, then
// finalises the recording file and writes the metadata JSON. It is idempotent.
func (w *recordingWriter) close() error {
	w.closeOnce.Do(func() {
		// Signal the pump to drain, then wait for it to finish so metadata anchors
		// (first/last checksum, event count) reflect the complete recording.
		w.refuseFrames(ErrNoActiveRecording)
		close(w.stop)
		<-w.drained
		w.closeErr = w.finalize()
		if w.writeFailed {
			w.closeErr = errors.Join(w.closeErr, fmt.Errorf("%d accepted frames not written: %w", w.lostFrames, ErrRecordingWriteFailed))
		}
	})
	return w.closeErr
}

// finalize writes out the recording file's trailer metadata. It runs only after
// the pump has exited, so it has exclusive access to the writer's fields.
func (w *recordingWriter) finalize() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	closeErr := w.file.Close()

	// finalize runs long after StartRecording returned, so it opens its own root
	// over the storage directory rather than reusing that call's. The sidecar
	// gets the same confinement and O_EXCL treatment as the recording itself.
	metadataRoot, rootErr := os.OpenRoot(filepath.Dir(w.file.Name()))
	if rootErr != nil {
		if closeErr != nil {
			return closeErr
		}
		return fmt.Errorf("failed to open recording root: %w", rootErr)
	}
	defer func() { _ = metadataRoot.Close() }()

	metaFile, createErr := createRecordingFile(metadataRoot, filepath.Base(w.file.Name())+".meta")
	if createErr != nil {
		if closeErr != nil {
			return closeErr
		}
		return createErr
	}
	defer func() { _ = metaFile.Close() }()

	endTime := time.Now()

	// Encode chain anchors; use all-zero checksums when no events were written.
	firstCS := hex.EncodeToString(w.firstChecksum)
	lastCS := hex.EncodeToString(w.previousChecksum)
	if len(w.firstChecksum) == 0 {
		zero := make([]byte, 32)
		firstCS = hex.EncodeToString(zero)
		lastCS = hex.EncodeToString(zero)
	}

	meta := recordingMeta{
		SessionID:     w.sessionID,
		FirstChecksum: firstCS,
		LastChecksum:  lastCS,
		EventCount:    w.eventCount,
		StartedAt:     w.startTime,
		EndedAt:       &endTime,
		Compression:   w.useCompression,
	}
	if w.metadata != nil {
		meta.StewardID = w.metadata.StewardID
		meta.UserID = w.metadata.UserID
		meta.Shell = w.metadata.Shell
		meta.Environment = w.metadata.Environment
	}

	if jsonErr := json.NewEncoder(metaFile).Encode(meta); jsonErr != nil && closeErr == nil {
		return jsonErr
	}

	return closeErr
}

// maybeCompress gzip-compresses data into a fresh buffer when enabled.
func maybeCompress(data []byte, enabled bool) ([]byte, error) {
	if !enabled {
		return data, nil
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// maybeDecompress gzip-decompresses data when enabled.
func maybeDecompress(data []byte, enabled bool) ([]byte, error) {
	if !enabled {
		return data, nil
	}
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(gr)
	_ = gr.Close()
	return out, err
}
