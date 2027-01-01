// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Signing certificate lifecycle state machine for cert.Manager.
//
// The cursor tracks which certificate serial is "current" and which (if any) is
// "rotating" during the overlap window. A single JSON sidecar file persists the
// state: a write stages a temp file and swaps it over the cursor with
// atomicfile.AtomicReplace, so a crash mid-write never leaves a half-updated
// cursor. Reads go through atomicfile.ReadFile, which does not block that swap,
// so a reader that runs without the store lock sees the whole old or the whole
// new cursor instead of failing (on Windows a plain read and rename collide).
package cert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/cfgis/cfgms/pkg/atomicfile"
	certinterfaces "github.com/cfgis/cfgms/pkg/cert/interfaces"
)

const signingCursorFileName = "signing-cursor.json"

// ErrSigningRotationInProgress is returned when a non-forced signing-cert
// rotation is requested while a previous rotation's overlap window is still
// open. Callers (e.g. the REST handler) can use errors.Is to map this to a
// 409 Conflict rather than a generic 500.
var ErrSigningRotationInProgress = certinterfaces.ErrSigningRotationInProgress

// SigningCertLifecycleState describes the lifecycle phase of a config-signing certificate.
type SigningCertLifecycleState int

const (
	// LifecycleStateCurrent is the sole active signer.
	LifecycleStateCurrent SigningCertLifecycleState = iota
	// LifecycleStateRotating is the previous signer still accepted during the overlap window.
	LifecycleStateRotating
	// LifecycleStateRetired is a signer no longer accepted for verification.
	LifecycleStateRetired
)

// SigningCertCursor is the on-disk JSON state for the config-signing rotation.
// It is written atomically to {basePath}/signing-cursor.json.
// A missing file means no rotation has been initiated.
type SigningCertCursor = certinterfaces.SigningCertCursor

// loadSigningCursor reads the cursor file from basePath.
// Returns (nil, nil) when the file does not exist — no rotation in progress.
// The read uses atomicfile.ReadFile so it neither fails nor blocks while
// saveSigningCursor replaces the file (callers such as LoadCursor read without
// the store lock).
func loadSigningCursor(basePath string) (*SigningCertCursor, error) {
	data, err := atomicfile.ReadFile(filepath.Join(basePath, signingCursorFileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read signing cursor: %w", err)
	}

	var cursor SigningCertCursor
	if err := json.Unmarshal(data, &cursor); err != nil {
		return nil, fmt.Errorf("failed to parse signing cursor: %w", err)
	}
	return &cursor, nil
}

// saveSigningCursor writes the cursor to basePath/signing-cursor.json atomically:
// it stages basePath/signing-cursor.json.tmp and swaps it over the cursor with
// atomicfile.AtomicReplace, so a crash never leaves a half-written file and a
// reader that holds the cursor open through atomicfile.ReadFile never makes the
// replace fail. The staging file is removed when the replace fails
// (AtomicReplace does not remove its source).
func saveSigningCursor(basePath string, cursor *SigningCertCursor) error {
	data, err := json.MarshalIndent(cursor, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal signing cursor: %w", err)
	}

	filePath := filepath.Join(basePath, signingCursorFileName)
	tmpPath := filePath + ".tmp"

	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write signing cursor: %w", err)
	}

	if err := atomicfile.AtomicReplace(tmpPath, filePath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to finalize signing cursor: %w", err)
	}
	return nil
}

// transitionSigningCursor atomically promotes newSerial to CurrentSerial and
// moves the old CurrentSerial to RotatingSerial. The store's write lock is held
// for the full read-modify-write so concurrent callers are serialised.
//
// Returns an error if RotatingSerial is already set and still within the overlap
// window — a rotation is already in progress and must complete before the next one.
func transitionSigningCursor(store *FileStore, basePath string, newSerial string, overlapDays int) error {
	store.mu.Lock()
	defer store.mu.Unlock()

	cursor, err := loadSigningCursor(basePath)
	if err != nil {
		return fmt.Errorf("failed to load signing cursor: %w", err)
	}

	// Guard: reject if a rotation is already in progress and the overlap window has not expired.
	if cursor != nil && cursor.RotatingSerial != "" {
		overlapDuration := time.Duration(cursor.OverlapWindowDays) * 24 * time.Hour
		if time.Since(cursor.RotatedAt) < overlapDuration {
			return fmt.Errorf(
				"%w: rotating serial %q is still within %d-day overlap window (rotated %s ago)",
				ErrSigningRotationInProgress,
				cursor.RotatingSerial,
				cursor.OverlapWindowDays,
				time.Since(cursor.RotatedAt).Truncate(time.Second),
			)
		}
	}

	oldCurrent := ""
	if cursor != nil {
		oldCurrent = cursor.CurrentSerial
	}

	next := &SigningCertCursor{
		CurrentSerial:     newSerial,
		OverlapWindowDays: overlapDays,
		RotatedAt:         time.Now().UTC(),
	}
	if oldCurrent != "" {
		next.RotatingSerial = oldCurrent
	}

	return saveSigningCursor(basePath, next)
}

// fileSigningCursorStore is the node-local, file-backed SigningCursorStore
// implementation, adapting the package-private load/save/transition
// functions above to certinterfaces.SigningCursorStore.
type fileSigningCursorStore struct {
	store    *FileStore
	basePath string
}

// NewFileSigningCursorStore returns the node-local, file-backed
// SigningCursorStore implementation: a JSON file at
// basePath/signing-cursor.json, preserving the exact on-disk layout this
// package has always used. This is pkg/cert's default for single-node
// deployments (Issue #3852 AC2); a clustered controller overrides it via
// ManagerConfig.SigningCursorStore.
func NewFileSigningCursorStore(basePath string) (certinterfaces.SigningCursorStore, error) {
	store, err := NewFileStore(basePath)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize signing cursor store: %w", err)
	}
	return &fileSigningCursorStore{store: store, basePath: basePath}, nil
}

// LoadCursor implements certinterfaces.SigningCursorStore.LoadCursor. ctx is
// unused: all I/O here is local-file, matching the rest of pkg/cert's
// Manager API, which predates context propagation.
func (f *fileSigningCursorStore) LoadCursor(_ context.Context) (*SigningCertCursor, error) {
	return loadSigningCursor(f.basePath)
}

// TransitionCursor implements certinterfaces.SigningCursorStore.TransitionCursor.
// When force is true, RotatingSerial is cleared first so the guard inside
// transitionSigningCursor sees no rotation in progress — the same two-step
// sequence Manager.rotateSigningCertificate performed inline before this
// store existed. The clear-then-transition pair is not atomic as a whole (an
// interleaving caller could observe the cleared state before the new
// transition lands), but force-rotation is a rare, operator-initiated
// recovery action; losing that race means a retry, not a correctness issue,
// and this matches today's file-backed behavior exactly.
func (f *fileSigningCursorStore) TransitionCursor(_ context.Context, newSerial string, overlapDays int, force bool) (*SigningCertCursor, error) {
	if force {
		f.store.mu.Lock()
		cursor, err := loadSigningCursor(f.basePath)
		if err == nil && cursor != nil && cursor.RotatingSerial != "" {
			cursor.RotatingSerial = ""
			err = saveSigningCursor(f.basePath, cursor)
		}
		f.store.mu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("clear signing cursor for force rotate: %w", err)
		}
	}
	if err := transitionSigningCursor(f.store, f.basePath, newSerial, overlapDays); err != nil {
		return nil, err
	}
	return loadSigningCursor(f.basePath)
}

// SeedCursorIfAbsent implements certinterfaces.SigningCursorStore.SeedCursorIfAbsent.
// The check-and-create runs under the file store's write lock.
func (f *fileSigningCursorStore) SeedCursorIfAbsent(_ context.Context, serial string) (*SigningCertCursor, bool, error) {
	if serial == "" {
		return nil, false, fmt.Errorf("signing serial cannot be empty")
	}
	f.store.mu.Lock()
	defer f.store.mu.Unlock()

	existing, err := loadSigningCursor(f.basePath)
	if err != nil {
		return nil, false, fmt.Errorf("load signing cursor to seed: %w", err)
	}
	if existing != nil && existing.CurrentSerial != "" {
		return existing, false, nil
	}
	seeded := &SigningCertCursor{CurrentSerial: serial, RotatedAt: time.Now().UTC()}
	if err := saveSigningCursor(f.basePath, seeded); err != nil {
		return nil, false, err
	}
	return seeded, true, nil
}

// MarkRetired implements certinterfaces.SigningCursorStore.MarkRetired. The
// read-modify-write runs under the file store's write lock so concurrent
// callers on this node retire the serial once.
func (f *fileSigningCursorStore) MarkRetired(_ context.Context, rotatingSerial string, at time.Time) (*SigningCertCursor, error) {
	if rotatingSerial == "" {
		return nil, nil
	}
	f.store.mu.Lock()
	defer f.store.mu.Unlock()

	cursor, err := loadSigningCursor(f.basePath)
	if err != nil {
		return nil, fmt.Errorf("load signing cursor to mark retired: %w", err)
	}
	if cursor == nil || cursor.RotatingSerial != rotatingSerial || cursor.RetiredAt != nil {
		return nil, nil
	}
	retiredAt := at.UTC()
	cursor.RetiredAt = &retiredAt
	if err := saveSigningCursor(f.basePath, cursor); err != nil {
		return nil, err
	}
	return cursor, nil
}
