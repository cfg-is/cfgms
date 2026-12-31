// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

// The states of a removal.
const (
	// StateAccepted is a removal whose identity stage was not reached.
	StateAccepted = "accepted"
	// StateFinished is a removal of which only the identity is left, or nothing.
	StateFinished = "finished"
	// StateFailed is a removal that failed; it is not run again.
	StateFailed = "failed"
)

const (
	markerVersion = 1
	// markerTemp starts the name of the temp file the marker is written through.
	markerTemp = markerName + ".tmp-"
	// maxMarkerBytes bounds the marker: its largest content, the notes of a
	// failed removal, is far below it.
	maxMarkerBytes = 64 << 10
)

// Marker is the state of one removal, kept in removal.json. It holds no secret.
type Marker struct {
	Version       int    `json:"version"`
	ExecutionID   string `json:"execution_id"`
	ControllerURL string `json:"controller_url"`
	// CertStoreDir is the steward's identity folder. The job's environment
	// differs from the steward service's, so the job does not derive it.
	CertStoreDir string `json:"cert_store_dir"`
	// StewardID is the one of the stored identity when the removal was accepted.
	StewardID string `json:"steward_id"`
	// InstallerCA is the installer's CA file as the steward service resolved it,
	// "" for none.
	InstallerCA string    `json:"installer_ca,omitempty"`
	AcceptedAt  time.Time `json:"accepted_at"`
	Attempts    int       `json:"attempts"`
	State       string    `json:"state"`
	// Reported says that the controller has the outcome of State.
	Reported bool `json:"reported"`
	// ServiceRemoved says that the steward service is gone. A service that a
	// later run finds belongs to a new installation.
	ServiceRemoved bool `json:"service_removed,omitempty"`
	// RetryReported says that the controller was told of a failure after the
	// service was removed, so that it is not told again.
	RetryReported bool `json:"retry_reported,omitempty"`
	// Reason and Left are those of the last recorded failure, kept so that a
	// job that runs again can report it.
	Reason string   `json:"reason,omitempty"`
	Left   []string `json:"left,omitempty"`

	// finishedSent says that this run has sent the finished report; it is not
	// stored.
	finishedSent bool
	// noService says that a steward service found now is a new installation;
	// it is not stored (see installation).
	noService bool
}

func (m Marker) validate() error {
	switch {
	case m.Version != markerVersion:
		return errors.New("unknown version")
	case !stewardremoval.ValidExecutionID(m.ExecutionID):
		return errors.New("invalid execution id")
	case m.State != StateAccepted && m.State != StateFinished && m.State != StateFailed:
		return errors.New("unknown state")
	case m.Attempts < 0 || m.AcceptedAt.IsZero():
		return errors.New("invalid attempts or time")
	}
	return m.validateTargets()
}

// validateTargets checks what the job reads and where it reports.
func (m Marker) validateTargets() error {
	if !validFolder(m.CertStoreDir) {
		return errors.New("invalid identity folder")
	}
	if !validStewardID(m.StewardID) {
		return errors.New("invalid steward id")
	}
	if m.InstallerCA != "" && !validFolder(m.InstallerCA) {
		return errors.New("invalid installer CA path")
	}
	if _, err := stewardremoval.BuildReportURL(m.ControllerURL); err != nil {
		return errors.New("invalid controller URL")
	}
	return nil
}

// maxStewardIDBytes bounds a steward ID in the marker.
const maxStewardIDBytes = 256

func validStewardID(id string) bool {
	return id != "" && len(id) <= maxStewardIDBytes && stewardremoval.CleanText(id, maxStewardIDBytes) == id
}

// validFolder reports whether dir, a folder or a file, is an absolute, clean path.
func validFolder(dir string) bool { return filepath.IsAbs(dir) && filepath.Clean(dir) == dir }

// errInvalidMarker marks a marker that was read and cannot be used.
var errInvalidMarker = errors.New("invalid marker")

// loadMarker reads and validates the marker of folder. A missing marker is an
// error that wraps fs.ErrNotExist, one with invalid content wraps
// errInvalidMarker, and any other error says that it could not be read.
func loadMarker(folder string) (Marker, error) {
	f, err := os.Open(filepath.Join(folder, markerName)) // #nosec G304 -- fixed name in the job's folder
	if err != nil {
		return Marker{}, fmt.Errorf("removaljob: marker: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxMarkerBytes+1))
	if err != nil {
		return Marker{}, fmt.Errorf("removaljob: marker: %w", err)
	}
	m, err := decodeMarker(data)
	if err != nil {
		return Marker{}, fmt.Errorf("removaljob: %w: %w", errInvalidMarker, err)
	}
	return m, nil
}

func decodeMarker(data []byte) (Marker, error) {
	var m Marker
	if len(data) > maxMarkerBytes {
		return m, errors.New("too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Marker{}, fmt.Errorf("decode: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Marker{}, errors.New("data after the document")
	}
	if err := m.validate(); err != nil {
		return Marker{}, err
	}
	return m, nil
}

// saveMarker replaces the marker of folder, so that a reader sees the old one
// or the new one.
func saveMarker(folder string, m Marker) (err error) {
	data, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("removaljob: marker: %w", err)
	}
	tmp, err := os.CreateTemp(folder, markerTemp+"*") // mode 0600
	if err != nil {
		return fmt.Errorf("removaljob: marker: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	_, werr := tmp.Write(data)
	if err := errors.Join(werr, tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("removaljob: marker: %w", err)
	}
	if err := atomicfile.AtomicReplace(tmp.Name(), filepath.Join(folder, markerName)); err != nil {
		return fmt.Errorf("removaljob: marker: %w", err)
	}
	return detachedjob.SyncDir(folder)
}
