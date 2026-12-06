// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// MSP-wide runs (ADR-036 Amendment 3 point 6). A person runs one workflow across several
// tenants of the subtree they act in; the controller starts one run per tenant, each
// locked to that tenant, and keeps one fan-out record that names every target and its
// outcome. The record lives in the config store under the tenant that started it, one per
// fan-out, in its own namespace. It is written before the first run starts and after each
// target is attempted, so a controller that stops midway leaves a record that shows which
// targets were attempted; a target never attempted stays pending and is not resumed.

// RunFanoutNamespace is the config-store namespace of fan-out records.
const RunFanoutNamespace = "workflow-fanouts"

// MaxRunFanoutTargets bounds the tenants of one fan-out.
const MaxRunFanoutTargets = 200

// ErrRunFanoutNotFound is returned when a tenant has no (readable) fan-out record of an ID.
var ErrRunFanoutNotFound = errors.New("workflow fan-out not found")

// runFanoutIDPattern is the shape of a fan-out ID: "fo_" and 128 random bits in hex.
var runFanoutIDPattern = regexp.MustCompile(`^fo_[0-9a-f]{32}$`)

// ValidRunFanoutID reports whether id has the shape of a fan-out ID. A caller checks it
// before any store read.
func ValidRunFanoutID(id string) bool { return runFanoutIDPattern.MatchString(id) }

// RunFanoutState is the progress of a fan-out.
type RunFanoutState string

const (
	// RunFanoutStarting is a fan-out whose targets are still being attempted, or whose
	// controller stopped before it attempted all of them.
	RunFanoutStarting RunFanoutState = "starting"
	// RunFanoutComplete is a fan-out whose every target was attempted.
	RunFanoutComplete RunFanoutState = "complete"
)

// RunFanoutTargetStatus is the outcome of one target's start.
type RunFanoutTargetStatus string

const (
	// RunFanoutTargetPending is a target not attempted yet.
	RunFanoutTargetPending RunFanoutTargetStatus = "pending"
	// RunFanoutTargetStarted is a target whose run started.
	RunFanoutTargetStarted RunFanoutTargetStatus = "started"
	// RunFanoutTargetRefused is a target whose start was refused; Reason says why.
	RunFanoutTargetRefused RunFanoutTargetStatus = "refused"
)

// RunFanoutTarget is one tenant of a fan-out: its outcome, the execution that ran there
// (or the failed execution the engine recorded for a refused start) and, for a refused
// start, a reason code.
type RunFanoutTarget struct {
	TenantID    string                `json:"tenant_id"`
	Status      RunFanoutTargetStatus `json:"status"`
	ExecutionID string                `json:"execution_id,omitempty"`
	Reason      string                `json:"reason,omitempty"`
}

// RunFanout is the record of one fan-out: who started which workflow version from which
// tenant, when, and each target with its outcome.
type RunFanout struct {
	ID           string            `json:"fanout_id"`
	WorkflowName string            `json:"workflow_name"`
	Version      string            `json:"version"`
	OriginTenant string            `json:"origin_tenant"`
	StartedBy    RunInitiator      `json:"started_by"`
	StartedAt    time.Time         `json:"started_at"`
	State        RunFanoutState    `json:"state"`
	Targets      []RunFanoutTarget `json:"targets"`
}

// validate checks the fields a stored record must carry.
func (f *RunFanout) validate() error {
	switch {
	case !ValidRunFanoutID(f.ID):
		return errors.New("invalid fan-out id")
	case !validWorkflowSegment(f.OriginTenant):
		return errors.New("invalid fan-out origin tenant")
	case !validWorkflowSegment(f.WorkflowName):
		return errors.New("invalid fan-out workflow name")
	case f.StartedBy.Kind == "" || f.StartedBy.ID == "":
		return errors.New("a fan-out needs the principal that started it")
	case f.State != RunFanoutStarting && f.State != RunFanoutComplete:
		return errors.New("invalid fan-out state")
	case !validSemanticVersion(f.Version):
		return errors.New("invalid fan-out version")
	}
	return validateRunFanoutTargets(f.Targets)
}

// validSemanticVersion reports whether v parses as a semantic version.
func validSemanticVersion(v string) bool {
	_, err := ParseSemanticVersion(v)
	return err == nil
}

// validateRunFanoutTargets checks each target: a tenant named once, and a known status.
func validateRunFanoutTargets(targets []RunFanoutTarget) error {
	if len(targets) == 0 || len(targets) > MaxRunFanoutTargets {
		return errors.New("invalid number of fan-out targets")
	}
	seen := make(map[string]bool, len(targets))
	for _, t := range targets {
		if !validWorkflowSegment(t.TenantID) || seen[t.TenantID] {
			return errors.New("invalid or repeated fan-out target tenant")
		}
		seen[t.TenantID] = true
		switch t.Status {
		case RunFanoutTargetPending, RunFanoutTargetStarted, RunFanoutTargetRefused:
		default:
			return errors.New("invalid fan-out target status")
		}
	}
	return nil
}

// NewRunFanoutID returns a random fan-out ID: "fo_" and 128 random bits in hex.
func NewRunFanoutID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "fo_" + hex.EncodeToString(b[:]), nil
}

// RecordStart sets t's outcome from its start: started with the execution, or refused
// with reason and the failed execution the engine recorded, if any. The manual fan-out
// and a trigger's fan-out both record their targets through it.
func (t *RunFanoutTarget) RecordStart(execution *WorkflowExecution, err error, reason string) {
	if execution != nil {
		t.ExecutionID = execution.ID
	}
	if err == nil {
		t.Status = RunFanoutTargetStarted
		return
	}
	t.Status = RunFanoutTargetRefused
	t.Reason = reason
}

// DeepCopyValues copies values down to every nested object and array (the shapes a
// decoded JSON body holds), so no run shares any map or slice with another run started
// from the same values. A nil map gives an empty one.
func DeepCopyValues(values map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(values))
	for k, v := range values {
		out[k] = deepCopyValue(v)
	}
	return out
}

// deepCopyValue copies one decoded JSON value; scalars are returned as they are.
func deepCopyValue(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		return DeepCopyValues(t)
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, e := range t {
			out[i] = deepCopyValue(e)
		}
		return out
	}
	return v
}

// RunFanoutStore reads and writes fan-out records. Nothing is cached: every call reads the
// config store.
type RunFanoutStore struct {
	configStore cfgconfig.ConfigStore
	logger      logging.Logger
}

// NewRunFanoutStore returns a fan-out store over configStore. A nil logger discards the
// warnings about undecodable records.
func NewRunFanoutStore(configStore cfgconfig.ConfigStore, logger logging.Logger) *RunFanoutStore {
	if logger == nil {
		logger = logging.NewNoopLogger()
	}
	return &RunFanoutStore{configStore: configStore, logger: logger}
}

func runFanoutKey(originTenant, id string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: originTenant, Namespace: RunFanoutNamespace, Name: id}
}

// Put stores fanout under its origin tenant, replacing the record of the same ID.
func (s *RunFanoutStore) Put(ctx context.Context, fanout *RunFanout) error {
	if s.configStore == nil {
		return errors.New("config store is required")
	}
	if err := fanout.validate(); err != nil {
		return err
	}
	return storeJSONRecord(ctx, s.configStore, runFanoutKey(fanout.OriginTenant, fanout.ID), fanout, fanout.StartedBy.ID, "workflow fan-out")
}

// Get returns the fan-out record id of originTenant. An ID of the wrong shape is
// ErrRunFanoutNotFound without a store read; a missing record and a record that cannot be
// decoded (logged) are ErrRunFanoutNotFound too.
func (s *RunFanoutStore) Get(ctx context.Context, originTenant, id string) (*RunFanout, error) {
	if s.configStore == nil {
		return nil, errors.New("config store is required")
	}
	if !ValidRunFanoutID(id) || !validWorkflowSegment(originTenant) {
		return nil, ErrRunFanoutNotFound
	}
	entry, err := loadRecordEntry(ctx, s.configStore, runFanoutKey(originTenant, id), "workflow fan-out")
	if errors.Is(err, errRecordNotFound) {
		return nil, ErrRunFanoutNotFound
	}
	if err != nil {
		return nil, err
	}
	fanout, err := s.decode(entry, originTenant)
	if err != nil {
		return nil, ErrRunFanoutNotFound
	}
	return fanout, nil
}

// List returns the readable fan-out records of originTenant, newest first (ties by ID),
// at most limit of them when limit is positive. An undecodable record is skipped and
// logged, so one bad record never hides the others.
func (s *RunFanoutStore) List(ctx context.Context, originTenant string, limit int) ([]*RunFanout, error) {
	if s.configStore == nil {
		return nil, errors.New("config store is required")
	}
	if !validWorkflowSegment(originTenant) {
		return nil, errors.New("invalid fan-out origin tenant")
	}
	entries, err := s.configStore.ListConfigs(ctx, &cfgconfig.ConfigFilter{TenantID: originTenant, Namespace: RunFanoutNamespace})
	if err != nil {
		return nil, fmt.Errorf("failed to list workflow fan-outs: %w", err)
	}
	out := make([]*RunFanout, 0, len(entries))
	for _, entry := range entries {
		if fanout, err := s.decode(entry, originTenant); err == nil {
			out = append(out, fanout)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.After(out[j].StartedAt)
		}
		return out[i].ID > out[j].ID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// decode reads one stored record. The body must agree with the key it is stored under,
// and the key with the tenant that was asked for; anything else is refused and logged.
func (s *RunFanoutStore) decode(entry *cfgconfig.ConfigEntry, originTenant string) (*RunFanout, error) {
	var fanout RunFanout
	err := decodeKeyedRecord(entry, originTenant, &fanout, fanout.validate, func() (string, string) { return fanout.OriginTenant, fanout.ID })
	if err != nil {
		logUnreadableRecord(s.logger, "workflow fan-out", entry, originTenant, err)
		return nil, err
	}
	return &fanout, nil
}
