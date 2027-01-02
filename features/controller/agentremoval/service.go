// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Package agentremoval removes the agent from a steward's device on a person's
// request. The request is a field of the steward's durable record
// (business.StewardRemoval): it is sent to a connected steward at once and to
// any other one when it connects, and it holds the outcome the device reports. A
// locked steward gets it only at a person's request, with that person's proof.
package agentremoval

import (
	"context"
	"errors"
	"time"

	"github.com/cfgis/cfgms/pkg/audit"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

var (
	// ErrRetired means the steward's status admits no connection, so no command reaches it.
	ErrRetired = errors.New("agentremoval: the steward may not connect")
	// ErrUnknownRemoval means a report does not name the steward's removal.
	ErrUnknownRemoval = errors.New("agentremoval: no such removal")
	// ErrConflict means the stored removal kept changing under this write or was dropped
	// during the request, or the steward moved to another tenant.
	ErrConflict = errors.New("agentremoval: the removal changed at the same time")
)

// Store is the part of business.StewardStore the service uses.
type Store interface {
	GetSteward(ctx context.Context, stewardID string) (*business.StewardRecord, error)
	CompareAndSetRemoval(ctx context.Context, stewardID string, expectRevision int64, next business.StewardRemoval) (*business.StewardRemoval, bool, error)
}

// Publisher sends a signed command (*commands.Publisher).
type Publisher interface {
	PublishCommandWithID(ctx context.Context, commandID, stewardID string, cmdType controlplaneTypes.CommandType, params map[string]interface{}) error
}

// Features reads what a steward connected to this node declares (*commands.CapabilityResolver).
type Features interface {
	SupportsFeature(ctx context.Context, stewardID, feature string) (bool, error)
}

// Signature is a person's operator envelope over steward.remove for one steward.
type Signature struct {
	// Principal is the authenticated person.
	Principal string
	// Params are the envelope's command parameters, as the dispatcher sends them
	// for any steward action (nonce, expires_at, targets, the proof).
	Params map[string]interface{}
}

// Actor is who caused a removal to change.
type Actor struct {
	ID   string
	Type business.AuditUserType
}

// Person is the authenticated person id; without one it is the controller.
func Person(id string) Actor {
	if id == "" {
		return Controller()
	}
	return Actor{ID: id, Type: business.AuditUserTypeHuman}
}

// Device is the steward that answered or reported.
func Device(stewardID string) Actor {
	return Actor{ID: stewardID, Type: business.AuditUserTypeSystem}
}

// Controller is the controller itself.
func Controller() Actor {
	return Actor{ID: audit.SystemUserID, Type: business.AuditUserTypeSystem}
}

// Recorder writes one audit event for a removal that changed state.
type Recorder func(ctx context.Context, steward *business.StewardRecord, removal *business.StewardRemoval, actor Actor)

// Service is safe for concurrent use, also by several controller nodes.
type Service struct {
	Store     Store
	Publisher Publisher
	Features  Features
	// Record may be nil.
	Record Recorder
	Logger logging.Logger
	// Now is the clock. Nil is time.Now.
	Now func() time.Time
	// After calls f once after d, on a goroutine of its own, and returns a
	// function that stops it. Nil is time.AfterFunc.
	After func(d time.Duration, f func()) (stop func() bool)

	later rechecks
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// OnConnect is the connect hook.
func (s *Service) OnConnect(ctx context.Context, stewardID string) error {
	return s.Deliver(ctx, stewardID)
}
