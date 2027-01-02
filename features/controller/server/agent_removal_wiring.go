// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package server

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/cfgis/cfgms/features/controller/agentremoval"
	"github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/commands"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// agentRemovalConnectHook sends a connecting steward its open removal of the
// agent when it is due. Until Set is called it does nothing.
type agentRemovalConnectHook struct {
	target atomic.Pointer[agentremoval.Service]
	logger logging.Logger
}

// Set binds the removal service.
func (h *agentRemovalConnectHook) Set(s *agentremoval.Service) { h.target.Store(s) }

// OnConnect delivers the steward's open removal, if it has one.
func (h *agentRemovalConnectHook) OnConnect(ctx context.Context, stewardID string) error {
	s := h.target.Load()
	if s == nil {
		return nil
	}
	if err := s.OnConnect(ctx, stewardID); err != nil {
		if h.logger != nil {
			h.logger.Warn("agent removal not delivered",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return err
	}
	return nil
}

// newAgentRemovals builds the removal service over the command publisher and the
// capability resolver. Without a steward store there is nothing to build it over.
func newAgentRemovals(store business.StewardStore, publisher *commands.Publisher,
	features *commands.CapabilityResolver, logger logging.Logger) *agentremoval.Service {
	if store == nil || publisher == nil {
		return nil
	}
	return &agentremoval.Service{Store: store, Publisher: publisher, Features: features, Logger: logger}
}

// bindAgentRemovals gives the removal service its audit recorder and hands it to
// the API server and the connect hook. It does nothing without a service.
func bindAgentRemovals(s *api.Server, hook *agentRemovalConnectHook, svc *agentremoval.Service) {
	if svc == nil {
		return
	}
	svc.Record = s.RecordAgentRemoval
	s.SetAgentRemovals(svc)
	hook.Set(svc)
}

// subscribeAgentRemovalEvents records what stewards answer to a removal command.
func (s *Server) subscribeAgentRemovalEvents() error {
	if s.agentRemovals == nil {
		return nil
	}
	filter := &controlplaneTypes.EventFilter{EventTypes: []controlplaneTypes.EventType{
		controlplaneTypes.EventScriptCompleted, controlplaneTypes.EventCommandFailed,
	}}
	if err := s.controlPlane.SubscribeEvents(context.Background(), filter, s.agentRemovals.HandleEvent); err != nil {
		return fmt.Errorf("failed to subscribe to agent removal events: %w", err)
	}
	return nil
}
