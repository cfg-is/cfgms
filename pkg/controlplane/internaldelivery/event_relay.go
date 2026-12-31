// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package internaldelivery

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"golang.org/x/time/rate"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

const (
	// The relay is fed by steward-controlled events, so what it queues and what
	// it sends are bounded: the queue holds eventRelayQueueSize events for all
	// stewards, one steward ID may hold eventRelayMaxPerSteward of them, and
	// the worker sends at most one batch of eventRelayBatchSize events per
	// eventRelayBatchInterval after an initial burst. A compromised steward
	// therefore cannot make this node send unbounded peer RPCs or read cluster
	// membership more often than the batch rate, whatever its event rate.
	eventRelayQueueSize     = 4096
	eventRelayMaxPerSteward = 8
	eventRelayBatchSize     = maxCommandEventsPerReport
	eventRelayBatchInterval = 250 * time.Millisecond
	eventRelayBatchBurst    = 4
	eventRelayRPCTimeout    = 5 * time.Second
	eventRelayStopWait      = eventRelayRPCTimeout
)

type relayItem struct {
	stewardID string
	commandID string
	eventType deliverypb.CommandEventType
}

// eventRelay is the bounded queue and single worker behind RelayCommandEvent.
// The zero value is ready to use; the worker starts on the first accepted item.
type eventRelay struct {
	mu         sync.Mutex
	queue      chan relayItem
	perSteward map[string]int
	cancel     context.CancelFunc
	closed     bool
	wg         sync.WaitGroup
}

// RelayCommandEvent queues a steward's terminal command event for the peer
// nodes its resolver lists. It never blocks and never returns an error: the
// caller is the steward event path. A resolver that is not a PeerLister
// disables the relay.
func (c *ClusterAwareSender) RelayCommandEvent(event *types.Event) {
	item, ok := newRelayItem(event)
	if !ok {
		return
	}
	if _, lists := c.resolver.(PeerLister); !lists {
		return
	}
	if reason := c.enqueueRelay(item); reason != "" {
		c.logger.Debug("internaldelivery: command event not relayed",
			"reason", reason,
			"steward_id", logging.SanitizeLogValue(item.stewardID),
			"command_id", logging.SanitizeLogValue(item.commandID))
	}
}

func newRelayItem(event *types.Event) (relayItem, bool) {
	if event == nil || !validCommandEventID(event.StewardID) || !validCommandEventID(event.CommandID) {
		return relayItem{}, false
	}
	item := relayItem{stewardID: event.StewardID, commandID: event.CommandID}
	switch event.Type {
	case types.EventCommandCompleted:
		item.eventType = deliverypb.CommandEventType_COMMAND_EVENT_TYPE_COMPLETED
	case types.EventCommandFailed:
		item.eventType = deliverypb.CommandEventType_COMMAND_EVENT_TYPE_FAILED
	default:
		return relayItem{}, false
	}
	return item, true
}

// enqueueRelay returns "" when item was queued, otherwise why it was dropped.
func (c *ClusterAwareSender) enqueueRelay(item relayItem) string {
	r := &c.relay
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ""
	}
	if r.queue == nil {
		r.start(c)
	}
	if r.perSteward[item.stewardID] >= eventRelayMaxPerSteward {
		return "steward queue limit reached"
	}
	select {
	case r.queue <- item:
		r.perSteward[item.stewardID]++
		return ""
	default:
		return "relay queue full"
	}
}

// start requires r.mu.
func (r *eventRelay) start(c *ClusterAwareSender) {
	ctx, cancel := context.WithCancel(context.Background())
	r.queue = make(chan relayItem, eventRelayQueueSize)
	r.perSteward = make(map[string]int)
	r.cancel = cancel
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		c.runRelay(ctx)
	}()
}

// stop ends the worker and waits for it for at most eventRelayStopWait. It is
// safe to call repeatedly and when the relay was never used.
func (r *eventRelay) stop() {
	r.mu.Lock()
	r.closed = true
	cancel := r.cancel
	r.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(eventRelayStopWait):
	}
}

// runRelay sends the queued events in batches. It blocks for the first event,
// then waits for the rate limiter, then takes whatever else is queued, so an
// idle node relays an event at once and a busy one sends at the batch rate.
func (c *ClusterAwareSender) runRelay(ctx context.Context) {
	limiter := rate.NewLimiter(rate.Every(eventRelayBatchInterval), eventRelayBatchBurst)
	for {
		select {
		case <-ctx.Done():
			return
		case first := <-c.relay.queue:
			if limiter.Wait(ctx) != nil {
				return
			}
			c.relayToPeers(ctx, c.relay.takeBatch(first))
		}
	}
}

// takeBatch gives the per-steward allowance back when an event leaves the
// queue, so the allowance bounds a steward's share of the queue, not its total.
func (r *eventRelay) takeBatch(first relayItem) []relayItem {
	batch := []relayItem{first}
fill:
	for len(batch) < eventRelayBatchSize {
		select {
		case item := <-r.queue:
			batch = append(batch, item)
		default:
			break fill
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, item := range batch {
		r.perSteward[item.stewardID]--
		if r.perSteward[item.stewardID] <= 0 {
			delete(r.perSteward, item.stewardID)
		}
	}
	return batch
}

// relayToPeers offers batch to each peer in node ID order and drops the events
// a peer resolved, until none are left. Nothing is retried.
func (c *ClusterAwareSender) relayToPeers(ctx context.Context, batch []relayItem) {
	lister, ok := c.resolver.(PeerLister)
	if !ok {
		return
	}
	addrs := lister.PeerDeliveryAddrs(ctx)
	nodeIDs := make([]string, 0, len(addrs))
	for nodeID := range addrs {
		if nodeID != c.localNodeID {
			nodeIDs = append(nodeIDs, nodeID)
		}
	}
	sort.Strings(nodeIDs)
	for _, nodeID := range nodeIDs {
		if ctx.Err() != nil || len(batch) == 0 {
			return
		}
		resolved, err := c.reportToPeer(ctx, addrs[nodeID], batch)
		if err != nil {
			c.logger.Debug("internaldelivery: command event relay to peer failed",
				"peer_node_id", logging.SanitizeLogValue(nodeID),
				"error", logging.SanitizeLogValue(err.Error()))
			continue
		}
		batch = unresolved(batch, resolved)
	}
}

// unresolved returns the items resolved does not mark. A resolved list of the
// wrong length marks none: it cannot be matched to the items.
func unresolved(batch []relayItem, resolved []bool) []relayItem {
	if len(resolved) != len(batch) {
		return batch
	}
	rest := batch[:0:0]
	for i, item := range batch {
		if !resolved[i] {
			rest = append(rest, item)
		}
	}
	return rest
}

func (c *ClusterAwareSender) reportToPeer(ctx context.Context, addr string, batch []relayItem) ([]bool, error) {
	conn, err := c.dial(addr)
	if err != nil {
		return nil, fmt.Errorf("dial failed: %w", err)
	}
	req := &deliverypb.ReportCommandEventsRequest{Events: make([]*deliverypb.CommandEventReport, len(batch))}
	for i, item := range batch {
		req.Events[i] = &deliverypb.CommandEventReport{StewardId: item.stewardID, CommandId: item.commandID, EventType: item.eventType}
	}
	callCtx, cancel := context.WithTimeout(ctx, eventRelayRPCTimeout)
	defer cancel()
	resp, err := deliverypb.NewDeliveryServiceClient(conn).ReportCommandEvents(callCtx, req)
	if err != nil {
		return nil, fmt.Errorf("report command events RPC failed: %w", err)
	}
	return resp.GetResolved(), nil
}
