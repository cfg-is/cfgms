// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/cache"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/internaldelivery"
	"github.com/cfgis/cfgms/pkg/logging"
)

// This file is a live query in a cluster: QuerySteward on the node that is asked
// (askPeer) and the query on the node that holds the steward's stream
// (RunLocalLiveQuery).

// Forwarder asks the controller node that holds the query stream of a steward.
// *internaldelivery.ClusterAwareSender implements it, and describes its errors.
type Forwarder interface {
	ForwardLiveQuery(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error)
}

var _ internaldelivery.LiveQueryRunner = (*OsqueryHandler)(nil)

// WithForwarder wires what QuerySteward asks for a steward whose stream this node
// does not hold.
func (h *OsqueryHandler) WithForwarder(f Forwarder) *OsqueryHandler {
	h.forwarder = f
	return h
}

// peerErrors maps the errors of a query on another node to those of QuerySteward.
var peerErrors = []struct{ delivery, query error }{
	{controlplaneInterfaces.ErrStewardNotConnected, ErrStewardNotConnected},
	{controlplaneInterfaces.ErrStewardLockedDown, controlplaneInterfaces.ErrStewardLockedDown},
	{internaldelivery.ErrStewardDisconnected, ErrStewardDisconnected},
	{internaldelivery.ErrNoAnswerInTime, ErrNoAnswerInTime},
	{internaldelivery.ErrQueryRefusedByNode, fmt.Errorf("%w by the controller node that holds the connection of the device", osquerymodule.ErrQueryRefused)},
	{internaldelivery.ErrQueryNotChecked, osquerymodule.ErrCheckFailed},
	{internaldelivery.ErrPeerUnreachable, ErrPeerUnreachable},
	{internaldelivery.ErrTooManyLiveQueries, ErrTooManyForwarded},
}

// askPeer returns the answer of a steward through the node that holds its stream.
// An answer in the name of another steward is refused.
func (h *OsqueryHandler) askPeer(ctx context.Context, stewardID string, q *osquerymodule.CheckedQuery, openings *Openings) (*transportpb.OsqueryQueryResponse, error) {
	if h.forwarder == nil {
		return nil, ErrStewardNotConnected
	}
	req := &deliverypb.RunLiveQueryRequest{
		StewardId: stewardID, Platform: q.Platform(), Sql: q.SQL(), Tables: q.Tables(),
	}
	if openings != nil {
		req.Openings, req.SignerManifest = openings.Tables, openings.SignerManifest
	}
	resp, err := h.forwarder.ForwardLiveQuery(ctx, req)
	if err != nil {
		for _, known := range peerErrors {
			if errors.Is(err, known.delivery) {
				return nil, known.query
			}
		}
		return nil, err // the cause of ctx
	}
	if resp.GetStewardId() != stewardID {
		h.logger.Warn("Dropped an osquery answer of a controller node in the name of another steward",
			"steward_id", logging.SanitizeLogValue(stewardID))
		return nil, ErrMalformedAnswer
	}
	return resp, nil
}

// peerReplyTime is the part of the time of a request that the holding node keeps for
// its reply. It says "no answer in time" before the time ends on the asking node, which
// can then tell a silent device from a node that does not reply.
const peerReplyTime = 500 * time.Millisecond

// peerAnswerLimit returns how long the holding node waits for the answer of a steward
// to a request with the deadline of ctx. A request with little time left keeps half of
// it for the reply.
func (h *OsqueryHandler) peerAnswerLimit(ctx context.Context) time.Duration {
	deadline, ok := ctx.Deadline()
	if !ok {
		return h.answerTimeout
	}
	left := time.Until(deadline)
	return min(h.answerTimeout, left-min(peerReplyTime, left/2))
}

const (
	// peerCheckLife is how long the outcome of a query check is used again. The time
	// limit of a question about many devices is shorter.
	peerCheckLife = time.Minute
	// maxPeerChecks bounds the outcomes that are kept. The devices of one question
	// need one for each platform.
	maxPeerChecks = 64
)

// peerChecks checks the queries of other nodes. A question about many devices comes
// as one request for each device with the same query, which is checked once.
type peerChecks struct {
	// check is osquerymodule.CheckQuery. Only tests change it.
	check queryCheckFunc

	mu   sync.Mutex
	kept *cache.Cache
}

// peerCheck is one check. query and err are set when done is closed.
type peerCheck struct {
	done  chan struct{}
	query *osquerymodule.CheckedQuery
	err   error
}

func newPeerChecks() *peerChecks {
	return &peerChecks{check: osquerymodule.CheckQuery, kept: cache.NewCache(cache.CacheConfig{
		Name: "osquery-peer-checks", MaxRuntimeItems: maxPeerChecks, DefaultTTL: peerCheckLife, EvictionPolicy: cache.EvictionLRU,
	})}
}

// of returns the outcome of the check of req, with the tables of its openings as opened.
// Whether an opening is genuine is for the steward to say. Requests with the same platform,
// tables, opened tables and SQL that come during the check wait for it until their ctx ends. A query and a
// refusal are kept. Any other error is shared by those that wait, and the next request
// is checked again.
func (c *peerChecks) of(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*osquerymodule.CheckedQuery, error) {
	key := peerCheckKey(req)
	check, first, err := c.entry(key)
	if err != nil {
		return nil, err
	}
	if first {
		c.run(key, check, req)
	}
	select {
	case <-check.done:
		return check.query, check.err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

// entry returns the check for key. first is true for the caller that has to run it.
func (c *peerChecks) entry(key string) (check *peerCheck, first bool, _ error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if kept, ok := c.kept.Get(key); ok {
		return kept.(*peerCheck), false, nil
	}
	added := &peerCheck{done: make(chan struct{}), err: osquerymodule.ErrCheckFailed} // until the check is done
	return added, true, c.kept.Set(key, added, peerCheckLife)
}

// run makes the check, and drops it when it has no definite outcome. A panic of the check
// is such an outcome for those that wait.
func (c *peerChecks) run(key string, check *peerCheck, req *deliverypb.RunLiveQueryRequest) {
	defer func() {
		if check.err != nil && !errors.Is(check.err, osquerymodule.ErrQueryRefused) {
			c.drop(key, check)
		}
		close(check.done)
	}()
	check.query, check.err = c.check(req.GetPlatform(), req.GetTables(), req.GetSql(), openedNames(req.GetOpenings())...)
}

// drop removes check, and not a newer one under its key.
func (c *peerChecks) drop(key string, check *peerCheck) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if kept, ok := c.kept.Get(key); ok && kept == any(check) {
		c.kept.Delete(key)
	}
}

// peerCheckKey is a hash, so that a long text is not kept. The length before each
// part keeps two different queries apart.
func peerCheckKey(req *deliverypb.RunLiveQueryRequest) string {
	hash := sha256.New()
	// The number of the tables parts them from the opened ones.
	parts := append([]string{req.GetPlatform(), req.GetSql(), strconv.Itoa(len(req.GetTables()))}, req.GetTables()...)
	for _, part := range append(parts, openedNames(req.GetOpenings())...) {
		_, _ = fmt.Fprintf(hash, "%d:%s", len(part), part) // a hash takes every write
	}
	return string(hash.Sum(nil))
}

// peerCheckError logs why a query of another node did not pass its check, once a minute for
// each kind, and returns the error for that node.
func (h *OsqueryHandler) peerCheckError(ctx context.Context, stewardID string, err error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	answer, kind := internaldelivery.ErrQueryNotChecked, "Could not check a live query of another controller node"
	if errors.Is(err, osquerymodule.ErrQueryRefused) {
		answer, kind = internaldelivery.ErrQueryRefusedByNode, "Refused a live query of another controller node"
	}
	if h.peerCheckLog.First(kind) {
		h.logger.Warn(kind+"; more of them in the next minute are not logged",
			"steward_id", logging.SanitizeLogValue(stewardID), "error", logging.SanitizeLogValue(err.Error()))
	}
	return answer
}

// checkPeerQuery checks the query of another node and its openings.
func (h *OsqueryHandler) checkPeerQuery(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*osquerymodule.CheckedQuery, *Openings, error) {
	openings, err := peerOpenings(req)
	if err != nil {
		return nil, nil, err
	}
	q, err := h.peerChecks.of(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	if err := checkOpened(q, openings); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", osquerymodule.ErrQueryRefused, err)
	}
	return q, openings, nil
}

// RunLocalLiveQuery implements internaldelivery.LiveQueryRunner: it runs the query
// of another node over the stream this node holds, and never asks a further node.
// It applies this node's lockdown check and checks the query again before it sends
// it. It bounds the openings of the query and passes them on, and verifies no signature. It ends the wait for the steward before the deadline of ctx (peerReplyTime). The
// answer is returned as the steward sent it: the asking node checks it.
func (h *OsqueryHandler) RunLocalLiveQuery(ctx context.Context, req *deliverypb.RunLiveQueryRequest) (*transportpb.OsqueryQueryResponse, error) {
	stewardID := req.GetStewardId()
	if err := controlplaneInterfaces.CheckControllerRequest(ctx, h.lockdown, stewardID); err != nil {
		return nil, err
	}
	s := h.stream(stewardID)
	if s == nil {
		return nil, controlplaneInterfaces.ErrStewardNotConnected
	}
	q, openings, err := h.checkPeerQuery(ctx, req)
	if err != nil {
		return nil, h.peerCheckError(ctx, stewardID, err)
	}
	ctx, cancel := context.WithTimeoutCause(ctx, h.peerAnswerLimit(ctx), ErrNoAnswerInTime)
	defer cancel()

	resp, err := h.exchange(ctx, s, stewardID, q, openings)
	switch {
	case errors.Is(err, ErrStewardDisconnected):
		return nil, internaldelivery.ErrStewardDisconnected
	case errors.Is(err, ErrNoAnswerInTime):
		return nil, internaldelivery.ErrNoAnswerInTime
	}
	return resp, err
}
