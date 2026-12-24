// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"context"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/logging"
	loggingInterfaces "github.com/cfgis/cfgms/pkg/logging/interfaces"
)

const (
	// logFrameBatchSize and logFrameBatchBytes bound the log frames of one stream
	// that are held in memory before they are written. A stream may stay open and
	// send nothing more.
	logFrameBatchSize  = 100
	logFrameBatchBytes = 256 * 1024

	// logFlushTimeout bounds the flush at the end of a stream.
	logFlushTimeout = 30 * time.Second
)

// logStreamIngest holds what one LogStream has accepted.
type logStreamIngest struct {
	h        *LogStreamHandler
	peerID   string
	tenantID string

	batch    []loggingInterfaces.LogEntry // log frames not yet written
	held     int                          // wire size of batch
	missed   bool                         // a frame was dropped or not written
	failures uint64                       // the manager's flush failures when the stream began
	written  int64                        // log frames written, not yet flushed
	received int64                        // frames to acknowledge
}

// accept takes one frame that passed the peer check and the rate limit. A frame
// without log_kind is an event; with it, it is a log frame.
func (in *logStreamIngest) accept(ctx context.Context, entry *transportpb.LogEntry) {
	if _, isLog := entry.GetFields()[logging.StewardLogFieldKind]; !isLog {
		in.writeEvent(ctx, entry)
		return
	}

	// A watermark says that everything before it has arrived. After a missed
	// frame that is not true; it is not counted, so the steward sends again.
	if in.missed && entry.GetFields()[logging.StewardLogFieldKind] == logging.StewardLogKindWatermark {
		return
	}

	mapped, ok := mapLogFrame(entry, in.peerID, in.tenantID, time.Now())
	if !ok {
		// Acknowledged so that the steward does not send it for ever.
		in.warn("LogStream log frame dropped: unreadable kind, source or time",
			"log_kind", logging.SanitizeLogValue(entry.GetFields()[logging.StewardLogFieldKind]),
			"log_source", logging.SanitizeLogValue(entry.GetFields()[logging.StewardLogFieldSource]))
		in.received++
		return
	}
	in.batch = append(in.batch, mapped)
	in.held += proto.Size(entry)
	if len(in.batch) >= logFrameBatchSize || in.held >= logFrameBatchBytes {
		in.writeBatch(ctx)
	}
}

// writeEvent hands an event to the manager, which buffers it.
func (in *logStreamIngest) writeEvent(ctx context.Context, entry *transportpb.LogEntry) {
	event := mapLogEntry(entry, in.peerID, in.tenantID)
	if in.h.loggingManager != nil {
		if err := in.h.loggingManager.WriteEntry(ctx, event); err != nil {
			in.warn("LogStream WriteEntry failed", "error", logging.SanitizeLogValue(err.Error()))
			return
		}
	}
	in.received++
}

// writeBatch writes the held log frames. Frames of a failed write are not
// counted.
func (in *logStreamIngest) writeBatch(ctx context.Context) {
	batch := in.batch
	in.batch, in.held = nil, 0
	if len(batch) == 0 || in.h.loggingManager == nil {
		return
	}
	if err := in.h.loggingManager.WriteBatch(ctx, batch); err != nil {
		in.missed = true
		in.warn("LogStream WriteBatch failed",
			"frames", len(batch), "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	in.written += int64(len(batch))
}

// finish makes the written log frames durable and returns the number of frames
// to acknowledge.
func (in *logStreamIngest) finish(ctx context.Context) int64 {
	in.writeBatch(ctx)
	if in.written == 0 {
		return in.received
	}
	// The flush is shared with other streams, so it must not end with this one.
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logFlushTimeout)
	defer cancel()
	if err := in.h.flushes.do(func() error { return in.h.loggingManager.Flush(flushCtx) }); err != nil {
		in.warn("LogStream flush failed",
			"frames", in.written, "error", logging.SanitizeLogValue(err.Error()))
		return in.received
	}
	// Another flush since the stream began may have lost what it wrote.
	if in.h.loggingManager.FlushFailures() != in.failures {
		in.warn("LogStream frames not confirmed: a flush failed while they were written", "frames", in.written)
		return in.received
	}
	return in.received + in.written
}

func (in *logStreamIngest) warn(msg string, kv ...interface{}) {
	if in.h.logger != nil {
		in.h.logger.Warn(msg, append([]interface{}{"steward_id", logging.SanitizeLogValue(in.peerID)}, kv...)...)
	}
}

// groupFlush lets concurrent callers share a flush. A caller only shares a
// flush that starts after it called do, so the flush covers its writes.
type groupFlush struct {
	mu      sync.Mutex // guards pending
	running sync.Mutex // held while a flush runs
	pending *flushRound
}

// flushRound is one flush and the callers that wait for it.
type flushRound struct {
	done chan struct{}
	err  error
}

func (g *groupFlush) do(flush func() error) error {
	g.mu.Lock()
	round := g.pending
	leader := round == nil
	if leader {
		round = &flushRound{done: make(chan struct{})}
		g.pending = round
	}
	g.mu.Unlock()

	if !leader {
		<-round.done
		return round.err
	}

	g.running.Lock()
	defer g.running.Unlock()
	// From here the flush counts as started: later callers form the next round.
	g.mu.Lock()
	g.pending = nil
	g.mu.Unlock()

	defer close(round.done)
	round.err = flush()
	return round.err
}
