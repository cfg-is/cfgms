// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"context"
	"errors"
	"time"

	"google.golang.org/protobuf/proto"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
)

const (
	// logFrameBatchSize and logFrameBatchBytes bound the log frames of one stream
	// that are held in memory before they are stored. A stream may stay open and
	// send nothing more.
	logFrameBatchSize  = 100
	logFrameBatchBytes = 256 * 1024

	// logStoreTimeout bounds one write to the log store.
	logStoreTimeout = 30 * time.Second
)

var (
	errNoLogStore      = errors.New("no log store")
	errStewardNoTenant = errors.New("the steward has no known tenant")
)

// logStreamIngest holds what one LogStream has accepted.
type logStreamIngest struct {
	h      *LogStreamHandler
	peerID string

	batch    timeseries.LogBatch // log frames not yet stored
	frames   int64               // number of frames in batch
	held     int                 // wire size of batch
	missed   bool                // a frame was dropped or not stored
	received int64               // frames to acknowledge
}

// accept takes one frame that passed the peer check and the rate limit. A frame
// without log_kind is an event; with it, it is a log frame. An error means that
// an event was not stored: a steward learns that only when the stream fails.
func (in *logStreamIngest) accept(ctx context.Context, entry *transportpb.LogEntry) error {
	now := time.Now()
	if _, isLog := entry.GetFields()[logging.StewardLogFieldKind]; !isLog {
		// Stored at once: a stream of events stays open for as long as the
		// steward is connected.
		event := mapEvent(entry, now)
		if err := in.store(ctx, timeseries.LogBatch{Entries: []timeseries.LogEntry{event}}); err != nil {
			in.warn("LogStream event not stored", "error", logging.SanitizeLogValue(err.Error()))
			return err
		}
		in.received++
		return nil
	}

	frame := mapLogFrame(entry, now)
	// A watermark says that everything before it has arrived. After a missed
	// frame that is not true; it is not counted, so the steward sends again.
	if in.missed && !frame.through.IsZero() {
		return nil
	}
	if frame.unreadable {
		in.warn("LogStream log frame is unreadable and stored as a gap",
			"log_kind", logging.SanitizeLogValue(entry.GetFields()[logging.StewardLogFieldKind]),
			"log_source", logging.SanitizeLogValue(entry.GetFields()[logging.StewardLogFieldSource]))
	}
	in.hold(frame, proto.Size(entry))
	if in.frames >= logFrameBatchSize || in.held >= logFrameBatchBytes {
		in.storeFrames(ctx)
	}
	return nil
}

// hold adds a frame of the given wire size to the batch.
func (in *logStreamIngest) hold(frame logFrame, size int) {
	in.batch.Entries = append(in.batch.Entries, frame.entries...)
	if !frame.through.IsZero() && frame.through.After(in.batch.Through[frame.source]) {
		if in.batch.Through == nil {
			in.batch.Through = map[timeseries.LogSource]time.Time{}
		}
		in.batch.Through[frame.source] = frame.through
	}
	in.frames++
	in.held += size
}

// storeFrames stores the held log frames. Frames of a failed write are not
// counted, so the steward sends them again.
func (in *logStreamIngest) storeFrames(ctx context.Context) {
	batch, frames := in.batch, in.frames
	in.batch, in.frames, in.held = timeseries.LogBatch{}, 0, 0
	if frames == 0 {
		return
	}
	if err := in.store(ctx, batch); err != nil {
		in.missed = true
		in.warn("LogStream log frames not stored", "frames", frames, "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	in.received += frames
}

// store writes batch for the peer. An entry belongs to the tenant that the steward
// had when the entry was written, also when it arrives after a move. The tenancy is
// read each time: a stream may stay open while its steward is moved.
func (in *logStreamIngest) store(ctx context.Context, batch timeseries.LogBatch) error {
	if in.h.logStore == nil {
		return errNoLogStore
	}
	// A steward that disconnects does not undo what it has sent.
	storeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logStoreTimeout)
	defer cancel()
	tenancy, err := in.h.stewardTenancy(storeCtx, in.peerID)
	if err != nil {
		return err
	}
	if tenancy.Current == "" {
		return errStewardNoTenant
	}
	batch.StewardID = in.peerID
	for i := range batch.Entries {
		batch.Entries[i].TenantID = tenancy.At(batch.Entries[i].Time)
	}
	return in.h.logStore.Append(storeCtx, batch)
}

func (in *logStreamIngest) warn(msg string, kv ...interface{}) {
	if in.h.logger != nil {
		in.h.logger.Warn(msg, append([]interface{}{"steward_id", logging.SanitizeLogValue(in.peerID)}, kv...)...)
	}
}
