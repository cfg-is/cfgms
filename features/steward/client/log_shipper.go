// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/pkg/logging"
)

const (
	// The controller drops what exceeds 100 frames a second from one steward,
	// events included. 50 a second leaves room for the events.
	logShipBatch = 50
	logShipPause = time.Second

	logShipInterval  = 10 * time.Second
	logShipTimeout   = 30 * time.Second
	logMarkInterval  = 5 * time.Minute
	logMarkSafetyGap = time.Second

	componentLogShipper = "log_shipper"
)

// errLogsNotConfirmed is returned when the controller confirmed fewer frames
// than it was sent. The frames are sent again.
var errLogsNotConfirmed = errors.New("the controller did not confirm every log entry")

// errLogStore marks a failure of a store on this host, not of the link.
var errLogStore = errors.New("log store")

// LogSource is one log a LogShipper sends.
type LogSource struct {
	// Name is a logging.StewardLogSource value.
	Name  string
	Store logoutbox.Source
	// Present reports whether the log exists on this host. Nil means it does. An
	// absent log gets no watermark, so the controller does not call it complete.
	Present func() bool
}

// LogShipperConfig configures a LogShipper. Zero durations take the defaults.
type LogShipperConfig struct {
	Sources []LogSource
	// Redact removes secrets. It runs on every entry just before it is sent, so
	// it also covers what another program wrote to its store. Required.
	Redact func(logoutbox.Entry) logoutbox.Entry
	Logger logging.Logger

	Interval     time.Duration // between looks at the stores
	Pause        time.Duration // between batches of a backlog
	MarkInterval time.Duration // between watermarks of a quiet log
}

// LogShipper sends the logs stored on this host to the controller over
// LogStream. An entry leaves its store only after the controller confirmed it.
// One shipper lives as long as the process; each connected client runs it, and
// only one of them at a time.
type LogShipper struct {
	cfg  LogShipperConfig
	slot chan struct{} // held by the running client; guards the fields below

	epoch    string
	seq      uint64
	lastMark map[string]time.Time
	attempt  int
}

// NewLogShipper creates a LogShipper.
func NewLogShipper(cfg LogShipperConfig) (*LogShipper, error) {
	if cfg.Redact == nil {
		return nil, errors.New("log shipper: a redactor is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = logging.NewNoopLogger()
	}
	if cfg.Interval <= 0 {
		cfg.Interval = logShipInterval
	}
	if cfg.Pause <= 0 {
		cfg.Pause = logShipPause
	}
	if cfg.MarkInterval <= 0 {
		cfg.MarkInterval = logMarkInterval
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("log shipper: %w", err)
	}
	return &LogShipper{
		cfg:      cfg,
		slot:     make(chan struct{}, 1),
		epoch:    hex.EncodeToString(id),
		lastMark: make(map[string]time.Time),
	}, nil
}

// Run sends until ctx ends. clientSrc is asked on every attempt, so the shipper
// follows a reconnect; a nil client means there is no connection yet.
func (s *LogShipper) Run(ctx context.Context, clientSrc func() transportpb.StewardTransportClient, stewardID string, onPanic func(string)) {
	select {
	case s.slot <- struct{}{}:
		defer func() { <-s.slot }()
	case <-ctx.Done():
		return
	}
	// The controller may be another one than before: say at once how far it is.
	clear(s.lastMark)
	for {
		var more bool
		err := recoverToError(s.cfg.Logger, componentLogShipper, onPanic, func() (err error) {
			more, err = s.pass(ctx, clientSrc(), stewardID)
			return err
		})
		wait := s.cfg.Interval
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			s.noteFailure(err)
			wait = max(s.cfg.Pause, emitterBackoff(max(s.attempt-1, 0)))
		default:
			s.noteSuccess()
			if more {
				wait = s.cfg.Pause
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// noteFailure logs the first failure of a row only: the log it writes to is the
// one that cannot be sent.
func (s *LogShipper) noteFailure(err error) {
	if errors.Is(err, errNoClient) {
		return
	}
	s.attempt++
	if s.attempt == 1 {
		s.cfg.Logger.Warn("Sending the log to the controller failed; it is kept and sent again",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

func (s *LogShipper) noteSuccess() {
	if s.attempt > 0 {
		s.cfg.Logger.Info("Sending the log to the controller works again", "failed_attempts", s.attempt)
	}
	s.attempt = 0
}

// pass sends at most one batch of every source. more reports that a source has
// entries left. A store that cannot be read does not hold up the others.
func (s *LogShipper) pass(ctx context.Context, client transportpb.StewardTransportClient, stewardID string) (more bool, err error) {
	if client == nil {
		return false, errNoClient
	}
	var storeErr error
	for _, src := range s.cfg.Sources {
		if src.Present != nil && !src.Present() {
			continue
		}
		full, err := s.shipSource(ctx, client, stewardID, src)
		if errors.Is(err, errLogStore) {
			storeErr = errors.Join(storeErr, err)
			continue
		}
		if err != nil {
			return false, err
		}
		more = more || full
	}
	return more, storeErr
}

// shipSource sends one batch of src. full reports that the batch was full, so
// more may be waiting.
func (s *LogShipper) shipSource(ctx context.Context, client transportpb.StewardTransportClient, stewardID string, src LogSource) (full bool, err error) {
	observed := time.Now()
	items, err := src.Store.Next(logShipBatch - 1)
	if err != nil {
		return false, fmt.Errorf("%w: read %s: %w", errLogStore, src.Name, err)
	}
	if len(items) == 0 && time.Since(s.lastMark[src.Name]) < s.cfg.MarkInterval {
		return false, nil
	}
	full = len(items) == logShipBatch-1
	if err := s.send(ctx, client, stewardID, src.Name, items, through(items, full, observed)); err != nil {
		return false, err
	}
	s.lastMark[src.Name] = observed
	if len(items) == 0 {
		return false, nil
	}
	if err := src.Store.Commit(items[len(items)-1]); err != nil {
		return false, fmt.Errorf("%w: commit %s: %w", errLogStore, src.Name, err)
	}
	return full, nil
}

// through is the time up to which the log is complete once items are stored.
// With the store read to its end that is the moment of reading, less a margin
// for an entry that had its time but was not stored yet.
func through(items []logoutbox.Item, full bool, observed time.Time) time.Time {
	if !full {
		return observed.Add(-logMarkSafetyGap)
	}
	last := items[len(items)-1]
	if last.Gap != nil {
		return last.Gap.From
	}
	return last.Entry.Time
}

// send delivers items and a watermark over one LogStream and returns nil only
// when the controller confirmed all of them.
func (s *LogShipper) send(ctx context.Context, client transportpb.StewardTransportClient, stewardID, source string, items []logoutbox.Item, mark time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, logShipTimeout)
	defer cancel()
	stream, err := client.LogStream(ctx)
	if err != nil {
		return err
	}
	frames := make([]*transportpb.LogEntry, 0, len(items)+1)
	for _, item := range items {
		frames = append(frames, s.frame(item))
	}
	s.seq++
	frames = append(frames, watermark(mark, s.epoch, s.seq))
	for _, f := range frames {
		f.StewardId = stewardID
		f.Fields[logging.StewardLogFieldSource] = source
		f.Fields[logging.StewardLogFieldSent] = time.Now().UTC().Format(time.RFC3339Nano)
		if err := stream.Send(f); err != nil {
			// The reason the controller gave is on the receiving side.
			_, recvErr := stream.CloseAndRecv()
			return errors.Join(err, recvErr)
		}
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		return err
	}
	if resp.GetEntriesReceived() < int64(len(frames)) {
		return errLogsNotConfirmed
	}
	return nil
}

func (s *LogShipper) frame(item logoutbox.Item) *transportpb.LogEntry {
	id := map[string]string{
		logging.StewardLogFieldEpoch: item.Epoch,
		logging.StewardLogFieldSeq:   strconv.FormatUint(item.Seq, 10),
	}
	if item.Gap != nil {
		id[logging.StewardLogFieldKind] = logging.StewardLogKindGap
		id[logging.StewardLogFieldGapCount] = strconv.FormatUint(item.Gap.Count, 10)
		from := item.Gap.From
		if from.IsZero() {
			from = item.Gap.To
		}
		id[logging.StewardLogFieldGapFrom] = from.UTC().Format(time.RFC3339Nano)
		id[logging.StewardLogFieldGapTo] = item.Gap.To.UTC().Format(time.RFC3339Nano)
		return &transportpb.LogEntry{
			Level:     transportpb.Severity_SEVERITY_WARNING,
			Message:   "log entries were removed from the store on the endpoint before they were sent",
			Timestamp: timestamppb.New(item.Gap.To),
			Fields:    id,
		}
	}
	e := s.cfg.Redact(*item.Entry)
	fields := make(map[string]string, len(e.Fields)+len(id)+3)
	for k, v := range e.Fields {
		fields[strings.ToValidUTF8(k, "_")] = strings.ToValidUTF8(v, "_")
	}
	for k, v := range id {
		fields[k] = v
	}
	fields[logging.StewardLogFieldKind] = logging.StewardLogKindEntry
	fields[logging.StewardLogFieldLevel] = strings.ToValidUTF8(e.Level, "_")
	fields[logging.StewardLogFieldComponent] = strings.ToValidUTF8(e.Component, "_")
	return &transportpb.LogEntry{
		Level:         logSeverity(e.Level),
		Message:       strings.ToValidUTF8(e.Message, "_"),
		Timestamp:     timestamppb.New(e.Time),
		CorrelationId: strings.ToValidUTF8(e.CorrelationID, "_"),
		Fields:        fields,
	}
}

func watermark(through time.Time, epoch string, seq uint64) *transportpb.LogEntry {
	return &transportpb.LogEntry{
		Level:     transportpb.Severity_SEVERITY_INFO,
		Message:   "log watermark",
		Timestamp: timestamppb.New(through),
		Fields: map[string]string{
			logging.StewardLogFieldKind:    logging.StewardLogKindWatermark,
			logging.StewardLogFieldEpoch:   epoch,
			logging.StewardLogFieldSeq:     strconv.FormatUint(seq, 10),
			logging.StewardLogFieldThrough: through.UTC().Format(time.RFC3339Nano),
		},
	}
}

// startLogShipping runs the configured log shipper for the life of this client;
// Disconnect ends it. What was not confirmed by then stays in the store.
func (c *TransportClient) startLogShipping(clientSrc func() transportpb.StewardTransportClient, stewardID string) {
	if c.logShipper == nil {
		return
	}
	c.logShipOnce.Do(func() {
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			defer cancel()
			<-c.heartbeatStop
		}()
		go c.logShipper.Run(ctx, clientSrc, stewardID, c.recordComponentPanic)
	})
}

func logSeverity(level string) transportpb.Severity {
	switch level {
	case "WARN":
		return transportpb.Severity_SEVERITY_WARNING
	case "ERROR":
		return transportpb.Severity_SEVERITY_ERROR
	case "FATAL":
		return transportpb.Severity_SEVERITY_CRITICAL
	default:
		return transportpb.Severity_SEVERITY_INFO
	}
}
