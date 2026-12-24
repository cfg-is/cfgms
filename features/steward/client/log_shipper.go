// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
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
	logHeaderWait    = 10 * time.Second

	componentLogShipper = "log_shipper"
)

// errLogsNotConfirmed is returned when the controller confirmed fewer frames
// than it was sent. The frames are sent again.
var errLogsNotConfirmed = errors.New("the controller did not confirm every log entry")

// errLogsNotTaken is returned when the controller does not say that it takes log
// frames. An older one would confirm them as events and store no log.
var errLogsNotTaken = errors.New("the controller does not take the steward's log")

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

func (src LogSource) absent() bool { return src.Present != nil && !src.Present() }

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
	HeaderWait   time.Duration // for the controller to say that it takes logs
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
	unbound  map[string]bool // sources whose owner could not be stored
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
	if cfg.HeaderWait <= 0 {
		cfg.HeaderWait = logHeaderWait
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
		unbound:  make(map[string]bool),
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
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.noteFailure(err)
		} else {
			s.noteSuccess()
		}
		if !sleepOrDone(ctx, s.untilNextPass(more, err)) {
			return
		}
	}
}

// untilNextPass is the wait after a pass. A failure on the link takes longer each
// time. One of a store does not: the other entries go out as usual.
func (s *LogShipper) untilNextPass(more bool, err error) time.Duration {
	switch {
	case err != nil && !errors.Is(err, errLogStore):
		return max(s.cfg.Pause, emitterBackoff(max(s.attempt-1, 0)))
	case more:
		return s.cfg.Pause
	default:
		return s.cfg.Interval
	}
}

// sleepOrDone waits for d. It returns false when ctx ended first.
func sleepOrDone(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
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

// pass sends at most one batch of every source, with a pause after each, so that
// two of them stay below the controller's limit together. more reports that a
// source has entries left. A store that cannot be read does not hold up the others.
func (s *LogShipper) pass(ctx context.Context, client transportpb.StewardTransportClient, stewardID string) (more bool, err error) {
	if client == nil {
		return false, errNoClient
	}
	var storeErr error
	pause := false
	for _, src := range s.cfg.Sources {
		if src.absent() {
			continue
		}
		if pause && !sleepOrDone(ctx, s.cfg.Pause) {
			return false, ctx.Err()
		}
		sent, err := s.shipSource(ctx, client, stewardID, src)
		if err != nil && !errors.Is(err, errLogStore) {
			return false, err
		}
		storeErr = errors.Join(storeErr, err)
		pause = sent > 0
		more = more || sent == logShipBatch-1
	}
	return more, storeErr
}

// bind tells the store of src whose log it is, so that the log of an earlier
// identity of this host is not sent as the one of stewardID. It takes effect also
// when the store reports an error; that is only logged, once.
func (s *LogShipper) bind(src LogSource, stewardID string) {
	err := src.Store.Bind(stewardID)
	if errors.Is(err, logoutbox.ErrDiscarded) {
		s.cfg.Logger.Info("The log kept for the controller starts anew because this steward has a new identity", "log", src.Name)
		return
	}
	if err != nil && !s.unbound[src.Name] {
		s.cfg.Logger.Warn("The owner of the log kept for the controller could not be stored", "log", src.Name,
			"error", logging.SanitizeLogValue(err.Error()))
	}
	s.unbound[src.Name] = err != nil
}

// shipSource sends one batch of src and returns how many items the controller
// confirmed. When the store cannot be read to the end, what it returned is sent
// without a watermark, because more may be missing.
func (s *LogShipper) shipSource(ctx context.Context, client transportpb.StewardTransportClient, stewardID string, src LogSource) (sent int, err error) {
	s.bind(src, stewardID)
	observed := time.Now()
	items, readErr := src.Store.Next(logShipBatch - 1)
	var mark time.Time
	if readErr != nil {
		readErr = fmt.Errorf("%w: read %s: %w", errLogStore, src.Name, readErr)
	} else {
		mark = s.markDue(src.Name, items, observed)
	}
	if len(items) == 0 && mark.IsZero() {
		return 0, readErr
	}
	if err := s.send(ctx, client, stewardID, src.Name, items, mark); err != nil {
		return 0, err
	}
	if !mark.IsZero() {
		s.lastMark[src.Name] = observed
	}
	if len(items) == 0 {
		return 0, nil
	}
	if err := src.Store.Commit(items[len(items)-1]); err != nil {
		readErr = errors.Join(readErr, fmt.Errorf("%w: commit %s: %w", errLogStore, src.Name, err))
	}
	return len(items), readErr
}

// markDue is the watermark that goes with items. For no items it is zero as long
// as the last one is recent.
func (s *LogShipper) markDue(source string, items []logoutbox.Item, observed time.Time) time.Time {
	if len(items) == 0 && time.Since(s.lastMark[source]) < s.cfg.MarkInterval {
		return time.Time{}
	}
	return through(items, observed)
}

// through is the time up to which the log is complete once items are stored; zero
// when that is not known. With the store read to its end it is the moment of
// reading, less a margin for an entry that had its time but was not stored yet.
func through(items []logoutbox.Item, observed time.Time) time.Time {
	if len(items) < logShipBatch-1 {
		return observed.Add(-logMarkSafetyGap)
	}
	last := items[len(items)-1]
	if last.Gap != nil {
		return last.Gap.From
	}
	return last.Entry.Time
}

// openStream opens a LogStream and waits, for a bounded time, until the controller
// said that it takes log frames. cancel ends ctx.
func (s *LogShipper) openStream(ctx context.Context, cancel context.CancelFunc, client transportpb.StewardTransportClient) (transportpb.StewardTransport_LogStreamClient, error) {
	stream, err := client.LogStream(ctx)
	if err != nil {
		return nil, err
	}
	timer := time.AfterFunc(s.cfg.HeaderWait, cancel)
	header, err := stream.Header()
	timer.Stop()
	if slices.Contains(header.Get(logging.StewardLogHeader), logging.StewardLogHeaderValue) {
		return stream, nil
	}
	if err == nil {
		// Refused, or an older controller: the reason comes with the response.
		_, err = stream.CloseAndRecv()
	}
	return nil, errors.Join(errLogsNotTaken, err)
}

// send delivers items, and a watermark unless mark is zero, over one LogStream. It
// returns nil only when the controller confirmed all of them.
func (s *LogShipper) send(ctx context.Context, client transportpb.StewardTransportClient, stewardID, source string, items []logoutbox.Item, mark time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, logShipTimeout)
	defer cancel()
	stream, err := s.openStream(ctx, cancel, client)
	if err != nil {
		return err
	}
	frames := make([]*transportpb.LogEntry, 0, len(items)+1)
	for _, item := range items {
		frames = append(frames, s.frame(item))
	}
	if !mark.IsZero() {
		s.seq++
		frames = append(frames, watermark(mark, s.epoch, s.seq))
	}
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
