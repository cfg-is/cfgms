// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands

import (
	"context"
	"sync"
	"time"

	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// DefaultTrackingWindow is how long a delivered command without a caller timeout is tracked before it is recorded as a timeout.
const DefaultTrackingWindow = 5 * time.Minute

// MaxTrackedPerSteward is the most commands the tracker holds in flight for one steward.
const MaxTrackedPerSteward = 1024

// TrackerConfig configures a Tracker.
type TrackerConfig struct {
	// Window is how long a command is tracked when the caller carried no
	// timeout. Zero or negative means DefaultTrackingWindow.
	Window time.Duration

	// Logger receives debug output for expired commands. Nil discards it.
	Logger logging.Logger

	// MaxPerSteward caps the commands tracked for one steward; zero or negative means MaxTrackedPerSteward.
	MaxPerSteward int
}

// Tracker records send outcomes and completion latency for every command a
// controller node hands to a steward, whichever caller sent it. Commands are
// tracked by (steward ID, command ID) from the hand-off until a terminal steward
// event or the tracking window, whichever comes first.
type Tracker struct {
	mu         sync.Mutex
	window     time.Duration
	maxPer     int
	logger     logging.Logger
	signals    *Signals
	entries    map[trackKey]*trackEntry
	perSteward map[string]int
}

type trackKey struct {
	stewardID string
	commandID string
}

type trackEntry struct {
	cmdType   controlplaneTypes.CommandType
	start     time.Time
	timer     *time.Timer
	delivered bool
}

// NewTracker returns a tracker with no signals set.
func NewTracker(cfg TrackerConfig) *Tracker {
	window := cfg.Window
	if window <= 0 {
		window = DefaultTrackingWindow
	}
	maxPer := cfg.MaxPerSteward
	if maxPer <= 0 {
		maxPer = MaxTrackedPerSteward
	}
	logger := cfg.Logger
	if logger == nil {
		logger = logging.NewNoopLogger()
	}
	return &Tracker{
		window:     window,
		maxPer:     maxPer,
		logger:     logger,
		entries:    make(map[trackKey]*trackEntry),
		perSteward: make(map[string]int),
	}
}

// SetSignals sets the recorder. A nil recorder records nothing.
func (t *Tracker) SetSignals(s *Signals) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.signals = s
}

// Local decorates the node-local provider, the one holding steward streams: it
// tracks each command it delivers and records the "sent" outcome.
func (t *Tracker) Local(cp controlplaneInterfaces.ControlPlaneProvider) controlplaneInterfaces.ControlPlaneProvider {
	return &localProvider{ControlPlaneProvider: cp, tracker: t}
}

// Origin decorates the outermost provider callers send through: it records the
// "send_failed" outcome for a send that failed everywhere. It never tracks.
func (t *Tracker) Origin(cp controlplaneInterfaces.ControlPlaneProvider) controlplaneInterfaces.ControlPlaneProvider {
	return &originProvider{ControlPlaneProvider: cp, tracker: t}
}

// Track is Origin(Local(cp)), for a node whose sends never leave it.
func (t *Tracker) Track(cp controlplaneInterfaces.ControlPlaneProvider) controlplaneInterfaces.ControlPlaneProvider {
	return t.Origin(t.Local(cp))
}

// HandleEvent resolves a tracked command on its terminal steward event and
// records its completion latency once. It always returns nil.
func (t *Tracker) HandleEvent(_ context.Context, event *controlplaneTypes.Event) error {
	if event == nil || event.CommandID == "" {
		return nil
	}
	outcome := terminalOutcome(event.Type)
	if outcome == "" {
		return nil
	}
	t.finish(trackKey{stewardID: event.StewardID, commandID: event.CommandID}, nil, outcome)
	return nil
}

// InFlight returns the number of tracked commands.
func (t *Tracker) InFlight() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// Stop stops every timer and forgets every tracked command. Commands sent
// afterwards are tracked again.
func (t *Tracker) Stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, e := range t.entries {
		e.timer.Stop()
	}
	t.entries = make(map[trackKey]*trackEntry)
	t.perSteward = make(map[string]int)
}

func terminalOutcome(eventType controlplaneTypes.EventType) string {
	switch eventType {
	case controlplaneTypes.EventCommandCompleted:
		return OutcomeCompleted
	case controlplaneTypes.EventCommandFailed:
		return OutcomeFailed
	}
	return ""
}

// trackerOf reports the tracker behind a provider returned by Origin or Track.
func trackerOf(cp controlplaneInterfaces.ControlPlaneProvider) (*Tracker, bool) {
	o, ok := cp.(*originProvider)
	if !ok {
		return nil, false
	}
	return o.tracker, true
}

type trackingWindowKey struct{}

// withTrackingWindow carries a caller timeout to the tracker as the window of
// the entry the send creates.
func withTrackingWindow(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, trackingWindowKey{}, d)
}

func (t *Tracker) windowFor(ctx context.Context) time.Duration {
	if d, ok := ctx.Value(trackingWindowKey{}).(time.Duration); ok && d > 0 {
		return d
	}
	return t.window
}

// begin creates an entry for key unless one exists or the steward already has
// the most entries allowed. A re-send under the same ID keeps the first entry,
// its start time and its timer.
func (t *Tracker) begin(ctx context.Context, key trackKey, cmdType controlplaneTypes.CommandType) bool {
	if key.stewardID == "" || key.commandID == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.entries[key]; exists || t.perSteward[key.stewardID] >= t.maxPer {
		return false
	}
	e := &trackEntry{cmdType: cmdType, start: time.Now()}
	e.timer = time.AfterFunc(t.windowFor(ctx), func() { t.timerFired(key, e) })
	t.entries[key] = e
	t.perSteward[key.stewardID]++
	return true
}

// abandon drops the entry a failed send created, unless another send of the
// same command has delivered it meanwhile.
func (t *Tracker) abandon(key trackKey, created bool) {
	if !created {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.entries[key]; ok && !e.delivered {
		t.remove(key, e)
	}
}

// remove deletes key's entry, stops its timer and lowers its steward's count;
// the caller holds the lock.
func (t *Tracker) remove(key trackKey, e *trackEntry) {
	delete(t.entries, key)
	e.timer.Stop()
	t.perSteward[key.stewardID]--
	if t.perSteward[key.stewardID] <= 0 {
		delete(t.perSteward, key.stewardID)
	}
}

func (t *Tracker) delivered(key trackKey, cmdType controlplaneTypes.CommandType) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.entries[key]; ok {
		e.delivered = true
	}
	t.signals.recordSend(cmdType, OutcomeSent)
}

func (t *Tracker) recordSend(cmdType controlplaneTypes.CommandType, outcome string, n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := 0; i < n; i++ {
		t.signals.recordSend(cmdType, outcome)
	}
}

// finish removes key's entry and records its completion. When want is non-nil
// only that entry is finished, so a stale timer cannot resolve a newer entry.
// The observation is recorded under the lock: a caller that finds nothing can
// rely on whoever removed the entry having already recorded it.
func (t *Tracker) finish(key trackKey, want *trackEntry, outcome string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[key]
	if !ok || (want != nil && e != want) {
		return false
	}
	t.remove(key, e)
	t.signals.recordCompletion(e.cmdType, outcome, e.start)
	return true
}

func (t *Tracker) timerFired(key trackKey, e *trackEntry) {
	if t.finish(key, e, OutcomeTimeout) {
		t.logExpired(key)
	}
}

func (t *Tracker) expire(stewardID, commandID string) {
	key := trackKey{stewardID: stewardID, commandID: commandID}
	if t.finish(key, nil, OutcomeTimeout) {
		t.logExpired(key)
	}
}

func (t *Tracker) logExpired(key trackKey) {
	t.logger.Debug("Tracked command timed out",
		"steward_id", logging.SanitizeLogValue(key.stewardID),
		"command_id", logging.SanitizeLogValue(key.commandID))
}

type localProvider struct {
	controlplaneInterfaces.ControlPlaneProvider
	tracker *Tracker
}

// SendCommand begins tracking before the send, because a terminal event can
// arrive before the inner send returns.
func (l *localProvider) SendCommand(ctx context.Context, cmd *controlplaneTypes.SignedCommand) error {
	if cmd == nil {
		return l.ControlPlaneProvider.SendCommand(ctx, cmd)
	}
	key := trackKey{stewardID: cmd.Command.StewardID, commandID: cmd.Command.ID}
	created := l.tracker.begin(ctx, key, cmd.Command.Type)
	if err := l.ControlPlaneProvider.SendCommand(ctx, cmd); err != nil {
		l.tracker.abandon(key, created)
		return err
	}
	l.tracker.delivered(key, cmd.Command.Type)
	return nil
}

func (l *localProvider) FanOutCommand(ctx context.Context, cmd *controlplaneTypes.SignedCommand, stewardIDs []string) (*controlplaneTypes.FanOutResult, error) {
	if cmd == nil {
		return l.ControlPlaneProvider.FanOutCommand(ctx, cmd, stewardIDs)
	}
	created := make(map[string]bool, len(stewardIDs))
	for _, id := range stewardIDs {
		if l.tracker.begin(ctx, trackKey{stewardID: id, commandID: cmd.Command.ID}, cmd.Command.Type) {
			created[id] = true
		}
	}
	result, err := l.ControlPlaneProvider.FanOutCommand(ctx, cmd, stewardIDs)
	if err != nil || result == nil {
		for id := range created {
			l.tracker.abandon(trackKey{stewardID: id, commandID: cmd.Command.ID}, true)
		}
		return result, err
	}
	l.settleFanOut(cmd.Command, result, created)
	return result, nil
}

func (l *localProvider) settleFanOut(cmd controlplaneTypes.Command, result *controlplaneTypes.FanOutResult, created map[string]bool) {
	for id := range result.Failed {
		l.tracker.abandon(trackKey{stewardID: id, commandID: cmd.ID}, created[id])
	}
	for _, id := range result.Succeeded {
		l.tracker.delivered(trackKey{stewardID: id, commandID: cmd.ID}, cmd.Type)
	}
}

type originProvider struct {
	controlplaneInterfaces.ControlPlaneProvider
	tracker *Tracker
}

func (o *originProvider) SendCommand(ctx context.Context, cmd *controlplaneTypes.SignedCommand) error {
	err := o.ControlPlaneProvider.SendCommand(ctx, cmd)
	if err != nil && cmd != nil {
		o.tracker.recordSend(cmd.Command.Type, OutcomeSendFailed, 1)
	}
	return err
}

func (o *originProvider) FanOutCommand(ctx context.Context, cmd *controlplaneTypes.SignedCommand, stewardIDs []string) (*controlplaneTypes.FanOutResult, error) {
	result, err := o.ControlPlaneProvider.FanOutCommand(ctx, cmd, stewardIDs)
	if cmd == nil {
		return result, err
	}
	switch {
	case err != nil:
		o.tracker.recordSend(cmd.Command.Type, OutcomeSendFailed, len(stewardIDs))
	case result != nil:
		o.tracker.recordSend(cmd.Command.Type, OutcomeSendFailed, len(result.Failed))
	}
	return result, err
}
