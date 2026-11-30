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
	relay      func(event *controlplaneTypes.Event)
}

type trackKey struct {
	stewardID string
	commandID string
}

type trackEntry struct {
	cmdType controlplaneTypes.CommandType
	start   time.Time
	timer   *time.Timer
	// outstanding counts hand-offs of this command ID that are under way or
	// delivered and not refused. It is raised before the inner send so a refusal
	// handled before that send returns is matched by a count.
	outstanding int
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

// SetRelay sets the function that receives a terminal steward event for a
// command this tracker does not track. Nil means none.
func (t *Tracker) SetRelay(relay func(event *controlplaneTypes.Event)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.relay = relay
}

// Local decorates the node-local provider, the one holding steward streams: it
// tracks each command it delivers and records the "sent" outcome. When cp can
// deliver steward responses it also subscribes the tracker to them, so a
// command the steward refuses is recorded as failed.
func (t *Tracker) Local(cp controlplaneInterfaces.ControlPlaneProvider) controlplaneInterfaces.ControlPlaneProvider {
	if sub, ok := cp.(controlplaneInterfaces.ResponseSubscriber); ok {
		if err := sub.SubscribeResponses(context.Background(), t.HandleResponse); err != nil {
			t.logger.Debug("Command tracker not subscribed to steward responses",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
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
// records its completion latency once. A terminal event for a command this
// tracker does not track goes to the relay function. It always returns nil.
func (t *Tracker) HandleEvent(_ context.Context, event *controlplaneTypes.Event) error {
	if !isTrackableTerminal(event) {
		return nil
	}
	if !t.resolve(event) {
		t.relayEvent(event)
	}
	return nil
}

// HandleResponse records a command the steward refused on its receive path as
// failed. It always returns nil.
func (t *Tracker) HandleResponse(_ context.Context, resp *controlplaneTypes.Response) error {
	if resp == nil || resp.Success || resp.CommandID == "" || resp.StewardID == "" {
		return nil
	}
	reason := resp.RejectionReason()
	if !knownRejectionReason(reason) {
		return nil
	}
	t.refused(trackKey{stewardID: resp.StewardID, commandID: resp.CommandID}, reason)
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

func knownRejectionReason(reason string) bool {
	switch reason {
	case controlplaneTypes.RejectionTermFenced,
		controlplaneTypes.RejectionUnauthenticated,
		controlplaneTypes.RejectionWrongSteward,
		controlplaneTypes.RejectionStaleTimestamp,
		controlplaneTypes.RejectionDuplicateID,
		controlplaneTypes.RejectionParamsTooLarge,
		controlplaneTypes.RejectionInvalidCommand:
		return true
	}
	return false
}

func isTrackableTerminal(event *controlplaneTypes.Event) bool {
	return event != nil && event.StewardID != "" && event.CommandID != "" && terminalOutcome(event.Type) != ""
}

func (t *Tracker) resolve(event *controlplaneTypes.Event) bool {
	key := trackKey{stewardID: event.StewardID, commandID: event.CommandID}
	return t.finish(key, nil, terminalOutcome(event.Type))
}

// relayEvent runs outside the tracker's lock: the relay may block on the network.
func (t *Tracker) relayEvent(event *controlplaneTypes.Event) {
	t.mu.Lock()
	relay := t.relay
	t.mu.Unlock()
	if relay != nil {
		relay(event)
	}
}

// refused accounts for a steward's refusal of one delivery of key's command.
// term_fenced leaves the entry: the controller re-sends a fenced command under
// the same ID. Any other reason ends the entry unless an earlier delivery of the
// same ID is still running on the steward.
func (t *Tracker) refused(key trackKey, reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[key]
	if !ok {
		return
	}
	e.outstanding--
	if reason == controlplaneTypes.RejectionTermFenced || e.outstanding > 0 {
		return
	}
	t.remove(key, e)
	t.signals.recordCompletion(e.cmdType, OutcomeFailed, e.start)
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

// handoff is one counted hand-off of a command to a steward. The zero value
// is a hand-off the tracker does not count.
type handoff struct {
	entry   *trackEntry
	created bool
}

// begin counts one hand-off of key's command before it is sent. A re-send under
// the same ID keeps the first entry, its start time and its timer, and joins it
// even when the steward is at its cap.
func (t *Tracker) begin(ctx context.Context, key trackKey, cmdType controlplaneTypes.CommandType) handoff {
	if key.stewardID == "" || key.commandID == "" {
		return handoff{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, exists := t.entries[key]; exists {
		e.outstanding++
		return handoff{entry: e}
	}
	if t.perSteward[key.stewardID] >= t.maxPer {
		return handoff{}
	}
	e := &trackEntry{cmdType: cmdType, start: time.Now(), outstanding: 1}
	e.timer = time.AfterFunc(t.windowFor(ctx), func() { t.timerFired(key, e) })
	t.entries[key] = e
	t.perSteward[key.stewardID]++
	return handoff{entry: e, created: true}
}

// abandon takes back a hand-off whose send failed. The entry goes only when
// that hand-off created it and no other is counted. An entry that replaced it
// under the same key belongs to a later command and is left alone.
func (t *Tracker) abandon(key trackKey, h handoff) {
	if h.entry == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries[key] != h.entry {
		return
	}
	h.entry.outstanding--
	if h.created && h.entry.outstanding <= 0 {
		t.remove(key, h.entry)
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

func (t *Tracker) delivered(cmdType controlplaneTypes.CommandType) {
	t.mu.Lock()
	defer t.mu.Unlock()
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
	h := l.tracker.begin(ctx, key, cmd.Command.Type)
	if err := l.ControlPlaneProvider.SendCommand(ctx, cmd); err != nil {
		l.tracker.abandon(key, h)
		return err
	}
	l.tracker.delivered(cmd.Command.Type)
	return nil
}

func (l *localProvider) FanOutCommand(ctx context.Context, cmd *controlplaneTypes.SignedCommand, stewardIDs []string) (*controlplaneTypes.FanOutResult, error) {
	if cmd == nil {
		return l.ControlPlaneProvider.FanOutCommand(ctx, cmd, stewardIDs)
	}
	begun := make([]handoff, len(stewardIDs))
	for i, id := range stewardIDs {
		begun[i] = l.tracker.begin(ctx, trackKey{stewardID: id, commandID: cmd.Command.ID}, cmd.Command.Type)
	}
	result, err := l.ControlPlaneProvider.FanOutCommand(ctx, cmd, stewardIDs)
	if err != nil || result == nil {
		l.abandonUnreached(cmd.Command.ID, stewardIDs, begun, nil)
		return result, err
	}
	l.abandonUnreached(cmd.Command.ID, stewardIDs, begun, result)
	for range result.Succeeded {
		l.tracker.delivered(cmd.Command.Type)
	}
	return result, nil
}

// abandonUnreached takes back the hand-offs of the stewards a fan-out did not
// reach; a nil result means it reached none. It goes last to first, so a steward
// listed twice gives back the hand-off that created its entry last.
func (l *localProvider) abandonUnreached(commandID string, stewardIDs []string, begun []handoff, result *controlplaneTypes.FanOutResult) {
	for i := len(stewardIDs) - 1; i >= 0; i-- {
		id := stewardIDs[i]
		if result != nil {
			if _, failed := result.Failed[id]; !failed {
				continue
			}
		}
		l.tracker.abandon(trackKey{stewardID: id, commandID: commandID}, begun[i])
	}
}

// ReceiveCommandEvent resolves a tracked command on a terminal steward event a
// peer node relayed, and reports whether it resolved one. It never relays the
// event further.
func (l *localProvider) ReceiveCommandEvent(_ context.Context, event *controlplaneTypes.Event) bool {
	if !isTrackableTerminal(event) {
		return false
	}
	return l.tracker.resolve(event)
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
