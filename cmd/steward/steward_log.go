// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sync"
	"time"

	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/features/steward/logredact"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/logging/interfaces"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// stewardLog keeps what this process logs until the controller has it. Secrets
// are removed before an entry is kept.
//
// Until openDisk, entries go to memory: the log directory may lie inside a data
// directory that is not checked yet or that was refused. A steward that starts
// locked therefore writes nothing, but still sends what it logs and, read-only,
// what an earlier run left on disk.
//
// It is a logoutbox.Source over both stores. A nil *stewardLog is valid and
// keeps nothing.
type stewardLog struct {
	redactor *logredact.Redactor
	dir      string    // "" when CFGMS_LOG_DIR is not set: memory only
	started  time.Time // when what is in memory began

	memory *logoutbox.Memory

	// writing guards queue alone, and is never held during file access, so that a
	// log call never waits for the sender or a slow disk. It is taken after reading.
	writing sync.RWMutex
	queue   *logoutbox.Queue // nil while the log is kept in memory

	reading sync.Mutex
	reader  *logoutbox.Reader
	owner   string // the steward the log is sent for; "" until Bind
	// waiting: Bind could not name another owner yet, so nothing may be sent.
	waiting bool

	// gap stands for entries of which nothing is known; nil once it was sent. The
	// first one is for what an earlier run may have kept in memory and lost, and
	// goes ahead of the entries in memory if this run has any to send. The others
	// are for a discarded log.
	gap     *logoutbox.Item
	gapSeq  uint64
	gapSure bool // gap is sent in any case

	gapOwner string // the steward whose entries gap stands for; "" before Bind when not known

	// mark stands on disk, outside the steward's data directory, while the log is in
	// memory only or a gap was not sent yet. It is nil without a launcher.
	mark     *logoutbox.Mark
	marked   *logoutbox.Loss // what mark says; nil when that is not known
	markFrom time.Time       // nothing in memory before this is unsent

	// What the last Next returned: the last item of each store, and whether gap
	// was among them.
	lastDisk, lastMemory *logoutbox.Item
	lastGap              *logoutbox.Item

	// sending guards sender alone: a reconnect asks for it and must not wait for
	// the disk.
	sending sync.Mutex
	sender  *client.LogShipper

	launcher *logoutbox.Reader // the launcher's log; nil without one
}

var _ logoutbox.Source = (*stewardLog)(nil)

// newStewardLog returns a keeper that writes below logDir once openDisk is called.
func newStewardLog(logDir string) *stewardLog {
	s := &stewardLog{redactor: logredact.New(), memory: logoutbox.NewMemory(0), started: time.Now().UTC()}
	s.setGap(s.started, s.started, false)
	if logDir != "" {
		s.dir = filepath.Join(logDir, logoutbox.DirName, logging.StewardLogSourceSteward)
	}
	return s
}

type stewardLogKey struct{}

func withStewardLog(ctx context.Context, s *stewardLog) context.Context {
	return context.WithValue(ctx, stewardLogKey{}, s)
}

func stewardLogFrom(ctx context.Context) *stewardLog {
	s, _ := ctx.Value(stewardLogKey{}).(*stewardLog)
	return s
}

// noteDiscard says that a log was discarded, which held what this process logged since
// from. A loss of the same owner before that stays in the gap.
func (s *stewardLog) noteDiscard(from time.Time) {
	if s.gap != nil && s.gapOwner != "" && s.gapOwner == s.owner && s.gap.Gap.From.Before(from) {
		from = s.gap.Gap.From
	}
	s.setGap(from, time.Now().UTC(), true)
	s.gapOwner = s.owner
}

// setGap puts a gap of unknown size ahead of what is sent next.
func (s *stewardLog) setGap(from, to time.Time, sure bool) {
	s.gapSeq++
	s.gapSure = sure
	// The epoch is that of no store, so that no other gap has the same identity.
	s.gap = &logoutbox.Item{Gap: &logoutbox.Gap{From: from, To: to}, Epoch: s.memory.Epoch() + "-gap", Seq: s.gapSeq}
}

// keep is the entry hook of the steward's loggers. It must not log. An entry
// that cannot be stored shows up as a gap.
func (s *stewardLog) keep(e *interfaces.LogEntry) {
	entry := logoutbox.Entry{
		Time:          e.Timestamp,
		Level:         e.Level,
		Component:     s.redactor.String(e.Component),
		Message:       s.redactor.String(e.Message),
		CorrelationID: s.redactor.String(e.CorrelationID),
		Fields:        s.redactor.Any(e.Fields),
	}
	if q := s.keepInMemory(entry); q != nil {
		_ = q.Append(entry)
	}
}

// keepInMemory keeps entry in memory, unless the log goes to the returned queue.
func (s *stewardLog) keepInMemory(entry logoutbox.Entry) *logoutbox.Queue {
	s.writing.RLock()
	defer s.writing.RUnlock()
	if s.queue == nil {
		_ = s.memory.Append(entry)
	}
	return s.queue
}

func (s *stewardLog) diskQueue() *logoutbox.Queue {
	s.writing.RLock()
	defer s.writing.RUnlock()
	return s.queue
}

// openDisk moves the log to disk. The caller has checked that the log directory
// may be written. On an error the log stays in memory.
func (s *stewardLog) openDisk() error {
	if s.dir == "" {
		return errors.New("CFGMS_LOG_DIR is not set")
	}
	s.reading.Lock()
	defer s.reading.Unlock()
	if s.diskQueue() != nil {
		return nil
	}
	w, err := logoutbox.OpenWriter(s.dir, logoutbox.Limits{})
	if err != nil {
		return err
	}
	w.Since(s.started)
	r, err := logoutbox.OpenReader(s.dir, logoutbox.ReaderOptions{})
	if err != nil {
		return errors.Join(err, w.Close())
	}
	if err := errors.Join(s.bindDisk(r), s.goOnFrom(r)); err != nil {
		return errors.Join(err, w.Close())
	}
	if err := s.moveTo(w); err != nil {
		return errors.Join(err, w.Close())
	}
	s.reader = r
	s.diskQueue().Flush()
	_ = s.updateMark()
	return nil
}

// bindDisk makes the owner of the log the one r reads for.
func (s *stewardLog) bindDisk(r *logoutbox.Reader) error {
	if s.owner == "" {
		return nil
	}
	err := r.Bind(s.owner)
	if !errors.Is(err, logoutbox.ErrDiscarded) {
		return err
	}
	if s.reader == nil { // else the read-only reader has passed over the same
		s.noteDiscard(s.started)
	}
	return r.Bind(s.owner)
}

// goOnFrom brings r to where the read-only reader of a locked start came.
func (s *stewardLog) goOnFrom(r *logoutbox.Reader) error {
	if s.reader == nil {
		return nil
	}
	at, ok := s.reader.Position()
	if !ok {
		return nil
	}
	return r.Commit(at)
}

// moveTo makes the log go to w, first what is in memory. The entries are handed
// over in memory, so that no log call waits for the disk here.
func (s *stewardLog) moveTo(w *logoutbox.Writer) error {
	s.writing.Lock()
	defer s.writing.Unlock()
	all, err := s.memory.Next(math.MaxInt)
	if err != nil {
		return err
	}
	if n := len(all.Items); n > 0 {
		if err := s.memory.Commit(all.Items[n-1]); err != nil {
			return err
		}
	}
	s.queue = logoutbox.NewQueue(w, all.Items, 0)
	return nil
}

// close ends the disk store. What it holds is sent by the next run. What is logged
// from now on is not kept, but counted, so that it shows up as a gap.
func (s *stewardLog) close() {
	if s == nil {
		return
	}
	if q := s.diskQueue(); q != nil {
		_ = q.Close()
		if s.reading.TryLock() { // a read that hangs must not hold up the end
			_ = s.updateMark()
			s.reading.Unlock()
		}
	}
}

// openForReading opens what an earlier run left on disk, without writing, while
// this run may not write there. The caller holds reading.
func (s *stewardLog) openForReading() error {
	if s.reader != nil || s.dir == "" {
		return nil
	}
	r, err := logoutbox.OpenReader(s.dir, logoutbox.ReaderOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	err = s.bindDisk(r)
	s.reader = r
	return err
}

// errStillQueued is returned while entries of an earlier identity are not on disk,
// where they can be discarded.
var errStillQueued = errors.New("the disk is too slow: the log of the earlier identity is not discarded yet")

// Bind says which steward the log is sent for. When it discards the log of another
// one, a gap of unknown size says so.
func (s *stewardLog) Bind(owner string) error {
	s.reading.Lock()
	defer s.reading.Unlock()
	// What is queued for the disk belongs to the owner until now. Written after the
	// others are discarded, it would go to the next one.
	q := s.diskQueue()
	s.waiting = q != nil && s.owner != "" && s.owner != owner && !q.Flush()
	if s.waiting {
		return errStillQueued
	}
	// Opened before the owner is set, so that this call reports what it discards.
	errs := []error{s.openForReading()}
	from := s.started
	if s.owner != "" {
		from = time.Now().UTC() // the entries until now are not the new owner's
	}
	s.owner = owner
	errs = append(errs, s.memory.Bind(owner))
	if s.reader != nil {
		errs = append(errs, s.reader.Bind(owner))
	}
	err := errors.Join(errs...)
	s.bindGap(errors.Is(err, logoutbox.ErrDiscarded), from)
	_ = s.updateMark()
	return err
}

// bindGap makes gap one of the new owner. The loss of another steward is not shown to
// him, as little as the log that was discarded.
func (s *stewardLog) bindGap(discarded bool, from time.Time) {
	foreign := s.gap != nil && s.gapOwner != "" && s.gapOwner != s.owner
	if discarded || foreign {
		s.lastGap = nil
		s.noteDiscard(from)
	}
	s.gapOwner = s.owner
}

// bindStored binds the log to the steward whose identity is stored on this host. It
// does not wait for a connection: a host that is enrolled again before it ever had
// one must not send this steward's log as that of the next.
func (s *stewardLog) bindStored(id *StewardIdentity, logger logging.Logger) {
	if s == nil || id == nil || id.StewardID == "" {
		return
	}
	reportBind(s.Bind(id.StewardID), logging.StewardLogSourceSteward, logger)
	if s.launcher != nil {
		reportBind(s.launcher.Bind(id.StewardID), logging.StewardLogSourceLauncher, logger)
	}
}

func reportBind(err error, log string, logger logging.Logger) {
	switch {
	case errors.Is(err, logoutbox.ErrDiscarded):
		logger.Info("The log kept for the controller starts anew because this steward has a new identity", "log", log)
	case err != nil:
		logger.Warn("The owner of the log kept for the controller could not be stored", "log", log,
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// Next returns what is in memory, which is this run's own log while it may not
// write to the disk, and then what is on disk: that may be planted, and must not
// hold up the other. An error of one store does not hide the items of the other.
func (s *stewardLog) Next(limit int) (logoutbox.Batch, error) {
	s.reading.Lock()
	defer s.reading.Unlock()
	s.lastDisk, s.lastMemory, s.lastGap = nil, nil, nil
	if s.waiting {
		return logoutbox.Batch{More: true}, errStillQueued
	}
	q := s.diskQueue()
	// Asked before the disk is read: what is queued now may be missing there.
	batch := logoutbox.Batch{More: q != nil && q.Busy()}
	if s.gapIsDue(q) {
		batch.Items = append(batch.Items, *s.gap)
		s.lastGap = s.gap
	}
	own, err := s.memory.Next(limit - len(batch.Items))
	s.lastMemory = join(&batch, own)
	stored, diskErr := s.nextOnDisk(limit - len(batch.Items))
	s.lastDisk = join(&batch, stored)
	return batch, errors.Join(err, diskErr)
}

func (s *stewardLog) gapIsDue(q *logoutbox.Queue) bool {
	return s.gap != nil && (s.gapSure || (q == nil && s.memory.Pending()))
}

// join adds from to batch and returns the last item of from.
func join(batch *logoutbox.Batch, from logoutbox.Batch) *logoutbox.Item {
	batch.More = batch.More || from.More
	n := len(from.Items)
	if n == 0 {
		return nil
	}
	batch.Items = append(batch.Items, from.Items...)
	return &from.Items[n-1]
}

func (s *stewardLog) nextOnDisk(limit int) (logoutbox.Batch, error) {
	if err := s.openForReading(); err != nil || s.reader == nil {
		return logoutbox.Batch{}, err
	}
	return s.reader.Next(limit)
}

// Commit marks everything the last Next returned as sent; the item is the last of
// it.
func (s *stewardLog) Commit(logoutbox.Item) error {
	s.reading.Lock()
	defer s.reading.Unlock()
	if s.lastGap != nil && s.lastGap == s.gap {
		s.gap = nil
	}
	var errs []error
	if s.lastDisk != nil {
		errs = append(errs, s.reader.Commit(*s.lastDisk))
	}
	if s.lastMemory != nil {
		errs = append(errs, s.memory.Commit(*s.lastMemory))
		if s.lastMemory.Entry != nil {
			s.markFrom = s.lastMemory.Entry.Time
		}
	}
	_ = s.updateMark()
	return errors.Join(errs...)
}

// Pending reports whether anything is left to send.
func (s *stewardLog) Pending() bool {
	s.reading.Lock()
	defer s.reading.Unlock()
	q := s.diskQueue()
	if s.gapIsDue(q) || (q != nil && q.Busy()) || s.memory.Pending() {
		return true
	}
	return s.openForReading() == nil && s.reader != nil && s.reader.Pending()
}

// redact removes secrets again just before an entry is sent, with the values
// that have become known since it was kept.
func (s *stewardLog) redact(e logoutbox.Entry) logoutbox.Entry {
	e.Component = s.redactor.String(e.Component)
	e.Message = s.redactor.String(e.Message)
	e.CorrelationID = s.redactor.String(e.CorrelationID)
	e.Fields = s.redactor.Fields(e.Fields)
	return e
}

// shipper returns the one shipper of this process.
func (s *stewardLog) shipper(logger logging.Logger) *client.LogShipper {
	if s == nil {
		return nil
	}
	s.sending.Lock()
	defer s.sending.Unlock()
	if s.sender != nil {
		return s.sender
	}
	sources := []client.LogSource{{Name: logging.StewardLogSourceSteward, Store: s}}
	if s.launcher != nil {
		sources = append(sources, client.LogSource{Name: logging.StewardLogSourceLauncher, Store: s.launcher})
	}
	sender, err := client.NewLogShipper(client.LogShipperConfig{
		Sources: sources,
		Redact:  s.redact,
		Logger:  logger,
	})
	if err != nil {
		logger.Warn("The steward's log is not sent to the controller", "error", logging.SanitizeLogValue(err.Error()))
		return nil
	}
	s.sender = sender
	return sender
}

// addSecret makes sure value never appears in a log entry.
func (s *stewardLog) addSecret(value string) {
	if s != nil {
		s.redactor.AddSecret(value)
	}
}

// watch returns store with every value that passes through it known to the
// redactor.
func (s *stewardLog) watch(store secretsif.SecretStore) secretsif.SecretStore {
	if s == nil || store == nil {
		return store
	}
	return &watchedSecretStore{SecretStore: store, seen: s.redactor.AddSecret}
}

// watchedSecretStore reports each secret value that is read or written.
type watchedSecretStore struct {
	secretsif.SecretStore
	seen func(value string)
}

func (w *watchedSecretStore) sawSecret(secret *secretsif.Secret) {
	if secret != nil {
		w.seen(secret.Value)
	}
}

func (w *watchedSecretStore) sawRequest(req *secretsif.SecretRequest) {
	if req != nil {
		w.seen(req.Value)
	}
}

func (w *watchedSecretStore) StoreSecret(ctx context.Context, req *secretsif.SecretRequest) error {
	w.sawRequest(req)
	return w.SecretStore.StoreSecret(ctx, req)
}

func (w *watchedSecretStore) StoreSecrets(ctx context.Context, secrets map[string]*secretsif.SecretRequest) error {
	for _, req := range secrets {
		w.sawRequest(req)
	}
	return w.SecretStore.StoreSecrets(ctx, secrets)
}

func (w *watchedSecretStore) CompareAndSwapSecret(ctx context.Context, key string, expectedVersion int, req *secretsif.SecretRequest) (int, bool, error) {
	w.sawRequest(req)
	return w.SecretStore.CompareAndSwapSecret(ctx, key, expectedVersion, req)
}

func (w *watchedSecretStore) RotateSecret(ctx context.Context, key, newValue string) error {
	w.seen(newValue)
	return w.SecretStore.RotateSecret(ctx, key, newValue)
}

func (w *watchedSecretStore) GetSecret(ctx context.Context, key string) (*secretsif.Secret, error) {
	secret, err := w.SecretStore.GetSecret(ctx, key)
	w.sawSecret(secret)
	return secret, err
}

func (w *watchedSecretStore) GetSecretVersion(ctx context.Context, key string, version int) (*secretsif.Secret, error) {
	secret, err := w.SecretStore.GetSecretVersion(ctx, key, version)
	w.sawSecret(secret)
	return secret, err
}

func (w *watchedSecretStore) GetSecrets(ctx context.Context, keys []string) (map[string]*secretsif.Secret, error) {
	secrets, err := w.SecretStore.GetSecrets(ctx, keys)
	for _, secret := range secrets {
		w.sawSecret(secret)
	}
	return secrets, err
}

// startOutbox puts the steward's log on disk. Without it the log is still sent
// from memory, but a restart loses what was not sent.
func (s *stewardLog) startOutbox(logger logging.Logger) {
	if err := s.openDisk(); err != nil {
		logger.Warn("The log for the controller is kept in memory only",
			"error", logging.SanitizeLogValue(fmt.Sprintf("open log outbox: %v", err)))
	}
}
