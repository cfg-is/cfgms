// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/features/steward/logredact"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/logging/interfaces"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/version"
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
	dir      string // "" when CFGMS_LOG_DIR is not set: memory only
	started  time.Time

	memory *logoutbox.Memory

	// writing guards disk alone, so that a log call never waits for the sender's
	// file access. It is taken after reading.
	writing sync.RWMutex
	disk    *logoutbox.Writer
	closed  bool // entries are only counted, as lost

	reading sync.Mutex
	reader  *logoutbox.Reader
	owner   string // the steward the log is sent for; "" until Bind
	sender  *client.LogShipper

	// What the last Next returned: the last item of each store, and whether the
	// gap ahead of the entries in memory was among them.
	lastDisk, lastMemory *logoutbox.Item
	startGapReturned     bool
	startGapSent         bool
}

var _ logoutbox.Source = (*stewardLog)(nil)

// newStewardLog returns a keeper that writes below logDir once openDisk is called.
func newStewardLog(logDir string) *stewardLog {
	s := &stewardLog{redactor: logredact.New(), memory: logoutbox.NewMemory(0), started: time.Now().UTC()}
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

// keep is the entry hook of the steward's loggers. It must not log. An entry
// that cannot be stored shows up as a gap.
func (s *stewardLog) keep(e *interfaces.LogEntry) {
	entry := logoutbox.Entry{
		Time:          e.Timestamp,
		Level:         e.Level,
		Component:     e.Component,
		Message:       s.redactor.String(e.Message),
		CorrelationID: e.CorrelationID,
		Fields:        s.redactor.Any(e.Fields),
	}
	s.writing.RLock()
	defer s.writing.RUnlock()
	switch {
	case s.disk == nil:
		_ = s.memory.Append(entry)
	case s.closed:
		s.disk.Skip(1)
	default:
		_ = s.disk.Append(entry)
	}
}

// openDisk moves the log to disk. The caller has checked that the log directory
// may be written. On an error the log stays in memory.
func (s *stewardLog) openDisk() error {
	if s.dir == "" {
		return errors.New("CFGMS_LOG_DIR is not set")
	}
	s.reading.Lock()
	defer s.reading.Unlock()
	s.writing.Lock()
	defer s.writing.Unlock()
	if s.disk != nil {
		return nil
	}
	w, err := logoutbox.OpenWriter(s.dir, logoutbox.Limits{})
	if err != nil {
		return err
	}
	r, err := logoutbox.OpenReader(s.dir, logoutbox.ReaderOptions{})
	if err != nil {
		return errors.Join(err, w.Close())
	}
	if err := bindDisk(r, s.owner); err != nil {
		return errors.Join(err, w.Close())
	}
	if err := s.moveTo(w, r); err != nil {
		return errors.Join(err, w.Close())
	}
	s.disk, s.reader = w, r
	return nil
}

// bindDisk makes owner the one r reads for. What it discards is not an error.
func bindDisk(r *logoutbox.Reader, owner string) error {
	if owner == "" {
		return nil
	}
	err := r.Bind(owner)
	if errors.Is(err, logoutbox.ErrDiscarded) {
		err = r.Bind(owner)
	}
	return err
}

// moveTo brings what a locked start left behind to the disk store: how far the
// read-only reader came, and the entries in memory.
func (s *stewardLog) moveTo(w *logoutbox.Writer, r *logoutbox.Reader) error {
	if s.reader != nil {
		if at, ok := s.reader.Position(); ok {
			if err := r.Commit(at); err != nil {
				return err
			}
		}
	}
	for {
		items, err := s.memory.Next(256)
		if err != nil || len(items) == 0 {
			return err
		}
		for _, item := range items {
			if item.Gap != nil {
				w.Skip(item.Gap.Count)
				continue
			}
			_ = w.Append(*item.Entry) // a refused entry is a gap on disk
		}
		if err := s.memory.Commit(items[len(items)-1]); err != nil {
			return err
		}
	}
}

// close ends the disk store. What it holds is sent by the next run. What is logged
// from now on is not kept, but counted, so that it shows up as a gap.
func (s *stewardLog) close() {
	if s == nil {
		return
	}
	s.writing.Lock()
	defer s.writing.Unlock()
	s.closed = true
	if s.disk != nil {
		_ = s.disk.Close() // nothing is buffered in the process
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
	s.reader = r
	return bindDisk(r, s.owner)
}

// Bind says which steward the log is sent for.
func (s *stewardLog) Bind(owner string) error {
	s.reading.Lock()
	defer s.reading.Unlock()
	// Opened before the owner is set, so that this call reports what it discards.
	errs := []error{s.openForReading()}
	s.owner = owner
	errs = append(errs, s.memory.Bind(owner))
	if s.reader != nil {
		errs = append(errs, s.reader.Bind(owner))
	}
	return errors.Join(errs...)
}

// Next returns what is on disk. While this run may not write to the disk, its own
// entries are in memory and go first: what lies on disk may be planted, and must
// not hold them up. An error of one store does not hide the items of the other.
func (s *stewardLog) Next(limit int) ([]logoutbox.Item, error) {
	s.reading.Lock()
	defer s.reading.Unlock()
	s.lastDisk, s.lastMemory, s.startGapReturned = nil, nil, false
	if s.writes() {
		return s.nextOnDisk(limit)
	}
	// One place is left for the disk. A full batch then ends with an item from
	// there, and its time, up to which the log is reported complete, is not after
	// that of anything still on disk.
	own, err := s.nextInMemory(limit - 1)
	stored, diskErr := s.nextOnDisk(limit - len(own))
	if len(stored) == 0 && diskErr == nil {
		own, err = s.nextInMemory(limit)
	}
	return append(own, stored...), errors.Join(err, diskErr)
}

// writes reports whether entries go to the disk.
func (s *stewardLog) writes() bool {
	s.writing.RLock()
	defer s.writing.RUnlock()
	return s.disk != nil
}

func (s *stewardLog) nextOnDisk(limit int) ([]logoutbox.Item, error) {
	if err := s.openForReading(); err != nil || s.reader == nil {
		return nil, err
	}
	items, err := s.reader.Next(limit)
	if n := len(items); n > 0 {
		s.lastDisk = &items[n-1]
	}
	return items, err
}

// nextInMemory returns entries in memory. Ahead of the first ones it puts a gap of
// unknown size: an earlier run may have kept its log in memory too, and lost it.
func (s *stewardLog) nextInMemory(limit int) ([]logoutbox.Item, error) {
	items, err := s.memory.Next(limit)
	if len(items) == 0 {
		return items, err
	}
	if !s.startGapSent {
		// No entry has the number 0, so the gap has its own identity.
		gap := logoutbox.Item{Gap: &logoutbox.Gap{To: s.started}, Epoch: items[0].Epoch}
		items = append([]logoutbox.Item{gap}, items...)[:min(limit, len(items)+1)]
		s.startGapReturned = true
	}
	if last := &items[len(items)-1]; last.Seq > 0 {
		s.lastMemory = last
	}
	return items, err
}

// Commit marks everything the last Next returned as sent; item is the last of it.
func (s *stewardLog) Commit(logoutbox.Item) error {
	s.reading.Lock()
	defer s.reading.Unlock()
	s.startGapSent = s.startGapSent || s.startGapReturned
	var errs []error
	if s.lastDisk != nil {
		errs = append(errs, s.reader.Commit(*s.lastDisk))
	}
	if s.lastMemory != nil {
		errs = append(errs, s.memory.Commit(*s.lastMemory))
	}
	return errors.Join(errs...)
}

// Pending reports whether anything is left to send.
func (s *stewardLog) Pending() bool {
	s.reading.Lock()
	defer s.reading.Unlock()
	return s.memory.Pending() || (s.openForReading() == nil && s.reader != nil && s.reader.Pending())
}

// redact removes secrets again just before an entry is sent, with the values
// that have become known since it was kept.
func (s *stewardLog) redact(e logoutbox.Entry) logoutbox.Entry {
	e.Message = s.redactor.String(e.Message)
	e.Fields = s.redactor.Fields(e.Fields)
	return e
}

// shipper returns the one shipper of this process.
func (s *stewardLog) shipper(logger logging.Logger) *client.LogShipper {
	if s == nil {
		return nil
	}
	s.reading.Lock()
	defer s.reading.Unlock()
	if s.sender != nil {
		return s.sender
	}
	sources := []client.LogSource{{Name: logging.StewardLogSourceSteward, Store: s}}
	if launcher := launcherLogSource(logger); launcher != nil {
		sources = append(sources, *launcher)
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

// launcherLogSource is the log of the launcher that supervises this process, or nil when
// there is none or the launcher keeps no log. The directory lies in the launcher's
// install root, not in the steward's data directory, so a locked steward reads and
// commits it too.
func launcherLogSource(logger logging.Logger) *client.LogSource {
	dir := os.Getenv(version.EnvLauncherLogDir)
	if dir == "" {
		return nil
	}
	reader, err := logoutbox.OpenReader(dir, logoutbox.ReaderOptions{})
	if err != nil {
		logger.Warn("The launcher's log is not sent to the controller", "error", logging.SanitizeLogValue(err.Error()))
		return nil
	}
	return &client.LogSource{Name: logging.StewardLogSourceLauncher, Store: reader}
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
