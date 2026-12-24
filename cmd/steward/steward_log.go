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

	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/features/steward/logredact"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/logging/interfaces"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/version"
)

// outboxDirName is the directory below CFGMS_LOG_DIR that holds what the
// controller does not have yet.
const outboxDirName = "outbox"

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

	memory *logoutbox.Memory

	// writing guards disk alone, so that a log call never waits for the sender's
	// file access. It is taken after reading.
	writing sync.RWMutex
	disk    *logoutbox.Writer

	reading  sync.Mutex
	reader   *logoutbox.Reader
	lastDisk *logoutbox.Item // the last item of the disk store Next returned
	sender   *client.LogShipper
}

var _ logoutbox.Source = (*stewardLog)(nil)

// newStewardLog returns a keeper that writes below logDir once openDisk is called.
func newStewardLog(logDir string) *stewardLog {
	s := &stewardLog{redactor: logredact.New(), memory: logoutbox.NewMemory(0)}
	if logDir != "" {
		s.dir = filepath.Join(logDir, outboxDirName, logging.StewardLogSourceSteward)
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
	if s.disk != nil {
		_ = s.disk.Append(entry)
		return
	}
	_ = s.memory.Append(entry)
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
	if err := s.moveTo(w, r); err != nil {
		return errors.Join(err, w.Close())
	}
	s.disk, s.reader = w, r
	return nil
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

// close ends the disk store. What it holds is sent by the next run.
func (s *stewardLog) close() {
	if s == nil {
		return
	}
	s.writing.Lock()
	defer s.writing.Unlock()
	if s.disk != nil {
		_ = s.disk.Close() // nothing is buffered in the process
	}
}

// Next returns the entries on disk, then those in memory.
func (s *stewardLog) Next(limit int) ([]logoutbox.Item, error) {
	s.reading.Lock()
	defer s.reading.Unlock()
	var items []logoutbox.Item
	if s.reader != nil {
		var err error
		if items, err = s.reader.Next(limit); err != nil {
			return nil, err
		}
	}
	s.lastDisk = nil
	if n := len(items); n > 0 {
		s.lastDisk = &items[n-1]
	}
	if len(items) >= limit {
		return items, nil
	}
	rest, err := s.memory.Next(limit - len(items))
	return append(items, rest...), err
}

// Commit marks item, the last one Next returned, and all before it as sent.
func (s *stewardLog) Commit(item logoutbox.Item) error {
	s.reading.Lock()
	defer s.reading.Unlock()
	onDisk := s.lastDisk != nil && s.lastDisk.Epoch == item.Epoch && s.lastDisk.Seq == item.Seq
	if s.lastDisk != nil {
		if err := s.reader.Commit(*s.lastDisk); err != nil {
			return err
		}
	}
	if onDisk {
		return nil
	}
	return s.memory.Commit(item)
}

// Pending reports whether anything is left to send.
func (s *stewardLog) Pending() bool {
	items, err := s.Next(1)
	return err == nil && len(items) > 0
}

// redact removes secrets again just before an entry is sent, with the values
// that have become known since it was kept.
func (s *stewardLog) redact(e logoutbox.Entry) logoutbox.Entry {
	e.Message = s.redactor.String(e.Message)
	e.Fields = s.redactor.Fields(e.Fields)
	return e
}

// shipper returns the one shipper of this process. A steward that started locked
// has no disk store yet; its earlier entries are then read without writing.
func (s *stewardLog) shipper(logger logging.Logger) *client.LogShipper {
	if s == nil {
		return nil
	}
	s.reading.Lock()
	defer s.reading.Unlock()
	if s.sender != nil {
		return s.sender
	}
	if s.reader == nil && s.dir != "" {
		r, err := logoutbox.OpenReader(s.dir, logoutbox.ReaderOptions{ReadOnly: true})
		if err == nil {
			s.reader = r
		}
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
