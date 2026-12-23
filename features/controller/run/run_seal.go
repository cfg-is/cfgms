// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// sealedRunText is the stored form of an encrypted command text. Its JSON starts
// with business.SealedScriptRunTextPrefix.
type sealedRunText struct {
	Sealed *sealedEntry `json:"cfgms_sealed_run_text"`
}

const runTextAAD = "cfgms/run-store/command-text/v1"

// runTextAdditionalData binds a sealed text to its run, tenant and key identifier.
func runTextAdditionalData(runID, tenantID, keyID string) []byte {
	return []byte(runTextAAD + "\x00" + runID + "\x00" + tenantID + "\x00" + keyID)
}

func (k *queueKeys) sealRunText(runID, tenantID, text string) (string, error) {
	sealed, err := k.sealWith(k.runText, []byte(text), runTextAdditionalData(runID, tenantID, k.id))
	if err != nil {
		return "", err
	}
	stored, err := json.Marshal(&sealedRunText{Sealed: sealed})
	return string(stored), err
}

// NewSealedRunStoreSQL returns store with the command text of its runs encrypted.
// secrets holds the controller secret the key is derived from; without it an
// inline command run is not stored. Closing it closes store.
func NewSealedRunStoreSQL(store *RunStoreSQL, secrets secretsif.SecretStore, logger logging.Logger) RunStore {
	return newSealedRunStore(store, secrets, logger, defaultRunTextPace)
}

// runTextStore is a RunStore that lets sealedRunStore encrypt the command texts
// already in it.
type runTextStore interface {
	RunStore
	business.ScriptRunTextUpgradeStore
	// eraseReplaced removes what replaced texts left behind in the store's files,
	// also those a stopped controller replaced.
	eraseReplaced(ctx context.Context) error
}

// sealedRunStore encrypts the command text of an inline command run before the
// store it wraps and opens it after, and encrypts the texts already stored. Every
// other field and method is the wrapped store's.
type sealedRunStore struct {
	runTextStore
	sealer   queueSealer
	logger   logging.Logger
	reported sync.Map // run IDs already logged as unopenable
	pace     runTextPace
	cancel   context.CancelFunc
	done     chan struct{}
}

// runTextPace is how long the background conversion waits after a pass that left
// nothing to encrypt, and after one that did not finish.
type runTextPace struct {
	rest, retry time.Duration
}

var defaultRunTextPace = runTextPace{rest: time.Hour, retry: 5 * time.Minute}

// newSealedRunStore wraps store and starts encrypting the texts already in it in
// the background until Close.
func newSealedRunStore(store runTextStore, secrets secretsif.SecretStore, logger logging.Logger, pace runTextPace) *sealedRunStore {
	logger = loggerOrNoop(logger)
	ctx, cancel := context.WithCancel(context.Background())
	s := &sealedRunStore{
		runTextStore: store, sealer: queueSealer{secrets: secrets, logger: logger}, logger: logger,
		pace: pace, cancel: cancel, done: make(chan struct{}),
	}
	go s.convertUntil(ctx)
	return s
}

// Close stops the conversion and closes the wrapped store.
func (s *sealedRunStore) Close() error {
	s.cancel()
	<-s.done
	if closer, ok := s.runTextStore.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// CreateRun stores nothing when the command text cannot be encrypted, also while an
// older node still keeps the older form in use: the queue refuses the execution then.
func (s *sealedRunStore) CreateRun(r *RunRecord) error {
	if r.InlineContent == "" {
		return s.runTextStore.CreateRun(r)
	}
	ctx := context.Background()
	keys, err := s.sealer.keys(ctx)
	if err != nil {
		return fmt.Errorf("run %s was not stored: %w", r.RunID, err)
	}
	allowed, err := s.SealedTextAllowed(ctx)
	if err != nil {
		return fmt.Errorf("run %s was not stored: %w", r.RunID, err)
	}
	if !allowed {
		return s.runTextStore.CreateRun(r)
	}
	stored := *r
	if stored.InlineContent, err = keys.sealRunText(r.RunID, r.TenantID, r.InlineContent); err != nil {
		return fmt.Errorf("run %s was not stored: %w", r.RunID, err)
	}
	return s.runTextStore.CreateRun(&stored)
}

func (s *sealedRunStore) GetRun(runID string) (*RunRecord, error) {
	r, err := s.runTextStore.GetRun(runID)
	if err != nil {
		return nil, err
	}
	s.openTexts(r)
	return r, nil
}

func (s *sealedRunStore) ListRuns(tenantID string, limit, offset int) ([]*RunRecord, error) {
	runs, err := s.runTextStore.ListRuns(tenantID, limit, offset)
	if err != nil {
		return nil, err
	}
	s.openTexts(runs...)
	return runs, nil
}

// openTexts replaces encrypted command texts by the text. One that does not open is
// shown as it is stored, so that a command that only looks like an encrypted text
// cannot hide itself; the run and its results stay readable. It is logged once per
// run, and a missing key once per call.
func (s *sealedRunStore) openTexts(runs ...*RunRecord) {
	var keyErr error
	for _, r := range runs {
		if !strings.HasPrefix(r.InlineContent, business.SealedScriptRunTextPrefix) {
			continue
		}
		text, err := s.unsealText(r)
		switch {
		case err == nil:
			r.InlineContent = text
		case errors.Is(err, errQueueKeyUnavailable):
			keyErr = err
		default:
			s.reportUnopenable(r.RunID, err)
		}
	}
	if keyErr != nil {
		s.logger.Warn("Run store: this node cannot load the key; encrypted command texts are shown as stored",
			"error", logging.SanitizeLogValue(keyErr.Error()))
	}
}

func (s *sealedRunStore) reportUnopenable(runID string, err error) {
	if _, seen := s.reported.LoadOrStore(runID, struct{}{}); seen {
		return
	}
	s.logger.Warn("Run store: the command text of a run does not open and is shown as stored",
		"run_id", logging.SanitizeLogValue(runID), "error", logging.SanitizeLogValue(err.Error()))
}

func (s *sealedRunStore) unsealText(r *RunRecord) (string, error) {
	var stored sealedRunText
	if err := json.Unmarshal([]byte(r.InlineContent), &stored); err != nil || stored.Sealed == nil {
		return "", errors.New("not an encrypted command text")
	}
	keys, err := s.sealer.keysNamed(context.Background(), stored.Sealed.KeyID)
	if err != nil {
		return "", err
	}
	text, err := keys.openWith(keys.runText, stored.Sealed, runTextAdditionalData(r.RunID, r.TenantID, keys.id))
	return string(text), err
}

func (s *sealedRunStore) convertUntil(ctx context.Context) {
	defer close(s.done)
	for {
		wait := s.pace.rest
		err := s.convertTexts(ctx)
		if err != nil {
			wait = s.pace.retry
		}
		switch {
		case err == nil || ctx.Err() != nil:
		case errors.Is(err, errSealedTextNotAllowed):
			s.logger.Info("Run store: a controller that cannot read encrypted command texts is still running; " +
				"command texts are stored in the older form until it is gone")
		case errors.As(err, new(*eraseError)):
			s.logger.Warn("Run store: the stored command texts are encrypted, but the database file is not compacted yet",
				"error", logging.SanitizeLogValue(err.Error()))
		default:
			s.logger.Warn("Run store: stored command texts are not all encrypted yet",
				"error", logging.SanitizeLogValue(err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// errSealedTextNotAllowed means the store may not hold encrypted texts yet.
var errSealedTextNotAllowed = errors.New("encrypted command texts are not allowed yet")

// eraseError means that every stored text is encrypted and only the removal of the
// replaced bytes from the database file is left.
type eraseError struct{ cause error }

func (e *eraseError) Error() string { return e.cause.Error() }
func (e *eraseError) Unwrap() error { return e.cause }

const runTextPageSize = 100

// convertTexts encrypts every stored command text that is not encrypted yet. A
// text that cannot be encrypted now does not hold back the ones behind it; the
// first failure is returned.
func (s *sealedRunStore) convertTexts(ctx context.Context) error {
	allowed, err := s.AllowSealedText(ctx)
	if err != nil {
		return err
	}
	if !allowed {
		return errSealedTextNotAllowed
	}
	var failure error
	for after, more := "", true; more; {
		page, err := s.ListUnsealedText(ctx, after, runTextPageSize)
		if err != nil {
			return err
		}
		for _, text := range page {
			after = text.RunID
			if err := s.convertText(ctx, text); err != nil && failure == nil {
				failure = fmt.Errorf("run %s: %w", text.RunID, err)
			}
		}
		more = len(page) == runTextPageSize
	}
	switch err := s.eraseReplaced(ctx); {
	case err == nil:
		return failure
	case failure != nil:
		return errors.Join(failure, err)
	default:
		return &eraseError{cause: err}
	}
}

func (s *sealedRunStore) convertText(ctx context.Context, text business.ScriptRunText) error {
	keys, err := s.sealer.keys(ctx)
	if err != nil {
		return err
	}
	sealed, err := keys.sealRunText(text.RunID, text.TenantID, text.Text)
	if err != nil {
		return err
	}
	return s.ReplaceText(ctx, text.RunID, text.Text, sealed)
}
