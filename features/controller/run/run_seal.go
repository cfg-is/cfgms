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
// inline command run is not stored. The store also compacts its database file when that is
// due; onCompaction, which may be nil, gets the start and the end of each compaction, on
// the goroutine that compacts. Closing the store closes the one it wraps.
func NewSealedRunStoreSQL(store *RunStoreSQL, secrets secretsif.SecretStore, logger logging.Logger, onCompaction func(CompactionEvent)) RunStore {
	store.compactor.logger = loggerOrNoop(logger)
	if onCompaction != nil {
		store.compactor.observe = onCompaction
	}
	return newSealedRunStore(store, secrets, logger, defaultConversionPace)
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
	// conversion encrypts the texts already stored, in the background until Close.
	conversion *conversionLoop
}

// newSealedRunStore wraps store and starts encrypting the texts already in it in
// the background until Close.
func newSealedRunStore(store runTextStore, secrets secretsif.SecretStore, logger logging.Logger, pace conversionPace) *sealedRunStore {
	logger = loggerOrNoop(logger)
	s := &sealedRunStore{runTextStore: store, sealer: queueSealer{secrets: secrets, logger: logger}, logger: logger}
	s.conversion = startConversion(pace, s.convertTexts, s.erase, s.reportPass)
	return s
}

// Close stops the conversion and closes the wrapped store.
func (s *sealedRunStore) Close() error {
	s.conversion.stop()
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

// reportPass logs the result of a pass of the background conversion.
func (s *sealedRunStore) reportPass(err error) {
	switch {
	case err == nil:
	case errors.Is(err, errSealedFormNotAllowed):
		s.logger.Info("Run store: a controller that cannot read encrypted command texts is still running; " +
			"command texts are stored in the older form until it is gone")
	case errors.As(err, new(*eraseError)):
		s.logger.Warn("Run store: the database file is not compacted yet",
			"error", logging.SanitizeLogValue(err.Error()))
	default:
		s.logger.Warn("Run store: stored command texts are not all encrypted yet",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// eraseError means that the removal of the replaced bytes from the database file is left.
type eraseError struct{ cause error }

func (e *eraseError) Error() string { return e.cause.Error() }
func (e *eraseError) Unwrap() error { return e.cause }

// convertTexts encrypts every stored command text that is not encrypted yet. A
// text that cannot be encrypted now does not hold back the ones behind it; the
// first failure is returned.
func (s *sealedRunStore) convertTexts(ctx context.Context) error {
	allowed, err := s.AllowSealedText(ctx)
	if err != nil {
		return err
	}
	if !allowed {
		return errSealedFormNotAllowed
	}
	failure, err := convertPages(
		func(after string, limit int) ([]business.ScriptRunText, error) {
			return s.ListUnsealedText(ctx, after, limit)
		},
		func(text business.ScriptRunText) string { return text.RunID },
		func(text business.ScriptRunText) error { return s.convertText(ctx, text) })
	if err != nil {
		return err
	}
	if failure != nil {
		return errors.Join(failure, s.eraseReplaced(ctx))
	}
	return s.erase(ctx)
}

// erase removes what replaced texts left behind when that is due. Between the passes it
// is called on its own, because a replaced trigger configuration makes it due as well.
func (s *sealedRunStore) erase(ctx context.Context) error {
	if err := s.eraseReplaced(ctx); err != nil {
		return &eraseError{cause: err}
	}
	return nil
}

func (s *sealedRunStore) convertText(ctx context.Context, text business.ScriptRunText) error {
	keys, err := s.sealer.keys(ctx)
	if err != nil {
		return fmt.Errorf("run %s: %w", text.RunID, err)
	}
	sealed, err := keys.sealRunText(text.RunID, text.TenantID, text.Text)
	if err != nil {
		return fmt.Errorf("run %s: %w", text.RunID, err)
	}
	if err := s.ReplaceText(ctx, text.RunID, text.Text, sealed); err != nil {
		return fmt.Errorf("run %s: %w", text.RunID, err)
	}
	return nil
}
