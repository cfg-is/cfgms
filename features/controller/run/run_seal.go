// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// sealedRunTextPrefix starts every stored command text that is encrypted. The rest
// is the JSON of a sealedEntry and a closing brace.
const sealedRunTextPrefix = `{"cfgms_sealed_run_text":`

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

// NewSealedRunStoreSQL returns store with the command text of its runs opened when
// it is encrypted. secrets holds the controller secret the key is derived from.
// Closing it closes store.
func NewSealedRunStoreSQL(store *RunStoreSQL, secrets secretsif.SecretStore, logger logging.Logger) RunStore {
	return newSealedRunStore(store, secrets, logger)
}

// sealedRunStore opens the encrypted command text of an inline command run that it
// reads from the store it wraps, and writes texts as they are. Every other field
// and method is the wrapped store's.
type sealedRunStore struct {
	RunStore
	sealer   queueSealer
	logger   logging.Logger
	reported sync.Map // run IDs already logged as unopenable
}

func newSealedRunStore(store RunStore, secrets secretsif.SecretStore, logger logging.Logger) *sealedRunStore {
	logger = loggerOrNoop(logger)
	return &sealedRunStore{RunStore: store, sealer: queueSealer{secrets: secrets, logger: logger}, logger: logger}
}

// Close closes the wrapped store.
func (s *sealedRunStore) Close() error {
	if closer, ok := s.RunStore.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

func (s *sealedRunStore) GetRun(runID string) (*RunRecord, error) {
	r, err := s.RunStore.GetRun(runID)
	if err != nil {
		return nil, err
	}
	s.openTexts(r)
	return r, nil
}

func (s *sealedRunStore) ListRuns(tenantID string, limit, offset int) ([]*RunRecord, error) {
	runs, err := s.RunStore.ListRuns(tenantID, limit, offset)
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
		if !strings.HasPrefix(r.InlineContent, sealedRunTextPrefix) {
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
