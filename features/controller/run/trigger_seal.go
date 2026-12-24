// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// sealedTriggerConfig is the stored form of an encrypted trigger configuration. Its
// JSON starts with business.SealedTriggerConfigPrefix. NotAConfig has the name of a
// webhook setting and another type than it, so a build that does not know the
// encrypted form fails to decode it instead of reading a trigger without settings,
// which it would write back.
type sealedTriggerConfig struct {
	Sealed     *sealedEntry `json:"cfgms_sealed_trigger_config"`
	NotAConfig int          `json:"path"`
}

const (
	triggerConfigAAD = "cfgms/trigger-store/config/v1"

	// unopenableConfig takes the place of a configuration that does not open. It is not
	// JSON, so no reader can take it for a configuration, whatever the stored value holds
	// beside the encrypted part.
	unopenableConfig = "unopenable"

	// triggerKeyLoadTimeout bounds a read of the key. It is shorter than the queue's,
	// because the trigger manager reads its store while it holds its lock.
	triggerKeyLoadTimeout = 2 * time.Second
)

// triggerConfigAdditionalData binds a sealed configuration to its trigger and key
// identifier.
func triggerConfigAdditionalData(triggerID, keyID string) []byte {
	return []byte(triggerConfigAAD + "\x00" + triggerID + "\x00" + keyID)
}

// sealedTriggerStore opens the encrypted configurations of the triggers it reads.
// Everything else is the wrapped store's.
type sealedTriggerStore struct {
	business.TriggerStore
	sealer     queueSealer
	logger     logging.Logger
	reported   sync.Map // trigger IDs already logged as unopenable
	keyMissing atomic.Bool
}

var (
	_ business.TriggerStateUpdater      = (*sealedTriggerStore)(nil)
	_ business.TriggerScheduleClaimer   = (*sealedTriggerStore)(nil)
	_ business.TriggerConditionalStorer = (*sealedTriggerStore)(nil)
	_ business.TriggerInserter          = (*sealedTriggerStore)(nil)
)

// NewSealedTriggerStore returns store with the encrypted configurations of its
// triggers opened. secrets holds the controller secret the key is derived from. A
// configuration that does not open is returned as unopenableConfig, which the trigger
// manager cannot decode: such a trigger does not fire and is not written. A nil store
// is returned as nil.
func NewSealedTriggerStore(store business.TriggerStore, secrets secretsif.SecretStore, logger logging.Logger) business.TriggerStore {
	if store == nil {
		return nil
	}
	logger = loggerOrNoop(logger)
	return &sealedTriggerStore{
		TriggerStore: store,
		sealer:       queueSealer{secrets: secrets, logger: logger, loadTimeout: triggerKeyLoadTimeout},
		logger:       logger,
	}
}

func (s *sealedTriggerStore) GetTrigger(ctx context.Context, id string) (*business.TriggerRecord, error) {
	record, err := s.TriggerStore.GetTrigger(ctx, id)
	if err != nil {
		return nil, err
	}
	s.openConfigs(ctx, record)
	return record, nil
}

func (s *sealedTriggerStore) ListTriggers(ctx context.Context, filter business.TriggerStoreFilter) ([]*business.TriggerRecord, error) {
	records, err := s.TriggerStore.ListTriggers(ctx, filter)
	if err != nil {
		return nil, err
	}
	s.openConfigs(ctx, records...)
	return records, nil
}

// errTriggerStoreLacks means that the wrapped store has no such conditional write.
var errTriggerStoreLacks = errors.New("the trigger store does not support this write")

// UpdateTriggerState implements business.TriggerStateUpdater.
func (s *sealedTriggerStore) UpdateTriggerState(ctx context.Context, id string, expectedUpdatedAt time.Time, status string, payload []byte, newUpdatedAt time.Time) (bool, error) {
	updater, ok := s.TriggerStore.(business.TriggerStateUpdater)
	if !ok {
		return false, errTriggerStoreLacks
	}
	return updater.UpdateTriggerState(ctx, id, expectedUpdatedAt, status, payload, newUpdatedAt)
}

// ClaimScheduleDue implements business.TriggerScheduleClaimer. A claim holds no
// configuration.
func (s *sealedTriggerStore) ClaimScheduleDue(ctx context.Context, triggerID string, due, through time.Time) (bool, time.Time, error) {
	claimer, ok := s.TriggerStore.(business.TriggerScheduleClaimer)
	if !ok {
		return false, time.Time{}, errTriggerStoreLacks
	}
	return claimer.ClaimScheduleDue(ctx, triggerID, due, through)
}

// StoreTriggerIfUnchanged implements business.TriggerConditionalStorer.
func (s *sealedTriggerStore) StoreTriggerIfUnchanged(ctx context.Context, record *business.TriggerRecord, expectedUpdatedAt time.Time) (bool, error) {
	storer, ok := s.TriggerStore.(business.TriggerConditionalStorer)
	if !ok {
		return false, errTriggerStoreLacks
	}
	return storer.StoreTriggerIfUnchanged(ctx, record, expectedUpdatedAt)
}

// InsertTrigger implements business.TriggerInserter.
func (s *sealedTriggerStore) InsertTrigger(ctx context.Context, record *business.TriggerRecord) (bool, error) {
	inserter, ok := s.TriggerStore.(business.TriggerInserter)
	if !ok {
		return false, errTriggerStoreLacks
	}
	return inserter.InsertTrigger(ctx, record)
}

// openConfigs replaces encrypted configurations by the configuration, and one that does
// not open by unopenableConfig. The latter is logged once until it opens again. A missing
// key is asked for once per call, because the caller may hold a lock, and is logged when
// it starts and when it ends.
func (s *sealedTriggerStore) openConfigs(ctx context.Context, records ...*business.TriggerRecord) {
	keyMissing := false
	for _, record := range records {
		if !bytes.HasPrefix(record.ConfigPayload, []byte(business.SealedTriggerConfigPrefix)) {
			continue
		}
		stored := record.ConfigPayload
		record.ConfigPayload = []byte(unopenableConfig)
		if keyMissing {
			continue
		}
		config, err := s.openConfig(ctx, record, stored)
		if errors.Is(err, errQueueKeyUnavailable) {
			keyMissing = true
			if !s.keyMissing.Swap(true) {
				s.logger.Warn("Trigger store: this node cannot load the key; triggers with an encrypted configuration do not fire",
					"error", logging.SanitizeLogValue(err.Error()))
			}
			continue
		}
		if err != nil {
			s.reportUnopenable(record.ID, err)
			continue
		}
		s.reported.Delete(record.ID)
		record.ConfigPayload = config
	}
}

func (s *sealedTriggerStore) reportUnopenable(triggerID string, err error) {
	if _, seen := s.reported.LoadOrStore(triggerID, struct{}{}); seen {
		return
	}
	s.logger.Warn("Trigger store: the configuration of a trigger does not open; the trigger does not fire",
		"trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
}

func (s *sealedTriggerStore) openConfig(ctx context.Context, record *business.TriggerRecord, payload []byte) ([]byte, error) {
	var stored sealedTriggerConfig
	if err := json.Unmarshal(payload, &stored); err != nil || stored.Sealed == nil {
		return nil, errors.New("not an encrypted trigger configuration")
	}
	// A canceled request must not leave a failed key load behind for the others.
	keys, err := s.sealer.keysNamed(context.WithoutCancel(ctx), stored.Sealed.KeyID)
	if err != nil {
		return nil, err
	}
	if s.keyMissing.Swap(false) {
		s.logger.Info("Trigger store: the key is available again")
	}
	config, err := keys.openWith(keys.trigger, stored.Sealed, triggerConfigAdditionalData(record.ID, keys.id))
	if err != nil {
		return nil, err
	}
	if !ofTenant(config, record.TenantID) {
		return nil, errors.New("the configuration is of another tenant")
	}
	return config, nil
}

// ofTenant reports whether config is of a trigger of the tenant. The tenant is not part
// of the additional data, because UpdateTriggerState does not have it. A configuration
// that names no trigger holds webhook settings only.
func ofTenant(config []byte, tenantID string) bool {
	var named struct {
		Trigger *struct {
			TenantID string `json:"tenant_id"`
		} `json:"trigger"`
	}
	if err := json.Unmarshal(config, &named); err != nil {
		return false
	}
	return named.Trigger == nil || named.Trigger.TenantID == tenantID
}
