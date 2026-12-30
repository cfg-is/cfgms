// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// sealedTriggerStore encrypts the configuration of a trigger before the store it wraps
// and opens it after, and encrypts the configurations already stored. Everything else is
// the wrapped store's.
type sealedTriggerStore struct {
	business.TriggerStore
	sealer     queueSealer
	logger     logging.Logger
	reported   sync.Map // trigger IDs already logged as unopenable
	keyMissing atomic.Bool
	// conversion encrypts the configurations already stored, in the background until
	// StopTriggerConversion or Close.
	conversion *conversionLoop
	waiting    bool // the last pass was not allowed yet; only the conversion uses it
}

var (
	_ business.TriggerStateUpdater      = (*sealedTriggerStore)(nil)
	_ business.TriggerScheduleClaimer   = (*sealedTriggerStore)(nil)
	_ business.TriggerConditionalStorer = (*sealedTriggerStore)(nil)
	_ business.TriggerInserter          = (*sealedTriggerStore)(nil)
)

// NewSealedTriggerStore returns store with the configurations of its triggers
// encrypted, and starts encrypting those already stored in the background. secrets holds
// the controller secret the key is derived from; without it a trigger with a
// configuration is not stored. A configuration that does not open is returned as
// unopenableConfig, which the trigger manager cannot decode: such a trigger does not fire
// and is not written. Closing the returned store closes store; a caller that does not own
// store calls StopTriggerConversion instead. A nil store is returned as nil.
func NewSealedTriggerStore(store business.TriggerStore, secrets secretsif.SecretStore, logger logging.Logger) business.TriggerStore {
	if store == nil {
		return nil
	}
	return newSealedTriggerStore(store, secrets, logger, defaultConversionPace)
}

func newSealedTriggerStore(store business.TriggerStore, secrets secretsif.SecretStore, logger logging.Logger, pace conversionPace) *sealedTriggerStore {
	logger = loggerOrNoop(logger)
	s := &sealedTriggerStore{
		TriggerStore: store,
		sealer:       queueSealer{secrets: secrets, logger: logger, loadTimeout: triggerKeyLoadTimeout},
		logger:       logger,
	}
	s.conversion = startConversion(pace, s.convertConfigs, nil, s.reportPass)
	return s
}

// StopTriggerConversion ends the background conversion of a store that
// NewSealedTriggerStore returned and waits for it. The store stays usable, and the store
// it wraps stays open. It may be called more than once, and does nothing for another
// store or nil.
func StopTriggerConversion(store business.TriggerStore) {
	if s, ok := store.(*sealedTriggerStore); ok {
		s.conversion.stop()
	}
}

// Close stops the conversion and closes the wrapped store.
func (s *sealedTriggerStore) Close() error {
	s.conversion.stop()
	return s.TriggerStore.Close()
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

// StoreTrigger implements business.TriggerStore. Like every write here, it stores nothing
// when the configuration cannot be encrypted, also while an older node still keeps the
// older form in use.
func (s *sealedTriggerStore) StoreTrigger(ctx context.Context, record *business.TriggerRecord) error {
	_, err := s.writeSealed(ctx, record, func(stored *business.TriggerRecord) (bool, error) {
		return true, s.TriggerStore.StoreTrigger(ctx, stored)
	})
	return err
}

// UpdateTriggerState implements business.TriggerStateUpdater. The wrapped store compares
// stored forms, and every encryption of a configuration differs, so an expected
// configuration is compared here with the stored one opened, and there by the form it has.
func (s *sealedTriggerStore) UpdateTriggerState(ctx context.Context, id string, expected business.TriggerVersion, status string, payload []byte, newUpdatedAt time.Time) (bool, error) {
	updater, ok := s.TriggerStore.(business.TriggerStateUpdater)
	if !ok {
		return false, errTriggerStoreLacks
	}
	if expected.ConfigPayload != nil {
		form, err := s.formOf(ctx, id, expected.ConfigPayload)
		if form == nil || err != nil {
			return false, err
		}
		expected.ConfigPayload = form
	}
	stored, err := s.storedForm(ctx, id, payload)
	if err != nil {
		return false, fmt.Errorf("trigger %s was not stored: %w", id, err)
	}
	return updater.UpdateTriggerState(ctx, id, expected, status, stored, newUpdatedAt)
}

// formOf is the stored form of the trigger's configuration, nil when that is not config or
// the trigger is gone.
func (s *sealedTriggerStore) formOf(ctx context.Context, id string, config []byte) ([]byte, error) {
	record, err := s.TriggerStore.GetTrigger(ctx, id)
	if errors.Is(err, business.ErrTriggerNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	form := record.ConfigPayload
	s.openConfigs(ctx, record)
	if !bytes.Equal(record.ConfigPayload, config) {
		return nil, nil
	}
	return form, nil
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
	return s.writeSealed(ctx, record, func(stored *business.TriggerRecord) (bool, error) {
		return storer.StoreTriggerIfUnchanged(ctx, stored, expectedUpdatedAt)
	})
}

// InsertTrigger implements business.TriggerInserter.
func (s *sealedTriggerStore) InsertTrigger(ctx context.Context, record *business.TriggerRecord) (bool, error) {
	inserter, ok := s.TriggerStore.(business.TriggerInserter)
	if !ok {
		return false, errTriggerStoreLacks
	}
	return s.writeSealed(ctx, record, func(stored *business.TriggerRecord) (bool, error) {
		return inserter.InsertTrigger(ctx, stored)
	})
}

// writeSealed calls write with a copy of record that has its configuration in the stored
// form. record keeps its configuration and gets the times that the wrapped store sets.
func (s *sealedTriggerStore) writeSealed(ctx context.Context, record *business.TriggerRecord, write func(*business.TriggerRecord) (bool, error)) (bool, error) {
	if record == nil {
		return write(nil)
	}
	payload, err := s.storedForm(ctx, record.ID, record.ConfigPayload)
	if err == nil && len(payload) > 0 && !ofTenant(record.ConfigPayload, record.TenantID) {
		err = errNotOfTrigger
	}
	if err != nil {
		return false, fmt.Errorf("trigger %s was not stored: %w", record.ID, err)
	}
	stored := *record
	stored.ConfigPayload = payload
	written, err := write(&stored)
	record.CreatedAt, record.UpdatedAt = stored.CreatedAt, stored.UpdatedAt
	return written, err
}

var (
	// errNotOfTrigger means that a configuration would not open once it is encrypted.
	errNotOfTrigger = errors.New("the configuration is damaged or of another tenant")

	// errNotAConfig means that the payload is what this store gives for a configuration
	// that does not open, or is encrypted already.
	errNotAConfig = errors.New("the payload is not a configuration")
)

// storedForm returns the form in which config is stored for the trigger: encrypted, or
// as it is while a node that does not read encrypted configurations uses the store.
func (s *sealedTriggerStore) storedForm(ctx context.Context, triggerID string, config []byte) ([]byte, error) {
	if len(config) == 0 {
		return config, nil
	}
	if string(config) == unopenableConfig || isSealedConfig(config) {
		return nil, errNotAConfig
	}
	keys, err := s.sealingKeys(ctx)
	if err != nil {
		return nil, err
	}
	if upgrade, ok := s.TriggerStore.(business.TriggerConfigUpgradeStore); ok {
		allowed, err := upgrade.SealedConfigAllowed(ctx)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return config, nil
		}
	}
	return keys.sealTriggerConfig(triggerID, config)
}

// sealingKeys loads the key. A canceled request must not leave a failed load behind for
// the others.
func (s *sealedTriggerStore) sealingKeys(ctx context.Context) (*queueKeys, error) {
	return s.sealer.keys(context.WithoutCancel(ctx))
}

func isSealedConfig(payload []byte) bool {
	return bytes.HasPrefix(payload, []byte(business.SealedTriggerConfigPrefix))
}

func (k *queueKeys) sealTriggerConfig(triggerID string, config []byte) ([]byte, error) {
	sealed, err := k.sealWith(k.trigger, config, triggerConfigAdditionalData(triggerID, k.id))
	if err != nil {
		return nil, err
	}
	return json.Marshal(&sealedTriggerConfig{Sealed: sealed})
}

// convertConfigs encrypts every stored configuration that is not encrypted yet. One that
// cannot be encrypted now does not hold back the ones behind it; the first failure is
// returned. A node that reads the encrypted form and writes the older one can still use
// the store, so a finished pass is not the last one.
func (s *sealedTriggerStore) convertConfigs(ctx context.Context) error {
	upgrade, ok := s.TriggerStore.(business.TriggerConfigUpgradeStore)
	if !ok {
		return nil
	}
	allowed, err := upgrade.AllowSealedConfig(ctx)
	if err != nil {
		return err
	}
	if !allowed {
		return errSealedFormNotAllowed
	}
	failure, err := convertPages(
		func(after string, limit int) ([]business.TriggerConfig, error) {
			return upgrade.ListUnsealedConfigs(ctx, after, limit)
		},
		func(config business.TriggerConfig) string { return config.TriggerID },
		func(config business.TriggerConfig) error {
			if err := s.convertConfig(ctx, upgrade, config); err != nil {
				return fmt.Errorf("trigger %s: %w", config.TriggerID, err)
			}
			return nil
		})
	return errors.Join(failure, err)
}

// convertConfig encrypts the configuration, also a damaged one and one of another tenant
// than its record's, which do not open then: the trigger does not fire.
func (s *sealedTriggerStore) convertConfig(ctx context.Context, upgrade business.TriggerConfigUpgradeStore, config business.TriggerConfig) error {
	keys, err := s.sealingKeys(ctx)
	if err != nil {
		return err
	}
	sealed, err := keys.sealTriggerConfig(config.TriggerID, config.Payload)
	if err != nil {
		return err
	}
	return upgrade.ReplaceConfig(ctx, config.TriggerID, config.Payload, sealed)
}

// reportPass logs the result of a pass of the background conversion. Passes that wait
// for the same older node are logged once.
func (s *sealedTriggerStore) reportPass(err error) {
	waited := s.waiting
	s.waiting = errors.Is(err, errSealedFormNotAllowed)
	switch {
	case err == nil, s.waiting && waited:
	case s.waiting:
		s.logger.Info("Trigger store: a controller that cannot read encrypted trigger configurations is still running; " +
			"configurations are stored in the older form until it is gone")
	default:
		s.logger.Warn("Trigger store: stored trigger configurations are not all encrypted yet",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// openConfigs replaces encrypted configurations by the configuration, and one that does
// not open by unopenableConfig. The latter is logged once until it opens again. A missing
// key is asked for once per call, because the caller may hold a lock, and is logged when
// it starts and when it ends.
func (s *sealedTriggerStore) openConfigs(ctx context.Context, records ...*business.TriggerRecord) {
	keyMissing := false
	for _, record := range records {
		if !isSealedConfig(record.ConfigPayload) {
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
	err := json.Unmarshal(config, &named)
	return err == nil && (named.Trigger == nil || named.Trigger.TenantID == tenantID)
}
