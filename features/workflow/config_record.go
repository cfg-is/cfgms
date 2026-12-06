// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// The share records (share.go) and the fan-out records (run_fanout.go) are JSON records
// in the config store, one per key, whose body names the tenant and the name it is stored
// under. These helpers hold what the two stores do alike.

// errRecordNotFound is loadRecordEntry's answer for a key that holds no record.
var errRecordNotFound = errors.New("record not found")

// storeJSONRecord stores record as JSON under key, attributed to by. label names the kind
// of record in errors ("workflow share") and, with dashes, its tag and source.
func storeJSONRecord(ctx context.Context, cs cfgconfig.ConfigStore, key *cfgconfig.ConfigKey, record interface{}, by, label string) error {
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", label, err)
	}
	tag := strings.ReplaceAll(label, " ", "-")
	if err := cs.StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key:       key,
		Data:      data,
		Format:    cfgconfig.ConfigFormatJSON,
		CreatedBy: by,
		UpdatedBy: by,
		Tags:      []string{tag},
		Source:    tag + "-store",
	}); err != nil {
		return fmt.Errorf("failed to store %s: %w", label, err)
	}
	return nil
}

// loadRecordEntry reads the entry under key: errRecordNotFound when there is none, a
// wrapped error when the store fails.
func loadRecordEntry(ctx context.Context, cs cfgconfig.ConfigStore, key *cfgconfig.ConfigKey, label string) (*cfgconfig.ConfigEntry, error) {
	entry, err := cs.GetConfig(ctx, key)
	if isConfigNotFound(err) || (err == nil && entry == nil) {
		return nil, errRecordNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", label, err)
	}
	return entry, nil
}

// decodeKeyedRecord decodes entry into record and checks it: validate must pass, and the
// tenant and name the body names (keyOf, read after decoding) must be the key the entry is
// stored under, whose tenant must be the tenant that was asked for.
func decodeKeyedRecord(entry *cfgconfig.ConfigEntry, tenantID string, record interface{}, validate func() error, keyOf func() (string, string)) error {
	if err := json.Unmarshal(entry.Data, record); err != nil {
		return err
	}
	if err := validate(); err != nil {
		return err
	}
	bodyTenant, bodyName := keyOf()
	if entry.Key == nil || entry.Key.TenantID != tenantID || bodyTenant != entry.Key.TenantID || bodyName != entry.Key.Name {
		return errors.New("record does not match its storage key")
	}
	return nil
}

// logUnreadableRecord logs a record decodeKeyedRecord refused; the caller skips it.
func logUnreadableRecord(logger logging.Logger, label string, entry *cfgconfig.ConfigEntry, tenantID string, err error) {
	name := ""
	if entry.Key != nil {
		name = entry.Key.Name
	}
	logger.Warn("Skipping an unreadable "+label+" record",
		"tenant_id", logging.SanitizeLogValue(tenantID),
		"name", logging.RedactedID(name),
		"error", logging.SanitizeLogValue(err.Error()))
}

// isConfigNotFound reports whether err is the config store's not-found error, as a
// sentinel or as the validation error some providers wrap it in.
func isConfigNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return true
	}
	var ve *cfgconfig.ConfigValidationError
	return errors.As(err, &ve) && ve.Code == cfgconfig.ErrConfigNotFound.Code
}
