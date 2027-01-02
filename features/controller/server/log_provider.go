// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cfgis/cfgms/features/controller/config"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// LogProvider determines the logging provider from configuration.
func LogProvider(cfg *config.Config) string {
	if cfg.Logging != nil && cfg.Logging.Provider != "" {
		return cfg.Logging.Provider
	}
	return "file"
}

// LogProviderConfig creates provider-specific configuration: the configured one, or
// the default of the provider. The 6 default connection fields of the timescale provider
// are read from the SecretStore under the "controller/logging-timescale-<field>" keys.
// A missing secret is a hard startup error — there is no env var fallback.
func LogProviderConfig(cfg *config.Config, store secretsif.SecretStore) (map[string]interface{}, error) {
	if cfg.Logging != nil && cfg.Logging.Config != nil && len(cfg.Logging.Config) > 0 {
		return cfg.Logging.Config, nil
	}

	provider := LogProvider(cfg)

	switch provider {
	case "timescale":
		if store == nil {
			return nil, fmt.Errorf("controller logging: SecretStore is required for TimescaleDB credentials")
		}
		ctx := context.Background()
		// field → leaf key under "controller/" tenant
		// key format: controller/logging-timescale-<field>
		// (SOPS store requires tenant/leaf where leaf must not contain '/')
		fields := []string{"password", "host", "port", "database", "username", "ssl_mode"}
		result := make(map[string]interface{}, len(fields))
		for _, field := range fields {
			leaf := "logging-timescale-" + strings.ReplaceAll(field, "_", "-")
			key := "controller/" + leaf
			secret, err := store.GetSecret(ctx, key)
			if err != nil {
				if errors.Is(err, secretsif.ErrSecretNotFound) {
					return nil, fmt.Errorf("timescale %s: secret '%s' not found in store; "+
						"pre-store via the secrets CLI before starting the controller", field, key)
				}
				return nil, fmt.Errorf("timescale %s: failed to retrieve secret '%s': %w", field, key, err)
			}
			result[field] = secret.Value
		}
		return result, nil

	default:
		return map[string]interface{}{
			"directory":        "/var/log/cfgms",
			"max_file_size":    int64(100 * 1024 * 1024),
			"max_files":        10,
			"compress_rotated": true,
		}, nil
	}
}
