// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Tests for the session_key_algorithms setting (ADR-014 Amendment 1, A1.5).
package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadSessionKeyConfig(t *testing.T, body string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "controller.cfg")
	require.NoError(t, os.WriteFile(path, []byte(body), 0600))
	return LoadWithPath(path)
}

func TestSessionKeyAlgorithms_UnsetMeansDefault(t *testing.T) {
	cfg, err := loadSessionKeyConfig(t, "metrics_listen_addr: \"127.0.0.1:9090\"\n")
	require.NoError(t, err)
	assert.Nil(t, cfg.SessionKeyAlgorithms, "unset stays nil so the session package default applies")
	assert.NoError(t, cfg.ValidateSessionKeyAlgorithms())
}

func TestSessionKeyAlgorithms_ParsedFromYAML(t *testing.T) {
	cfg, err := loadSessionKeyConfig(t, "metrics_listen_addr: \"127.0.0.1:9090\"\nsession_key_algorithms: [ES384]\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"ES384"}, cfg.SessionKeyAlgorithms)
}

func TestSessionKeyAlgorithms_UnknownNameFailsLoad(t *testing.T) {
	for _, alg := range []string{"none", "RS256", "es256", ""} {
		_, err := loadSessionKeyConfig(t, "metrics_listen_addr: \"127.0.0.1:9090\"\nsession_key_algorithms: [ES384, \""+alg+"\"]\n")
		require.Error(t, err, "algorithm %q", alg)
		assert.Contains(t, err.Error(), "session_key_algorithms")
	}
}

func TestSessionKeyAlgorithms_EmptyListFailsLoad(t *testing.T) {
	_, err := loadSessionKeyConfig(t, "metrics_listen_addr: \"127.0.0.1:9090\"\nsession_key_algorithms: []\n")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "session_key_algorithms")
}

func TestSessionKeyAlgorithms_EnvOverridesFile(t *testing.T) {
	t.Setenv("CFGMS_SESSION_KEY_ALGORITHMS", "ES256, ES384")
	cfg, err := loadSessionKeyConfig(t, "metrics_listen_addr: \"127.0.0.1:9090\"\nsession_key_algorithms: [ES384]\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"ES256", "ES384"}, cfg.SessionKeyAlgorithms)
}

func TestSessionKeyAlgorithms_EnvUnknownNameFailsLoad(t *testing.T) {
	t.Setenv("CFGMS_SESSION_KEY_ALGORITHMS", "ES384,none")
	_, err := loadSessionKeyConfig(t, "metrics_listen_addr: \"127.0.0.1:9090\"\n")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "none")
}

func TestSessionKeyAlgorithms_EnvSetButBlankFailsLoad(t *testing.T) {
	for _, value := range []string{"", "  ", ","} {
		t.Run("value="+value, func(t *testing.T) {
			t.Setenv("CFGMS_SESSION_KEY_ALGORITHMS", value)
			_, err := loadSessionKeyConfig(t, "metrics_listen_addr: \"127.0.0.1:9090\"\nsession_key_algorithms: [ES384]\n")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "session_key_algorithms")
		})
	}
}
