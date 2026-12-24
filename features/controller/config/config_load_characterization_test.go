// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

// Characterization tests for LoadWithPath (Issue #5820). They pin the current
// behavior of the file stage, the stage order and every environment override so
// the function can be decomposed without changing behavior.

var configloadCharEnvVars = []string{
	"CFGMS_SECURITY_PROFILE", "CFGMS_EXECUTION_REQUIRE_SIGNED_ADHOC", "CFGMS_LISTEN_ADDR",
	"CFGMS_METRICS_LISTEN_ADDR", "CFGMS_EXTERNAL_URL", "CFGMS_CERT_PATH", "CFGMS_DATA_DIR",
	"CFGMS_LOG_LEVEL", "CFGMS_CERT_ENABLE_MANAGEMENT", "CFGMS_CERT_CA_PATH",
	"CFGMS_CERT_RENEWAL_THRESHOLD_DAYS", "CFGMS_CERT_SERVER_VALIDITY_DAYS",
	"CFGMS_CERT_CLIENT_VALIDITY_DAYS", "CFGMS_CERT_SERVER_COMMON_NAME",
	"CFGMS_CERT_SERVER_ORGANIZATION", "CFGMS_CERT_ARCHITECTURE", "CFGMS_CERT_SIGNING_VALIDITY_DAYS",
	"CFGMS_CERT_PUBLIC_API_SOURCE",
	"CFGMS_STORAGE_PROVIDER", "CFGMS_STORAGE_DATABASE_HOST", "CFGMS_DB_HOST",
	"CFGMS_STORAGE_DATABASE_PORT", "CFGMS_DB_PORT", "CFGMS_STORAGE_DATABASE_NAME", "CFGMS_DB_NAME",
	"CFGMS_STORAGE_DATABASE_USER", "CFGMS_DB_USER", "CFGMS_STORAGE_DATABASE_PASSWORD", "CFGMS_DB_PASSWORD",
	"CFGMS_STORAGE_DATABASE_SSLMODE", "CFGMS_DB_SSLMODE", "CFGMS_STORAGE_GIT_PATH", "CFGMS_STORAGE_GIT_URL",
	"CFGMS_STORAGE_GIT_BRANCH", "CFGMS_STORAGE_GIT_USERNAME", "CFGMS_STORAGE_GIT_PASSWORD",
	"CFGMS_STORAGE_GIT_TOKEN", "CFGMS_LOGGING_PROVIDER", "CFGMS_LOGGING_SERVICE_NAME",
	"CFGMS_LOGGING_COMPONENT", "CFGMS_TRANSPORT_LISTEN_ADDR", "CFGMS_TRANSPORT_USE_CERT_MANAGER",
	"CFGMS_TRANSPORT_MAX_CONNECTIONS", "CFGMS_TRANSPORT_KEEPALIVE_PERIOD", "CFGMS_TRANSPORT_IDLE_TIMEOUT",
	"CFGMS_HTTP_LISTEN_ADDR", "CFGMS_REGISTRATION_WORKFLOW", "CFGMS_HA_MODE",
	"CFGMS_STORAGE_CLUSTER_POSTGRES_DSN", "CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY", "CFGMS_AUDIT_SINK",
	"CFGMS_CLUSTER_CA_VAULT_ADDRESS", "CFGMS_CLUSTER_CA_VAULT_KEY_PATH", "CFGMS_CONTROLLER_CONFIG",
	"CFGMS_SESSION_KEY_ALGORITHMS",
}

// configloadCharUnsetEnv unsets every override variable for the test. A blank value
// would not do: for CFGMS_SESSION_KEY_ALGORITHMS it counts as set and is refused.
func configloadCharUnsetEnv(t *testing.T) {
	t.Helper()
	for _, k := range configloadCharEnvVars {
		t.Setenv(k, "") // restores the caller's value when the test ends
		require.NoError(t, os.Unsetenv(k))
	}
}

// configloadCharLoad unsets every override variable, applies env, writes yaml
// under t.TempDir() and loads it.
func configloadCharLoad(t *testing.T, yamlText string, env map[string]string) (*Config, error) {
	t.Helper()
	configloadCharUnsetEnv(t)
	for k, v := range env {
		t.Setenv(k, v)
	}
	path := filepath.Join(t.TempDir(), "controller.cfg")
	require.NoError(t, os.WriteFile(path, []byte(yamlText), 0600))
	return LoadWithPath(path)
}

func TestConfigloadChar_EnvOverrides(t *testing.T) {
	cases := []struct {
		name  string
		env   map[string]string
		check func(t *testing.T, c *Config)
	}{
		{"listen addr", map[string]string{"CFGMS_LISTEN_ADDR": "127.0.0.1:1"}, func(t *testing.T, c *Config) { assert.Equal(t, "127.0.0.1:1", c.ListenAddr) }},
		{"http listen addr wins over listen addr", map[string]string{"CFGMS_LISTEN_ADDR": "127.0.0.1:1", "CFGMS_HTTP_LISTEN_ADDR": "127.0.0.1:2"}, func(t *testing.T, c *Config) { assert.Equal(t, "127.0.0.1:2", c.ListenAddr) }},
		{"metrics addr", map[string]string{"CFGMS_METRICS_LISTEN_ADDR": "127.0.0.1:3"}, func(t *testing.T, c *Config) { assert.Equal(t, "127.0.0.1:3", c.MetricsListenAddr) }},
		{"external url", map[string]string{"CFGMS_EXTERNAL_URL": "https://x.example"}, func(t *testing.T, c *Config) { assert.Equal(t, "https://x.example", c.ExternalURL) }},
		{"cert path", map[string]string{"CFGMS_CERT_PATH": "/abs/certs"}, func(t *testing.T, c *Config) { assert.Equal(t, "/abs/certs", c.CertPath) }},
		{"data dir", map[string]string{"CFGMS_DATA_DIR": "/abs/data"}, func(t *testing.T, c *Config) { assert.Equal(t, "/abs/data", c.DataDir) }},
		{"log level sets both", map[string]string{"CFGMS_LOG_LEVEL": "debug"}, func(t *testing.T, c *Config) {
			assert.Equal(t, "debug", c.LogLevel)
			assert.Equal(t, "debug", c.Logging.Level)
		}},
		{"signed adhoc", map[string]string{"CFGMS_EXECUTION_REQUIRE_SIGNED_ADHOC": " true "}, func(t *testing.T, c *Config) { assert.True(t, c.Execution.RequireSignedAdhoc) }},
		{"cert mgmt disable", map[string]string{"CFGMS_CERT_ENABLE_MANAGEMENT": "false"}, func(t *testing.T, c *Config) { assert.False(t, c.Certificate.EnableCertManagement) }},
		{"cert mgmt invalid ignored", map[string]string{"CFGMS_CERT_ENABLE_MANAGEMENT": "zzz"}, func(t *testing.T, c *Config) { assert.True(t, c.Certificate.EnableCertManagement) }},
		{"ca path", map[string]string{"CFGMS_CERT_CA_PATH": "/x/ca"}, func(t *testing.T, c *Config) { assert.Equal(t, "/x/ca", c.Certificate.CAPath) }},
		{"renewal days", map[string]string{"CFGMS_CERT_RENEWAL_THRESHOLD_DAYS": "7"}, func(t *testing.T, c *Config) { assert.Equal(t, 7, c.Certificate.RenewalThresholdDays) }},
		{"renewal days invalid ignored", map[string]string{"CFGMS_CERT_RENEWAL_THRESHOLD_DAYS": "x"}, func(t *testing.T, c *Config) {
			assert.Equal(t, DefaultConfig().Certificate.RenewalThresholdDays, c.Certificate.RenewalThresholdDays)
		}},
		{"server validity", map[string]string{"CFGMS_CERT_SERVER_VALIDITY_DAYS": "11"}, func(t *testing.T, c *Config) { assert.Equal(t, 11, c.Certificate.ServerCertValidityDays) }},
		{"client validity", map[string]string{"CFGMS_CERT_CLIENT_VALIDITY_DAYS": "12"}, func(t *testing.T, c *Config) { assert.Equal(t, 12, c.Certificate.ClientCertValidityDays) }},
		{"signing validity", map[string]string{"CFGMS_CERT_SIGNING_VALIDITY_DAYS": "13"}, func(t *testing.T, c *Config) { assert.Equal(t, 13, c.Certificate.SigningCertValidityDays) }},
		{"server cn", map[string]string{"CFGMS_CERT_SERVER_COMMON_NAME": "cn-a"}, func(t *testing.T, c *Config) { assert.Equal(t, "cn-a", c.Certificate.Server.CommonName) }},
		{"server org", map[string]string{"CFGMS_CERT_SERVER_ORGANIZATION": "org-a"}, func(t *testing.T, c *Config) { assert.Equal(t, "org-a", c.Certificate.Server.Organization) }},
		{"cert architecture", map[string]string{"CFGMS_CERT_ARCHITECTURE": "unified"}, func(t *testing.T, c *Config) { assert.Equal(t, "unified", c.Certificate.Architecture) }},
		{"public api source", map[string]string{"CFGMS_CERT_PUBLIC_API_SOURCE": "internal"}, func(t *testing.T, c *Config) {
			require.NotNil(t, c.Certificate.PublicAPI)
			assert.Equal(t, "internal", c.Certificate.PublicAPI.Source)
		}},
		{"database primary vars", map[string]string{
			"CFGMS_STORAGE_PROVIDER": "database", "CFGMS_STORAGE_DATABASE_HOST": "h1", "CFGMS_STORAGE_DATABASE_PORT": "5433",
			"CFGMS_STORAGE_DATABASE_NAME": "n1", "CFGMS_STORAGE_DATABASE_USER": "u1", "CFGMS_STORAGE_DATABASE_PASSWORD": "p1",
			"CFGMS_STORAGE_DATABASE_SSLMODE": "require",
			"CFGMS_DB_HOST":                  "h2", "CFGMS_DB_PORT": "1", "CFGMS_DB_NAME": "n2", "CFGMS_DB_USER": "u2", "CFGMS_DB_PASSWORD": "p2", "CFGMS_DB_SSLMODE": "disable",
		}, func(t *testing.T, c *Config) {
			assert.Equal(t, "database", c.Storage.Provider)
			assert.Equal(t, map[string]interface{}{"host": "h1", "port": 5433, "database": "n1", "username": "u1", "password": "p1", "sslmode": "require"}, c.Storage.Config)
		}},
		{"database fallback vars", map[string]string{
			"CFGMS_STORAGE_PROVIDER": "database", "CFGMS_DB_HOST": "h2", "CFGMS_DB_PORT": "6543", "CFGMS_DB_NAME": "n2",
			"CFGMS_DB_USER": "u2", "CFGMS_DB_PASSWORD": "p2", "CFGMS_DB_SSLMODE": "disable",
		}, func(t *testing.T, c *Config) {
			assert.Equal(t, map[string]interface{}{"host": "h2", "port": 6543, "database": "n2", "username": "u2", "password": "p2", "sslmode": "disable"}, c.Storage.Config)
		}},
		{"database invalid primary port does not fall back", map[string]string{
			"CFGMS_STORAGE_PROVIDER": "database", "CFGMS_STORAGE_DATABASE_PORT": "bad", "CFGMS_DB_PORT": "6543",
		}, func(t *testing.T, c *Config) { assert.NotContains(t, c.Storage.Config, "port") }},
		{"database invalid fallback port ignored", map[string]string{
			"CFGMS_STORAGE_PROVIDER": "database", "CFGMS_DB_PORT": "bad",
		}, func(t *testing.T, c *Config) { assert.NotContains(t, c.Storage.Config, "port") }},
		{"git vars", map[string]string{
			"CFGMS_STORAGE_PROVIDER": "git", "CFGMS_STORAGE_GIT_PATH": "/g", "CFGMS_STORAGE_GIT_URL": "https://g.example/r.git",
			"CFGMS_STORAGE_GIT_BRANCH": "main", "CFGMS_STORAGE_GIT_USERNAME": "gu", "CFGMS_STORAGE_GIT_PASSWORD": "gp", "CFGMS_STORAGE_GIT_TOKEN": "gt",
		}, func(t *testing.T, c *Config) {
			assert.Equal(t, map[string]interface{}{"path": "/g", "url": "https://g.example/r.git", "branch": "main", "username": "gu", "password": "gp", "token": "gt"}, c.Storage.Config)
		}},
		{"other provider ignores db vars", map[string]string{"CFGMS_STORAGE_PROVIDER": "other", "CFGMS_DB_HOST": "h"}, func(t *testing.T, c *Config) {
			assert.Equal(t, "other", c.Storage.Provider)
			assert.NotNil(t, c.Storage.Config)
			assert.NotContains(t, c.Storage.Config, "host")
		}},
		{"logging", map[string]string{"CFGMS_LOGGING_PROVIDER": "lp", "CFGMS_LOGGING_SERVICE_NAME": "svc", "CFGMS_LOGGING_COMPONENT": "cmp"}, func(t *testing.T, c *Config) {
			assert.Equal(t, "lp", c.Logging.Provider)
			assert.Equal(t, "svc", c.Logging.ServiceName)
			assert.Equal(t, "cmp", c.Logging.Component)
		}},
		{"transport all", map[string]string{
			"CFGMS_TRANSPORT_LISTEN_ADDR": "127.0.0.1:4", "CFGMS_TRANSPORT_USE_CERT_MANAGER": "true", "CFGMS_TRANSPORT_MAX_CONNECTIONS": "9",
			"CFGMS_TRANSPORT_KEEPALIVE_PERIOD": "5s", "CFGMS_TRANSPORT_IDLE_TIMEOUT": "7m",
		}, func(t *testing.T, c *Config) {
			require.NotNil(t, c.Transport)
			assert.Equal(t, "127.0.0.1:4", c.Transport.ListenAddr)
			assert.True(t, c.Transport.UseCertManager)
			assert.Equal(t, 9, c.Transport.MaxConnections)
			assert.Equal(t, 5*time.Second, c.Transport.KeepalivePeriod.AsDuration())
			assert.Equal(t, 7*time.Minute, c.Transport.IdleTimeout.AsDuration())
		}},
		{"transport invalid values ignored", map[string]string{
			"CFGMS_TRANSPORT_USE_CERT_MANAGER": "x", "CFGMS_TRANSPORT_MAX_CONNECTIONS": "x", "CFGMS_TRANSPORT_KEEPALIVE_PERIOD": "x", "CFGMS_TRANSPORT_IDLE_TIMEOUT": "x",
		}, func(t *testing.T, c *Config) {
			assert.Equal(t, DefaultConfig().Transport, c.Transport)
		}},
		{"registration workflow", map[string]string{"CFGMS_REGISTRATION_WORKFLOW": "auto-approve"}, func(t *testing.T, c *Config) {
			require.NotNil(t, c.Registration)
			assert.Equal(t, "auto-approve", c.Registration.Workflow)
		}},
		{"ha mode lowercased", map[string]string{"CFGMS_HA_MODE": "Blue-Green"}, func(t *testing.T, c *Config) {
			require.NotNil(t, c.HA)
			assert.Equal(t, "blue-green", c.HA.Mode)
		}},
		{"cluster storage", map[string]string{"CFGMS_STORAGE_CLUSTER_POSTGRES_DSN": "postgres://x/y", "CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY": "k"}, func(t *testing.T, c *Config) {
			require.NotNil(t, c.Storage.Cluster)
			assert.Equal(t, "postgres://x/y", c.Storage.Cluster.PostgresDSN)
			assert.Equal(t, "k", c.Storage.Cluster.SessionHMACKey)
		}},
		{"audit sink lowercased", map[string]string{"CFGMS_AUDIT_SINK": "LOCAL"}, func(t *testing.T, c *Config) {
			require.NotNil(t, c.Audit)
			assert.Equal(t, "local", c.Audit.Sink)
		}},
		{"cluster ca vault", map[string]string{"CFGMS_CLUSTER_CA_VAULT_ADDRESS": "https://v:8200", "CFGMS_CLUSTER_CA_VAULT_KEY_PATH": "transit/k"}, func(t *testing.T, c *Config) {
			require.NotNil(t, c.Certificate.ClusterCA)
			assert.Equal(t, "https://v:8200", c.Certificate.ClusterCA.VaultAddress)
			assert.Equal(t, "transit/k", c.Certificate.ClusterCA.VaultKeyPath)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := configloadCharLoad(t, "listen_addr: \"127.0.0.1:8080\"\n", tc.env)
			require.NoError(t, err)
			tc.check(t, cfg)
		})
	}
}

func TestConfigloadChar_EnvOverridesWinOverFile(t *testing.T) {
	cfg, err := configloadCharLoad(t, "listen_addr: \"127.0.0.1:1\"\ndata_dir: /file/data\n",
		map[string]string{"CFGMS_DATA_DIR": "/env/data"})
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:1", cfg.ListenAddr)
	assert.Equal(t, "/env/data", cfg.DataDir)
}

func TestConfigloadChar_StageOrderAndErrors(t *testing.T) {
	t.Run("missing explicit path", func(t *testing.T) {
		_, err := LoadWithPath(filepath.Join(t.TempDir(), "absent.cfg"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "config file not found at specified path")
	})
	t.Run("unreadable path is a directory", func(t *testing.T) {
		_, err := LoadWithPath(t.TempDir())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to read config file")
	})
	t.Run("literal secret refused before expansion", func(t *testing.T) {
		// The referenced variable is unset, which would fail the env check; the
		// literal-secret refusal must come first.
		_, err := configloadCharLoad(t, "storage:\n  cluster:\n    session_hmac_key: literal-secret\n    postgres_dsn: ${CONFIGLOAD_CHAR_UNSET}\n", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "configuration validation failed in")
		assert.Contains(t, err.Error(), "literal secret refused in storage.cluster.session_hmac_key")
		assert.NotContains(t, err.Error(), "literal-secret\"")
	})
	t.Run("unset referenced env var refused", func(t *testing.T) {
		_, err := configloadCharLoad(t, "data_dir: ${CONFIGLOAD_CHAR_UNSET}\n", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "configuration validation failed in")
		assert.Contains(t, err.Error(), "CONFIGLOAD_CHAR_UNSET")
	})
	t.Run("env reference expanded", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, "data_dir: ${CONFIGLOAD_CHAR_SET}\n", map[string]string{"CONFIGLOAD_CHAR_SET": "/expanded"})
		require.NoError(t, err)
		assert.Equal(t, "/expanded", cfg.DataDir)
	})
	t.Run("default expanded", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, "data_dir: ${CONFIGLOAD_CHAR_UNSET:-/fallback}\n", nil)
		require.NoError(t, err)
		assert.Equal(t, "/fallback", cfg.DataDir)
	})
	t.Run("parse error", func(t *testing.T) {
		_, err := configloadCharLoad(t, "listen_addr: [unterminated\n", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse config file")
	})
	t.Run("relative cert_path anchored to config dir", func(t *testing.T) {
		configloadCharUnsetEnv(t)
		dir := t.TempDir()
		path := filepath.Join(dir, "controller.cfg")
		require.NoError(t, os.WriteFile(path, []byte("cert_path: certs\n"), 0600))
		cfg, err := LoadWithPath(path)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, "certs"), cfg.CertPath)
	})
	t.Run("env cert path not anchored", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, "cert_path: certs\n", map[string]string{"CFGMS_CERT_PATH": "rel/certs"})
		require.NoError(t, err)
		assert.Equal(t, "rel/certs", cfg.CertPath)
	})
	t.Run("invalid signed adhoc value", func(t *testing.T) {
		_, err := configloadCharLoad(t, "listen_addr: \"127.0.0.1:8080\"\n", map[string]string{"CFGMS_EXECUTION_REQUIRE_SIGNED_ADHOC": "maybe"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `invalid CFGMS_EXECUTION_REQUIRE_SIGNED_ADHOC value "maybe"`)
	})
}

func TestConfigloadChar_SecurityProfileOrder(t *testing.T) {
	const publicBetaFile = "security_profile: public-beta\nexecution:\n  require_signed_adhoc: true\ntransport:\n  listen_addr: \"127.0.0.1:4433\"\n  use_cert_manager: true\n  max_connections: 10\n  keepalive_period: 30s\n  idle_timeout: 5m\n"

	t.Run("env tightens development to public-beta", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, "security_profile: development\n", map[string]string{
			"CFGMS_SECURITY_PROFILE":               "public-beta",
			"CFGMS_EXECUTION_REQUIRE_SIGNED_ADHOC": "true",
			"CFGMS_TRANSPORT_LISTEN_ADDR":          "127.0.0.1:4433",
			"CFGMS_TRANSPORT_USE_CERT_MANAGER":     "true",
		})
		require.NoError(t, err)
		assert.Equal(t, SecurityProfilePublicBeta, cfg.SecurityProfile)
	})
	t.Run("tightened profile is validated after later overrides", func(t *testing.T) {
		_, err := configloadCharLoad(t, "security_profile: development\n", map[string]string{"CFGMS_SECURITY_PROFILE": "public-beta"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "public-beta security profile requires")
	})
	t.Run("env cannot downgrade public-beta file", func(t *testing.T) {
		for _, p := range []string{"development", "test"} {
			_, err := configloadCharLoad(t, publicBetaFile, map[string]string{"CFGMS_SECURITY_PROFILE": p})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "CFGMS_SECURITY_PROFILE cannot downgrade configured public-beta security profile to")
		}
	})
	t.Run("same profile from env is accepted", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, publicBetaFile, map[string]string{"CFGMS_SECURITY_PROFILE": " public-beta "})
		require.NoError(t, err)
		assert.Equal(t, SecurityProfilePublicBeta, cfg.SecurityProfile)
	})
	t.Run("env sets test profile", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, "listen_addr: \"127.0.0.1:8080\"\n", map[string]string{"CFGMS_SECURITY_PROFILE": "test"})
		require.NoError(t, err)
		assert.Equal(t, SecurityProfileTest, cfg.SecurityProfile)
	})
	t.Run("invalid profile refused", func(t *testing.T) {
		_, err := configloadCharLoad(t, "listen_addr: \"127.0.0.1:8080\"\n", map[string]string{"CFGMS_SECURITY_PROFILE": "bogus"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid security_profile")
	})
}

func TestConfigloadChar_PostOverrideValidation(t *testing.T) {
	t.Run("ca path must end in ca", func(t *testing.T) {
		_, err := configloadCharLoad(t, "listen_addr: \"127.0.0.1:8080\"\n", map[string]string{"CFGMS_CERT_CA_PATH": "/x/notca"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid certificate.ca_path")
	})
	t.Run("defaults without any config file", func(t *testing.T) {
		configloadCharUnsetEnv(t)
		t.Chdir(t.TempDir())
		if _, statErr := os.Stat("/etc/cfgms/controller.cfg"); statErr == nil {
			t.Fatal("unexpected production config present in test environment")
		}
		cfg, err := LoadWithPath("")
		require.NoError(t, err)
		assert.Equal(t, DefaultConfig(), cfg)
	})
}

func TestConfigloadChar_ValidationOrderAndNilSections(t *testing.T) {
	t.Run("webauthn validated", func(t *testing.T) {
		_, err := configloadCharLoad(t, "webauthn:\n  rp_origins: [\"https://a.example\"]\n", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "webauthn.rp_id must be set")
	})
	t.Run("notifications validated", func(t *testing.T) {
		_, err := configloadCharLoad(t, "notifications:\n  email:\n    tls_mode: bogus\n", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "notifications.email.tls_mode")
	})
	t.Run("module sources validated", func(t *testing.T) {
		_, err := configloadCharLoad(t, "module_sources:\n  acme-corp:\n    base: \"not a valid base\"\n", nil)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrModuleSourceBadBase)
	})
	t.Run("vault key path alone materialises section", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, "listen_addr: \"127.0.0.1:8080\"\n", map[string]string{"CFGMS_CLUSTER_CA_VAULT_KEY_PATH": "transit/k"})
		require.NoError(t, err)
		require.NotNil(t, cfg.Certificate.ClusterCA)
		assert.Equal(t, "transit/k", cfg.Certificate.ClusterCA.VaultKeyPath)
	})
	t.Run("transport env applies when file nulls the section", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, "transport: null\n", map[string]string{"CFGMS_TRANSPORT_LISTEN_ADDR": "127.0.0.1:4"})
		require.NoError(t, err)
		require.NotNil(t, cfg.Transport)
		assert.Equal(t, "127.0.0.1:4", cfg.Transport.ListenAddr)
	})
}

// A file may null out pointer sections; with no override variable set, loading
// must not dereference them.
func TestConfigloadChar_NilSectionsWithoutEnv(t *testing.T) {
	for _, section := range []string{"certificate", "logging"} {
		t.Run(section+" null", func(t *testing.T) {
			require.NotPanics(t, func() {
				_, err := configloadCharLoad(t, section+": null\n", nil)
				require.NoError(t, err)
			})
		})
	}
}

// The public API certificate always comes from the controller CA: any other
// source is refused at load, whether the file or the environment sets it.
func TestConfigloadChar_PublicAPISource(t *testing.T) {
	const sourceVar = "CFGMS_CERT_PUBLIC_API_SOURCE"

	refused := []struct {
		name string
		yaml string
		env  map[string]string
	}{
		{"file sets external", "certificate:\n  public_api:\n    source: external\n", nil},
		{"file sets a mistyped value", "certificate:\n  public_api:\n    source: internl\n", nil},
		{"file sets another case", "certificate:\n  public_api:\n    source: Internal\n", nil},
		{"variable sets external without a section", "listen_addr: \"127.0.0.1:8080\"\n", map[string]string{sourceVar: "external"}},
		{"variable overrides internal in the file", "certificate:\n  public_api:\n    source: internal\n", map[string]string{sourceVar: "external"}},
		{"variable sets external and the certificate section is null", "certificate: null\n", map[string]string{sourceVar: "external"}},
	}
	for _, tc := range refused {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			_, err := configloadCharLoad(t, tc.yaml, tc.env)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "certificate.public_api.source")
			assert.Contains(t, err.Error(), `"internal"`)
		})
	}

	accepted := []struct {
		name string
		yaml string
		env  map[string]string
	}{
		{"no section and no variable", "listen_addr: \"127.0.0.1:8080\"\n", nil},
		{"source internal", "certificate:\n  public_api:\n    source: internal\n", nil},
		{"section without a source", "certificate:\n  public_api: {}\n", nil},
		{"certificate section set to null", "certificate: null\n", nil},
		{"variable sets internal and the certificate section is null", "certificate: null\n", map[string]string{sourceVar: "internal"}},
		{"cert_path directly under certificate", "certificate:\n  cert_path: /p/c.pem\n", nil},
	}
	for _, tc := range accepted {
		t.Run("accepted: "+tc.name, func(t *testing.T) {
			_, err := configloadCharLoad(t, tc.yaml, tc.env)
			require.NoError(t, err)
		})
	}
}

// TestConfigloadChar_CertificateOverridesOnNullSections: an override for a section
// that the file sets to null applies to an empty section. It does not turn
// certificate management back on.
func TestConfigloadChar_CertificateOverridesOnNullSections(t *testing.T) {
	const nullCertificate = "certificate: null\n"
	const nullServer = "certificate:\n  enable_cert_management: false\n  server: null\n"

	cases := []struct {
		name  string
		yaml  string
		env   map[string]string
		check func(t *testing.T, cc *CertificateConfig)
	}{
		{"ca path", nullCertificate, map[string]string{"CFGMS_CERT_CA_PATH": "/x/ca"}, func(t *testing.T, cc *CertificateConfig) { assert.Equal(t, "/x/ca", cc.CAPath) }},
		{"renewal days", nullCertificate, map[string]string{"CFGMS_CERT_RENEWAL_THRESHOLD_DAYS": "7"}, func(t *testing.T, cc *CertificateConfig) { assert.Equal(t, 7, cc.RenewalThresholdDays) }},
		{"cluster ca vault address", nullCertificate, map[string]string{"CFGMS_CLUSTER_CA_VAULT_ADDRESS": "https://v.example"}, func(t *testing.T, cc *CertificateConfig) {
			assert.Equal(t, "https://v.example", cc.ClusterCA.VaultAddress)
		}},
		{"server common name", nullCertificate, map[string]string{"CFGMS_CERT_SERVER_COMMON_NAME": "cn-a"}, func(t *testing.T, cc *CertificateConfig) { assert.Equal(t, "cn-a", cc.Server.CommonName) }},
		{"server organization with a null server section", nullServer, map[string]string{"CFGMS_CERT_SERVER_ORGANIZATION": "org-a"}, func(t *testing.T, cc *CertificateConfig) { assert.Equal(t, "org-a", cc.Server.Organization) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := configloadCharLoad(t, tc.yaml, tc.env)
			require.NoError(t, err)
			require.NotNil(t, cfg.Certificate)
			assert.False(t, cfg.Certificate.EnableCertManagement)
			tc.check(t, cfg.Certificate)
		})
	}

	t.Run("enable management", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, nullCertificate, map[string]string{"CFGMS_CERT_ENABLE_MANAGEMENT": "true"})
		require.NoError(t, err)
		require.NotNil(t, cfg.Certificate)
		assert.True(t, cfg.Certificate.EnableCertManagement)
		assert.Nil(t, cfg.Certificate.Server, "no variable set it, so it stays null")
		assert.Equal(t, DefaultConfig().Certificate.Server, cfg.Certificate.ServerOrDefault())
	})
	t.Run("a server override keeps the other default names", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, "certificate:\n  server: null\n", map[string]string{"CFGMS_CERT_SERVER_ORGANIZATION": "org-a"})
		require.NoError(t, err)
		want := DefaultConfig().Certificate.Server
		want.Organization = "org-a"
		assert.Equal(t, want, cfg.Certificate.Server)
	})
	t.Run("no variable leaves the section unset", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, nullCertificate, nil)
		require.NoError(t, err)
		assert.Nil(t, cfg.Certificate)
	})
}

// TestConfigloadChar_LoggingOverridesOnNullSection: a null logging section means the
// defaults of the logging package, so an override changes only its own field of them.
func TestConfigloadChar_LoggingOverridesOnNullSection(t *testing.T) {
	cases := []struct {
		variable string
		apply    func(want *logging.LoggingConfig, value string)
	}{
		{"CFGMS_LOGGING_PROVIDER", func(want *logging.LoggingConfig, value string) { want.Provider = value }},
		{"CFGMS_LOG_LEVEL", func(want *logging.LoggingConfig, value string) { want.Level = value }},
		{"CFGMS_LOGGING_SERVICE_NAME", func(want *logging.LoggingConfig, value string) { want.ServiceName = value }},
		{"CFGMS_LOGGING_COMPONENT", func(want *logging.LoggingConfig, value string) { want.Component = value }},
	}
	for _, tc := range cases {
		t.Run(tc.variable, func(t *testing.T) {
			cfg, err := configloadCharLoad(t, "logging: null\n", map[string]string{tc.variable: "value-a"})
			require.NoError(t, err)

			var null *LoggingConfig
			want := null.ToLoggingManagerConfig()
			tc.apply(want, "value-a")
			assert.Equal(t, want, cfg.Logging.ToLoggingManagerConfig())
		})
	}

	t.Run("no variable leaves the section unset", func(t *testing.T) {
		cfg, err := configloadCharLoad(t, "logging: null\n", nil)
		require.NoError(t, err)
		assert.Nil(t, cfg.Logging)
	})
}

// TestConfigloadChar_StorageOverridesOnNullSection: an override on a null storage
// section adds nothing that the operator did not set, no default data path above all.
func TestConfigloadChar_StorageOverridesOnNullSection(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want *StorageConfig
	}{
		{"provider", map[string]string{"CFGMS_STORAGE_PROVIDER": "database", "CFGMS_DB_HOST": "db.example"},
			&StorageConfig{Provider: "database", Config: map[string]interface{}{"host": "db.example"}}},
		{"cluster postgres dsn", map[string]string{"CFGMS_STORAGE_CLUSTER_POSTGRES_DSN": "host=db.example"},
			&StorageConfig{Cluster: &ClusterStorageConfig{PostgresDSN: "host=db.example"}}},
		{"no variable leaves the section unset", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := configloadCharLoad(t, "storage: null\n", tc.env)
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.Storage)
		})
	}
}

// TestConfigloadChar_EveryOverrideOnNullSections: no override variable may panic on a
// file that sets every section to null. An error is fine; it reaches the operator.
func TestConfigloadChar_EveryOverrideOnNullSections(t *testing.T) {
	const nullSections = "certificate: null\nstorage: null\nlogging: null\ntransport: null\n" +
		"registration: null\nha: null\naudit: null\n"

	for _, variable := range configloadCharEnvVars {
		if variable == "CFGMS_CONTROLLER_CONFIG" {
			continue // names the file to load; it overrides no section
		}
		for _, value := range []string{"1", "true", "30s"} {
			t.Run(variable+"="+value, func(t *testing.T) {
				env := map[string]string{variable: value}
				// The provider's own variables are read only when it is selected.
				switch {
				case strings.HasPrefix(variable, "CFGMS_STORAGE_GIT_"):
					env["CFGMS_STORAGE_PROVIDER"] = "git"
				case strings.HasPrefix(variable, "CFGMS_STORAGE_DATABASE_"), strings.HasPrefix(variable, "CFGMS_DB_"):
					env["CFGMS_STORAGE_PROVIDER"] = "database"
				}
				require.NotPanics(t, func() { _, _ = configloadCharLoad(t, nullSections, env) })
			})
		}
	}
}

// The refusal must also reach the operator when other sections are null and overridden.
func TestConfigloadChar_PublicAPISourceRefusedWithOtherNullSections(t *testing.T) {
	_, err := configloadCharLoad(t, "certificate:\n  public_api:\n    source: external\nlogging: null\nstorage: null\n",
		map[string]string{"CFGMS_LOG_LEVEL": "DEBUG", "CFGMS_STORAGE_PROVIDER": "flatfile"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "certificate.public_api.source")
}
