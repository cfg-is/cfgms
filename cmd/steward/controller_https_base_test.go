// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

func unsetHTTPSEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CFGMS_CONTROLLER_HTTPS_URL", "")
	require.NoError(t, os.Unsetenv("CFGMS_CONTROLLER_HTTPS_URL"))
}

func TestResolveControllerHTTPSBaseURL(t *testing.T) {
	const envWarn = "CFGMS_CONTROLLER_HTTPS_URL is set but not a valid https URL; self-fetch and revocation manifest fetch disabled"
	tests := []struct {
		name          string
		env           string
		envSet        bool
		controllerURL string
		want          string
		wantWarn      bool
	}{
		{name: "unset defaults to controller URL origin", controllerURL: "https://host:9080/some/path", want: "https://host:9080"},
		{name: "unset controller URL without port", controllerURL: "https://host", want: "https://host"},
		{name: "env overrides controller URL", envSet: true, env: "https://override.example:8443/x", controllerURL: "https://host:9080", want: "https://override.example:8443"},
		{name: "env http is invalid and never falls back", envSet: true, env: "http://x", controllerURL: "https://host:9080", want: "", wantWarn: true},
		{name: "env unparsable is invalid and never falls back", envSet: true, env: "https://%zz", controllerURL: "https://host:9080", want: "", wantWarn: true},
		{name: "env missing scheme is invalid", envSet: true, env: "://bad", controllerURL: "https://host:9080", want: "", wantWarn: true},
		{name: "unset http controller URL", controllerURL: "http://host:9080", want: ""},
		{name: "unset bare QUIC address", controllerURL: "host:4433", want: ""},
		{name: "unset bare IP QUIC address", controllerURL: "127.0.0.1:4433", want: ""},
		{name: "unset empty controller URL", controllerURL: "", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.envSet {
				t.Setenv("CFGMS_CONTROLLER_HTTPS_URL", tt.env)
			} else {
				unsetHTTPSEnv(t)
			}
			logger := logging.NewCapturingLogger()
			assert.Equal(t, tt.want, resolveControllerHTTPSBaseURL(tt.controllerURL, logger))
			_, warned := logger.FindWarn(envWarn)
			assert.Equal(t, tt.wantWarn, warned)
			if !tt.wantWarn {
				assert.Zero(t, logger.WarnCount())
			}
		})
	}
}

func TestStoredIdentityDialer_BaseConfigDefaultsHTTPSBase(t *testing.T) {
	unsetHTTPSEnv(t)
	id := &StewardIdentity{StewardID: "s1", TenantID: "t1"}
	for _, tt := range []struct{ controllerURL, want string }{
		{"https://ctl.example:9080/reg", "https://ctl.example:9080"},
		{"ctl.example:4433", ""},
	} {
		d := storedIdentityDialer{controllerURL: tt.controllerURL, logger: logging.NewNoopLogger()}
		cfg := d.baseConfig(id, "127.0.0.1:4433")
		assert.Equal(t, tt.want, cfg.ControllerHTTPSBaseURL, tt.controllerURL)
	}
}

func TestTamperAlarm_LinkControllerURLPrefersInstallURL(t *testing.T) {
	orig := ControllerURL
	t.Cleanup(func() { ControllerURL = orig })
	ControllerURL = "https://compiled.example:9080"

	assert.Equal(t, "https://install.example:9080", (&tamperAlarm{controllerURL: "https://install.example:9080"}).linkControllerURL())
	assert.Equal(t, "https://compiled.example:9080", (&tamperAlarm{}).linkControllerURL())
}
