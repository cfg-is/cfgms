// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package cmd implements the CLI commands for cfg
package cmd

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateRegistrationCode_Validation(t *testing.T) {
	// Save and restore package-level flag vars
	origTenantID := tenantID
	origControllerURL := controllerURL
	origGroup := group
	t.Cleanup(func() {
		tenantID = origTenantID
		controllerURL = origControllerURL
		group = origGroup
	})

	t.Run("valid host:port format accepted", func(t *testing.T) {
		tenantID = "test-tenant"
		controllerURL = "controller.example.com:4433"
		group = ""

		err := generateRegistrationCode()
		require.NoError(t, err)
	})

	t.Run("valid host:port with IP address accepted", func(t *testing.T) {
		tenantID = "test-tenant"
		controllerURL = "192.168.1.1:4433"
		group = ""

		err := generateRegistrationCode()
		require.NoError(t, err)
	})

	t.Run("bare hostname without port rejected", func(t *testing.T) {
		tenantID = "test-tenant"
		controllerURL = "controller.example.com"
		group = ""

		err := generateRegistrationCode()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HOST:PORT")
	})

	t.Run("scheme-prefixed URL format rejected", func(t *testing.T) {
		tenantID = "test-tenant"
		controllerURL = "grpc://controller.example.com:7443"
		group = ""

		err := generateRegistrationCode()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HOST:PORT")
	})

	t.Run("empty controller URL rejected", func(t *testing.T) {
		tenantID = "test-tenant"
		controllerURL = ""
		group = ""

		err := generateRegistrationCode()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--controller-url is required")
	})

	t.Run("empty tenant ID rejected", func(t *testing.T) {
		tenantID = ""
		controllerURL = "controller:4433"
		group = ""

		err := generateRegistrationCode()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--tenant-id is required")
	})

	t.Run("host:port with empty host rejected", func(t *testing.T) {
		tenantID = "test-tenant"
		controllerURL = ":4433"
		group = ""

		err := generateRegistrationCode()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HOST:PORT")
	})

	t.Run("host:port with empty port rejected", func(t *testing.T) {
		tenantID = "test-tenant"
		controllerURL = "controller:"
		group = ""

		err := generateRegistrationCode()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HOST:PORT")
	})

	t.Run("error message includes example", func(t *testing.T) {
		tenantID = "test-tenant"
		controllerURL = "bad-format"
		group = ""

		err := generateRegistrationCode()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "controller.example.com:4433")
	})
}

func TestDecodeRegistrationCode(t *testing.T) {
	t.Run("valid registration code decoded", func(t *testing.T) {
		regCode := RegistrationCode{
			TenantID:      "test-tenant",
			ControllerURL: "controller.example.com:4433",
			Group:         "production",
			Version:       1,
		}
		jsonData, err := json.Marshal(regCode)
		require.NoError(t, err)
		encoded := base64.StdEncoding.EncodeToString(jsonData)

		err = decodeRegistrationCode([]string{encoded})
		require.NoError(t, err)
	})

	t.Run("no arguments rejected", func(t *testing.T) {
		err := decodeRegistrationCode([]string{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "registration code is required")
	})

	t.Run("invalid base64 rejected", func(t *testing.T) {
		err := decodeRegistrationCode([]string{"not-valid-base64!!!"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid base64")
	})
}

// TestGenerateRegistrationCode_PrintsCodeAndNoInstallCommand checks that the output holds
// a code that decodes to the given values, and no install command: no steward installer
// takes a registration code.
func TestGenerateRegistrationCode_PrintsCodeAndNoInstallCommand(t *testing.T) {
	origTenant, origURL, origGroup := tenantID, controllerURL, group
	t.Cleanup(func() { tenantID, controllerURL, group = origTenant, origURL, origGroup })
	tenantID, controllerURL, group = "acme-corp", "controller.example.com:4433", "production"

	output := captureStdout(t, func() { require.NoError(t, generateRegistrationCode()) })

	first, _, _ := strings.Cut(output, "\n")
	encoded, found := strings.CutPrefix(first, "Registration Code: ")
	require.True(t, found, "first line must hold the code: %q", first)
	raw, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	var code RegistrationCode
	require.NoError(t, json.Unmarshal(raw, &code))
	assert.Equal(t, RegistrationCode{TenantID: "acme-corp", ControllerURL: "controller.example.com:4433", Group: "production", Version: 1}, code)

	for _, text := range []string{output, regcodeCmd.Long} {
		assert.NotContains(t, text, "msiexec")
		assert.NotContains(t, text, "cfgms-steward-install")
		assert.NotContains(t, text, "steward installer")
	}
}
