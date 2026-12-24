// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package cmd

// Run now of a library script against a real running controller (the approved-key
// journey's): the controller builds the envelope, verifies cfg's proof and starts the
// run, or refuses it. Linux only, for the reason the journey is.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	controllerConfig "github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

func TestStewardRunScript_AgainstRealController(t *testing.T) {
	const signer, device, scriptID = "run-signer", "steward-run-sig", "greet"
	// The script library is wired with the transport, which the journey does not need.
	c := startJourneyController(t, func(cfg *controllerConfig.Config) {
		cfg.Transport = &controllerConfig.TransportConfig{ListenAddr: "127.0.0.1:0", UseCertManager: true, MaxConnections: 4}
	})
	c.setupJourney(t)
	c.enrollAgent(t, signer, journeyTenant, "workflow:execute", "workflow:read", "steward:list",
		"steward:read-scripts", "script:publish", "signing-credential:request", controllerapi.OperatorPayloadSignGrant)
	require.NoError(t, c.ctrl.GetControllerService().RegisterSteward(device, journeyTenant, "127.0.0.1:1", "online"))

	publisher := c.authenticatorClient(t, signer)
	body, err := json.Marshal(script.PublishInput{
		Metadata: script.PublishMetadata{ID: scriptID, Name: "Greet", Version: "1.0.0", Platform: []string{"linux"},
			Shell: script.ShellBash, Parameters: []script.ScriptParameter{
				{Name: "zone", Type: "string", Required: true}, {Name: "level", Type: "string", Default: "low"},
			}},
		Content: "#!/bin/bash\necho hi\n",
	})
	require.NoError(t, err)
	resp, err := publisher.doRequest(context.Background(), http.MethodPost, "/api/v1/scripts", bytes.NewReader(body))
	require.NoError(t, err)
	published, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Less(t, resp.StatusCode, http.StatusMultipleChoices, "publish: %s", published)

	run := func(t *testing.T, args ...string) (captured, error) {
		t.Helper()
		reset := func() {
			resetCobraFlags(stewardRunScriptCmd)
			stewardRunParams, stewardRunPasskey, signingCredentialSelector, stewardURL, stewardYes = nil, false, "", "", false
		}
		reset()
		t.Cleanup(reset)
		return runWithAuthenticator(t, signer, append([]string{"steward", "run-script", "--script", scriptID,
			"--version", "1.0.0", "--target", "id:" + device, "--param", "zone=eu", "--url", c.base}, args...)...)
	}

	t.Run("passkey", func(t *testing.T) {
		ran, err := run(t, "--passkey")
		require.NoError(t, err, ran.all())
		assert.NotEmpty(t, strings.TrimSpace(ran.stdout), "the run ID")
		assert.Contains(t, ran.stderr, "level=low", "the declared default the signature covers")
	})

	t.Run("signing credential", func(t *testing.T) {
		ran, err := run(t)
		require.Error(t, err, "no signing credential yet: %s", ran.all())
		assert.Contains(t, err.Error(), "--passkey")

		issued, err := runWithAuthenticator(t, signer, "credential", "request-signing-cert", "--url", c.base)
		require.NoError(t, err, issued.all())

		ran, err = run(t)
		require.NoError(t, err, ran.all())
		assert.NotEmpty(t, strings.TrimSpace(ran.stdout), "the run ID")
	})
}
