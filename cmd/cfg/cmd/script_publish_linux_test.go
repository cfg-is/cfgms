// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// cfg script publish against a real running controller (the approved-key journey's): the
// tap, the library that stores the version, the signature check and run now. Linux only,
// for the reason the journey is.

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	controllerConfig "github.com/cfgis/cfgms/features/controller/config"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

func TestScriptPublish_AgainstRealController(t *testing.T) {
	const person, device, scriptID = "publisher", "steward-publish", "greet"
	// The script library is wired with the transport, which the journey does not need.
	c := startJourneyController(t, func(cfg *controllerConfig.Config) {
		cfg.Transport = &controllerConfig.TransportConfig{ListenAddr: "127.0.0.1:0", UseCertManager: true, MaxConnections: 4}
	})
	c.setupJourney(t)
	c.enrollAgent(t, person, journeyTenant, "script:publish", "script:admin", "workflow:execute", "workflow:read",
		"steward:list", controllerapi.OperatorPayloadSignGrant)
	require.NoError(t, c.ctrl.GetControllerService().RegisterSteward(device, journeyTenant, "127.0.0.1:1", "online"))
	library, err := scriptmodule.NewTenantScriptRepository(c.ctrl.GetConfigStore())
	require.NoError(t, err)

	// A byte order mark, CRLF, characters JSON escapes and no newline at the end.
	const content = "\ufeff#!/bin/bash\r\necho \"<a> & b\"\t# \u2028 \u00e9 \U0001F600"
	dir := t.TempDir()
	file := writeScriptFile(t, dir, "greet.sh", content)

	publish := func(t *testing.T, version, file string, extra ...string) (captured, error) {
		t.Helper()
		resetScriptPublishFlags()
		t.Cleanup(resetScriptPublishFlags)
		return runWithAuthenticator(t, person, append([]string{"script", "publish", file, "--id", scriptID,
			"--version", version, "--shell", "bash", "--platform", "linux", "--url", c.base}, extra...)...)
	}
	runNow := func(t *testing.T, version string) (captured, error) {
		t.Helper()
		reset := func() {
			resetCobraFlags(stewardRunScriptCmd)
			stewardRunParams, stewardRunPasskey, signingCredentialSelector, stewardURL, stewardYes = nil, false, "", "", false
		}
		reset()
		t.Cleanup(reset)
		return runWithAuthenticator(t, person, "steward", "run-script", "--script", scriptID, "--version", version,
			"--target", "id:"+device, "--passkey", "--url", c.base)
	}

	t.Run("a signed version is stored as given and runs now", func(t *testing.T) {
		key := testGenECDSAKey(t, elliptic.P256())
		signed, err := runRoot(t, "script", "sign", file, "--key", writePrivKeyPEM(t, dir, key), "--algorithm", "ecdsa-sha256")
		require.NoError(t, err, signed.all())
		sig, err := os.ReadFile(file + ".sig")
		require.NoError(t, err)
		taps, browserTaps := c.presenceSuccesses(t, person), len(c.tapped())

		ran, err := publish(t, "1.0.0", file, "--name", "Greet", "--timeout", "90s", "--tags", "demo",
			"--parameter", `{"name":"level","type":"string","default":"low","allowed_values":["low","high"]}`,
			"--signature", file+".sig", "--public-key", writePubKeyPEM(t, dir, &key.PublicKey), "--algorithm", "ecdsa-sha256")
		require.NoError(t, err, ran.all())
		assert.Contains(t, ran.stdout, "Published script greet version 1.0.0.")
		assert.Equal(t, taps+1, c.presenceSuccesses(t, person), "one tap")
		assert.Len(t, c.tapped(), browserTaps, "the operator's browser approved nothing")

		shown, err := runWithAuthenticator(t, person, "script", "show", scriptID, "--url", c.base)
		require.NoError(t, err, shown.all())
		var read struct {
			Data scriptmodule.VersionedScript `json:"data"`
		}
		require.NoError(t, json.Unmarshal([]byte(shown.stdout), &read), shown.stdout)
		assert.Equal(t, content, read.Data.Content, "no byte of the file changed")
		require.NotNil(t, read.Data.Signature)
		assert.Equal(t, base64.StdEncoding.EncodeToString(sig), read.Data.Signature.Signature)
		require.NotNil(t, read.Data.Metadata)
		assert.Equal(t, "Greet", read.Data.Metadata.Name)
		require.Len(t, read.Data.Metadata.Parameters, 1)
		assert.Equal(t, []string{"low", "high"}, read.Data.Metadata.Parameters[0].AllowedValues)
		assert.Contains(t, ran.stdout, "  Content hash:  "+read.Data.Hash+"\n")
		assert.Contains(t, ran.stdout, "  Approval hash: "+scriptmodule.ScriptApprovalHash(journeyTenant, &read.Data)+"\n")

		started, err := runNow(t, "1.0.0")
		require.NoError(t, err, started.all())
	})

	t.Run("a stored version nobody published runs after the same publish", func(t *testing.T) {
		_, err := library.Publish(context.Background(), journeyTenant, scriptmodule.PublishInput{
			Metadata: scriptmodule.PublishMetadata{ID: scriptID, Name: scriptID, Version: "1.1.0", Platform: []string{"linux"}, Shell: scriptmodule.ShellBash},
			Content:  content,
		}, scriptmodule.PublishOptions{BeforeStore: func(*scriptmodule.VersionedScript) error { return nil }})
		require.NoError(t, err)
		_, err = runNow(t, "1.1.0")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "'cfg script publish <file> --id greet --version 1.1.0 --shell <shell> --platform <platform>'")

		ran, err := publish(t, "1.1.0", file)
		require.NoError(t, err, ran.all())
		assert.Contains(t, ran.stdout, "Script greet version 1.1.0 was already published. Nothing changed.")

		started, err := runNow(t, "1.1.0")
		require.NoError(t, err, started.all())
	})

	t.Run("other content under a stored version is refused", func(t *testing.T) {
		ran, err := publish(t, "1.1.0", writeScriptFile(t, dir, "other.sh", "echo other\n"))
		require.Error(t, err, ran.all())
		assert.Contains(t, err.Error(), "(status 409)")
		assert.Contains(t, err.Error(), "(VERSION_EXISTS)")
	})

	t.Run("the browser page shows the digest cfg printed", func(t *testing.T) {
		resetScriptPublishFlags()
		t.Cleanup(resetScriptPublishFlags)
		before := len(c.tapped())
		_, stderr, err := c.runAdmin(t, "script", "publish", file, "--id", scriptID, "--version", "1.0.0",
			"--shell", "bash", "--platform", "linux")
		require.NoError(t, err, stderr)
		taps := c.tapped()
		require.Len(t, taps, before+1, "one tap")
		assert.Equal(t, "script:publish", taps[before].Permission)
		assert.Equal(t, "/api/v1/scripts/greet/versions", taps[before].Path)
		digest := c.lastTapBody()
		require.Len(t, digest, 64)
		assert.Contains(t, stderr, "  Request body: sha256:"+digest+"\n")
	})
}
