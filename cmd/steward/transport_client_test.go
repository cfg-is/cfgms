// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/pkg/logging"
)

func TestNewTransportClient_ClientsCountTheirSendsTogether(t *testing.T) {
	for range 2 {
		cfg := &client.TransportConfig{
			ControllerURL: "localhost:4433", CertStoreDir: t.TempDir(), Logger: logging.NewNoopLogger(),
		}
		_, err := newTransportClient(cfg)
		require.NoError(t, err)
		assert.Same(t, &factSends, cfg.FactSends)
	}
}

// A client made in another way would have a send limit of its own.
func TestNewTransportClient_IsTheOnlyWayToMakeAClient(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	var makers []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		require.NoError(t, err)
		if strings.Contains(string(source), "client.NewTransportClient(") {
			makers = append(makers, file)
		}
	}
	assert.Equal(t, []string{"transport_client.go"}, makers)
}
