// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/config"
)

// A test that only reads what New wired takes its controller from sharedServer,
// which builds one controller per configuration shape and test binary. Such a
// test leaves the controller as it found it: it does not call Start or Stop,
// assign fields of the Server or package variables, or leave anything behind that
// another test can observe. TestMain stops the shared controllers. A test about a
// first start, a restart, another configuration value or a New that fails builds
// its own.
//
// The first call for a shape builds its controller in the environment of that
// moment. That call fails the test when one of the five variables in the map in
// sharedServer does not have the value the shape needs. No other variable that
// New reads is checked, and a later call checks none, so a test calls
// sharedServer before it sets any. Only seedTokensShape needs one set first.

// sharedShape names a configuration that sharedServer can build.
type sharedShape string

const (
	// plainShape is servernewCharConfig: no certificate management, no
	// transport.
	plainShape sharedShape = "plain"
	// manualReviewShape is plainShape with the manual-review registration
	// workflow.
	manualReviewShape sharedShape = "manual-review"
	// autoApproveShape is plainShape with the auto-approve registration
	// workflow.
	autoApproveShape sharedShape = "auto-approve"
	// transportShape is approverWiringConfig: certificate management and
	// transport.
	transportShape sharedShape = "transport"
	// seedTokensShape is plainShape started with CFGMS_SEED_TEST_TOKENS=1. A test
	// sets the variable before it asks for this shape; the other shapes are built
	// with it unset or empty.
	seedTokensShape sharedShape = "seed-tokens"
)

type sharedController struct {
	srv *Server
	// logger holds what New logged.
	logger *recordingLogger
}

var sharedControllers = struct {
	mu    sync.Mutex
	built map[sharedShape]sharedController
}{built: map[sharedShape]sharedController{}}

// sharedServer returns the controller of this shape and the logger New wrote to,
// building them on first use. Its files live below the template directory, which
// outlives the test that asks first.
func sharedServer(t *testing.T, shape sharedShape) (*Server, *recordingLogger) {
	t.Helper()
	sharedControllers.mu.Lock()
	defer sharedControllers.mu.Unlock()
	if c, ok := sharedControllers.built[shape]; ok {
		return c.srv, c.logger
	}
	want := map[string]string{
		"CFGMS_SEED_TEST_TOKENS": "", "CFGMS_SEED_TEST_API_KEYS": "", "CFGMS_SECRETS_REPO_PATH": "",
		"CFGMS_HA_MODE": "", "CFGMS_EXTERNAL_HOSTNAME": "",
	}
	if shape == seedTokensShape {
		want["CFGMS_SEED_TEST_TOKENS"] = "1"
	}
	for name, value := range want {
		require.Equal(t, value, os.Getenv(name), "%s does not fit the shared %s controller", name, shape)
	}
	base, err := controllerTemplateBaseDir()
	require.NoError(t, err)
	dir, err := os.MkdirTemp(base, "shared-")
	require.NoError(t, err)
	var cfg *config.Config
	switch shape {
	case plainShape, seedTokensShape:
		cfg = servernewCharConfigIn(dir)
	case manualReviewShape, autoApproveShape:
		cfg = servernewCharConfigIn(dir)
		cfg.Registration = &config.RegistrationConfig{Workflow: string(shape)}
	case transportShape:
		cfg = approverWiringConfigIn(t, dir)
	default:
		require.FailNow(t, "unknown shared controller shape", string(shape))
	}
	logger := &recordingLogger{}
	srv, err := newOnSeededDatabases(t, cfg, logger)
	require.NoError(t, err, "build the shared %s controller", shape)
	require.NotNil(t, srv)
	sharedControllers.built[shape] = sharedController{srv: srv, logger: logger}
	return srv, logger
}

// stopSharedServers stops every controller sharedServer built. Called by
// TestMain.
func stopSharedServers() error {
	sharedControllers.mu.Lock()
	defer sharedControllers.mu.Unlock()
	var errs []error
	for shape, c := range sharedControllers.built {
		if err := c.srv.Stop(); err != nil {
			errs = append(errs, fmt.Errorf("stop the shared %s controller: %w", shape, err))
		}
		delete(sharedControllers.built, shape)
	}
	return errors.Join(errs...)
}
