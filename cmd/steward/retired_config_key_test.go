// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/steward/client"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

const (
	retiredTestConfig   = "steward:\n  id: s1\n  dna_refresh_interval: not-a-duration\nresources: []\n"
	retiredTestNoKey    = "steward:\n  id: s1\nresources: []\n"
	retiredTestDeadline = 60 * time.Second
)

// newRetiredKeyEnv is a steward with a stored identity, a real controller and
// the local configuration body. The report has not been sent in this "process".
func newRetiredKeyEnv(t *testing.T, body string) *alarmEnv {
	t.Helper()
	shortAdmissionWindow(t)
	t.Setenv("CFGMS_STEWARD_DATA_DIR", t.TempDir())
	e := newAlarmEnv(t, trustSourceCompileBaked)
	writeLocalConfig(t, body)
	reset := func() {
		retiredConfigKeyReport.Lock()
		defer retiredConfigKeyReport.Unlock()
		retiredConfigKeyReport.sent = false
	}
	reset()
	t.Cleanup(reset)
	return e
}

// runConnected runs the steward until it has sent a heartbeat and, when wanted,
// the controller has a report; then it runs on for settle and stops. It returns
// the heartbeats and the retired-key reports the controller got.
func runConnected(t *testing.T, e *alarmEnv, cf connectFuncT, wantReports int) ([]*cpTypes.Heartbeat, []*transportpb.LogEntry) {
	t.Helper()
	for len(e.f.srv.heartbeats) > 0 {
		<-e.f.srv.heartbeats
	}
	stop, _ := e.runSteward(t, "https://127.0.0.1:1", cf)
	var beats []*cpTypes.Heartbeat
	select {
	case hb := <-e.f.srv.heartbeats:
		beats = append(beats, hb)
	case <-time.After(retiredTestDeadline):
		t.Fatalf("no heartbeat:\n%s", linkTimeoutReport(e.f.srv))
	}
	if wantReports > 0 {
		require.Eventually(t, func() bool { return len(retiredReports(e.f.srv)) >= wantReports },
			retiredTestDeadline, 20*time.Millisecond, "the report did not arrive")
	}
	// A second report would be queued at the connect; give it time to arrive.
	time.Sleep(time.Second)
	require.NoError(t, stop())
	for len(e.f.srv.heartbeats) > 0 {
		beats = append(beats, <-e.f.srv.heartbeats)
	}
	return beats, retiredReports(e.f.srv)
}

func retiredReports(srv *roServer) []*transportpb.LogEntry {
	srv.logMu.Lock()
	defer srv.logMu.Unlock()
	var out []*transportpb.LogEntry
	for _, entry := range srv.logSeen {
		if entry.Message == retiredConfigKeyMessage {
			out = append(out, entry)
		}
	}
	return out
}

func requireRetiredReport(t *testing.T, reports []*transportpb.LogEntry) {
	t.Helper()
	require.Len(t, reports, 1)
	dropped := stewardconfig.DroppedRetiredKeys()
	require.Len(t, dropped, 1)
	assert.Equal(t, transportpb.Severity_SEVERITY_INFO, reports[0].Level)
	assert.Equal(t, logging.SanitizeLogValue(dropped[0].File), reports[0].Fields["path"])
	assert.True(t, filepath.IsAbs(reports[0].Fields["path"]))
	assert.Equal(t, stewardtypes.RetiredKeys()[0].String(), reports[0].Fields["key"])
	for _, v := range reports[0].Fields {
		assert.NotContains(t, v, "not-a-duration", "the value is never sent")
	}
}

func assertNoConfigFault(t *testing.T, heartbeats []*cpTypes.Heartbeat) {
	t.Helper()
	for _, hb := range heartbeats {
		for _, reason := range hb.Reasons {
			assert.NotEqual(t, runtimeConfigFaultCode, reason.Code)
		}
	}
}

func TestRetiredConfigKey_ConnectedStewardReportsOncePerStart(t *testing.T) {
	e := newRetiredKeyEnv(t, retiredTestConfig)

	heartbeats, reports := runConnected(t, e, registerAndConnect, 1)
	assertNoConfigFault(t, heartbeats)
	requireRetiredReport(t, reports)
	assert.Nil(t, pendingRuntimeConfigFault.Load())

	cfg, fault := resolveConnectedRuntimeConfig(false, logging.NewLogger("error"))
	require.Nil(t, fault)
	assert.NotEqual(t, stewardconfig.ModuleTrustModeStrict, cfg.Steward.ModuleTrust.Mode)
	assert.True(t, cfg.Steward.RemoteTerminal.IsEnabled())

	heartbeats, reports = runConnected(t, e, registerAndConnect, 1)
	assertNoConfigFault(t, heartbeats)
	assert.Len(t, reports, 1, "a second connect of the same process sends no second report")
}

func TestRetiredConfigKey_NoKeyNoReport(t *testing.T) {
	e := newRetiredKeyEnv(t, retiredTestNoKey)

	heartbeats, reports := runConnected(t, e, registerAndConnect, 0)
	assertNoConfigFault(t, heartbeats)
	assert.Empty(t, reports)
}

func TestRetiredConfigKey_ReportOnlyLinkReports(t *testing.T) {
	e := newRetiredKeyEnv(t, retiredTestConfig)
	e.dirBad.Store(true)

	heartbeats, reports := runConnected(t, e, e.cf(), 1)
	assertNoConfigFault(t, heartbeats)
	requireRetiredReport(t, reports)
	assert.Zero(t, e.connect.Load())
}

// A link that cannot take the entry does not use up the report.
func TestRetiredConfigKey_NotCountedUntilAccepted(t *testing.T) {
	e := newRetiredKeyEnv(t, retiredTestConfig)
	_, fault := resolveConnectedRuntimeConfig(false, logging.NewLogger("error"))
	require.Nil(t, fault)
	logger := logging.NewNoopLogger()

	reportRetiredConfigKeys(nil, logger)
	reportRetiredConfigKeys(&client.TransportClient{}, logger)
	assert.False(t, retiredConfigKeyReport.sent)

	tc := connectRO(t, e.f, trustSourceCompileBaked)
	reportRetiredConfigKeys(tc, logger)
	assert.True(t, retiredConfigKeyReport.sent)
	require.Eventually(t, func() bool { return len(retiredReports(e.f.srv)) == 1 },
		retiredTestDeadline, 20*time.Millisecond)
}
