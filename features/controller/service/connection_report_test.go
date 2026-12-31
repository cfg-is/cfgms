// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

var reportableConnectionCodes = []string{
	controlplaneTypes.ReasonCodeConnectionAddressUnusable,
	controlplaneTypes.ReasonCodeConnectionNameLookupFailed,
	controlplaneTypes.ReasonCodeConnectionNoAnswer,
	controlplaneTypes.ReasonCodeConnectionRefused,
	controlplaneTypes.ReasonCodeConnectionNetworkUnreachable,
	controlplaneTypes.ReasonCodeConnectionBlockedOnDevice,
	controlplaneTypes.ReasonCodeConnectionCertificateUntrusted,
	controlplaneTypes.ReasonCodeConnectionCertificateName,
	controlplaneTypes.ReasonCodeConnectionCertificateExpired,
	controlplaneTypes.ReasonCodeConnectionCertificateRefused,
	controlplaneTypes.ReasonCodeConnectionIdentityRefused,
	controlplaneTypes.ReasonCodeConnectionFailed,
}

func TestConnectionReportReason_EveryCodeFits(t *testing.T) {
	require.Len(t, connectionReportMessages, len(reportableConnectionCodes))
	address := strings.Repeat("a", 123) + ":4433"
	require.Len(t, address, 128)
	for _, code := range reportableConnectionCodes {
		reason, accepted := connectionReportReason(code, address)
		assert.Equal(t, code, reason.Code)
		assert.Equal(t, controlplaneTypes.ComponentControlConnection, reason.Component)
		assert.Equal(t, address, accepted, code)
		assert.Equal(t, connectionReportMessages[code]+" Address: "+address, reason.Message)
		assert.LessOrEqual(t, len(reason.Message), controlplaneTypes.MaxHealthReasonMessageLen, code)
		assert.Less(t, len(connectionReportMessages[code]), 150, code)
	}
}

// On Windows a rule of the device's own firewall usually ends as an attempt without an
// answer, so the sentence for that code sends the reader to the device's firewall too.
func TestConnectionReportReason_NoAnswerNamesTheDeviceFirewall(t *testing.T) {
	reason, _ := connectionReportReason(controlplaneTypes.ReasonCodeConnectionNoAnswer, "controller.example.com:4433")
	assert.Contains(t, reason.Message, "no firewall, also on the device,")
}

func TestConnectionReportReason_UntrustedInput(t *testing.T) {
	for _, code := range []string{"", "nonsense", "<script>", controlplaneTypes.ReasonCodeConnectionUnknown} {
		reason, _ := connectionReportReason(code, "")
		assert.Equal(t, controlplaneTypes.ReasonCodeConnectionFailed, reason.Code, code)
		assert.Equal(t, connectionReportMessages[controlplaneTypes.ReasonCodeConnectionFailed], reason.Message, code)
	}
	for _, address := range []string{
		"", "host\n:1", "host:1\x00", "<script>", "a b:1", "höst:1", strings.Repeat("a", 129),
	} {
		reason, accepted := connectionReportReason(controlplaneTypes.ReasonCodeConnectionNoAnswer, address)
		assert.Empty(t, accepted, "%q", address)
		assert.Equal(t, connectionReportMessages[controlplaneTypes.ReasonCodeConnectionNoAnswer], reason.Message, "%q", address)
	}
	for _, address := range []string{"controller.acme-corp.test:4433", "10.0.0.1:4433", "[fe80::1%eth_0]:4433"} {
		_, accepted := connectionReportReason(controlplaneTypes.ReasonCodeConnectionNoAnswer, address)
		assert.Equal(t, address, accepted)
	}
}

func newConnectionReportService(t *testing.T, id string) (*ControllerService, *reasonCountingStewardStore, *logging.CapturingLogger) {
	t.Helper()
	st := &reasonCountingStewardStore{StewardStore: pkgtesting.SetupTestStorage(t).GetStewardStore()}
	require.NoError(t, st.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: id, TenantID: "tenant-a", Status: business.StewardStatusRegistered,
	}))
	logger := logging.NewCapturingLogger()
	svc := NewControllerService(logger)
	svc.SetStewardStore(st)
	return svc, st, logger
}

// ageConnectionFailure moves the stored report time back, past the rate limit.
func ageConnectionFailure(t *testing.T, st business.StewardStore, id string, age time.Duration) {
	t.Helper()
	rec, err := st.GetSteward(context.Background(), id)
	require.NoError(t, err)
	require.Len(t, rec.HealthReasons, 1)
	reason := rec.HealthReasons[0]
	reason.At = time.Now().UTC().Add(-age)
	require.NoError(t, st.SetHealthReasons(context.Background(), id, []business.HealthReasonRecord{reason}))
}

func connectionWarnings(logger *logging.CapturingLogger) int {
	n := 0
	for _, m := range logger.WarnMessages {
		if m == "steward cannot open its control connection" {
			n++
		}
	}
	return n
}

func TestRecordConnectionFailure_RateLimitAndLogging(t *testing.T) {
	ctx := context.Background()
	svc, st, logger := newConnectionReportService(t, "dev-cf")
	report := func(s *ControllerService, code string) (bool, error) {
		return s.RecordConnectionFailure(ctx, "dev-cf", code, "controller:4433")
	}

	recorded, err := report(svc, controlplaneTypes.ReasonCodeConnectionNoAnswer)
	require.NoError(t, err)
	require.True(t, recorded)
	rec, err := st.GetSteward(ctx, "dev-cf")
	require.NoError(t, err)
	require.Len(t, rec.HealthReasons, 1)
	assert.WithinDuration(t, time.Now(), rec.HealthReasons[0].At, 5*time.Second)
	assert.Equal(t, time.UTC, rec.HealthReasons[0].At.Location())
	assert.Equal(t, 1, connectionWarnings(logger))

	// Another node on the same store refuses a report that follows at once.
	peer := NewControllerService(logging.NewNoopLogger())
	peer.SetStewardStore(st)
	recorded, err = report(peer, controlplaneTypes.ReasonCodeConnectionRefused)
	assert.ErrorIs(t, err, ErrConnectionReportTooSoon)
	assert.False(t, recorded)

	// A stored time far ahead of this clock does not block reports.
	ageConnectionFailure(t, st, "dev-cf", -time.Hour)
	recorded, err = report(svc, controlplaneTypes.ReasonCodeConnectionNoAnswer)
	require.NoError(t, err)
	assert.True(t, recorded)
	assert.Equal(t, 1, connectionWarnings(logger), "the same code is not logged again")

	ageConnectionFailure(t, st, "dev-cf", 11*time.Second)
	recorded, err = report(svc, controlplaneTypes.ReasonCodeConnectionRefused)
	require.NoError(t, err)
	assert.True(t, recorded)
	assert.Equal(t, 2, connectionWarnings(logger))
}

func TestRecordConnectionFailure_ConnectedAndUnknownSteward(t *testing.T) {
	ctx := context.Background()
	svc, st, logger := newConnectionReportService(t, "dev-heard")
	require.NoError(t, st.UpdateHeartbeat(ctx, "dev-heard", ""))

	recorded, err := svc.RecordConnectionFailure(ctx, "dev-heard", controlplaneTypes.ReasonCodeConnectionNoAnswer, "")
	require.NoError(t, err)
	assert.False(t, recorded)
	rec, err := st.GetSteward(ctx, "dev-heard")
	require.NoError(t, err)
	assert.Empty(t, rec.HealthReasons)
	assert.Zero(t, connectionWarnings(logger))

	_, err = svc.RecordConnectionFailure(ctx, "dev-nobody", controlplaneTypes.ReasonCodeConnectionNoAnswer, "")
	assert.ErrorIs(t, err, business.ErrStewardNotFound)
}

// The first healthy heartbeat clears a stored connection failure, also on a reporting node
// that cached an empty set before it, and later heartbeats write nothing.
func TestRecordConnectionFailure_HealthyHeartbeatClears(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newConnectionReportService(t, "dev-clear")
	svc.RecordHealthReasons("dev-clear", nil)

	recorded, err := svc.RecordConnectionFailure(ctx, "dev-clear", controlplaneTypes.ReasonCodeConnectionNoAnswer, "")
	require.NoError(t, err)
	require.True(t, recorded)

	require.NoError(t, st.UpdateHeartbeat(ctx, "dev-clear", ""))
	for range 5 {
		svc.RecordHealthReasons("dev-clear", nil)
	}
	rec, err := st.GetSteward(ctx, "dev-clear")
	require.NoError(t, err)
	assert.Empty(t, rec.HealthReasons)
	assert.Equal(t, 1, st.count(), "one write clears the failure")
}

// A steward's own reasons carry no time, so a steady set causes one write after it
// replaces a connection failure.
func TestRecordConnectionFailure_SteadyHeartbeatReasonsWriteOnce(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newConnectionReportService(t, "dev-steady")
	_, err := svc.RecordConnectionFailure(ctx, "dev-steady", controlplaneTypes.ReasonCodeConnectionNoAnswer, "")
	require.NoError(t, err)

	set := []controlplaneTypes.HealthReason{{Component: "disk", Code: "disk.low"}}
	for range 5 {
		svc.RecordHealthReasons("dev-steady", set)
	}
	assert.Equal(t, 1, st.count())
}

// Parallel reports of one steward are not all written: one is, the others are too soon.
func TestRecordConnectionFailure_ParallelReports(t *testing.T) {
	svc, _, logger := newConnectionReportService(t, "dev-many")
	const parallel = 16
	results := make(chan error, parallel)
	for range parallel {
		go func() {
			_, err := svc.RecordConnectionFailure(context.Background(), "dev-many", controlplaneTypes.ReasonCodeConnectionNoAnswer, "")
			results <- err
		}()
	}
	written := 0
	for range parallel {
		if err := <-results; err == nil {
			written++
		} else {
			assert.ErrorIs(t, err, ErrConnectionReportTooSoon)
		}
	}
	assert.Equal(t, 1, written)
	assert.Equal(t, 1, connectionWarnings(logger))
}
