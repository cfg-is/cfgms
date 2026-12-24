// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	dataplaneInterfaces "github.com/cfgis/cfgms/pkg/dataplane/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/logging/interfaces"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/version"
)

func (s *roServer) shippedFrames() []*transportpb.LogEntry {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	return append([]*transportpb.LogEntry(nil), s.shipped...)
}

// shippedMessages counts the entries of the steward's log by message.
func (s *roServer) shippedMessages() map[string]int {
	out := map[string]int{}
	for _, f := range s.shippedFrames() {
		if f.GetFields()[logging.StewardLogFieldKind] == logging.StewardLogKindEntry {
			out[f.GetMessage()]++
		}
	}
	return out
}

func logLine(msg string, fields map[string]interface{}) *interfaces.LogEntry {
	return &interfaces.LogEntry{Timestamp: time.Now().UTC(), Level: "INFO", Component: "main", Message: msg, Fields: fields}
}

func drain(t *testing.T, s logoutbox.Source) []logoutbox.Item {
	t.Helper()
	var all []logoutbox.Item
	for {
		items, err := s.Next(7)
		require.NoError(t, err)
		if len(items) == 0 {
			return all
		}
		all = append(all, items...)
		require.NoError(t, s.Commit(items[len(items)-1]))
	}
}

func texts(items []logoutbox.Item) []string {
	var out []string
	for _, i := range items {
		if i.Entry != nil {
			out = append(out, i.Entry.Message)
		}
	}
	return out
}

// A steward that starts locked: its data directory is refused, so nothing may
// be written, but the controller gets what this run logs and what the run
// before the lock left behind.
func TestStewardLog_LockedAtStart_LogReachesTheController(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	e.dirBad.Store(true)
	logDir := os.Getenv("CFGMS_LOG_DIR")

	before := newStewardLog(logDir)
	require.NoError(t, before.openDisk())
	before.keep(logLine("logged before the lock", nil))
	before.close()
	tree := treeSnapshot(t, logDir)

	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)
	require.Eventually(t, func() bool {
		got := e.f.srv.shippedMessages()
		return got["logged before the lock"] > 0 && len(got) > 1
	}, 60*time.Second, 50*time.Millisecond, "the log of a locked steward reaches the controller")

	assertAlive(t, done)
	for _, f := range e.f.srv.shippedFrames() {
		assert.Equal(t, roStewardID, f.GetStewardId())
	}
	require.NoError(t, stop())
	assert.Equal(t, tree, treeSnapshot(t, logDir), "a locked steward writes nothing")
}

// connectNormally connects a steward that is not locked, the way a first
// enrollment does.
func connectNormally(t *testing.T, ctx context.Context, srv *roServer) (disconnect func()) {
	t.Helper()
	clientCert, err := srv.mgr.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: roStewardID, ClientID: roStewardID, ValidityDays: 30})
	require.NoError(t, err)
	serverCert, err := srv.mgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"}, ValidityDays: 30,
	})
	require.NoError(t, err)
	bundle := approvedRegistration{
		StewardID: roStewardID, TenantID: "tenant-ro", TransportAddress: srv.addr,
		ClientCert: string(clientCert.CertificatePEM), ClientKey: string(clientCert.PrivateKeyPEM),
		CACert: srv.caPEM, ServerCert: string(serverCert.CertificatePEM),
	}
	tc, err := connectWithApprovedRegistration(ctx, bundle, t.TempDir(), "tok", "", trustSourceCompileBaked, "", "",
		stewardconfig.StewardConfig{}, false, logging.NewNoopLogger())
	require.NoError(t, err)
	disconnect = func() {
		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tc.Disconnect(dctx)
		_ = dataplaneInterfaces.GetProvider("grpc").Stop(dctx)
	}
	return disconnect
}

// The steward logs while the controller cannot take its log, is restarted, and
// then connects: everything arrives, each entry once.
func TestStewardLog_OfflineLogArrivesAfterReconnect(t *testing.T) {
	srv := newROServer(t)
	logDir := t.TempDir()
	srv.refuseLogs.Store(true)

	first := newStewardLog(logDir)
	require.NoError(t, first.openDisk())
	disconnect := connectNormally(t, withStewardLog(context.Background(), first), srv)
	for i := range 60 {
		first.keep(logLine(fmt.Sprintf("offline %d", i), nil))
	}
	disconnect()
	for i := range 60 {
		first.keep(logLine(fmt.Sprintf("disconnected %d", i), nil))
	}
	first.close()
	require.Empty(t, srv.shippedFrames())

	srv.refuseLogs.Store(false)
	second := newStewardLog(logDir)
	require.NoError(t, second.openDisk())
	t.Cleanup(second.close)
	second.keep(logLine("after the restart", nil))
	t.Cleanup(connectNormally(t, withStewardLog(context.Background(), second), srv))

	require.Eventually(t, func() bool { return srv.shippedMessages()["after the restart"] > 0 }, 60*time.Second, 50*time.Millisecond)
	got := srv.shippedMessages()
	for i := range 60 {
		assert.Equal(t, 1, got[fmt.Sprintf("offline %d", i)])
		assert.Equal(t, 1, got[fmt.Sprintf("disconnected %d", i)])
	}
	for _, f := range srv.shippedFrames() {
		assert.NotEqual(t, logging.StewardLogKindGap, f.GetFields()[logging.StewardLogFieldKind], "nothing was lost")
	}
}

// Known secrets logged in every way a log call can carry them reach neither the
// disk store nor the controller.
func TestStewardLog_NoSecretIsStoredOrSent(t *testing.T) {
	const (
		regToken    = "legacy-token-value-0815" // no recognisable shape: known by registration
		shapedToken = "abcdefghijklmnopqrstuvwxyz"
		password    = "Correct horse; battery staple"
		stored      = "s3cr3t from the store"
		apiKey      = "QmFzZTY0LWtleS13aXRoLTMyLXJhbmRvbS1ieXRlczE="
	)
	mgr, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig:    &cert.CAConfig{Organization: "CFGMS Redaction Test CA", Country: "US", ValidityDays: 1},
	})
	require.NoError(t, err)
	client, err := mgr.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: "x", ClientID: "x", ValidityDays: 1})
	require.NoError(t, err)
	key := string(client.PrivateKeyPEM)
	keyLine := strings.Split(key, "\n")[1]

	logDir := t.TempDir()
	logs := newStewardLog(logDir)
	require.NoError(t, logs.openDisk())
	t.Cleanup(logs.close)
	ctx := withStewardLog(context.Background(), logs)
	logs.addSecret(regToken)

	provider, err := secretsif.GetSecretProvider("steward")
	require.NoError(t, err)
	inner, err := provider.CreateSecretStore(map[string]interface{}{"secrets_dir": t.TempDir()})
	require.NoError(t, err)
	store := logs.watch(inner)
	require.NoError(t, store.StoreSecret(ctx, &secretsif.SecretRequest{Key: "svc", Value: stored, TenantID: "tenant-ro", CreatedBy: "test"}))
	require.NoError(t, inner.StoreSecret(ctx, &secretsif.SecretRequest{Key: "pw", Value: password, TenantID: "tenant-ro", CreatedBy: "test"}))
	_, err = store.GetSecret(ctx, "pw")
	require.NoError(t, err)

	secrets := []string{regToken, shapedToken, password, stored, apiKey, keyLine}
	logger := logging.NewConsoleLogger("debug", logs.keep)
	for i, secret := range []string{regToken, shapedToken, password, stored, apiKey, key} {
		logger.Info(fmt.Sprintf("leak %d: started with %s", i, secret))
		logger.Error("leak in a field", "command", "tool --with "+secret, "error", fmt.Errorf("exit 1: %q", secret))
		logger.Warn("leak in a structure", "request", map[string]interface{}{"args": []string{"-p", secret}})
	}
	logger.Info("leak by name", "password", "a b", "api_key", "short1", "authorization", "Bearer "+apiKey)

	disk := map[string]string{}
	require.NoError(t, filepath.WalkDir(logDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p) // #nosec G304 -- test-owned temp tree
		disk[p] = string(data)
		return err
	}))
	require.NotEmpty(t, disk)

	srv := newROServer(t)
	t.Cleanup(connectNormally(t, ctx, srv))
	require.Eventually(t, func() bool { return srv.shippedMessages()["leak by name"] > 0 }, 60*time.Second, 50*time.Millisecond)

	for _, secret := range secrets {
		for p, data := range disk {
			assert.False(t, strings.Contains(data, secret), "secret %.6s... is in %s", secret, filepath.Base(p))
		}
		for _, f := range srv.shippedFrames() {
			assert.False(t, strings.Contains(f.String(), secret), "secret %.6s... was sent in %q", secret, f.GetMessage())
		}
	}
	for _, f := range srv.shippedFrames() {
		for _, name := range []string{"password", "api_key", "authorization"} {
			if v, ok := f.GetFields()[name]; ok {
				assert.Equal(t, "[REDACTED]", v, name)
			}
		}
	}
}

// Memory first, then disk: the order stays, and what the memory ring had to
// give up is still reported as missing.
func TestStewardLog_MoveToDiskKeepsOrderAndGaps(t *testing.T) {
	logDir := t.TempDir()
	earlier := newStewardLog(logDir)
	require.NoError(t, earlier.openDisk())
	earlier.keep(logLine("earlier 1", nil))
	earlier.keep(logLine("earlier 2", nil))
	earlier.close()

	s := newStewardLog(logDir)
	s.memory = logoutbox.NewMemory(4 << 10)
	const total = 100
	for i := range total {
		s.keep(logLine(fmt.Sprintf("in memory %03d", i), nil))
	}
	require.NoError(t, s.openDisk())
	t.Cleanup(s.close)
	s.keep(logLine("on disk", nil))

	items := drain(t, s)
	got := texts(items)
	assert.Equal(t, []string{"earlier 1", "earlier 2"}, got[:2])
	assert.Equal(t, "on disk", got[len(got)-1])
	assert.Equal(t, fmt.Sprintf("in memory %03d", total-1), got[len(got)-2])
	var lost uint64
	for _, i := range items {
		if i.Gap != nil {
			lost += i.Gap.Count
		}
	}
	assert.Equal(t, uint64(total), lost+uint64(len(got)-3), "every entry is there or counted as missing")
	assert.False(t, s.Pending())
}

// What a locked run already sent from disk is not sent again after the release.
func TestStewardLog_ReleaseContinuesWhereTheLockedRunStopped(t *testing.T) {
	logDir := t.TempDir()
	earlier := newStewardLog(logDir)
	require.NoError(t, earlier.openDisk())
	earlier.keep(logLine("before the lock", nil))
	earlier.close()

	s := newStewardLog(logDir)
	require.NotNil(t, s.shipper(logging.NewNoopLogger()))
	s.keep(logLine("while locked", nil))
	assert.Equal(t, []string{"while locked", "before the lock"}, texts(drain(t, s)), "its own entries go first")

	s.keep(logLine("released", nil))
	require.NoError(t, s.openDisk())
	t.Cleanup(s.close)
	assert.Equal(t, []string{"released"}, texts(drain(t, s)))
}

// The steward sends the log of the launcher that supervises it, without its secrets,
// also one the launcher wrote while no steward ran.
func TestStewardLog_LauncherLogReachesTheController(t *testing.T) {
	srv := newROServer(t)
	dir := filepath.Join(t.TempDir(), "launcher-log")
	writer, err := logoutbox.OpenWriter(dir, logoutbox.Limits{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	require.NoError(t, writer.Append(logoutbox.Entry{
		Time: time.Now(), Level: "WARN", Component: "launcher", Message: "rolled back to version v1, password=hunter2-hunter2"}))
	t.Setenv(version.EnvLauncherLogDir, dir)
	logs := newStewardLog(t.TempDir())
	require.NoError(t, logs.openDisk())
	t.Cleanup(logs.close)
	t.Cleanup(connectNormally(t, withStewardLog(context.Background(), logs), srv))

	fromLauncher := func(kind string) (frames []*transportpb.LogEntry) {
		for _, f := range srv.shippedFrames() {
			if f.GetFields()[logging.StewardLogFieldSource] == logging.StewardLogSourceLauncher && f.GetFields()[logging.StewardLogFieldKind] == kind {
				frames = append(frames, f)
			}
		}
		return frames
	}
	require.Eventually(t, func() bool { return len(fromLauncher(logging.StewardLogKindWatermark)) > 0 }, 60*time.Second, 50*time.Millisecond)
	entries := fromLauncher(logging.StewardLogKindEntry)
	require.Len(t, entries, 1)
	assert.Contains(t, entries[0].GetMessage(), "rolled back to version v1")
	assert.NotContains(t, entries[0].GetMessage(), "hunter2")
}

// Under a launcher that keeps no log, the controller is not told that it has one.
func TestLauncherLogSource_NoneWithoutADirectory(t *testing.T) {
	t.Setenv(version.EnvLauncherLogDir, "")
	assert.Nil(t, launcherLogSource(logging.NewNoopLogger()))
}

func TestStewardLog_WithoutALogDirectoryStaysInMemory(t *testing.T) {
	s := newStewardLog("")
	require.Error(t, s.openDisk())
	s.keep(logLine("kept", nil))
	items := drain(t, s)
	require.Len(t, items, 2)
	require.NotNil(t, items[0].Gap, "an earlier run may have lost its log")
	assert.Zero(t, items[0].Gap.Count, "nobody knows how much")
	assert.Equal(t, s.started, items[0].Gap.To)
	assert.Equal(t, "kept", items[1].Entry.Message)
	s.keep(logLine("later", nil))
	items = drain(t, s)
	require.Len(t, items, 1, "it is said once")
	assert.Equal(t, "later", items[0].Entry.Message)
}

// lockedLog is the log of a steward that may not write to logDir.
func lockedLog(t *testing.T, logDir string, messages ...string) *stewardLog {
	t.Helper()
	s := newStewardLog(logDir)
	s.startGapSent = true
	for _, m := range messages {
		s.keep(logLine(m, nil))
	}
	return s
}

// What a locked steward logs arrives although its disk cannot be read, and the
// error is not lost.
func TestStewardLog_UnreadableDiskDoesNotHideMemory(t *testing.T) {
	logDir := t.TempDir()
	s := lockedLog(t, logDir, "locked 1", "locked 2")
	require.NoError(t, os.MkdirAll(filepath.Dir(s.dir), 0o700))
	require.NoError(t, os.WriteFile(s.dir, nil, 0o600))

	items, err := s.Next(10)
	require.Error(t, err)
	assert.Equal(t, []string{"locked 1", "locked 2"}, texts(items))
	require.NoError(t, s.Commit(items[1]))
	items, err = s.Next(10)
	require.Error(t, err)
	assert.Empty(t, items)
}

// Many lines on disk do not hold up the entries of a locked steward, and one
// Commit covers both stores.
func TestStewardLog_LockedStewardSendsItsOwnEntriesFirst(t *testing.T) {
	logDir := t.TempDir()
	earlier := newStewardLog(logDir)
	require.NoError(t, earlier.openDisk())
	for i := range 5 {
		earlier.keep(logLine(fmt.Sprintf("disk %d", i), nil))
	}
	earlier.close()

	s := lockedLog(t, logDir, "own 0", "own 1", "own 2", "own 3")
	for _, want := range [][]string{
		// A full batch ends with an entry from the disk, the oldest log not sent
		// yet, so that the watermark taken from it holds for both stores.
		{"own 0", "own 1", "disk 0"}, {"own 2", "own 3", "disk 1"}, {"disk 2", "disk 3", "disk 4"}, nil,
	} {
		items, err := s.Next(3)
		require.NoError(t, err)
		assert.Equal(t, want, texts(items))
		if len(items) > 0 {
			require.NoError(t, s.Commit(items[len(items)-1]))
		}
	}
	for i := range 3 {
		s.keep(logLine(fmt.Sprintf("more %d", i), nil))
	}
	items, err := s.Next(3)
	require.NoError(t, err)
	assert.Equal(t, []string{"more 0", "more 1", "more 2"}, texts(items), "a full batch shows that more may follow")
}

// What is logged after the store was closed, as in a standalone run, is counted
// for the controller that the host connects to later.
func TestStewardLog_EntriesAfterCloseAreAGap(t *testing.T) {
	logDir := t.TempDir()
	alone := newStewardLog(logDir)
	require.NoError(t, alone.openDisk())
	alone.keep(logLine("start", nil))
	alone.close()
	alone.keep(logLine("standalone 1", nil))
	alone.keep(logLine("standalone 2", nil))
	alone.close()

	s := newStewardLog(logDir)
	require.NoError(t, s.openDisk())
	t.Cleanup(s.close)
	items := drain(t, s)
	require.Len(t, items, 2)
	assert.Equal(t, "start", items[0].Entry.Message)
	require.NotNil(t, items[1].Gap)
	assert.Equal(t, uint64(2), items[1].Gap.Count)
}

// The log of an earlier identity is sent by neither a normal nor a locked steward,
// also not after the release. What the new one logged itself is.
func TestStewardLog_AnotherIdentityDoesNotGetTheLog(t *testing.T) {
	logDir := t.TempDir()
	earlier := newStewardLog(logDir)
	require.NoError(t, earlier.openDisk())
	require.NoError(t, earlier.Bind("steward-a"))
	earlier.keep(logLine("of a", nil))
	earlier.close()

	s := lockedLog(t, logDir, "of b")
	require.ErrorIs(t, s.Bind("steward-b"), logoutbox.ErrDiscarded)
	require.NoError(t, s.Bind("steward-b"))
	require.NoError(t, s.openDisk())
	t.Cleanup(s.close)
	require.NoError(t, s.Bind("steward-b"))
	assert.Equal(t, []string{"of b"}, texts(drain(t, s)))
}

func TestStewardLog_NilKeepsNothing(t *testing.T) {
	var s *stewardLog
	assert.Nil(t, stewardLogFrom(context.Background()))
	assert.Nil(t, s.shipper(logging.NewNoopLogger()))
	assert.Nil(t, s.watch(nil))
	s.addSecret("value")
	s.close()
}
