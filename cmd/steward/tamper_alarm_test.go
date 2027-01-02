// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/grpclog"
	"google.golang.org/grpc/status"

	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/logging/subscribers/systemlog"
	"github.com/cfgis/cfgms/pkg/registration/identity"
	"github.com/cfgis/cfgms/pkg/security"
)

// alarmSink is the local system log, observed.
type alarmSink struct {
	mu   sync.Mutex
	keys []string
}

func (r *alarmSink) WriteOnce(_ systemlog.Level, key, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys = append(r.keys, key)
	return nil
}

func (r *alarmSink) written() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.keys...)
}

// alarmEnv isolates the process-wide seams a tamper test touches.
type alarmEnv struct {
	f       *roFixture
	dirBad  atomic.Bool
	connect atomic.Int32
	sink    *alarmSink
}

func newAlarmEnv(t *testing.T, mode TrustSource) *alarmEnv {
	t.Helper()
	f := newROFixture(t, mode)
	e := &alarmEnv{f: f, sink: &alarmSink{}}

	t.Setenv("CFGMS_LOG_DIR", t.TempDir())
	t.Setenv("CFGMS_HTTP_CA_CERT_PATH", filepath.Join(t.TempDir(), "absent-installer-ca.crt"))
	t.Setenv("CFGMS_MODULE_BUNDLE_DIR", t.TempDir())
	restore := func(set func()) { set() }
	prevStore, prevCheck, prevURL, prevSink := certStoreDirResolver, dataDirCheck, ControllerURL, newSystemLogSink
	prevRecheck, prevRetry, prevBudget := tamperRecheckInterval, tamperConnectRetry, reportOnlyConnectBudget
	prevProfile := SecurityProfile
	certStoreDirResolver = func() string { return f.dir }
	dataDirCheck = func(logging.Logger) error {
		if e.dirBad.Load() {
			return errors.New("data directory is not secure")
		}
		return nil
	}
	ControllerURL = ""
	newSystemLogSink = func() systemLogWriter { return e.sink }
	tamperRecheckInterval, tamperConnectRetry, reportOnlyConnectBudget = 100*time.Millisecond, 100*time.Millisecond, 10*time.Second
	t.Cleanup(func() {
		restore(func() {
			certStoreDirResolver, dataDirCheck, ControllerURL, newSystemLogSink = prevStore, prevCheck, prevURL, prevSink
			tamperRecheckInterval, tamperConnectRetry, reportOnlyConnectBudget = prevRecheck, prevRetry, prevBudget
			SecurityProfile = prevProfile
			startupReasons.Clear(tamperReasonComponent)
		})
	})
	startupReasons.Clear(tamperReasonComponent)
	return e
}

// cf is a connect function that records every call and never connects.
func (e *alarmEnv) cf() connectFuncT {
	return func(context.Context, string, string, TrustSource, string, identity.KeyStore, bool, logging.Logger) (*client.TransportClient, error) {
		e.connect.Add(1)
		return nil, errors.New("normal connect must not run")
	}
}

// runSteward starts runStewardInternal and returns a function that stops it and
// returns its result.
func (e *alarmEnv) runSteward(t *testing.T, controllerURL string, cf connectFuncT) (stop func() error, done <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan error, 1)
	go func() { ch <- runStewardInternal(ctx, "planted-token", controllerURL, "", cf) }()
	var once sync.Once
	var result error
	stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case result = <-ch:
			case <-time.After(30 * time.Second):
				result = errors.New("runStewardInternal did not return after cancel")
			}
		})
		return result
	}
	t.Cleanup(func() { _ = stop() })
	return stop, ch
}

// tamperHeartbeat waits for a heartbeat whose alarm reason carries code.
func tamperHeartbeat(t *testing.T, srv *roServer, code string) *cpTypes.Heartbeat {
	t.Helper()
	deadline := time.After(30 * time.Second)
	for {
		select {
		case hb := <-srv.heartbeats:
			if reasonWithCode(hb, code) != nil {
				return hb
			}
		case <-deadline:
			t.Fatalf("no heartbeat carried tamper code %q", code)
			return nil
		}
	}
}

func assertAlive(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("the steward must not exit on a tamper refusal, but returned %v", err)
	default:
	}
}

func TestTamperAlarm_DataDir_ReportsAndStaysAlive(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	e.dirBad.Store(true)
	logDir := filepath.Join(t.TempDir(), "logs")
	t.Setenv("CFGMS_LOG_DIR", logDir)

	stop, done := e.runSteward(t, "", e.cf())
	hb := tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)

	assert.Equal(t, cpTypes.StatusError, hb.Status)
	assertAlive(t, done)
	assert.Zero(t, e.connect.Load(), "the normal connect is never attempted")
	assert.Zero(t, e.f.srv.pulls.Load(), "nothing is pulled from the controller")
	_, statErr := os.Stat(logDir)
	assert.True(t, os.IsNotExist(statErr), "no log file is created inside a refused data directory")
	assert.FileExists(t, filepath.Join(e.f.dir, tamperLatchFileName))
	require.NoError(t, stop())
}

// Report-only is entered before the planted config, token and module cache are
// read: the steward reaches the controller with them in place.
func TestTamperAlarm_DataDir_NothingPlantedIsOpened(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	e.dirBad.Store(true)
	planted := plantUnreadable(t)
	moduleRoot := t.TempDir()
	t.Setenv("CFGMS_MODULE_BUNDLE_DIR", moduleRoot)
	plantUnreadableAt(t, filepath.Join(moduleRoot, "vendor-a"))

	ctx, cancel := context.WithCancel(withRegTokenFile(context.Background(), planted))
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runStewardInternal(ctx, "planted-token", "", planted, e.cf()) }()

	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)
	assertAlive(t, done)
	assert.Zero(t, e.connect.Load())
	cancel()
	require.NoError(t, <-done)
}

func TestTamperAlarm_TrustDowngrade_NormalConnectNeverAttempted(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)

	// A controller URL with no installer CA resolves to TOFU, weaker than the
	// compile-baked enrollment.
	stop, done := e.runSteward(t, "https://ctrl.test:4433", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperTrustDowngrade)

	assertAlive(t, done)
	assert.Zero(t, e.connect.Load(), "the normal connect is never attempted")
	require.NoError(t, stop())
}

// A downgrade found by a connect attempt (not the start scan) raises the alarm
// and does not retry.
func TestTamperAlarm_TrustDowngradeFromConnectAttempt_Latches(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	var attempts atomic.Int32
	cf := connectFuncT(func(context.Context, string, string, TrustSource, string, identity.KeyStore, bool, logging.Logger) (*client.TransportClient, error) {
		attempts.Add(1)
		return nil, checkTrustDowngrade(trustSourceTOFU, "", &StewardIdentity{TrustMode: "install-pinned"})
	})
	stop, done := e.runSteward(t, "", cf)
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperTrustDowngrade)
	assertAlive(t, done)
	time.Sleep(500 * time.Millisecond)
	assert.Equal(t, int32(1), attempts.Load(), "the refusal is not retried")
	require.NoError(t, stop())
}

func TestTamperAlarm_CAMismatch_IdentityCAReplaced_AlarmOnPinVerifiedCA(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	// The pin-verified CA survives in the install source.
	installCA := filepath.Join(t.TempDir(), "controller-ca.crt")
	require.NoError(t, os.WriteFile(installCA, []byte(e.f.srv.caPEM), 0o600))
	t.Setenv("CFGMS_HTTP_CA_CERT_PATH", installCA)

	other := newROServer(t)
	bad := e.f.id
	bad.CACertPEM = other.caPEM // a different valid CA; the pin is untouched
	require.NoError(t, saveIdentity(e.f.dir, bad))

	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperCAMismatch)

	assertAlive(t, done)
	assert.Zero(t, e.connect.Load())
	assert.Zero(t, e.f.srv.pulls.Load(), "no config or module is pulled")
	assert.Zero(t, other.reg.Count(), "the replacement CA's controller is never dialed")
	require.NoError(t, stop())
}

// Decision rule against S20: when no pin-verified CA can be rebuilt the typed
// anchor error goes to S20 and the reason is kept locally.
func TestTamperAlarm_CAMismatch_CannotReconstruct_FallsToS20(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	other := newROServer(t)
	bad := e.f.id
	bad.CACertPEM = other.caPEM
	require.NoError(t, saveIdentity(e.f.dir, bad))

	latch := openTamperLatch(e.f.dir, logging.NewNoopLogger())
	latch.raise(cpTypes.ReasonCodeTamperCAMismatch)
	alarm := &tamperAlarm{latch: latch, logger: logging.NewNoopLogger(), sink: e.sink}

	_, err := alarm.openLink(context.Background())
	require.ErrorIs(t, err, errTamperBrokenTrust)
	require.ErrorIs(t, err, errReportOnlyAnchor, "the S11 typed error is preserved for S20")
	assert.Zero(t, e.f.srv.reg.Count())
	assert.Zero(t, other.reg.Count())

	stop, done := e.runSteward(t, "", e.cf())
	require.Eventually(t, func() bool { return len(e.sink.written()) > 0 }, 10*time.Second, 20*time.Millisecond)
	assert.Equal(t, cpTypes.ReasonCodeTamperCAMismatch, e.sink.written()[0], "the reason is kept locally")
	assertAlive(t, done)
	assert.Zero(t, e.f.srv.reg.Count(), "nothing is dialed")
	require.NoError(t, stop())
}

func TestTamperAlarm_InstallerCAReplaced_LinkUsesIdentityCA(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	other := newROServer(t)
	installCA := filepath.Join(t.TempDir(), "controller-ca.crt")
	require.NoError(t, os.WriteFile(installCA, []byte(other.caPEM), 0o600)) // wrong CA at the pin's path
	t.Setenv("CFGMS_HTTP_CA_CERT_PATH", installCA)

	stop, done := e.runSteward(t, "", e.cf())
	// The install source cannot be rebuilt, but the identity's own CA still
	// verifies against its pin and the link's default anchor works.
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperCAMismatch)
	assertAlive(t, done)
	assert.Zero(t, e.connect.Load())
	require.NoError(t, stop())
}

func TestTamperAlarm_SecurityProfile_DowngradeKeepsStewardAlive(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	SecurityProfile = securityProfilePublicBeta
	t.Setenv("CFGMS_SECURITY_PROFILE", securityProfileDevelopment)

	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperSecurityProfile)
	assertAlive(t, done)
	assert.Zero(t, e.connect.Load())
	require.NoError(t, stop())
}

// S8 ordering: a bad token file and a tampered directory give the tamper path.
func TestTamperAlarm_BadTokenFileAndTamperedDir_TamperPath(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	e.dirBad.Store(true)
	resetStartupReasons(t)
	bad := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(bad, []byte(""), 0o600)) // empty: refused
	startupTokenFromFile(bad)

	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)
	assertAlive(t, done)
	assert.Zero(t, e.connect.Load(), "no normal connect on the stored identity")
	require.NoError(t, stop())
}

// waitConnected waits until the steward's alarm link is registered at the controller.
// On timeout it logs an all-goroutine stack dump and the observable link state
// before failing; a passing wait logs nothing.
func waitConnected(t *testing.T, srv *roServer) {
	t.Helper()
	connected := func() bool { _, ok := srv.reg.Get(roStewardID); return ok }
	if !assert.Eventually(t, connected, 20*time.Second, 20*time.Millisecond) {
		t.Logf("alarm link never registered:\n%s", linkTimeoutReport(srv))
		t.FailNow()
	}
}

// allGoroutineStacks returns a dump of every goroutine's stack. The buffer
// grows until the whole dump fits, so the output is never truncated.
//
//duplication:justified features/workflow/test_helpers_test.go -- _test.go helpers cannot be imported across packages
func allGoroutineStacks() []byte {
	buf := make([]byte, 64*1024)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return buf[:n]
		}
		buf = make([]byte, 2*len(buf))
	}
}

// grpcLogTail keeps the last grpcLogTailCap entries gRPC logged in this test
// process (channel and subchannel state changes, each failed connect attempt
// with its error), so a link timeout report shows what the client's gRPC
// channel did while the test waited. Nothing is written to the test output
// unless a report includes it. Entries that only restate the dial target or the
// balancer configuration are dropped.
var grpcLogTail = &logTail{max: grpcLogTailCap, drop: []string{
	"original dial target is", "parsed dial target is", "Channel authority set to",
	"Resolver state updated", "Channel switches to new LB policy", "Received new config",
	"health listener is disabled", "Closing the name resolver", "ccBalancerWrapper: closing",
	"Subchannel created", "Subchannel deleted", "Channel deleted", "Channel created for target",
}}

const grpcLogTailCap = 800

func init() {
	// gRPC requires its logger to be set before any gRPC call; package init
	// runs before every test in the package. The info writer already receives
	// every warning and error, so the higher levels discard theirs. gRPC's own
	// stderr output is off for this package's tests; reports carry the tail.
	grpclog.SetLoggerV2(grpclog.NewLoggerV2WithVerbosity(grpcLogTail, io.Discard, io.Discard, 2))
}

// logTail is an io.Writer that keeps the last max entries written to it, with
// the time each was written. Each Write is one entry: its whitespace is
// collapsed onto one line, a leading log date and time is removed, and it is cut
// at logTailEntryMax bytes. An entry containing one of drop is not kept.
type logTail struct {
	mu      sync.Mutex
	max     int
	drop    []string
	entries []tailEntry
}

type tailEntry struct {
	at   time.Time
	text string
}

const logTailEntryMax = 300

// logDateTime matches the date and time the standard logger puts first.
var logDateTime = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} `)

func (l *logTail) Write(p []byte) (int, error) {
	l.add(time.Now(), string(p))
	return len(p), nil
}

func (l *logTail) add(at time.Time, text string) {
	entry := logDateTime.ReplaceAllString(strings.Join(strings.Fields(text), " "), "")
	for _, d := range l.drop {
		if strings.Contains(entry, d) {
			return
		}
	}
	if len(entry) > logTailEntryMax {
		entry = entry[:logTailEntryMax] + "..."
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) >= l.max {
		l.entries = append(l.entries[:0], l.entries[1:]...)
	}
	l.entries = append(l.entries, tailEntry{at: at, text: entry})
}

// snapshot returns the kept entries, oldest first, each prefixed with the
// wall-clock time it was written at.
func (l *logTail) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.entries))
	for _, e := range l.entries {
		out = append(out, e.at.Format("15:04:05.000")+" "+e.text)
	}
	return out
}

func TestLogTail_KeepsTheLastEntriesInOrderOnOneLineEach(t *testing.T) {
	tail := &logTail{max: 3, drop: []string{"noise"}}
	long := strings.Repeat("x", logTailEntryMax+10)
	for _, entry := range []string{"one\n", "two {\n  \"a\": 1\n}\n", "some noise\n", "2026/12/19 19:59:56 three\n", long} {
		n, err := tail.Write([]byte(entry))
		require.NoError(t, err)
		assert.Equal(t, len(entry), n)
	}
	got := tail.snapshot()
	require.Len(t, got, 3)
	for i, want := range []string{`two { "a": 1 }`, "three", long[:logTailEntryMax] + "..."} {
		assert.True(t, strings.HasSuffix(got[i], " "+want), "entry %d is %q", i, got[i])
	}
}

// linkTimeoutReport describes what the test server can observe about the
// alarm link (registry contents, admission attempts, last admission error, the
// server-side timeline of link opens and the QUIC connections holding a
// slot), the last lines gRPC logged in this process, an all-goroutine stack
// dump, and last a one-line-per-stack goroutine summary.
func linkTimeoutReport(srv *roServer) string {
	var b strings.Builder
	b.WriteString(linkStateSummary(srv))
	b.WriteString("server timeline:\n")
	for _, line := range srv.trace.snapshot() {
		b.WriteString("  " + line + "\n")
	}
	b.WriteString("gRPC log tail:\n")
	for _, line := range grpcLogTail.snapshot() {
		b.WriteString("  " + line + "\n")
	}
	stacks := allGoroutineStacks()
	fmt.Fprintf(&b, "all goroutine stacks:\n%s", stacks)
	// The summary comes last: a CI log that keeps only its tail keeps it.
	b.WriteString("\ngoroutine summary:\n")
	for _, line := range goroutineSummary(stacks) {
		b.WriteString("  " + line + "\n")
	}
	return b.String()
}

// waitMinutes matches the wait time a goroutine header carries.
var waitMinutes = regexp.MustCompile(`, \d+ minutes?`)

// goroutineSummary condenses an all-goroutine stack dump to one line per
// distinct stack that runs QUIC, gRPC or CFGMS code: the count, the wait state
// and the innermost functions, with module prefixes shortened. Other stacks are
// only counted.
func goroutineSummary(dump []byte) []string {
	interesting := []string{"quic-go", "google.golang.org/grpc", "cfgis/cfgms"}
	shorten := strings.NewReplacer("github.com/cfgis/cfgms/", "", "google.golang.org/grpc/", "grpc/",
		"google.golang.org/grpc.", "grpc.", "github.com/quic-go/quic-go", "quic")
	counts := map[string]int{}
	var order []string
	other := 0
	for _, block := range strings.Split(string(dump), "\n\n") {
		lines := strings.Split(strings.TrimSpace(block), "\n")
		if len(lines) < 2 || !strings.HasPrefix(lines[0], "goroutine ") {
			continue
		}
		state := lines[0]
		if i := strings.Index(state, "["); i >= 0 {
			state = waitMinutes.ReplaceAllString(strings.TrimSuffix(state[i:], ":"), "")
		}
		var funcs []string
		hit := false
		for _, line := range lines[1:] {
			if strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "created by ") {
				continue
			}
			for _, k := range interesting {
				if strings.Contains(line, k) {
					hit = true
				}
			}
			if i := strings.LastIndex(line, "("); i > 0 {
				line = line[:i]
			}
			if len(funcs) < 8 {
				funcs = append(funcs, shorten.Replace(line))
			}
		}
		if !hit {
			other++
			continue
		}
		key := state + " " + strings.Join(funcs, " < ")
		if counts[key] == 0 {
			order = append(order, key)
		}
		counts[key]++
	}
	out := make([]string, 0, len(order)+1)
	for _, k := range order {
		out = append(out, fmt.Sprintf("x%d %s", counts[k], k))
	}
	return append(out, fmt.Sprintf("other goroutines: %d", other))
}

func TestGoroutineSummary_GroupsInterestingStacks(t *testing.T) {
	dump := "goroutine 1 [running]:\nmain.main()\n\t/x/main.go:1 +0x1\n\n" +
		"goroutine 7 [select, 2 minutes]:\ngithub.com/quic-go/quic-go.(*Conn).run(0x1)\n\t/q/conn.go:9 +0x2\ncreated by github.com/quic-go/quic-go.dial in goroutine 6\n\t/q/client.go:3 +0x3\n\n" +
		"goroutine 8 [select]:\ngithub.com/quic-go/quic-go.(*Conn).run(0x2)\n\t/q/conn.go:9 +0x2\n"
	assert.Equal(t, []string{"x2 [select] quic.(*Conn).run", "other goroutines: 1"}, goroutineSummary([]byte(dump)))
}

func TestLinkTimeoutReport_EndsWithTheGoroutineSummary(t *testing.T) {
	srv := newROServer(t)
	report := linkTimeoutReport(srv)
	i := strings.LastIndex(report, "goroutine summary:\n")
	require.Greater(t, i, strings.Index(report, "all goroutine stacks:"), "the summary follows the full dump")
	tail := report[i:]
	assert.Contains(t, tail, "cmd/steward.TestLinkTimeoutReport_EndsWithTheGoroutineSummary", "the summary names the calling test's stack")
	assert.Contains(t, tail, "other goroutines: ")
}

// linkStateSummary is the counters part of linkTimeoutReport.
func linkStateSummary(srv *roServer) string {
	lastErr := "none"
	if err := srv.lastAdmissionError(); err != nil {
		lastErr = err.Error()
	}
	serials := srv.handshakeSerials()
	quicConns := -1
	if srv.ln != nil {
		quicConns = srv.ln.ActiveConnections()
	}
	return fmt.Sprintf("report time: %s\nregistered stewards: %d\nadmission attempts: %d (client serials %v)\nlast admission error: %s\nQUIC connections holding a listener slot: %d\n",
		time.Now().Format("15:04:05.000"), srv.reg.Count(), len(serials), serials, lastErr, quicConns)
}

// reasonTimeoutReport takes no tamperAlarm: it is called while run is live, and
// the run goroutine owns the alarm's fields.
func reasonTimeoutReport(srv *roServer, latch *tamperLatch, fault *tamperFault) string {
	faultCode := "none"
	if fault != nil {
		faultCode = fault.code
	}
	var b strings.Builder
	fmt.Fprintf(&b, "fault code: %s\nlatch codes: %v\nstartup reasons:\n", faultCode, latch.codesSnapshot())
	for _, r := range startupReasons.List() {
		fmt.Fprintf(&b, "  %s: %s\n", r.Component, r.Code)
	}
	b.WriteString(linkTimeoutReport(srv))
	return b.String()
}

func TestReasonTimeoutReport_ShowsAlarmStateAndStacks(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	latch := openTamperLatch(e.f.dir, logging.NewNoopLogger())
	latch.raise(cpTypes.ReasonCodeTamperDataDir)
	startupReasons.Set(tamperReasonComponent, cpTypes.ReasonCodeTamperDataDir, tamperMessages[cpTypes.ReasonCodeTamperDataDir])

	report := reasonTimeoutReport(e.f.srv, latch, &tamperFault{code: cpTypes.ReasonCodeTamperDataDir})

	ordered := []string{
		"fault code: " + cpTypes.ReasonCodeTamperDataDir,
		"latch codes: [" + cpTypes.ReasonCodeTamperDataDir + "]",
		tamperReasonComponent + ": " + cpTypes.ReasonCodeTamperDataDir,
		"registered stewards: 0",
		"all goroutine stacks:",
		"goroutine ",
	}
	rest := report
	for _, want := range ordered {
		i := strings.Index(rest, want)
		require.GreaterOrEqualf(t, i, 0, "%q is missing or out of order in:\n%s", want, report)
		rest = rest[i+len(want):]
	}

	withoutFault := reasonTimeoutReport(e.f.srv, latch, nil)
	assert.Contains(t, withoutFault, "fault code: none")
	assert.NotContains(t, withoutFault, "fault code: "+cpTypes.ReasonCodeTamperDataDir)
}

func TestTamperAlarm_Latch_ReleasesOnlyWithBothConditions(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	e.dirBad.Store(true)
	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)
	waitConnected(t, e.f.srv)
	ctx := context.Background()
	latchPath := filepath.Join(e.f.dir, tamperLatchFileName)
	stillLatched := func(why string) {
		t.Helper()
		time.Sleep(600 * time.Millisecond) // several recheck intervals
		assert.FileExists(t, latchPath, why)
		assert.Zero(t, e.connect.Load(), why)
		assertAlive(t, done)
	}

	// The controller acknowledges the lock; the local fault is fixed but no
	// restore has been sent.
	require.NoError(t, e.f.srv.cp.SendTamperState(ctx, roStewardID, true))
	e.dirBad.Store(false)
	stillLatched("fault fixed locally, no restore signal")

	// Restore with the fault present again.
	e.dirBad.Store(true)
	require.NoError(t, e.f.srv.cp.SendTamperState(ctx, roStewardID, false))
	stillLatched("restore signal with the fault still present")

	// Both: the fault clears and the restore stands.
	e.dirBad.Store(false)
	require.Eventually(t, func() bool { return e.connect.Load() > 0 }, 20*time.Second, 20*time.Millisecond,
		"the steward leaves report-only and takes the normal connect, which refetches config")
	assert.NoFileExists(t, latchPath)
	require.NoError(t, stop())
}

func TestTamperAlarm_TrustDowngradeLatch_ReleasesOnlyWithBothConditions(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	// A controller URL with no installer CA resolves to TOFU, weaker than the
	// compile-baked enrollment.
	_, done := e.runSteward(t, "https://ctrl.test:4433", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperTrustDowngrade)
	waitConnected(t, e.f.srv)
	ctx := context.Background()
	latchPath := filepath.Join(e.f.dir, tamperLatchFileName)

	// The stages are ordered so the local fault is never cleared while a restore
	// signal is outstanding or in flight: signals reach the steward
	// asynchronously, so clearing the fault after sending one would let the
	// latch release before the next lock arrives.

	// The downgrade condition is removed (the identity is re-enrolled at the
	// weaker level, which is the only way to change the anchor) with no restore
	// signal sent: stays report-only.
	weaker := e.f.id
	weaker.TrustMode = trustModeString(trustSourceTOFU)
	require.NoError(t, saveIdentity(e.f.dir, weaker))
	time.Sleep(600 * time.Millisecond)
	assert.Zero(t, e.connect.Load(), "downgrade removed but no restore signal")
	assert.FileExists(t, latchPath)
	assertAlive(t, done)

	// The downgrade stands again (original identity restored) and a restore
	// signal arrives: stays report-only.
	require.NoError(t, saveIdentity(e.f.dir, e.f.id))
	require.NoError(t, e.f.srv.cp.SendTamperState(ctx, roStewardID, true))
	require.NoError(t, e.f.srv.cp.SendTamperState(ctx, roStewardID, false))
	time.Sleep(600 * time.Millisecond)
	assert.Zero(t, e.connect.Load(), "restore signal with the downgrade still present")
	assert.FileExists(t, latchPath)
	assertAlive(t, done)

	// Both: the downgrade is removed while the restore stands; leaves. A late
	// delivery of the restore only delays the release.
	require.NoError(t, saveIdentity(e.f.dir, weaker))
	require.Eventually(t, func() bool { return e.connect.Load() > 0 }, 20*time.Second, 20*time.Millisecond)
	assert.NoFileExists(t, latchPath)
}

func TestTamperLatch_FailsClosed(t *testing.T) {
	cases := map[string]string{
		"corrupt":         "{not json",
		"unknown version": `{"version":99,"codes":["tamper.data_dir"]}`,
		"no codes":        `{"version":1,"codes":[]}`,
		"unknown code":    `{"version":1,"codes":["tamper.invented"]}`,
		"empty file":      "",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, tamperLatchFileName), []byte(content), 0o600))
			l := openTamperLatch(dir, logging.NewNoopLogger())
			assert.True(t, l.isLatched(), "a present latch file that cannot be understood is a latch")
			assert.False(t, l.restoreReady())
			assert.NotEmpty(t, l.primaryCode())
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		dir := t.TempDir()
		// A directory where the file should be cannot be read as a file.
		require.NoError(t, os.Mkdir(filepath.Join(dir, tamperLatchFileName), 0o700))
		assert.True(t, openTamperLatch(dir, logging.NewNoopLogger()).isLatched())
	})
	t.Run("a pipe is never opened", func(t *testing.T) {
		dir := t.TempDir()
		plantUnreadableAt(t, filepath.Join(dir, tamperLatchFileName))
		assert.True(t, openTamperLatch(dir, logging.NewNoopLogger()).isLatched())
	})
	t.Run("absent is not latched", func(t *testing.T) {
		assert.False(t, openTamperLatch(t.TempDir(), logging.NewNoopLogger()).isLatched())
	})
}

func TestTamperLatch_SurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	l := openTamperLatch(dir, logging.NewNoopLogger())
	l.raise(cpTypes.ReasonCodeTamperCAMismatch)
	again := openTamperLatch(dir, logging.NewNoopLogger())
	assert.True(t, again.isLatched())
	assert.Equal(t, cpTypes.ReasonCodeTamperCAMismatch, again.primaryCode())
}

// A restore the controller sends before it acknowledged the lock (for example
// its state on connect) never releases.
func TestTamperLatch_RestoreNeedsLockAcknowledged(t *testing.T) {
	l := openTamperLatch(t.TempDir(), logging.NewNoopLogger())
	l.raise(cpTypes.ReasonCodeTamperDataDir)
	l.onController(false)
	assert.False(t, l.restoreReady())
	l.onController(true)
	l.onController(false)
	assert.True(t, l.restoreReady())
	l.onController(true)
	assert.False(t, l.restoreReady(), "a new lock withdraws the restore")
}

// Lost latch file plus TamperState{locked: true} on connect -> re-latched.
func TestTamperLatch_LostFileRelatchedByControllerLock(t *testing.T) {
	f := newROFixture(t, trustSourceCompileBaked)
	tc := connectRO(t, f, trustSourceCompileBaked)
	latchDir := t.TempDir()
	latch := openTamperLatch(latchDir, logging.NewNoopLogger())
	require.False(t, latch.isLatched(), "the latch file is lost")

	locked := watchControllerLock(tc, latch)
	require.NoError(t, f.srv.cp.SendTamperState(context.Background(), roStewardID, true))
	select {
	case <-locked:
	case <-time.After(15 * time.Second):
		t.Fatal("the lock was not seen")
	}
	assert.True(t, latch.isLatched())
	assert.FileExists(t, filepath.Join(latchDir, tamperLatchFileName))
	assert.True(t, openTamperLatch(latchDir, logging.NewNoopLogger()).isLatched(), "and it survives a restart")
}

// A lock that reached the client before the handler existed is not lost.
func TestWatchControllerLock_LockBeforeHandler(t *testing.T) {
	f := newROFixture(t, trustSourceCompileBaked)
	tc := connectRO(t, f, trustSourceCompileBaked)
	require.NoError(t, f.srv.cp.SendTamperState(context.Background(), roStewardID, true))
	require.Eventually(t, tc.ControllerLocked, 20*time.Second, 5*time.Millisecond)
	latch := openTamperLatch(t.TempDir(), logging.NewNoopLogger())
	locked := watchControllerLock(tc, latch)
	select {
	case <-locked:
	default:
		t.Fatal("the earlier lock must be picked up")
	}
	assert.True(t, latch.isLatched())
}

// After release the steward takes the normal connect on the stored identity
// and pulls its config from the controller again.
func TestTamperAlarm_Release_RefetchesConfigFromController(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	serverCert, err := e.f.srv.mgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"}, ValidityDays: 30,
	})
	require.NoError(t, err)
	withServerCert := e.f.id
	withServerCert.ServerCertPEM = string(serverCert.CertificatePEM)
	require.NoError(t, saveIdentity(e.f.dir, withServerCert))

	e.dirBad.Store(true)
	e.runSteward(t, "", nil)
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)
	waitConnected(t, e.f.srv)
	assert.Zero(t, e.f.srv.pulls.Load(), "nothing is pulled while latched")

	alarmLink, ok := e.f.srv.reg.Get(roStewardID)
	require.True(t, ok, "the alarm link is registered")

	ctx := context.Background()
	require.NoError(t, e.f.srv.cp.SendTamperState(ctx, roStewardID, true))
	e.dirBad.Store(false)
	require.NoError(t, e.f.srv.cp.SendTamperState(ctx, roStewardID, false))

	// The release closes the alarm link and the normal connect registers a new
	// one. A stored-identity connect treats a silent controller as admission only
	// after storedIdentityAdmissionWindow (10 s); a real controller sends its
	// tamper state on connect, which ends the wait. The fixture controller does the
	// same on the new link, so the test waits on the refetch, not on that window.
	require.Eventually(t, func() bool {
		link, ok := e.f.srv.reg.Get(roStewardID)
		return ok && link != alarmLink
	}, 20*time.Second, 20*time.Millisecond, "the released steward takes the normal connect")
	require.NoError(t, e.f.srv.cp.SendTamperState(ctx, roStewardID, false))

	require.Eventually(t, func() bool { return e.f.srv.pulls.Load() > 0 }, 30*time.Second, 50*time.Millisecond,
		"the released steward refetches config from the controller")
}

// sameProcessSteward is a steward that runs as its process does, against the
// controller of a lifecycleHarness, from a stored identity and without a latch file.
type sameProcessSteward struct {
	*lifecycleHarness
	certs      signingCerts
	latchPath  string
	address    string
	heartbeats chan *cpTypes.Heartbeat
	done       <-chan error
}

// startSameProcessSteward serves a configuration, runs prepare and starts the
// steward.
func startSameProcessSteward(t *testing.T, prepare func(h *lifecycleHarness)) *sameProcessSteward {
	t.Helper()
	e := newAlarmEnv(t, trustSourceCompileBaked)
	h, certs := newSigningServer(t, "queue")
	e.f.dir = h.dir // the steward of e is the one of h
	ControllerURL = h.controller.server.URL
	s := &sameProcessSteward{
		lifecycleHarness: h, certs: certs,
		latchPath:  filepath.Join(h.dir, tamperLatchFileName),
		address:    h.storedIdentity(t).TransportAddress,
		heartbeats: make(chan *cpTypes.Heartbeat, 256),
	}
	h.endpoint.serveConfig(t, certs.old1.signer)
	require.NoError(t, h.server.SubscribeHeartbeats(context.Background(), func(_ context.Context, hb *cpTypes.Heartbeat) error {
		select {
		case s.heartbeats <- hb:
		default:
		}
		return nil
	}))
	if prepare != nil {
		prepare(h)
	}
	_, s.done = e.runSteward(t, "", nil)
	return s
}

// requireReports waits for a heartbeat with a reason of component and code.
func (s *sameProcessSteward) requireReports(t *testing.T, component, code string) {
	t.Helper()
	deadline := time.After(60 * time.Second)
	for {
		select {
		case hb := <-s.heartbeats:
			for _, r := range hb.Reasons {
				if r.Component == component && r.Code == code {
					return
				}
			}
		case <-deadline:
			t.Fatalf("no heartbeat with reason %s/%s", component, code)
		}
	}
}

// sendState sends the controller's TamperState to the steward.
func (s *sameProcessSteward) sendState(t *testing.T, locked bool) {
	t.Helper()
	require.NoError(t, s.server.SendTamperState(context.Background(), s.ks.DeviceID(), locked))
}

// requireWorks waits until the steward has applied the configuration n times in
// all, and has it run a command. It did so on its stored identity.
func (s *sameProcessSteward) requireWorks(t *testing.T, n int) {
	t.Helper()
	require.Eventually(t, func() bool { return len(s.endpoint.appliedVersions()) >= n }, 60*time.Second, 20*time.Millisecond,
		"the steward fetches and applies the configuration")
	assert.Equal(t, "completed", s.sendAdvertise(t, s.certs.old1, s.address), "the steward runs a command")
	assert.Zero(t, s.completes(), "no re-admission request")
	assert.Zero(t, s.controller.registers.Load(), "no new registration")
	assertAlive(t, s.done)
}

// A steward that starts without its latch file opens the full connection, and
// only then learns that the controller locked it. The restore brings it back in
// the same process.
func TestTamperAlarm_LockedAfterFullConnect_RestoreReconnectsInTheSameProcess(t *testing.T) {
	s := startSameProcessSteward(t, nil)
	s.requireWorks(t, 1)
	require.NoFileExists(t, s.latchPath)

	s.sendState(t, true)
	s.requireReports(t, tamperReasonComponent, client.ReasonTamperLocked) // the alarm's own link is open
	require.FileExists(t, s.latchPath)
	before := len(s.endpoint.appliedVersions())

	s.sendState(t, false)
	requireLatchReleased(t, s.latchPath)
	s.requireWorks(t, before+1)
}

// The controller can stop answering the log stream while the steward stays connected.
// The steward closes its full connection and later the link of the alarm in that time.
func TestTamperAlarm_LockAndRestoreWhileTheLogStreamGetsNoAnswer_ReconnectsInTheSameProcess(t *testing.T) {
	limit := disconnectLimit
	disconnectLimit = time.Second
	t.Cleanup(func() { disconnectLimit = limit })

	s := startSameProcessSteward(t, func(h *lifecycleHarness) { h.endpoint.silentLogs.Store(true) })
	s.requireWorks(t, 1)
	require.Eventually(t, func() bool { return s.endpoint.silentStreams.Load() == 1 }, 10*time.Second, 20*time.Millisecond)

	s.sendState(t, true)
	s.requireReports(t, tamperReasonComponent, client.ReasonTamperLocked)
	require.Eventually(t, func() bool { return s.endpoint.silentStreams.Load() == 2 }, 10*time.Second, 20*time.Millisecond)
	before := len(s.endpoint.appliedVersions())

	s.sendState(t, false)
	requireLatchReleased(t, s.latchPath)
	s.requireWorks(t, before+1)
}

// The lock signal of a tampered steward got lost, so a refused pull is all the
// steward knows of the lock, and it has no latch. The restore brings it back in the
// same process as well.
func TestRefusedPull_RestoreReconnectsInTheSameProcess(t *testing.T) {
	pause := refusalLiftedPause
	refusalLiftedPause = 100 * time.Millisecond
	t.Cleanup(func() { refusalLiftedPause = pause })

	s := startSameProcessSteward(t, func(h *lifecycleHarness) { h.endpoint.refusePulls.Store(true) })
	s.requireReports(t, client.ReportOnlyReasonComponent, client.ReasonControllerLockedDown)
	require.NoFileExists(t, s.latchPath)
	require.Empty(t, s.endpoint.appliedVersions())

	s.endpoint.refusePulls.Store(false)
	s.sendState(t, false)
	s.requireWorks(t, 1)
	assert.NoFileExists(t, s.latchPath)
}

// The controller can lift the refusal, or lock the host, before the steward
// watches for either.
func TestWatchControllerLock_AfterARefusedPull(t *testing.T) {
	for name, tc := range map[string]struct {
		latched, locked bool
		want            []bool
	}{
		"refusal lifted":                     {want: []bool{false}},
		"locked":                             {locked: true, want: []bool{true}},
		"a latch does not go with a refusal": {latched: true},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newSigningHarness(t, "queue")
			require.True(t, h.tc.HandleLockedDown(controlplaneInterfaces.NewLockedDownError()))
			seen := make(chan bool, 1)
			h.tc.SetTamperStateHandler(func(locked bool) { seen <- locked })
			require.NoError(t, h.server.SendTamperState(context.Background(), h.ks.DeviceID(), tc.locked))
			select {
			case locked := <-seen:
				require.Equal(t, tc.locked, locked)
			case <-time.After(20 * time.Second):
				t.Fatal("the state did not arrive")
			}

			latch := openTamperLatch(t.TempDir(), logging.NewNoopLogger())
			if tc.latched {
				latch.raise(cpTypes.ReasonCodeTamperDataDir)
			}
			changed := watchControllerLock(h.tc, latch)
			var got []bool
			select {
			case locked := <-changed:
				got = append(got, locked)
			default:
			}
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.latched || tc.locked, latch.isLatched())
		})
	}
}

// reasonWithCode returns the alarm's heartbeat reason when it carries code, or
// nil. A link that received TamperState{locked: true} also carries tamper.locked
// under its own component (client.ReportOnlyReasonComponent); that one says
// nothing about what the alarm reports.
func reasonWithCode(hb *cpTypes.Heartbeat, code string) *cpTypes.HealthReason {
	for i := range hb.Reasons {
		if hb.Reasons[i].Component == tamperReasonComponent && hb.Reasons[i].Code == code {
			return &hb.Reasons[i]
		}
	}
	return nil
}

// sendTamperState sends the controller's TamperState on the open link.
func sendTamperState(t *testing.T, srv *roServer, locked bool) {
	t.Helper()
	waitConnected(t, srv)
	require.NoError(t, srv.cp.SendTamperState(context.Background(), roStewardID, locked))
}

// firstHeartbeat returns the next heartbeat the controller receives, whatever it
// carries: the helpers that wait for a code skip the reports before it.
func firstHeartbeat(t *testing.T, srv *roServer) *cpTypes.Heartbeat {
	t.Helper()
	select {
	case hb := <-srv.heartbeats:
		return hb
	case <-time.After(30 * time.Second):
		t.Fatal("no heartbeat arrived")
		return nil
	}
}

// requireLatchReleased waits until the latch file is gone.
func requireLatchReleased(t *testing.T, latchPath string) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, err := os.Stat(latchPath)
		return os.IsNotExist(err)
	}, 20*time.Second, 20*time.Millisecond, "the latch is released")
}

// assertNoTamperCodeReceived drains the heartbeats received so far and fails on
// any reason that would raise the alarm on the controller.
func assertNoTamperCodeReceived(t *testing.T, srv *roServer, why string) {
	t.Helper()
	for {
		select {
		case hb := <-srv.heartbeats:
			for _, r := range hb.Reasons {
				assert.False(t, cpTypes.IsTamperCode(r.Code), "%s, but a heartbeat carries tamper code %q", why, r.Code)
			}
		default:
			return
		}
	}
}

// A steward whose fault is gone before the controller has recorded the lock
// reports the fault code until the acknowledgement: tamper.locked raises no alarm,
// so reporting it first would leave the steward latched and shown active.
func TestTamperAlarm_FaultGoneBeforeAcknowledgement_ReportsFaultCodeUntilAcknowledged(t *testing.T) {
	for name, content := range map[string]string{
		"corrupt latch file":                "{not json",
		"valid latch file not acknowledged": `{"version":1,"codes":["tamper.data_dir"],"controller_locked":false}`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newAlarmEnv(t, trustSourceCompileBaked)
			latchPath := filepath.Join(e.f.dir, tamperLatchFileName)
			require.NoError(t, os.WriteFile(latchPath, []byte(content), 0o600))
			stop, done := e.runSteward(t, "", e.cf())

			// The very first heartbeat, then any sent over several re-check intervals. A
			// changed reason is sent at once, so a re-check that changed it shows here.
			hb := firstHeartbeat(t, e.f.srv)
			settled := time.After(6 * tamperRecheckInterval)
			for waiting := true; waiting; {
				r := reasonWithCode(hb, cpTypes.ReasonCodeTamperDataDir)
				require.NotNil(t, r, "every report before the acknowledgement carries the fault code: %+v", hb.Reasons)
				assert.Equal(t, tamperUnacknowledgedMessage, r.Message)
				assert.Nil(t, reasonWithCode(hb, client.ReasonTamperLocked))
				select {
				case hb = <-e.f.srv.heartbeats:
				case <-settled:
					waiting = false
				}
			}
			code, _ := startupReasonFor(t, tamperReasonComponent)
			assert.Equal(t, cpTypes.ReasonCodeTamperDataDir, code, "the re-checks do not turn the report into tamper.locked")

			sendTamperState(t, e.f.srv, true)
			hb = promptHeartbeat(t, e.f.srv, client.ReasonTamperLocked, 10*time.Second)
			assert.Equal(t, tamperClearedMessage, reasonWithCode(hb, client.ReasonTamperLocked).Message)
			assert.FileExists(t, latchPath, "the acknowledgement alone releases nothing")

			sendTamperState(t, e.f.srv, false)
			requireLatchReleased(t, latchPath)
			assertNoTamperCodeReceived(t, e.f.srv, "the acknowledged latch was restored")
			assertAlive(t, done)
			require.NoError(t, stop())
		})
	}
}

// A latched steward whose local fault has cleared reports tamper.locked, not the
// fault code; a fault that comes back is reported under its own code again.
func TestTamperAlarm_FaultCleared_ReportsLockedAndFaultReappears(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	e.dirBad.Store(true)
	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)
	sendTamperState(t, e.f.srv, true)

	e.dirBad.Store(false)
	hb := tamperHeartbeat(t, e.f.srv, client.ReasonTamperLocked)
	r := reasonWithCode(hb, client.ReasonTamperLocked)
	require.NotNil(t, r)
	assert.Equal(t, tamperClearedMessage, r.Message)

	e.dirBad.Store(true)
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)
	assertAlive(t, done)
	require.NoError(t, stop())
}

// promptHeartbeat waits up to within for a heartbeat carrying a tamper reason
// with code. The periodic heartbeat is 20 s plus up to 10 s of jitter, so a
// bound under 20 s can only be met by a heartbeat sent because the reason
// changed.
func promptHeartbeat(t *testing.T, srv *roServer, code string, within time.Duration) *cpTypes.Heartbeat {
	t.Helper()
	deadline := time.After(within)
	for {
		select {
		case hb := <-srv.heartbeats:
			if reasonWithCode(hb, code) != nil {
				return hb
			}
		case <-deadline:
			t.Fatalf("no heartbeat carried tamper code %q within %s of the reason changing", code, within)
			return nil
		}
	}
}

// A change in the reason the alarm reports reaches the controller at once, not
// at the next periodic heartbeat: a restore waits on the controller seeing
// tamper.locked, and a returning fault must not stay hidden for a heartbeat
// interval. Windows CI lost the periodic heartbeat that carried the change and
// the next one came after the wait ended.
func TestTamperAlarm_ReasonChange_IsReportedWithoutWaitingForThePeriodicHeartbeat(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	e.dirBad.Store(true)
	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)
	sendTamperState(t, e.f.srv, true)

	e.dirBad.Store(false)
	hb := promptHeartbeat(t, e.f.srv, client.ReasonTamperLocked, 10*time.Second)
	assert.Equal(t, tamperClearedMessage, reasonWithCode(hb, client.ReasonTamperLocked).Message)
	assert.Equal(t, cpTypes.StatusError, hb.Status)

	e.dirBad.Store(true)
	hb = promptHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir, 10*time.Second)
	assert.Nil(t, reasonWithCode(hb, client.ReasonTamperLocked), "a returned fault replaces the cleared report")
	assertAlive(t, done)
	require.NoError(t, stop())
}

// A reason that changes while the link is down is not recorded as published: the
// link that opens afterwards reports it at once instead of leaving it to the
// periodic heartbeat.
func TestTamperAlarm_ReasonChangedWhileLinkDown_IsReportedWhenLinkOpens(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	var storeDir atomic.Pointer[string]
	absent := t.TempDir()
	storeDir.Store(&absent)
	certStoreDirResolver = func() string { return *storeDir.Load() }

	latch := openTamperLatch(e.f.dir, logging.NewNoopLogger())
	latch.raise(cpTypes.ReasonCodeTamperDataDir)
	latch.onController(true)
	var fault atomic.Pointer[tamperFault]
	fault.Store(&tamperFault{code: cpTypes.ReasonCodeTamperDataDir})
	alarm := &tamperAlarm{
		latch:  latch,
		rescan: func() *tamperFault { return fault.Load() },
		logger: logging.NewNoopLogger(),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = alarm.run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// The link cannot open (no identity in the store): the fault clears meanwhile.
	fault.Store(nil)
	if !assert.Eventually(t, func() bool {
		for _, r := range startupReasons.List() {
			if r.Component == tamperReasonComponent {
				return r.Code == client.ReasonTamperLocked
			}
		}
		return false
	}, 10*time.Second, 20*time.Millisecond, "the cleared fault is recorded while the link is down") {
		t.Logf("cleared fault never recorded while the link was down:\n%s", reasonTimeoutReport(e.f.srv, latch, fault.Load()))
		t.FailNow()
	}
	require.Equal(t, int32(0), e.connect.Load())
	select {
	case hb := <-e.f.srv.heartbeats:
		t.Fatalf("a heartbeat arrived while the link was down: %+v", hb)
	default:
	}

	storeDir.Store(&e.f.dir)
	// Opening the link (cert store load, handshake, registration) takes as long as
	// the host makes it: seconds on a loaded Windows runner. That time is not what
	// the prompt bound measures, so the bound starts once the link is open.
	waitConnected(t, e.f.srv)
	hb := promptHeartbeat(t, e.f.srv, client.ReasonTamperLocked, 10*time.Second)
	assert.Equal(t, tamperClearedMessage, reasonWithCode(hb, client.ReasonTamperLocked).Message)
	assert.Equal(t, cpTypes.StatusError, hb.Status)
}

// A restart of an acknowledged latch after the operator fixed the host reports
// tamper.locked from the start-of-run check, never the persisted fault code: the
// controller may already have restored the host, and a tamper code would undo that.
func TestTamperAlarm_FaultClearedBeforeStart_NeverReportsFaultCode(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	latchPath := filepath.Join(e.f.dir, tamperLatchFileName)
	require.NoError(t, os.WriteFile(latchPath,
		[]byte(`{"version":1,"codes":["tamper.data_dir","tamper.locked"],"controller_locked":true}`), 0o600))

	stop, done := e.runSteward(t, "", e.cf())
	hb := firstHeartbeat(t, e.f.srv)
	r := reasonWithCode(hb, client.ReasonTamperLocked)
	require.NotNil(t, r, "the first heartbeat reports tamper.locked: %+v", hb.Reasons)
	assert.Equal(t, tamperClearedMessage, r.Message)
	time.Sleep(6 * tamperRecheckInterval)
	assertNoTamperCodeReceived(t, e.f.srv, "the latch is acknowledged and no fault is left")

	sendTamperState(t, e.f.srv, false)
	requireLatchReleased(t, latchPath)
	assertNoTamperCodeReceived(t, e.f.srv, "the acknowledged latch was restored")
	assertAlive(t, done)
	require.NoError(t, stop())
}

// Restore end to end: the cleared and acknowledged steward reports no tamper code
// from its first tamper.locked heartbeat, so the controller can restore it, and it
// releases.
func TestTamperAlarm_FaultCleared_RestoreReleasesWithoutTamperCodes(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	e.dirBad.Store(true)
	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)

	sendTamperState(t, e.f.srv, true)
	e.dirBad.Store(false)
	tamperHeartbeat(t, e.f.srv, client.ReasonTamperLocked)

	sendTamperState(t, e.f.srv, false)
	requireLatchReleased(t, filepath.Join(e.f.dir, tamperLatchFileName))
	assertNoTamperCodeReceived(t, e.f.srv, "the fault cleared after the acknowledgement")
	assertAlive(t, done)
	require.NoError(t, stop())
}

// A latch holding tamper.trust_downgrade is not marked cleared by a clean re-check
// alone: this alarm has no proof of the trust source, and this process raised the
// code itself.
func TestTamperAlarm_TrustDowngradeLatch_NilRescan_KeepsReportingFault(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	latch := openTamperLatch(e.f.dir, logging.NewNoopLogger())
	latch.raise(cpTypes.ReasonCodeTamperTrustDowngrade)
	alarm := &tamperAlarm{
		latch:  latch,
		rescan: func() *tamperFault { return nil },
		logger: logging.NewNoopLogger(),
	}

	assert.True(t, alarm.localFaultCleared(), "the return value is unchanged: a nil rescan is cleared")
	alarm.publishReason(nil)
	code, msg := startupReasonFor(t, tamperReasonComponent)
	assert.Equal(t, cpTypes.ReasonCodeTamperTrustDowngrade, code)
	assert.Equal(t, tamperMessages[cpTypes.ReasonCodeTamperTrustDowngrade], msg)
}

// trustTestURL is a controller URL that is resolved and never dialed.
const trustTestURL = "https://ctrl.test:4433"

// ackedDowngradeLatch is a latch file the controller has acknowledged.
const ackedDowngradeLatch = `{"version":1,"codes":["tamper.trust_downgrade","tamper.locked"],"controller_locked":true}`

// installerCASlot points the steward at an installer CA file that does not exist yet
// and returns a function that installs it. The file appears whole: a running steward
// that read half of it would latch a CA mismatch too.
func installerCASlot(t *testing.T, caPEM string) (install func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "controller-ca.crt")
	t.Setenv("CFGMS_HTTP_CA_CERT_PATH", path)
	return func() {
		t.Helper()
		require.NoError(t, os.WriteFile(path+".new", []byte(caPEM), 0o600))
		require.NoError(t, os.Rename(path+".new", path))
	}
}

// stopAndDrain stops the steward, waits until the controller has seen the link
// close, and drops every heartbeat it sent.
func stopAndDrain(t *testing.T, srv *roServer, stop func() error) {
	t.Helper()
	require.NoError(t, stop())
	require.Eventually(t, func() bool { _, ok := srv.reg.Get(roStewardID); return !ok }, 20*time.Second, 20*time.Millisecond,
		"the stopped steward's link is gone")
	// Heartbeat handlers run beside the link, so one can still deliver after it closed.
	for {
		select {
		case <-srv.heartbeats:
		case <-time.After(500 * time.Millisecond):
			return
		}
	}
}

// requireAlarmReason requires that every heartbeat received over several re-check
// intervals, starting with the next one, carries code and msg, and that the reason a
// new link would announce is the same.
func requireAlarmReason(t *testing.T, srv *roServer, code, msg string) {
	t.Helper()
	hb := firstHeartbeat(t, srv)
	for settled := time.After(6 * tamperRecheckInterval); hb != nil; {
		r := reasonWithCode(hb, code)
		require.NotNil(t, r, "every heartbeat reports %s: %+v", code, hb.Reasons)
		require.Equal(t, msg, r.Message)
		select {
		case hb = <-srv.heartbeats:
		case <-settled:
			hb = nil
		}
	}
	gotCode, gotMsg := startupReasonFor(t, tamperReasonComponent)
	require.Equal(t, code, gotCode)
	require.Equal(t, msg, gotMsg)
}

// A steward latched for a trust downgrade that starts again with the trust source it
// enrolled with reports the fault as cleared while it is online, stays locked, and is
// released by one operator restore.
func TestTamperAlarm_TrustDowngrade_StartWithEnrolledSource_OneRestoreReleases(t *testing.T) {
	cases := map[string]struct {
		mode TrustSource
		// installURL is the controller URL of the start with the enrolled source.
		installURL string
		// offline stops the first run before the controller has heard of the fault.
		offline bool
	}{
		"compile-baked":  {mode: trustSourceCompileBaked},
		"install-pinned": {mode: trustSourceInstallPinned, installURL: trustTestURL},
		"install-pinned, the first run never reached the controller": {mode: trustSourceInstallPinned, installURL: trustTestURL, offline: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newAlarmEnv(t, tc.mode)
			ControllerURL = trustTestURL
			resetStartupReasons(t)
			installCA := installerCASlot(t, e.f.srv.caPEM)
			latchPath := filepath.Join(e.f.dir, tamperLatchFileName)

			// An install URL without an installer CA resolves to TOFU, weaker than
			// either enrollment.
			stop, _ := e.runSteward(t, trustTestURL, e.cf())
			require.Eventually(t, func() bool {
				return containsCode(openTamperLatch(e.f.dir, logging.NewNoopLogger()).codesSnapshot(), cpTypes.ReasonCodeTamperTrustDowngrade)
			}, 20*time.Second, 20*time.Millisecond, "the weaker source latches")
			if !tc.offline {
				if tc.mode == trustSourceInstallPinned {
					// This steward's link trusts the installer CA only, so it opens once
					// the reinstall has put the file back.
					installCA()
				}
				tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperTrustDowngrade)
				sendTamperState(t, e.f.srv, true)
				require.Eventually(t, func() bool {
					return openTamperLatch(e.f.dir, logging.NewNoopLogger()).lockAcknowledged()
				}, 20*time.Second, 20*time.Millisecond, "the acknowledgement is persisted")
				time.Sleep(6 * tamperRecheckInterval)
				code, _ := startupReasonFor(t, tamperReasonComponent)
				assert.Equal(t, cpTypes.ReasonCodeTamperTrustDowngrade, code, "the process that raised the code never clears it")
				stopAndDrain(t, e.f.srv, stop)
			} else {
				require.NoError(t, stop())
				installCA()
			}

			_, done := e.runSteward(t, tc.installURL, e.cf())
			if tc.offline {
				requireAlarmReason(t, e.f.srv, cpTypes.ReasonCodeTamperTrustDowngrade, tamperUnacknowledgedMessage)
				sendTamperState(t, e.f.srv, false)
				time.Sleep(6 * tamperRecheckInterval)
				assert.FileExists(t, latchPath, "a restore before the acknowledgement releases nothing")
				sendTamperState(t, e.f.srv, true)
				promptHeartbeat(t, e.f.srv, client.ReasonTamperLocked, 10*time.Second)
			} else {
				requireAlarmReason(t, e.f.srv, client.ReasonTamperLocked, tamperClearedMessage)
			}
			time.Sleep(6 * tamperRecheckInterval)
			assertNoTamperCodeReceived(t, e.f.srv, "the enrolled source is proven and the lock is acknowledged")
			assert.FileExists(t, latchPath, "the start check alone releases nothing")
			assert.Zero(t, e.connect.Load(), "a latched steward never attempts the normal connect")
			assertAlive(t, done)

			sendTamperState(t, e.f.srv, false)
			requireLatchReleased(t, latchPath)
			assertNoTamperCodeReceived(t, e.f.srv, "one restore released the latch")
			assertAlive(t, done)
		})
	}
}

// An acknowledged latch loaded from disk is reported as cleared only when the start
// proves the trust source. Every other row keeps the fault code, which the controller
// refuses to restore.
func TestTamperAlarm_TrustDowngrade_ClearedOnlyWithProof(t *testing.T) {
	const pinned, baked = "install-pinned", "compile-baked"
	cases := map[string]struct {
		recorded    string // trust mode in the stored identity
		noPin       bool   // the identity has no recorded CA pin
		compiledURL string
		installURL  string
		installCA   bool
		noIdentity  bool // the identity file cannot be loaded; no link can open
		dirBad      bool
		cleared     bool
	}{
		"equal, compile-baked":             {recorded: baked, compiledURL: trustTestURL, cleared: true},
		"equal, install-pinned":            {recorded: pinned, installURL: trustTestURL, installCA: true, cleared: true},
		"stricter":                         {recorded: pinned, compiledURL: trustTestURL, installCA: true, cleared: true},
		"weaker, tofu":                     {recorded: baked, installURL: trustTestURL},
		"weaker, install-pinned":           {recorded: baked, installURL: trustTestURL, installCA: true},
		"no loadable identity":             {recorded: baked, compiledURL: trustTestURL, noIdentity: true},
		"empty recorded mode":              {recorded: "", compiledURL: trustTestURL},
		"unknown recorded mode":            {recorded: "invented", compiledURL: trustTestURL},
		"tofu recorded mode":               {recorded: "tofu", compiledURL: trustTestURL},
		"no controller URL":                {recorded: baked},
		"no controller URL, installer CA":  {recorded: pinned, installCA: true},
		"install-pinned, no recorded pin":  {recorded: pinned, installURL: trustTestURL, installCA: true, noPin: true},
		"proven source, other local fault": {recorded: baked, compiledURL: trustTestURL, dirBad: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newAlarmEnv(t, trustSourceCompileBaked)
			resetStartupReasons(t)
			ControllerURL = tc.compiledURL
			e.dirBad.Store(tc.dirBad)
			if installCA := installerCASlot(t, e.f.srv.caPEM); tc.installCA {
				installCA()
			}
			id := e.f.id
			id.TrustMode = tc.recorded
			if tc.noPin {
				id.CAPinFingerprint = ""
			}
			require.NoError(t, saveIdentity(e.f.dir, id))
			latchPath := filepath.Join(e.f.dir, tamperLatchFileName)
			require.NoError(t, os.WriteFile(latchPath, []byte(ackedDowngradeLatch), 0o600))

			code, msg := cpTypes.ReasonCodeTamperTrustDowngrade, tamperMessages[cpTypes.ReasonCodeTamperTrustDowngrade]
			if tc.cleared {
				code, msg = client.ReasonTamperLocked, tamperClearedMessage
			}
			if tc.noIdentity {
				require.NoError(t, os.WriteFile(filepath.Join(e.f.dir, identityFileName), []byte("{not json"), 0o600))
			}
			_, done := e.runSteward(t, tc.installURL, e.cf())
			if tc.noIdentity {
				require.Eventually(t, func() bool { return len(e.sink.written()) > 0 }, 20*time.Second, 20*time.Millisecond,
					"the first link attempt has failed, so the first re-check is done")
				time.Sleep(6 * tamperRecheckInterval)
				gotCode, gotMsg := startupReasonFor(t, tamperReasonComponent)
				assert.Equal(t, code, gotCode)
				assert.Equal(t, msg, gotMsg)
			} else {
				requireAlarmReason(t, e.f.srv, code, msg)
			}
			assert.FileExists(t, latchPath)
			assert.Zero(t, e.connect.Load())
			assertAlive(t, done)
		})
	}
}

// A connect attempt that refuses with a trust downgrade after the clear and the
// restore latches again, and this process never clears that code: a re-check cannot
// see why the attempt refused.
func TestTamperAlarm_TrustDowngrade_ConnectAttemptAfterClearLatchesAgain(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	ControllerURL = trustTestURL
	latchPath := filepath.Join(e.f.dir, tamperLatchFileName)
	require.NoError(t, os.WriteFile(latchPath, []byte(ackedDowngradeLatch), 0o600))
	var attempts atomic.Int32
	cf := connectFuncT(func(context.Context, string, string, TrustSource, string, identity.KeyStore, bool, logging.Logger) (*client.TransportClient, error) {
		attempts.Add(1)
		return nil, checkTrustDowngrade(trustSourceTOFU, "", &StewardIdentity{TrustMode: "install-pinned"})
	})

	_, done := e.runSteward(t, "", cf)
	requireAlarmReason(t, e.f.srv, client.ReasonTamperLocked, tamperClearedMessage)
	assert.Zero(t, attempts.Load())

	sendTamperState(t, e.f.srv, false)
	fault, faultMsg := cpTypes.ReasonCodeTamperTrustDowngrade, tamperMessages[cpTypes.ReasonCodeTamperTrustDowngrade]
	tamperHeartbeat(t, e.f.srv, fault)
	requireAlarmReason(t, e.f.srv, fault, faultMsg)
	assert.False(t, openTamperLatch(e.f.dir, logging.NewNoopLogger()).lockAcknowledged(), "this is a new latch")

	sendTamperState(t, e.f.srv, true)
	require.Eventually(t, func() bool {
		return openTamperLatch(e.f.dir, logging.NewNoopLogger()).lockAcknowledged()
	}, 20*time.Second, 20*time.Millisecond)
	time.Sleep(6 * tamperRecheckInterval)
	code, msg := startupReasonFor(t, tamperReasonComponent)
	assert.Equal(t, fault, code, "the acknowledgement does not clear a code this process raised")
	assert.Equal(t, faultMsg, msg)
	for drained := false; !drained; {
		select {
		case hb := <-e.f.srv.heartbeats:
			assert.NotNil(t, reasonWithCode(hb, fault), "%+v", hb.Reasons)
		default:
			drained = true
		}
	}
	assert.Equal(t, int32(1), attempts.Load(), "the refusal is not retried")
	assertAlive(t, done)
}

// A repair resumed at the start can find a fault of its own. The first report after it
// carries that fault, not the state from before the repair.
func TestTamperAlarm_ResumedRepairFindsFault_FirstReportCarriesIt(t *testing.T) {
	f := newRepairFixture(t, repairFixtureOpts{})
	tamperRecheckInterval = time.Hour
	f.start()
	f.env.dirBad.Store(false)
	f.latch.onController(true)
	f.ctrl.mu.Lock()
	f.ctrl.dropFirst = true
	f.ctrl.onComplete = func() { go f.stop() } // the process ends with the repair unfinished
	f.ctrl.mu.Unlock()
	f.ctrl.allow("repair-resumed")
	f.send(f.request("repair-resumed", requestOpts{}))
	select {
	case <-f.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the first alarm did not stop")
	}
	stopAndDrain(t, f.env.f.srv, func() error { return nil })
	require.FileExists(t, filepath.Join(f.env.f.dir, repairStateFileName), "the repair is recorded for the restart")

	f.ctrl.mu.Lock()
	f.ctrl.onComplete = func() { f.env.dirBad.Store(true) }
	f.ctrl.mu.Unlock()
	f.latch = openTamperLatch(f.env.f.dir, logging.NewLogger("error"))
	require.True(t, f.latch.lockAcknowledged())
	f.start()
	hb := firstHeartbeat(t, f.env.f.srv)
	assert.NotNil(t, reasonWithCode(hb, cpTypes.ReasonCodeTamperDataDir), "%+v", hb.Reasons)
	assert.Nil(t, reasonWithCode(hb, client.ReasonTamperLocked))
}

func TestTamperAlarm_RecheckFault_Transitions(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	latch := openTamperLatch(e.f.dir, logging.NewNoopLogger())
	latch.raise(cpTypes.ReasonCodeTamperDataDir)
	var fault atomic.Pointer[tamperFault]
	alarm := &tamperAlarm{latch: latch, rescan: func() *tamperFault { return fault.Load() }, logger: logging.NewNoopLogger()}

	alarm.publishReason(nil)
	code, _ := startupReasonFor(t, tamperReasonComponent)
	assert.Equal(t, cpTypes.ReasonCodeTamperDataDir, code)

	assert.True(t, alarm.recheckFault())
	alarm.publishReason(nil)
	code, msg := startupReasonFor(t, tamperReasonComponent)
	assert.Equal(t, cpTypes.ReasonCodeTamperDataDir, code, "the controller has not acknowledged the lock")
	assert.Equal(t, tamperUnacknowledgedMessage, msg)
	assert.Equal(t, []string{cpTypes.ReasonCodeTamperDataDir}, latch.codesSnapshot(), "the latch codes are unchanged")

	latch.onController(true)
	alarm.publishReason(nil)
	code, msg = startupReasonFor(t, tamperReasonComponent)
	assert.Equal(t, client.ReasonTamperLocked, code)
	assert.Equal(t, tamperClearedMessage, msg)

	fault.Store(&tamperFault{code: cpTypes.ReasonCodeTamperCAMismatch})
	assert.False(t, alarm.recheckFault())
	alarm.publishReason(nil)
	code, _ = startupReasonFor(t, tamperReasonComponent)
	assert.Equal(t, cpTypes.ReasonCodeTamperDataDir, code, "the first code raised is still the primary")
	assert.Contains(t, latch.codesSnapshot(), cpTypes.ReasonCodeTamperCAMismatch)
}

// A latch that only records a controller lock keeps its own message.
func TestTamperAlarm_ControllerLockOnly_KeepsLockedMessage(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	latch := openTamperLatch(e.f.dir, logging.NewNoopLogger())
	latch.onController(true)
	alarm := &tamperAlarm{latch: latch, rescan: func() *tamperFault { return nil }, logger: logging.NewNoopLogger()}

	alarm.recheckFault()
	alarm.publishReason(nil)
	code, msg := startupReasonFor(t, tamperReasonComponent)
	assert.Equal(t, client.ReasonTamperLocked, code)
	assert.Equal(t, tamperMessages[client.ReasonTamperLocked], msg)
}

// A local fault found after the controller locked the host is reported under its
// own code while it is present, so the controller refuses a restore that could not
// release the latch, and marks the host tampered again after one. The latch file
// keeps the codes in the order they were raised.
func TestTamperAlarm_FaultAfterControllerLock_ReportsFaultCode(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	latch := openTamperLatch(e.f.dir, logging.NewNoopLogger())
	latch.onController(true)
	fault := &tamperFault{code: cpTypes.ReasonCodeTamperDataDir}
	alarm := &tamperAlarm{latch: latch, rescan: func() *tamperFault { return fault }, logger: logging.NewNoopLogger()}

	assert.False(t, alarm.recheckFault())
	latch.onController(false)
	assert.False(t, alarm.tryRelease(nil), "a restore does not release a latch with a live fault")
	alarm.publishReason(nil)
	code, msg := startupReasonFor(t, tamperReasonComponent)
	assert.Equal(t, cpTypes.ReasonCodeTamperDataDir, code)
	assert.Equal(t, tamperMessages[cpTypes.ReasonCodeTamperDataDir], msg)
	assert.Equal(t, []string{client.ReasonTamperLocked, cpTypes.ReasonCodeTamperDataDir},
		openTamperLatch(e.f.dir, logging.NewNoopLogger()).codesSnapshot())

	fault = nil
	assert.True(t, alarm.recheckFault())
	alarm.publishReason(nil)
	code, msg = startupReasonFor(t, tamperReasonComponent)
	assert.Equal(t, client.ReasonTamperLocked, code)
	assert.Equal(t, tamperClearedMessage, msg)
	assert.True(t, alarm.tryRelease(nil), "the restore stands once the fault has cleared")
}

// A fault the last re-check did not see is found when a restore arrives. It is
// reported at once: the controller already shows the host active, and the next
// periodic re-check is an hour away.
func TestTamperAlarm_RestoreMeetsLiveFault_FaultCodeIsReportedAtOnce(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	tamperRecheckInterval = time.Hour
	latch := openTamperLatch(e.f.dir, logging.NewNoopLogger())
	latch.raise(cpTypes.ReasonCodeTamperDataDir)
	latch.onController(true)
	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, client.ReasonTamperLocked)

	// The data directory passed the start-of-run check and is refused from now on.
	e.dirBad.Store(true)
	sendTamperState(t, e.f.srv, false)
	hb := promptHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir, 10*time.Second)
	assert.Equal(t, tamperMessages[cpTypes.ReasonCodeTamperDataDir], reasonWithCode(hb, cpTypes.ReasonCodeTamperDataDir).Message)
	assert.FileExists(t, filepath.Join(e.f.dir, tamperLatchFileName))
	assertAlive(t, done)
	require.NoError(t, stop())
}

// withoutReasonResends makes the alarm send a changed reason once, so a test can
// tell which heartbeat was sent when.
func withoutReasonResends(t *testing.T) {
	t.Helper()
	prev := repairOutcomeResends
	repairOutcomeResends = 0
	t.Cleanup(func() { repairOutcomeResends = prev })
}

// A host that is fixed while its link cannot open, and restored meanwhile, comes
// back without the old fault code: the link announces what the re-check before the
// dial found, and one restore releases the latch.
func TestTamperAlarm_FaultClearedWhileLinkCannotOpen_OneRestoreReleases(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	tamperRecheckInterval = time.Hour
	var storeDir atomic.Pointer[string]
	absent := t.TempDir()
	storeDir.Store(&absent)
	certStoreDirResolver = func() string { return *storeDir.Load() }

	latch := openTamperLatch(e.f.dir, logging.NewNoopLogger())
	latch.raise(cpTypes.ReasonCodeTamperDataDir)
	latch.onController(true)
	var fault atomic.Pointer[tamperFault]
	fault.Store(&tamperFault{code: cpTypes.ReasonCodeTamperDataDir})
	alarm := &tamperAlarm{latch: latch, rescan: func() *tamperFault { return fault.Load() }, logger: logging.NewNoopLogger()}
	ctx, cancel := context.WithCancel(context.Background())
	released := make(chan bool, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ok, _ := alarm.run(ctx)
		released <- ok
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	reported := func() string {
		for _, r := range startupReasons.List() {
			if r.Component == tamperReasonComponent {
				return r.Code
			}
		}
		return ""
	}
	require.Eventually(t, func() bool { return reported() == cpTypes.ReasonCodeTamperDataDir }, 10*time.Second, 5*time.Millisecond)

	fault.Store(nil)
	require.Eventually(t, func() bool { return reported() == client.ReasonTamperLocked }, 10*time.Second, 5*time.Millisecond,
		"the retry of the link re-checks the fault")
	storeDir.Store(&e.f.dir)
	hb := firstHeartbeat(t, e.f.srv)
	require.NotNil(t, reasonWithCode(hb, client.ReasonTamperLocked), "the link opens with %+v", hb.Reasons)

	// The controller sends its state on connect; the host is restored.
	sendTamperState(t, e.f.srv, false)
	select {
	case ok := <-released:
		assert.True(t, ok, "one restore releases the latch")
	case <-time.After(20 * time.Second):
		t.Fatal("the latch was not released")
	}
	assertNoTamperCodeReceived(t, e.f.srv, "the fault cleared before the link opened")
}

// The same for a link that was open and dropped: the state the controller sends when
// the link is back makes the steward re-check before it reports anything.
func TestTamperAlarm_FaultClearedWhileLinkDropped_OneRestoreReleases(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	tamperRecheckInterval = time.Hour
	withoutReasonResends(t)
	latch := openTamperLatch(e.f.dir, logging.NewNoopLogger())
	latch.raise(cpTypes.ReasonCodeTamperDataDir)
	latch.onController(true)
	e.dirBad.Store(true)
	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)
	waitConnected(t, e.f.srv)
	before, ok := e.f.srv.reg.Get(roStewardID)
	require.True(t, ok)
	// The heartbeats of the open link carry the live fault; only later ones count.
	time.Sleep(500 * time.Millisecond)
	for len(e.f.srv.heartbeats) > 0 {
		<-e.f.srv.heartbeats
	}

	before.Evict(status.Error(codes.Unavailable, "link dropped by the test"))
	e.dirBad.Store(false)
	require.Eventually(t, func() bool {
		now, ok := e.f.srv.reg.Get(roStewardID)
		return ok && now != before
	}, 30*time.Second, 5*time.Millisecond, "the link comes back")
	sendTamperState(t, e.f.srv, false)
	requireLatchReleased(t, filepath.Join(e.f.dir, tamperLatchFileName))
	assertNoTamperCodeReceived(t, e.f.srv, "the fault cleared while the link was down")
	assertAlive(t, done)
	require.NoError(t, stop())
}

// A restored host whose latch file cannot be removed stays latched and says so,
// without a tamper code that would undo the restore. It releases by itself once the
// file can be removed.
func TestTamperAlarm_RestoredButLatchNotRemovable_SaysSoAndReleasesLater(t *testing.T) {
	e := newAlarmEnv(t, trustSourceCompileBaked)
	// A directory with an entry cannot be removed by os.Remove on any platform. It
	// is also not a regular file, so the steward starts latched.
	latchPath := filepath.Join(e.f.dir, tamperLatchFileName)
	blocker := filepath.Join(latchPath, "entry")
	require.NoError(t, os.Mkdir(latchPath, 0o700))
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	stop, done := e.runSteward(t, "", e.cf())
	tamperHeartbeat(t, e.f.srv, cpTypes.ReasonCodeTamperDataDir)
	sendTamperState(t, e.f.srv, true)
	hb := promptHeartbeat(t, e.f.srv, client.ReasonTamperLocked, 10*time.Second)
	assert.Equal(t, tamperClearedMessage, reasonWithCode(hb, client.ReasonTamperLocked).Message)

	sendTamperState(t, e.f.srv, false)
	require.Eventually(t, func() bool {
		_, msg := startupReasonFor(t, tamperReasonComponent)
		return msg == tamperReleaseFailedMessage
	}, 10*time.Second, 20*time.Millisecond, "the failed removal is reported")
	// The change is sent as its own heartbeat; earlier reports may still be queued.
	deadline := time.After(10 * time.Second)
	for sent := false; !sent; {
		select {
		case hb := <-e.f.srv.heartbeats:
			for _, r := range hb.Reasons {
				assert.False(t, cpTypes.IsTamperCode(r.Code), "a restored host must not raise the alarm again, but reports %q", r.Code)
			}
			r := reasonWithCode(hb, client.ReasonTamperLocked)
			sent = r != nil && r.Message == tamperReleaseFailedMessage
		case <-deadline:
			t.Fatal("no heartbeat carried the failed removal")
		}
	}
	assert.Zero(t, e.connect.Load(), "the steward stays report-only")
	assertAlive(t, done)

	require.NoError(t, os.Remove(blocker))
	requireLatchReleased(t, latchPath)
	assertNoTamperCodeReceived(t, e.f.srv, "the acknowledged latch was restored")
	require.NoError(t, stop())
}

// A new lock ends the restore the failed removal belonged to, so the next restore
// is not announced with the old failure.
func TestTamperLatch_NewLockForgetsTheFailedRemoval(t *testing.T) {
	dir := t.TempDir()
	latchPath := filepath.Join(dir, tamperLatchFileName)
	require.NoError(t, os.Mkdir(latchPath, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(latchPath, "entry"), nil, 0o600))
	l := openTamperLatch(dir, logging.NewNoopLogger())
	l.onController(true)
	l.onController(false)
	require.Error(t, l.release())
	assert.True(t, l.isLatched(), "the latch holds while its file is there")
	assert.True(t, l.restoredButHeld())

	l.onController(true)
	l.onController(false)
	assert.False(t, l.restoredButHeld())
}

// A repair that cleared the fault reports its outcome without the old fault code.
// The controller trusts a repaired host again only on such a heartbeat, and the
// next periodic re-check is an hour away.
func TestTamperAlarm_RepairClearsFault_FaultCodeIsDroppedAtOnce(t *testing.T) {
	f := newRepairFixture(t, repairFixtureOpts{})
	tamperRecheckInterval = time.Hour
	// The fault is live until the repair itself resets the rights.
	f.env.dirBad.Store(true)
	takeOver := repairTakeOver
	repairTakeOver = func(roots []string) (security.TakeoverReport, error) {
		f.env.dirBad.Store(false)
		return takeOver(roots)
	}
	f.start()
	tamperHeartbeat(t, f.env.f.srv, cpTypes.ReasonCodeTamperDataDir)
	sendTamperState(t, f.env.f.srv, true)

	f.ctrl.allow("repair-clears")
	f.send(f.request("repair-clears", requestOpts{}))
	deadline := time.After(30 * time.Second)
	for {
		select {
		case hb := <-f.env.f.srv.heartbeats:
			completed, tamperCode := false, false
			for _, r := range hb.Reasons {
				completed = completed || r.Code == cpTypes.ReasonCodeRepairCompleted
				tamperCode = tamperCode || cpTypes.IsTamperCode(r.Code)
			}
			if completed && !tamperCode && reasonWithCode(hb, client.ReasonTamperLocked) != nil {
				return
			}
		case <-deadline:
			t.Fatal("no heartbeat carried repair.completed with tamper.locked and no tamper code")
		}
	}
}

// startupReasonFor returns the code and message the process-wide startup reasons
// hold for component.
func startupReasonFor(t *testing.T, component string) (code, msg string) {
	t.Helper()
	for _, r := range startupReasons.List() {
		if r.Component == component {
			return r.Code, r.Message
		}
	}
	t.Fatalf("no startup reason for component %q", component)
	return "", ""
}

// linkOpenTimes records how long report-only links in this test process took
// to open. A link that opens slowly still passes until it outlasts a
// registration wait, so a passing CI run says nothing about how close it came;
// TestMain prints these times as one GitHub Actions notice (ciNotice), so every
// CI run of the package that ends normally shows them. Recording only: nothing
// waits on it. Every time ends at a ControlChannel handler entry on the test
// server (linkClock); a link that never opens records nothing, and the test
// that waited for it fails and is annotated (ciReportOnFailure).
var linkOpenTimes = &linkOpenLog{}

// Kinds of link-open time linkOpenTimes records.
const (
	// linkOpenAlarm runs from repairFixture.start starting the tamper alarm to
	// its link's ControlChannel handler entry. It includes any retry wait of an
	// alarm whose first dial failed.
	linkOpenAlarm = "alarm start to ControlChannel entry"
	// linkOpenConnectRO runs from connectRO's connect call to the link's
	// ControlChannel handler entry.
	linkOpenConnectRO = "connectRO call to ControlChannel entry"
	// linkOpenRedial runs from the last open link on a test server closing to
	// the next link's ControlChannel handler entry, when no open was announced
	// (as when the alarm redials after a repair closes its link). It includes
	// any wait between the close and the next dial.
	linkOpenRedial = "link close to next ControlChannel entry"
)

// linkOpenLog is a concurrency-safe record of link-open durations by kind.
type linkOpenLog struct {
	mu      sync.Mutex
	samples map[string][]time.Duration
}

func (l *linkOpenLog) record(kind string, d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.samples == nil {
		l.samples = map[string][]time.Duration{}
	}
	l.samples[kind] = append(l.samples[kind], d)
}

// summary returns one "<kind> n=<count> median=<d> max=<d>" part per kind,
// in kind order and joined by "; ", or "" when nothing was recorded. The
// median of an even count is the upper of the two middle values.
func (l *linkOpenLog) summary() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	kinds := make([]string, 0, len(l.samples))
	for k := range l.samples {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		d := append([]time.Duration(nil), l.samples[k]...)
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		parts = append(parts, fmt.Sprintf("%s n=%d median=%s max=%s", k, len(d),
			d[len(d)/2].Round(time.Millisecond), d[len(d)-1].Round(time.Millisecond)))
	}
	return strings.Join(parts, "; ")
}

// ciNotice writes the summary to w as a GitHub Actions notice command, so the
// check run's annotations carry it. It writes nothing outside GitHub Actions
// or when nothing was recorded.
func (l *linkOpenLog) ciNotice(w io.Writer) {
	if s := l.summary(); s != "" {
		ciCommandLine(w, "notice", "cmd/steward report-only link open times ("+runtime.GOOS+")", s)
	}
}

// linkClock times link opens on one test server from its ControlChannel
// handler entries and returns. A link is open from entry to return.
type linkClock struct {
	mu       sync.Mutex
	active   int       // ControlChannel handlers running
	openFrom time.Time // when an announced open started; zero when none is pending
	openKind string
	closedAt time.Time // when the last open link closed; zero while one is open
}

// expectOpen announces that a client starts opening a link at now: the next
// handler entry is recorded as kind, timed from now.
func (c *linkClock) expectOpen(kind string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.openFrom, c.openKind = now, kind
}

// entered notes a handler entry at now and returns the time to record, if
// any: an announced open's, else, when no other link is open, the time since
// the last one closed.
func (c *linkClock) entered(now time.Time) (kind string, d time.Duration, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active++
	switch {
	case !c.openFrom.IsZero():
		kind, d, ok = c.openKind, now.Sub(c.openFrom), true
		c.openFrom = time.Time{}
	case c.active == 1 && !c.closedAt.IsZero():
		kind, d, ok = linkOpenRedial, now.Sub(c.closedAt), true
	}
	c.closedAt = time.Time{}
	return kind, d, ok
}

// returned notes a handler return at now.
func (c *linkClock) returned(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active--
	if c.active == 0 {
		c.closedAt = now
	}
}

//duplication:justified features/steward/launcherupdate/ci_annotate_windows_test.go -- test-only helpers per package (Go test helpers cannot be shared across packages without a new exported package); here the command line takes its writer so a test can read it, and escapes a title in one pass (the original escapes the "%" of its own %3A again)

// ciCommandLine writes a workflow command of level (error, notice) with title
// and msg to w on GitHub Actions and does nothing elsewhere.
func ciCommandLine(w io.Writer, level, title, msg string) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return
	}
	// One replacer per field, so an escape's own "%" is never escaped again.
	escapeMsg := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	escapeTitle := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
	_, _ = fmt.Fprintf(w, "::%s title=%s::%s\n", level, escapeTitle.Replace(title), escapeMsg.Replace(msg))
}

// ciReported holds the tests ciReportOnFailure already registered.
var ciReported sync.Map

// ciReportOnFailure annotates the test's name when it ends failed, so the
// check run's annotations name a failed test. Calling it more than once for a
// test registers one report.
func ciReportOnFailure(t testing.TB) {
	if _, dup := ciReported.LoadOrStore(t, true); dup {
		return
	}
	t.Cleanup(func() {
		if t.Failed() {
			ciCommandLine(os.Stdout, "error", t.Name(), t.Name()+": failed")
		}
	})
}

func TestLinkOpenLog_SummaryGivesCountMedianAndMaxPerKind(t *testing.T) {
	var l linkOpenLog
	assert.Empty(t, l.summary(), "nothing recorded, nothing to say")

	for _, ms := range []int{300, 100, 200} {
		l.record(linkOpenConnectRO, time.Duration(ms)*time.Millisecond)
	}
	// An even count: the median is the upper middle value.
	l.record(linkOpenAlarm, 1500*time.Millisecond)
	l.record(linkOpenAlarm, 500*time.Millisecond)

	assert.Equal(t, linkOpenAlarm+" n=2 median=1.5s max=1.5s; "+linkOpenConnectRO+" n=3 median=200ms max=300ms", l.summary())
}

func TestLinkOpenLog_CINoticeOnlyInGitHubActions(t *testing.T) {
	var l linkOpenLog
	l.record(linkOpenRedial, 250*time.Millisecond)

	t.Setenv("GITHUB_ACTIONS", "")
	var out strings.Builder
	l.ciNotice(&out)
	assert.Empty(t, out.String(), "no notice outside GitHub Actions")

	t.Setenv("GITHUB_ACTIONS", "true")
	l.ciNotice(&out)
	assert.Equal(t, "::notice title=cmd/steward report-only link open times ("+runtime.GOOS+")::"+linkOpenRedial+" n=1 median=250ms max=250ms\n", out.String())

	var empty linkOpenLog
	out.Reset()
	empty.ciNotice(&out)
	assert.Empty(t, out.String(), "no notice when no link opened")
}

func TestCICommandLine_EscapesTitleAndMessage(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	var out strings.Builder
	ciCommandLine(&out, "error", "Test/a:b,c", "50% done\r\nnext")
	assert.Equal(t, "::error title=Test/a%3Ab%2Cc::50%25 done%0D%0Anext\n", out.String())
}

func TestLinkClock_TimesAnnouncedOpensAndRedials(t *testing.T) {
	var c linkClock
	t0 := time.Now()
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }

	_, _, ok := c.entered(at(0))
	assert.False(t, ok, "an unannounced first link has nothing to be timed from")
	c.returned(at(10))

	c.expectOpen(linkOpenAlarm, at(100))
	kind, d, ok := c.entered(at(400))
	require.True(t, ok)
	assert.Equal(t, linkOpenAlarm, kind)
	assert.Equal(t, 300*time.Millisecond, d, "an announced open is timed from its announcement")
	c.returned(at(500))

	kind, d, ok = c.entered(at(550))
	require.True(t, ok)
	assert.Equal(t, linkOpenRedial, kind)
	assert.Equal(t, 50*time.Millisecond, d, "an unannounced open is timed from the last close")

	_, _, ok = c.entered(at(600))
	assert.False(t, ok, "a link opening while another is open is not a redial")
	c.returned(at(700))
	c.returned(at(800))
	kind, d, ok = c.entered(at(900))
	require.True(t, ok)
	assert.Equal(t, linkOpenRedial, kind)
	assert.Equal(t, 100*time.Millisecond, d, "timed from when the last open link closed")
}
