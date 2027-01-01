// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	scriptrelay "github.com/cfgis/cfgms/features/steward/script_relay"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// Full-chain tests of the script API relay: the steward's real relay listener and
// shell helper on one side, the real REST server behind the real RelayHandler on
// the other, joined by a control plane provider pair. Events and commands are
// JSON round-tripped on the way, as the transport does (numbers become float64).

const chainTenant = "msp-a"

// relayChain is one execution's relay, wired to the controller side.
type relayChain struct {
	env     *relayScopeEnv
	device  string // the registered steward of chainTenant
	relay   *scriptrelay.Relay
	execID  string
	mu      sync.Mutex
	answers []*cpTypes.Command // relay_response commands the steward received
}

// jsonRoundTrip copies v through JSON, as the transport does.
func jsonRoundTrip(t *testing.T, v, out interface{}) {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, out))
}

// newRelayChain builds the controller side (REST server, run manager, relay
// handler subscribed on a server-mode memory provider) and the steward side (a
// relay for execID whose events go out over the client-mode provider and whose
// relay_response commands are delivered back to it). terms, when non-nil, stamps
// the relay_response.
func newRelayChain(t *testing.T, execID string, terms RelayTermSource) *relayChain {
	t.Helper()
	ctx := context.Background()
	env := newRelayScopeEnv(t)
	env.srv.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{chainTenant: {testRootTenantID, chainTenant}}))
	env.srv.SetAssurancePolicyStore(newTestAssurancePolicyStore())

	bus := memory.NewBus()
	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() { _ = server.Stop(context.Background()) })
	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": env.stewards[chainTenant]}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	handler := NewRelayHandler(server, env.runs, env.srv.GetRouter(), nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(env.state.lockdown)
	handler.SetRunPermissionFilter(env.srv)
	handler.SetRunOriginChecker(env.srv)
	if terms != nil {
		handler.SetTermSource(terms)
	}
	require.NoError(t, handler.Start(ctx))

	c := &relayChain{env: env, device: env.stewards[chainTenant], execID: execID}
	relay, err := scriptrelay.NewRelay(execID, c.device, nil, func(ctx context.Context, e *cpTypes.Event) {
		var wire cpTypes.Event
		jsonRoundTrip(t, e, &wire)
		_ = client.PublishEvent(ctx, &wire)
	}, logging.NewNoopLogger())
	require.NoError(t, err)
	c.relay = relay
	require.NoError(t, client.SubscribeCommands(ctx, c.device, func(_ context.Context, sc *cpTypes.SignedCommand) error {
		if sc.Command.Type != cpTypes.CommandRelayResponse {
			return nil
		}
		var wire cpTypes.Command
		jsonRoundTrip(t, sc.Command, &wire)
		c.mu.Lock()
		c.answers = append(c.answers, &wire)
		c.mu.Unlock()
		relay.DeliverRelayResponse(&wire)
		return nil
	}))
	// The relay serves one process tree; the chain's scripts are started by the
	// test process (chainScriptRoot).
	relay.ScriptStarted(chainScriptRoot(t))
	relay.Start(ctx)
	t.Cleanup(relay.Stop)
	return c
}

func (c *relayChain) received() []*cpTypes.Command {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*cpTypes.Command(nil), c.answers...)
}

// grant records the run's grant for device chainDevice in tenant chainTenant.
func (c *relayChain) grant(t *testing.T, scope ...string) {
	t.Helper()
	require.NoError(t, c.env.runs.CreateGrant(c.device, chainTenant, c.execID, scope, time.Hour, c.env.originIn(t, chainTenant)))
}

// endGrant ends the run's grant the way run completion does.
func (c *relayChain) endGrant(t *testing.T) {
	t.Helper()
	require.NoError(t, c.env.runs.EndGrant(c.device, c.execID))
}

func writeChainScript(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

// helperEnviron returns the environment the steward gives a script of shell
// that uses the relay: the test's own environment plus the relay's
// CFGMS_API_SOCKET and the helper's search-path entry. The script text is never
// changed. The relay removes the helper directory when it stops.
func (c *relayChain) helperEnviron(t *testing.T, shell script.ShellType) []string {
	t.Helper()
	add, err := c.relay.InstallHelper(shell, t.TempDir(), os.Environ())
	require.NoError(t, err)
	env := os.Environ()
	for k, v := range add {
		env = append(env, k+"="+v)
	}
	return env
}

// runChainScript runs interpreter with args in env and returns its output.
func runChainScript(t *testing.T, env []string, interpreter string, args ...string) string {
	t.Helper()
	cmd := exec.Command(interpreter, args...) // #nosec G204 -- interpreter from PATH, test-owned script file
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return string(out)
}

// answeredStatuses returns the HTTP status of every relay_response the steward
// received, in order.
func (c *relayChain) answeredStatuses() []float64 {
	var out []float64
	for _, a := range c.received() {
		status, _ := a.Params["status"].(float64)
		out = append(out, status)
	}
	return out
}

// bashScript calls a permitted route, one outside the grant, then reports the
// return code the helper gave for each (0 below HTTP 400, 22 from 400).
const chainBashScript = `
cfgms_api GET /api/v1/stewards >/dev/null
echo "permitted=$?"
cfgms_api GET /api/v1/runs >/dev/null
echo "outside=$?"
`

func TestRelayChain_BashHelper_GrantBoundsTheCalls(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("bash helper chain runs on Linux and macOS; the PowerShell chain covers Windows")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed; the bash helper cannot run")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed; the bash helper needs curl --unix-socket")
	}
	c := newRelayChain(t, "exec-chain-bash", nil)
	c.grant(t, "steward:list")
	scriptPath := writeChainScript(t, "chain.sh", chainBashScript)
	env := c.helperEnviron(t, script.ShellBash)

	out := runChainScript(t, env, bash, scriptPath)
	assert.Contains(t, out, "permitted=0", "a route the grant covers is served")
	assert.Contains(t, out, "outside=22", "a route outside the grant is refused")
	assert.Equal(t, []float64{200, 403}, c.answeredStatuses())

	// After the run ends the grant is gone: the same permitted call is refused.
	c.endGrant(t)
	out = runChainScript(t, env, bash, scriptPath)
	assert.Contains(t, out, "permitted=22", "an ended grant serves nothing")
	assert.Contains(t, out, "outside=22")
	assert.Equal(t, []float64{200, 403, 403, 403}, c.answeredStatuses())
}

const chainPowerShellScript = `
$ErrorActionPreference = 'Stop'
try { Invoke-CfgApi -Method GET -Path '/api/v1/stewards' | Out-Null } catch { }
Write-Output ('permitted=' + $global:CfgApiStatus)
try { Invoke-CfgApi -Method GET -Path '/api/v1/runs' | Out-Null } catch { }
Write-Output ('outside=' + $global:CfgApiStatus)
`

func TestRelayChain_PowerShellHelper_GrantBoundsTheCalls(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the PowerShell helper chain runs on Windows, where the relay is a named pipe and PowerShell 5.1 is present")
	}
	shell := script.ShellPwsh
	ps, err := exec.LookPath("pwsh")
	if err != nil {
		shell = script.ShellPowerShell
		ps, err = exec.LookPath("powershell")
	}
	require.NoError(t, err, "PowerShell must be installed on a Windows runner")
	c := newRelayChain(t, "exec-chain-ps", nil)
	c.grant(t, "steward:list")
	scriptPath := writeChainScript(t, "chain.ps1", chainPowerShellScript)
	env := c.helperEnviron(t, shell)
	run := func() string {
		return runChainScript(t, env, ps, "-NoProfile", "-NonInteractive", "-File", scriptPath)
	}

	out := run()
	assert.Contains(t, out, "permitted=200")
	assert.Contains(t, out, "outside=403")
	c.endGrant(t)
	out = run()
	assert.Contains(t, out, "permitted=403")
}

// fixedTerm is a term source holding one value.
type fixedTerm uint64

func (f fixedTerm) GetTerm() uint64 { return uint64(f) }

func TestRelayChain_ResponseCarriesTheCurrentTerm(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("uses the bash helper; the term is stamped by the handler on every platform and asserted on Linux and macOS")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	c := newRelayChain(t, "exec-chain-term", fixedTerm(7))
	c.grant(t, "steward:list")
	scriptPath := writeChainScript(t, "term.sh", chainBashScript)
	runChainScript(t, c.helperEnviron(t, script.ShellBash), bash, scriptPath)

	answers := c.received()
	require.Len(t, answers, 2)
	for _, a := range answers {
		assert.Equal(t, cpTypes.CommandRelayResponse, a.Type)
		assert.Equal(t, uint64(7), a.Term, "every relay_response is stamped with the current term")
	}
}

// TestRelayHandler_OversizedAnswerIs502 proves an answer the steward would refuse
// for its size is answered as a short 502 relay_response instead.
func TestRelayHandler_OversizedAnswerIs502(t *testing.T) {
	cp := &recordingControlPlane{}
	big := make([]byte, maxRelayResponseParamsBytes)
	h := NewRelayHandler(cp, newRelayRunManager(t), newRelayTestHandler(), nil, logging.NewNoopLogger())
	h.SetLockdownChecker(newRelayStewardState(t, "dev-1").lockdown)

	require.NoError(t, h.sendRelayResponse(context.Background(), "dev-1", "exec-big", 1, http.StatusOK, nil, big))
	cmds := cp.SentCommands()
	require.Len(t, cmds, 1)
	p := cmds[0].Command.Params
	assert.Equal(t, float64(http.StatusBadGateway), p["status"])
	body, ok := cpTypes.DecodeRelayBody(p["body"])
	require.True(t, ok)
	assert.Less(t, len(body), 100, "the 502 body is short")
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(raw), maxRelayResponseParamsBytes)

	// An answer that fits is passed through as it is.
	require.NoError(t, h.sendRelayResponse(context.Background(), "dev-1", "exec-big", 2, http.StatusOK, nil, []byte(strings.Repeat("a", 1000))))
	cmds = cp.SentCommands()
	require.Len(t, cmds, 2)
	assert.Equal(t, float64(http.StatusOK), cmds[1].Command.Params["status"])
}

func TestRelayHandler_BodyMustBeInRelayForm(t *testing.T) {
	cp := &recordingControlPlane{}
	h := NewRelayHandler(cp, newRelayRunManager(t), newRelayTestHandler(), nil, logging.NewNoopLogger())
	h.SetLockdownChecker(newRelayStewardState(t, "dev-1").lockdown)
	h.SetRunPermissionFilter(relayRuleServer())
	require.NoError(t, h.Start(context.Background()))
	ev := func(body interface{}) *cpTypes.Event {
		return &cpTypes.Event{Type: cpTypes.EventRelayRequest, StewardID: "dev-1", Timestamp: time.Now(),
			Details: map[string]interface{}{"execution_id": "e", "sequence": float64(1), "method": "POST", "path": "/api/v1/runs", "body": body}}
	}
	require.NoError(t, h.handleRelayEvent(context.Background(), ev("e30=")))      // plain base64, no prefix
	require.NoError(t, h.handleRelayEvent(context.Background(), ev(float64(12)))) // a number the transport decoded
	for _, c := range cp.SentCommands() {
		assert.Equal(t, float64(http.StatusBadRequest), c.Command.Params["status"])
	}
	require.Len(t, cp.SentCommands(), 2)
}
