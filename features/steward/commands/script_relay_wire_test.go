// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// Script API relay, steward half, end to end: a real Handler with a real
// verifier runs a signed library script through the real executor and relay. The
// test plays the controller only at the transport seam: it reads each
// relay_request event after the wire conversion and answers with a signed
// relay_response that goes through the same proto round trip as a real command,
// so the steward sees decoded params (sequence and status as float64).

// relayAnswer is the test controller's answer to one relayed request.
type relayAnswer struct {
	status int
	body   string
}

// relaySeenRequest is one relayed request as the test controller received it.
type relaySeenRequest struct {
	method   string
	path     string
	body     string
	bodyOK   bool
	sequence interface{}
}

type relayWireFx struct {
	t         *testing.T
	helperDir string // the handler's ScriptHelperDir
	signer    signature.Signer
	key       *rsa.PrivateKey
	h         *Handler
	answers   map[string]relayAnswer // by request path

	mu       sync.Mutex
	events   []*cpTypes.Event
	requests []relaySeenRequest
	answered int
}

func newRelayWireFx(t *testing.T, answers map[string]relayAnswer) *relayWireFx {
	t.Helper()
	return newRelayWireFxIn(t, answers, t.TempDir())
}

// newRelayWireFxIn is newRelayWireFx with the handler's ScriptHelperDir set to
// helperDir (a test that runs the script as another account needs a base that
// account can traverse).
func newRelayWireFxIn(t *testing.T, answers map[string]relayAnswer, helperDir string) *relayWireFx {
	t.Helper()
	signer, verifier := newTestSignerVerifier(t)
	key := sigTestRSAKey(t)
	fx := &relayWireFx{t: t, signer: signer, key: key, answers: answers, helperDir: helperDir}
	h, err := New(&Config{
		StewardID:       "steward-test",
		ScriptHelperDir: fx.helperDir,
		OnStatus:        fx.onStatus,
		Logger:          newTestLogger(t),
		Verifier:        verifier,
		ReplayWindow:    5 * time.Minute,
		SigningConfig: script.ModuleSigningConfig{
			TrustMode: script.TrustModeTrustedKeys,
			TrustedKeys: []script.TrustedKeyEntry{{
				Name:       "library-signing-key",
				Thumbprint: computeThumbprintFromPEM(sigTestPubKeyPEM(key)),
			}},
		},
	})
	require.NoError(t, err)
	h.RegisterExecuteScriptHandler()
	h.RegisterRelayResponseHandler()
	fx.h = h
	t.Cleanup(h.Wait)
	return fx
}

// wire signs cmd as the controller does and passes it through the transport's
// encode and decode.
func (fx *relayWireFx) wire(cmd *cpTypes.Command) (*cpTypes.SignedCommand, error) {
	sc, err := cpTypes.SignCommand(cmd, fx.signer)
	if err != nil {
		return nil, err
	}
	got := grpc.SignedCommandFromProto(grpc.SignedCommandToProto(sc))
	if got == nil {
		return nil, fmt.Errorf("wire round trip returned nil")
	}
	return got, nil
}

// wireDetails passes event details through the transport's string-map
// conversion. Event details and command params use the same conversion pair
// (interfaceMapToStringMap / stringMapToInterfaceMap); the event converters are
// unexported, so the details travel as the params of an unsigned command.
func wireDetails(details map[string]interface{}) map[string]interface{} {
	sc := &cpTypes.SignedCommand{Command: cpTypes.Command{ID: "details", Type: cpTypes.CommandRelayResponse, Params: details}}
	return grpc.SignedCommandFromProto(grpc.SignedCommandToProto(sc)).Command.Params
}

func (fx *relayWireFx) onStatus(_ context.Context, e *cpTypes.Event) {
	fx.mu.Lock()
	fx.events = append(fx.events, e)
	fx.mu.Unlock()
	if e.Type == cpTypes.EventRelayRequest {
		fx.answerRelay(e)
	}
}

// answerRelay is the test controller: it records the request and sends the
// configured answer back as a relay_response command.
func (fx *relayWireFx) answerRelay(e *cpTypes.Event) {
	d := wireDetails(e.Details)
	body, bodyOK := cpTypes.DecodeRelayBody(d["body"])
	req := relaySeenRequest{sequence: d["sequence"], bodyOK: bodyOK, body: string(body)}
	req.method, _ = d["method"].(string)
	req.path, _ = d["path"].(string)

	fx.mu.Lock()
	fx.requests = append(fx.requests, req)
	fx.answered++
	n := fx.answered
	fx.mu.Unlock()

	answer, ok := fx.answers[req.path]
	if !ok {
		answer = relayAnswer{status: 404, body: `{"error":"no such path in test"}`}
	}
	resp := &cpTypes.Command{
		ID:        fmt.Sprintf("relay-resp-%d", n),
		Type:      cpTypes.CommandRelayResponse,
		StewardID: "steward-test",
		Timestamp: time.Now(),
		Params: map[string]interface{}{
			"execution_id": d["execution_id"],
			"sequence":     d["sequence"],
			"status":       answer.status,
			"headers":      map[string]interface{}{"Content-Type": "application/json", "X-Not-Forwarded": "1"},
			"body":         cpTypes.EncodeRelayBody([]byte(answer.body)),
		},
	}
	sc, err := fx.wire(resp)
	if err != nil {
		fx.t.Errorf("test controller: wire relay_response: %v", err)
		return
	}
	if err := fx.h.HandleCommand(context.Background(), sc); err != nil {
		fx.t.Errorf("test controller: steward refused relay_response: %v", err)
	}
}

// run sends a signed library-script execute_script command for content through
// the wire and returns the EventScriptCompleted, failing with every event's
// details when the run did not complete.
func (fx *relayWireFx) run(t *testing.T, shell, content, execID string) *cpTypes.Event {
	t.Helper()
	return fx.runWith(t, shell, content, execID, nil)
}

// runWith is run with extra command params (for example execution_context).
func (fx *relayWireFx) runWith(t *testing.T, shell, content, execID string, extra map[string]interface{}) *cpTypes.Event {
	t.Helper()
	cmd := &cpTypes.Command{
		ID:        "cmd-" + execID,
		Type:      cpTypes.CommandExecuteScript,
		StewardID: "steward-test",
		Timestamp: time.Now(),
		Params: map[string]interface{}{
			"execution_id":         execID,
			"script_content":       base64.StdEncoding.EncodeToString([]byte(content)),
			"shell":                shell,
			"script_id":            "relay-library-script",
			"required_api_scope":   []string{"read:inventory"},
			"timeout_seconds":      120,
			"signature_algorithm":  "rsa-sha256",
			"signature_value":      sigTestSignRSASHA256(t, fx.key, []byte(content)),
			"signature_public_key": sigTestPubKeyPEM(fx.key),
		},
	}
	for k, v := range extra {
		cmd.Params[k] = v
	}
	sc, err := fx.wire(cmd)
	require.NoError(t, err)
	require.NoError(t, fx.h.HandleCommand(context.Background(), sc))
	fx.h.Wait()

	completed := firstEventOfType(fx.snapshotEvents(), cpTypes.EventScriptCompleted)
	require.NotNil(t, completed, "script run must complete; events:\n%s", fx.describeEvents())
	return completed
}

// runAsync starts runWith in a goroutine. The channel always receives one
// value: the completed event, or nil when the run failed the test (FailNow ends
// the goroutine) so a waiter never blocks forever.
func (fx *relayWireFx) runAsync(t *testing.T, shell, content, execID string, extra map[string]interface{}) <-chan *cpTypes.Event {
	done := make(chan *cpTypes.Event, 1)
	go func() {
		var ev *cpTypes.Event
		defer func() { done <- ev }()
		ev = fx.runWith(t, shell, content, execID, extra)
	}()
	return done
}

// awaitRun waits for the event runAsync delivers and fails the test when the run
// failed or took longer than limit.
func awaitRun(t *testing.T, done <-chan *cpTypes.Event, limit time.Duration) *cpTypes.Event {
	t.Helper()
	select {
	case ev := <-done:
		require.NotNil(t, ev, "the script run failed before it completed")
		return ev
	case <-time.After(limit):
		t.Fatalf("the script run did not complete within %s", limit)
		return nil
	}
}

func (fx *relayWireFx) snapshotEvents() []*cpTypes.Event {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return append([]*cpTypes.Event(nil), fx.events...)
}

func (fx *relayWireFx) seenRequests() []relaySeenRequest {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return append([]relaySeenRequest(nil), fx.requests...)
}

// describeEvents renders every event for a failure message: the CI log is the
// only place a failing run on a remote runner can be debugged from.
func (fx *relayWireFx) describeEvents() string {
	var b strings.Builder
	for _, e := range fx.snapshotEvents() {
		fmt.Fprintf(&b, "- %s command=%s details=%v\n", e.Type, e.CommandID, e.Details)
	}
	return b.String()
}

// scriptOutput renders a completed run's exit code, stdout and stderr, plus the
// requests the test controller saw, for failure messages.
func (fx *relayWireFx) scriptOutput(completed *cpTypes.Event) string {
	return fmt.Sprintf("exit_code=%v\n--- stdout ---\n%v\n--- stderr ---\n%v\n--- requests seen ---\n%+v",
		completed.Details["exit_code"], completed.Details["stdout"], completed.Details["stderr"], fx.seenRequests())
}

// requireSeenRequest asserts the i-th relayed request carried method, path and
// body, and that its params went through the transport decode.
func (fx *relayWireFx) requireSeenRequest(t *testing.T, i int, method, path, body, output string) {
	t.Helper()
	reqs := fx.seenRequests()
	require.Greater(t, len(reqs), i, "test controller must see request %d\n%s", i+1, output)
	got := reqs[i]
	require.IsType(t, float64(0), got.sequence, "sequence must arrive decoded as float64 over the wire\n%s", output)
	require.Equal(t, float64(i+1), got.sequence, output)
	require.Equal(t, method, got.method, output)
	require.Equal(t, path, got.path, output)
	require.True(t, got.bodyOK, "request body must arrive in the b64: form\n%s", output)
	require.Equal(t, body, got.body, output)
}

// TestScriptRelay_StartFailureIsReported proves a library script whose relay
// cannot be opened is reported as EventCommandFailed and never run.
func TestScriptRelay_StartFailureIsReported(t *testing.T) {
	fx := newRelayWireFx(t, nil)
	content := echoScriptBody("must-not-run")
	cmd := &cpTypes.Command{
		ID:        "cmd-relay-start-fail",
		Type:      cpTypes.CommandExecuteScript,
		StewardID: "steward-test",
		Timestamp: time.Now(),
		Params: map[string]interface{}{
			"script_content":       base64.StdEncoding.EncodeToString([]byte(content)),
			"shell":                platformShell(),
			"script_id":            "relay-library-script",
			"required_api_scope":   []string{"read:inventory"},
			"signature_algorithm":  "rsa-sha256",
			"signature_value":      sigTestSignRSASHA256(t, fx.key, []byte(content)),
			"signature_public_key": sigTestPubKeyPEM(fx.key),
		},
	}
	sc, err := fx.wire(cmd)
	require.NoError(t, err)
	require.NoError(t, fx.h.HandleCommand(context.Background(), sc))
	fx.h.Wait()

	events := fx.snapshotEvents()
	require.Nil(t, firstEventOfType(events, cpTypes.EventScriptCompleted), fx.describeEvents())
	failed := firstEventOfType(events, cpTypes.EventCommandFailed)
	require.NotNil(t, failed, fx.describeEvents())
	require.Equal(t, "cmd-relay-start-fail", failed.CommandID)
	// A fixed text: the local cause (a temp path, a UID) stays in the steward log.
	require.Equal(t, "relay start failed", failed.Details["error"], fx.describeEvents())
}

// TestScriptRelay_LoggedInUserUnresolvedFailsBeforeRelay proves a logged_in_user
// library script whose session user cannot be resolved is reported failed by
// the handler, which resolves the user once for both the relay and the
// executor, before any relay is opened or script run.
func TestScriptRelay_LoggedInUserUnresolvedFailsBeforeRelay(t *testing.T) {
	if _, err := script.ResolveExecutionUser(script.ExecutionContextLoggedInUser); err == nil {
		t.Skip("a console user is logged in on this host; the unresolved-user path cannot be exercised")
	}
	fx := newRelayWireFx(t, nil)
	content := echoScriptBody("must-not-run")
	cmd := &cpTypes.Command{
		ID:        "cmd-relay-no-user",
		Type:      cpTypes.CommandExecuteScript,
		StewardID: "steward-test",
		Timestamp: time.Now(),
		Params: map[string]interface{}{
			"execution_id":         "exec-relay-no-user",
			"execution_context":    "logged_in_user",
			"script_content":       base64.StdEncoding.EncodeToString([]byte(content)),
			"shell":                platformShell(),
			"script_id":            "relay-library-script",
			"required_api_scope":   []string{"read:inventory"},
			"signature_algorithm":  "rsa-sha256",
			"signature_value":      sigTestSignRSASHA256(t, fx.key, []byte(content)),
			"signature_public_key": sigTestPubKeyPEM(fx.key),
		},
	}
	sc, err := fx.wire(cmd)
	require.NoError(t, err)
	require.NoError(t, fx.h.HandleCommand(context.Background(), sc))
	fx.h.Wait()

	events := fx.snapshotEvents()
	require.Nil(t, firstEventOfType(events, cpTypes.EventScriptCompleted), fx.describeEvents())
	failed := firstEventOfType(events, cpTypes.EventCommandFailed)
	require.NotNil(t, failed, fx.describeEvents())
	errText, _ := failed.Details["error"].(string)
	require.True(t, strings.HasPrefix(errText, "failed to apply execution context: "), fx.describeEvents())
	_, registered := fx.h.relays.Load("exec-relay-no-user")
	require.False(t, registered, "no relay is opened for a run that cannot start")
}
