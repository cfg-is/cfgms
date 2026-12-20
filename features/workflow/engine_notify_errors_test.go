// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

const (
	notifyPathToken  = "PATHTOKEN-6490-abcdef"
	notifyQueryToken = "QUERYTOKEN-6490-123456"
)

func waitExecution(t *testing.T, exec *WorkflowExecution) {
	t.Helper()
	select {
	case <-exec.Done:
	case <-time.After(90 * time.Second):
		t.Fatal("the workflow did not finish")
	}
}

// assertNoTokenAnywhere marshals everything the engine keeps about the execution (step
// results, error, error details, trace, variables) and checks neither token is in it.
func assertNoTokenAnywhere(t *testing.T, exec *WorkflowExecution, tokens ...string) {
	t.Helper()
	raw, err := json.Marshal(exec)
	require.NoError(t, err)
	for _, tok := range tokens {
		assert.NotContains(t, string(raw), tok)
		assert.NotContains(t, exec.Error, tok)
		if exec.ErrorDetails != nil {
			assert.NotContains(t, fmt.Sprintf("%+v", *exec.ErrorDetails), tok)
		}
		for name, res := range exec.StepResults {
			assert.NotContains(t, fmt.Sprintf("%s %+v", name, res), tok)
		}
	}
}

func TestNotifyStep_FailureReportsSchemeAndHostOnly(t *testing.T) {
	dest := "https://notify-nohost.invalid/hooks/" + notifyPathToken + "?key=" + notifyQueryToken
	wf := Workflow{Name: "tell", Steps: []Step{{
		Name: "n", Type: StepTypeNotify,
		Notify: &NotifyConfig{URL: dest, Title: "t", Retry: &RetryConfig{MaxAttempts: 2, InitialDelay: time.Millisecond, MaxDelay: time.Millisecond, BackoffMultiplier: 1}},
	}}}

	for _, restricted := range []bool{false, true} {
		t.Run(fmt.Sprintf("restricted=%v", restricted), func(t *testing.T) {
			engine := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
			t.Cleanup(engine.Shutdown)
			var exec *WorkflowExecution
			var err error
			if restricted {
				exec, err = runRestricted(engine, wf, nil)
			} else {
				exec, err = runEdited(engine, restrictedCtx(), wf, nil)
			}
			require.NoError(t, err)
			waitExecution(t, exec)

			assert.Equal(t, StatusFailed, exec.GetStatus())
			assert.Contains(t, exec.Error, "notify request failed")
			assert.Contains(t, exec.Error, "https://notify-nohost.invalid", "scheme and host stay, they say where it failed")
			assert.Contains(t, exec.Error, "2 attempts", "the retry text stays")
			assertNoTokenAnywhere(t, exec, notifyPathToken, notifyQueryToken, "/hooks/")
		})
	}
}

func TestSanitizeNotifyError(t *testing.T) {
	dest := "https://hooks.example.com/services/" + notifyPathToken + "?k=" + notifyQueryToken
	inner := &url.Error{Op: "Post", URL: dest, Err: errors.New("dial tcp: lookup hooks.example.com: no such host")}
	redirect := &url.Error{Op: "Post", URL: dest, Err: fmt.Errorf("redirect to %s?x=%s refused", "https://hooks.example.com/other/"+notifyPathToken, notifyQueryToken)}

	for name, err := range map[string]error{
		"url error":      fmt.Errorf("HTTP request failed after 3 attempts: request failed: %w", inner),
		"redirect error": fmt.Errorf("notify request failed: %w", redirect),
		"bare text":      errors.New("could not send to " + dest + "."),
	} {
		got := sanitizeOutboundError(err, dest)
		require.Error(t, got, name)
		assert.NotContains(t, got.Error(), notifyPathToken, name)
		assert.NotContains(t, got.Error(), notifyQueryToken, name)
		assert.Contains(t, got.Error(), "https://hooks.example.com", name)
	}
	assert.NoError(t, sanitizeOutboundError(nil, dest))

	cancelled := sanitizeOutboundError(fmt.Errorf("x: %w", &url.Error{Op: "Post", URL: dest, Err: context.Canceled}), dest)
	assert.ErrorIs(t, cancelled, context.Canceled, "a cancellation still reads as one")
	assert.NotContains(t, cancelled.Error(), notifyPathToken)
}

// redirectingReceiver answers /hook with a 307 to /second and counts both paths.
type redirectingReceiver struct {
	*httptest.Server
	hook, second atomic.Int32
}

func newRedirectingReceiver(t *testing.T) *redirectingReceiver {
	t.Helper()
	r := &redirectingReceiver{}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/hook":
			r.hook.Add(1)
			http.Redirect(w, req, "/second-"+notifyPathToken, http.StatusTemporaryRedirect)
		default:
			r.second.Add(1)
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func TestNotifyStep_RedirectRulesAreTheSameForEveryTrigger(t *testing.T) {
	rcv := newRedirectingReceiver(t)
	dest := rcv.URL + "/hook"
	client := NewHTTPClient(HTTPClientConfig{AllowPrivateNetworks: true, RootCAPEM: testServerCAPEM(rcv.Server)})
	wf := Workflow{Name: "tell", Steps: []Step{notifyStep("n", dest)}}
	newEngine := func(t *testing.T) *Engine {
		e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithHTTPClient(client))
		t.Cleanup(e.Shutdown)
		return e
	}

	t.Run("a same-origin redirect is followed by a plain run", func(t *testing.T) {
		before := rcv.second.Load()
		exec, err := runEdited(newEngine(t), restrictedCtx(), wf, nil)
		require.NoError(t, err)
		waitExecution(t, exec)
		assert.Equal(t, StatusCompleted, exec.GetStatus(), exec.Error)
		assert.Equal(t, before+1, rcv.second.Load())
	})

	t.Run("a same-origin redirect is followed by a grant run", func(t *testing.T) {
		before := rcv.second.Load()
		exec, err := runRestricted(newEngine(t), wf, nil)
		require.NoError(t, err)
		waitExecution(t, exec)
		assert.Equal(t, StatusCompleted, exec.GetStatus(), exec.Error)
		assert.Equal(t, before+1, rcv.second.Load())
	})

	t.Run("a cross-origin redirect is refused for both", func(t *testing.T) {
		var otherHits atomic.Int32
		other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { otherHits.Add(1) }))
		t.Cleanup(other.Close)
		start := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			http.Redirect(w, req, other.URL+"/landed", http.StatusTemporaryRedirect)
		}))
		t.Cleanup(start.Close)
		pool := append(testServerCAPEM(start), testServerCAPEM(other)...)
		xclient := NewHTTPClient(HTTPClientConfig{AllowPrivateNetworks: true, RootCAPEM: pool})
		xwf := Workflow{Name: "tell", Steps: []Step{notifyStep("n", start.URL+"/hook")}}
		for _, restricted := range []bool{false, true} {
			e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithHTTPClient(xclient))
			t.Cleanup(e.Shutdown)
			var exec *WorkflowExecution
			var err error
			if restricted {
				exec, err = runRestricted(e, xwf, nil)
			} else {
				exec, err = runEdited(e, restrictedCtx(), xwf, nil)
			}
			require.NoError(t, err)
			waitExecution(t, exec)
			assert.Equal(t, StatusFailed, exec.GetStatus())
			assert.Contains(t, exec.Error, "redirect refused")
		}
		assert.Zero(t, otherHits.Load(), "the other origin is never requested")
	})
}

// probeEngine runs a one-step notify workflow against dest through a client that may
// dial the loopback address, as a restricted or unrestricted run.
func probeExecution(t *testing.T, dest string, restricted bool) *WorkflowExecution {
	t.Helper()
	client := NewHTTPClient(HTTPClientConfig{AllowPrivateNetworks: true})
	engine := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithHTTPClient(client))
	t.Cleanup(engine.Shutdown)
	wf := Workflow{Name: "tell", Steps: []Step{{
		Name: "n", Type: StepTypeNotify,
		Notify: &NotifyConfig{URL: dest, Title: "t", Retry: &RetryConfig{MaxAttempts: 1}},
	}}}
	var exec *WorkflowExecution
	var err error
	if restricted {
		exec, err = runRestricted(engine, wf, nil)
	} else {
		exec, err = runEdited(engine, restrictedCtx(), wf, nil)
	}
	require.NoError(t, err)
	waitExecution(t, exec)
	return exec
}

// assertClosedPortReason checks the reason a dial to a closed loopback port is reported
// with. It is "connection refused" wherever the host answers the dial with a reset. A
// Windows host may instead let the dial run into its deadline, so there the reason is
// only required to be one of the fixed reasons a failed dial can get; the classification
// of the Winsock refusal code has its own test (engine_notify_refused_windows_test.go).
func assertClosedPortReason(t *testing.T, text string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		assert.Contains(t, text, "connection refused")
		return
	}
	for _, reason := range []string{"connection refused", "timed out", "request failed"} {
		if strings.Contains(text, `": `+reason) {
			return
		}
	}
	t.Errorf("the failure reason is not one of the fixed reasons: %q", text)
}

// rawServer answers every connection with the given raw bytes, so a test can send what
// net/http would never write.
func rawServer(t *testing.T, response string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte(response))
			}(conn)
		}
	}()
	return "http://" + ln.Addr().String()
}

// A character that url.Error's %q escapes (a quote, a backslash, a space, non-ASCII, a
// control byte) in the destination or in a redirect Location must not let any part of the
// URL through: the message is rebuilt from typed parts, not filtered.
func TestNotifyStep_FailureTextIsRebuiltNotFiltered(t *testing.T) {
	t.Run("destination with a quote, connection refused", func(t *testing.T) {
		for _, restricted := range []bool{false, true} {
			exec := probeExecution(t, `http://127.0.0.1:1/hook/SECRETP?token=abc"SECRETQ`, restricted)
			assert.Equal(t, StatusFailed, exec.GetStatus())
			assert.Contains(t, exec.Error, "notify request failed")
			assertClosedPortReason(t, exec.Error)
			assertNoTokenAnywhere(t, exec, "SECRETP", "SECRETQ", "/hook/")
		}
	})

	redirectingTo := func(location string) string {
		return rawServer(t, "HTTP/1.1 307 Temporary Redirect\r\nLocation: "+location+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}
	for name, location := range map[string]string{
		"quote in Location":     `/elsewhere/SECRETLOC"ESC?t=SECRETLQ`,
		"space in Location":     "/x/SECRETLOC z",
		"backslash in Location": `/x/SECRETLOC\SECRETLQ`,
		"non-ascii Location":    "/x/SECRETLOCéSECRETLQ",
		"absolute other host":   `http://other.invalid/p/SECRETLOC"x?q=SECRETLQ`,
	} {
		t.Run("redirect, "+name, func(t *testing.T) {
			for _, restricted := range []bool{false, true} {
				exec := probeExecution(t, redirectingTo(location)+"/hook", restricted)
				assert.Equal(t, StatusFailed, exec.GetStatus())
				assert.Contains(t, exec.Error, "notify request failed")
				assertNoTokenAnywhere(t, exec, "SECRETLOC", "SECRETLQ", "/elsewhere", "/hook")
			}
		})
	}

	t.Run("malformed header echoed by the transport", func(t *testing.T) {
		dest := rawServer(t, "HTTP/1.1 200 OK\r\nBad Header SECRETM\r\nContent-Length: 0\r\n\r\n") + "/hook/SECRETP"
		for _, restricted := range []bool{false, true} {
			exec := probeExecution(t, dest, restricted)
			assert.Equal(t, StatusFailed, exec.GetStatus())
			assert.Contains(t, exec.Error, "notify request failed")
			assertNoTokenAnywhere(t, exec, "SECRETM", "SECRETP", "malformed MIME header")
		}
	})
}

func TestClassifyNotifyCause(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"dns":               {&net.DNSError{Err: "no such host SECRET", Name: "SECRET.invalid"}, "name resolution failed"},
		"refused":           {&net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}, "connection refused"},
		"cancelled":         {context.Canceled, "cancelled"},
		"deadline":          {context.DeadlineExceeded, "timed out"},
		"redirect policy":   {&redirectRefusedError{err: errors.New("cross-origin redirects are not permitted")}, "redirect refused"},
		"unknown authority": {x509.UnknownAuthorityError{}, "TLS verification failed"},
		"hostname":          {x509.HostnameError{Host: "SECRET"}, "TLS verification failed"},
		"protocol":          {textproto.ProtocolError("malformed MIME header line: SECRET"), "protocol error"},
		"untyped text":      {errors.New("some SECRET text from a server"), "request failed"},
	} {
		got := classifyNotifyCause(tc.err)
		assert.Equal(t, tc.want, got, name)
		assert.NotContains(t, got, "SECRET", name)
	}
}

func TestSanitizeNotifyError_NoURLErrorKeepsQuotedFormsOut(t *testing.T) {
	dest := `https://hooks.example.com/p/SECRETP?k=a"SECRETQ`
	err := fmt.Errorf("something failed for %q and %s", dest, dest)
	got := sanitizeOutboundError(err, dest).Error()
	assert.NotContains(t, got, "SECRETP")
	assert.NotContains(t, got, "SECRETQ")
	assert.Contains(t, got, "https://hooks.example.com")
}

func TestSanitizeNotifyError_UnparseableURLFallsBackToDestinationHost(t *testing.T) {
	dest := "https://hooks.example.com/p/SECRETP"
	err := fmt.Errorf("notify request failed: %w", &url.Error{Op: "Post", URL: "::not a url SECRETU", Err: errors.New("boom SECRETC")})
	got := sanitizeOutboundError(err, dest).Error()
	assert.Equal(t, `notify request failed: Post "https://hooks.example.com": request failed`, got)
}
