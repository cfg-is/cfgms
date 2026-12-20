// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

func TestLiteralOrigin(t *testing.T) {
	ok := map[string]string{
		"https://hooks.example.com/a/{{ .x }}":       "https://hooks.example.com",
		"http://hooks.example.com:8080/a?q={{ .x }}": "http://hooks.example.com:8080",
		"HTTPS://Hooks.Example.com":                  "https://Hooks.Example.com",
		"https://hooks.example.com#{{ .x }}":         "https://hooks.example.com",
		"https://hooks.example.com?k={{ .x }}":       "https://hooks.example.com",
	}
	for raw, want := range ok {
		got, err := LiteralOrigin(raw)
		require.NoError(t, err, raw)
		assert.Equal(t, want, got.Scheme+"://"+got.Host, raw)
	}
	refused := []string{
		"{{ .url }}/x",
		"{{ .scheme }}://hooks.example.com/x",
		"https://{{ .host }}/x",
		"https://hooks.example.com:{{ .port }}/x",
		"https://{{ .user }}@hooks.example.com/x",
		"https://user:{{ .pw }}@hooks.example.com/x",
		"hooks.example.com/x",
		"ftp://hooks.example.com/x",
		"https:///x",
		"https://",
		"https://host{{ .x }}/x",
		`https://host.example\{{ .x }}`,
		"",
	}
	for _, raw := range refused {
		_, err := LiteralOrigin(raw)
		assert.ErrorIs(t, err, ErrOutboundDestinationNotLiteral, raw)
	}
}

func TestCheckOutboundDestination_RenderedMustMatchLiteral(t *testing.T) {
	step := Step{Name: "h", Type: StepTypeHTTP, HTTP: &HTTPConfig{URL: "https://Hooks.example.com/{{ .p }}"}}
	assert.NoError(t, CheckOutboundDestination(step, "https://hooks.example.com:443/abc"))
	assert.ErrorIs(t, CheckOutboundDestination(step, "https://evil.example.com/abc"), ErrOutboundDestinationNotLiteral)
	assert.ErrorIs(t, CheckOutboundDestination(step, "http://hooks.example.com/abc"), ErrOutboundDestinationNotLiteral)
	assert.ErrorIs(t, CheckOutboundDestination(step, "https://hooks.example.com:8443/abc"), ErrOutboundDestinationNotLiteral)
	err := CheckOutboundDestination(step, "https://evil.example.com/SECRETTOKEN")
	assert.NotContains(t, err.Error(), "SECRETTOKEN")
	assert.NotContains(t, err.Error(), "evil.example.com")
	assert.NoError(t, CheckOutboundDestination(Step{Type: StepTypeDelay}, ""))
}

func outboundWorkflow(inner ...Step) Workflow {
	return Workflow{Name: "w", Steps: inner}
}

func TestOutboundDestination_WalkerFindsNestedSteps(t *testing.T) {
	bad := map[string]Step{
		"http":    {Name: "bad", Type: StepTypeHTTP, HTTP: &HTTPConfig{URL: "{{ .u }}/x"}},
		"webhook": {Name: "bad", Type: StepTypeWebhook, Webhook: &WebhookConfig{URL: "https://{{ .h }}/x"}},
		"notify":  {Name: "bad", Type: StepTypeNotify, Notify: &NotifyConfig{URL: "https://h:{{ .p }}/x", Title: "t"}},
	}
	for kind, step := range bad {
		wraps := map[string]Step{
			"top":            step,
			"sequential":     {Name: "s", Type: StepTypeSequential, Steps: []Step{step}},
			"parallel":       {Name: "p", Type: StepTypeParallel, Steps: []Step{step}},
			"conditional":    {Name: "c", Type: StepTypeConditional, Steps: []Step{step}},
			"try":            {Name: "t", Type: StepTypeTry, Try: &TryConfig{Try: []Step{step}}},
			"catch":          {Name: "t", Type: StepTypeTry, Try: &TryConfig{Catch: []CatchBlock{{Steps: []Step{step}}}}},
			"for":            {Name: "l", Type: StepTypeFor, Loop: &LoopConfig{Type: LoopTypeFor}, Steps: []Step{step}},
			"while":          {Name: "l", Type: StepTypeWhile, Loop: &LoopConfig{Type: LoopTypeWhile}, Steps: []Step{step}},
			"foreach":        {Name: "l", Type: StepTypeForeach, Loop: &LoopConfig{Type: LoopTypeForeach}, Steps: []Step{step}},
			"switch case":    {Name: "sw", Type: StepTypeSwitch, Switch: &SwitchConfig{Cases: []SwitchCase{{Steps: []Step{step}}}}},
			"switch default": {Name: "sw", Type: StepTypeSwitch, Switch: &SwitchConfig{Default: []Step{step}}},
			"fan-out worker": {Name: "f", Type: StepTypeFanOut, FanOut: &FanOutConfig{WorkerTemplate: step}},
		}
		for where, outer := range wraps {
			w := outboundWorkflow(outer)
			err := CheckOutboundDestinationInDefinition(w)
			assert.ErrorIs(t, err, ErrOutboundDestinationNotLiteral, kind+" in "+where)
			issues := OutboundDestinationIssues(w)
			require.Len(t, issues, 1, kind+" in "+where)
			assert.Equal(t, "bad", issues[0].StepName)
		}
	}
	good := outboundWorkflow(
		Step{Name: "h", Type: StepTypeHTTP, HTTP: &HTTPConfig{URL: "https://h.example.com/{{ .x }}"}},
		Step{Name: "d", Type: StepTypeDelay})
	assert.NoError(t, CheckOutboundDestinationInDefinition(good))
	assert.Empty(t, OutboundDestinationIssues(good))

	// A step with no URL is not a destination: the step's own "url is required"
	// refusal reports it, not this rule.
	noURL := outboundWorkflow(
		Step{Name: "h", Type: StepTypeHTTP, HTTP: &HTTPConfig{}},
		Step{Name: "n", Type: StepTypeNotify})
	assert.NoError(t, CheckOutboundDestinationInDefinition(noURL))
	assert.Empty(t, OutboundDestinationIssues(noURL))
	assert.NoError(t, CheckOutboundDestination(Step{Name: "h", Type: StepTypeHTTP, HTTP: &HTTPConfig{}}, ""))
}

// outboundRunServer counts the requests it receives.
func outboundRunServer(t *testing.T) (*httptest.Server, *atomic.Int32, *HTTPClient) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits, NewHTTPClient(HTTPClientConfig{AllowPrivateNetworks: true, RootCAPEM: testServerCAPEM(srv)})
}

func TestEngine_OutboundDestinationRule_BothTriggers(t *testing.T) {
	srv, hits, client := outboundRunServer(t)
	steps := map[string]func(url string) Step{
		"http": func(u string) Step {
			return Step{Name: "o", Type: StepTypeHTTP, HTTP: &HTTPConfig{URL: u, Method: "GET"}}
		},
		"webhook": func(u string) Step {
			return Step{Name: "o", Type: StepTypeWebhook, Webhook: &WebhookConfig{URL: u}}
		},
		"notify": func(u string) Step { return notifyStep("o", u) },
	}
	vars := map[string]interface{}{"host": srv.URL, "path": "/p", "port": srv.Listener.Addr().(*net.TCPAddr).Port, "scheme": "https"}
	for kind, mk := range steps {
		for _, restricted := range []bool{false, true} {
			run := func(wf Workflow) *WorkflowExecution {
				e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithHTTPClient(client))
				t.Cleanup(e.Shutdown)
				var exec *WorkflowExecution
				var err error
				if restricted {
					exec, err = runRestricted(e, wf, vars)
				} else {
					exec, err = runEdited(e, restrictedCtx(), wf, vars)
				}
				require.NoError(t, err)
				waitExecution(t, exec)
				return exec
			}
			name := kind
			if restricted {
				name += " grant"
			}
			t.Run(name+" templated host refused", func(t *testing.T) {
				before := hits.Load()
				exec := run(Workflow{Name: "w", Steps: []Step{mk("{{ .host }}/hook")}})
				assert.Equal(t, StatusFailed, exec.GetStatus())
				assert.Contains(t, exec.Error, "written literally")
				assert.NotContains(t, exec.Error, srv.URL)
				assert.Equal(t, before, hits.Load(), "no request reaches the server")
			})
			t.Run(name+" templated port refused", func(t *testing.T) {
				before := hits.Load()
				exec := run(Workflow{Name: "w", Steps: []Step{mk("https://127.0.0.1:{{ .port }}/hook")}})
				assert.Equal(t, StatusFailed, exec.GetStatus())
				assert.Contains(t, exec.Error, "written literally")
				assert.Equal(t, before, hits.Load(), "no request reaches the server")
			})
			t.Run(name+" templated scheme refused", func(t *testing.T) {
				before := hits.Load()
				exec := run(Workflow{Name: "w", Steps: []Step{mk("{{ .scheme }}://" + strings.TrimPrefix(srv.URL, "https://") + "/hook")}})
				assert.Equal(t, StatusFailed, exec.GetStatus())
				assert.Contains(t, exec.Error, "written literally")
				assert.Equal(t, before, hits.Load(), "no request reaches the server")
			})
			t.Run(name+" literal host templated path reaches server", func(t *testing.T) {
				before := hits.Load()
				exec := run(Workflow{Name: "w", Steps: []Step{mk(srv.URL + "/x{{ .path }}")}})
				assert.Equal(t, StatusCompleted, exec.GetStatus(), exec.Error)
				assert.Equal(t, before+1, hits.Load())
			})
		}
	}
}

func TestEngine_OutboundDestinationRule_RenderedAuthorityLikeTextStaysInPath(t *testing.T) {
	srv, hits, client := outboundRunServer(t)
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithHTTPClient(client))
	t.Cleanup(e.Shutdown)
	wf := Workflow{Name: "w", Steps: []Step{{Name: "o", Type: StepTypeHTTP, HTTP: &HTTPConfig{URL: srv.URL + "/{{ .tail }}", Method: "GET"}}}}
	exec, err := runEdited(e, restrictedCtx(), wf, map[string]interface{}{"tail": "@other.example.com/x"})
	require.NoError(t, err)
	waitExecution(t, exec)
	assert.Equal(t, StatusCompleted, exec.GetStatus(), exec.Error)
	assert.Equal(t, int32(1), hits.Load(), "the request went to the literal origin")
}

// A failed http or webhook request reports the destination as scheme and host only,
// for every trigger: the path and query, where a token is often written, never reach
// the execution error.
func TestEngine_FailedOutboundRequestReportsSchemeAndHostOnly(t *testing.T) {
	srv, _, client := outboundRunServer(t)
	srv.Close() // the connection is refused: the round trip fails with a *url.Error
	steps := map[string]Step{
		"http": {Name: "o", Type: StepTypeHTTP, HTTP: &HTTPConfig{
			URL: srv.URL + "/hooks/{{ .tok }}?key=QUERYSECRET", Method: "GET",
			Retry: &RetryConfig{MaxAttempts: 1}}},
		"webhook": {Name: "o", Type: StepTypeWebhook, Webhook: &WebhookConfig{
			URL: srv.URL + "/hooks/{{ .tok }}?key=QUERYSECRET", Retry: &RetryConfig{MaxAttempts: 1}}},
	}
	vars := map[string]interface{}{"tok": "PATHSECRET"}
	for kind, step := range steps {
		for _, restricted := range []bool{false, true} {
			name := kind
			if restricted {
				name += " grant"
			}
			t.Run(name, func(t *testing.T) {
				e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil, WithHTTPClient(client))
				t.Cleanup(e.Shutdown)
				wf := Workflow{Name: "w", Steps: []Step{step}}
				var exec *WorkflowExecution
				var err error
				if restricted {
					exec, err = runRestricted(e, wf, vars)
				} else {
					exec, err = runEdited(e, restrictedCtx(), wf, vars)
				}
				require.NoError(t, err)
				waitExecution(t, exec)
				require.Equal(t, StatusFailed, exec.GetStatus())
				assert.Contains(t, exec.Error, schemeAndHost(srv.URL))
				assert.NotContains(t, exec.Error, "PATHSECRET")
				assert.NotContains(t, exec.Error, "QUERYSECRET")
				assert.NotContains(t, exec.Error, "/hooks")
			})
		}
	}
}
