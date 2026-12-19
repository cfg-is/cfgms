// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTriggerPackageOpensNoListener fails when a non-test file of this package
// could open or serve a network listener. The controller has no inbound event
// route: a webhook trigger is processed in-process when a caller hands
// HTTPWebhookHandler.HandleWebhook a payload, and schedule, SIEM and manual
// triggers fire through their own in-process paths. Delivering events from
// outside the controller is a separate piece of work with its own design and
// review. The check parses the code, so comments and string literals cannot trip
// it; listenerViolations lists the rules and TestListenerCheckTripsOnEachRule
// proves each one fires.
func TestTriggerPackageOpensNoListener(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)

	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		for _, v := range listenerViolations(t, name, src) {
			t.Errorf("%s; the trigger package must not open or serve a network listener", v)
		}
		checked++
	}
	assert.Positive(t, checked, "the check must have parsed the package's non-test files")
}

// listenerAllowedImports names the only file that may import a package the check
// otherwise forbids. api.go adds the trigger management routes to the
// controller's authenticated REST router, which its caller passes in
// (RegisterGatedRoutes); it builds no router and serves nothing itself.
var listenerAllowedImports = map[string]string{
	"github.com/gorilla/mux": "api.go",
}

// forbiddenListenerImport reports whether a non-test file may not import path:
// raw networking, test servers, a router, or a QUIC or gRPC server package.
func forbiddenListenerImport(path string) bool {
	switch path {
	case "net", "net/http/httptest", "github.com/gorilla/mux", "github.com/cfgis/cfgms/pkg/transport/quic":
		return true
	}
	return strings.Contains(strings.ToLower(path), "quic") ||
		path == "google.golang.org/grpc" || strings.HasPrefix(path, "google.golang.org/grpc/")
}

// listenerViolations parses one file and returns a description of every place it
// breaks a rule:
//   - it imports a forbidden package (forbiddenListenerImport), outside the
//     listenerAllowedImports exception;
//   - it imports net/http under a dot, blank or alias name, which would hide the
//     selectors below;
//   - it names an identifier or selector starting with "Listen", or equal to
//     "Serve", "ServeTLS" or "NewServer";
//   - it refers to net/http's Server type (composite literal, type or new);
//   - it declares a ServeHTTP method, which makes a type an http.Handler.
func listenerViolations(t *testing.T, name string, src []byte) []string {
	t.Helper()
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	require.NoError(t, err)

	var out []string
	httpName := ""
	for _, imp := range parsed.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		require.NoError(t, err)
		if forbiddenListenerImport(path) && listenerAllowedImports[path] != filepath.Base(name) {
			out = append(out, fmt.Sprintf("%s: imports %q", fset.Position(imp.Pos()), path))
		}
		if path == "net/http" {
			if imp.Name != nil {
				out = append(out, fmt.Sprintf("%s: imports net/http as %q", fset.Position(imp.Pos()), imp.Name.Name))
			} else {
				httpName = "http"
			}
		}
	}

	forbiddenName := func(n string) bool {
		return strings.HasPrefix(n, "Listen") || n == "Serve" || n == "ServeTLS" || n == "NewServer"
	}
	ast.Inspect(parsed, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			if x.Recv != nil && x.Name.Name == "ServeHTTP" {
				out = append(out, fmt.Sprintf("%s: declares a ServeHTTP method", fset.Position(x.Pos())))
			}
		case *ast.SelectorExpr:
			if pkg, ok := x.X.(*ast.Ident); ok && httpName != "" && pkg.Name == httpName && x.Sel.Name == "Server" {
				out = append(out, fmt.Sprintf("%s: refers to net/http Server", fset.Position(x.Pos())))
			}
		case *ast.Ident:
			if forbiddenName(x.Name) {
				out = append(out, fmt.Sprintf("%s: names %s", fset.Position(x.Pos()), x.Name))
			}
		}
		return true
	})
	return out
}

// TestListenerCheckTripsOnEachRule feeds listenerViolations one source per rule
// and proves each is reported, and that the package's own patterns are not.
func TestListenerCheckTripsOnEachRule(t *testing.T) {
	trips := map[string]string{
		"net import":            `import "net"; var _ = net.FileListener`,
		"httptest import":       `import "net/http/httptest"; var _ = httptest.NewRecorder`,
		"mux outside api.go":    `import "github.com/gorilla/mux"; var _ = mux.Vars`,
		"cfgms quic transport":  `import "github.com/cfgis/cfgms/pkg/transport/quic"; var _ = quic.X`,
		"other quic package":    `import "github.com/quic-go/quic-go"; var _ = quic.X`,
		"grpc server":           `import "google.golang.org/grpc"; var _ = grpc.X`,
		"grpc subpackage":       `import "google.golang.org/grpc/credentials"; var _ = credentials.X`,
		"dot net/http":          `import . "net/http"; var _ = CanonicalHeaderKey`,
		"aliased net/http":      `import h "net/http"; var _ = h.CanonicalHeaderKey`,
		"blank net/http":        `import _ "net/http"`,
		"Listen prefix":         `func f(x interface{ ListenAndServe() error }) { _ = x.ListenAndServe() }`,
		"ListenConfig selector": `func f(x struct{ ListenConfig int }) { _ = x.ListenConfig }`,
		"Serve selector":        `func f(x interface{ Serve() }) { x.Serve() }`,
		"ServeTLS selector":     `func f(x interface{ ServeTLS() }) { x.ServeTLS() }`,
		"NewServer call":        `func NewServer() {}; func f() { NewServer() }`,
		"http.Server literal":   `import "net/http"; var _ = &http.Server{}`,
		"http.Server type":      `import "net/http"; var _ *http.Server`,
		"http.Server new":       `import "net/http"; var _ = new(http.Server)`,
		"ServeHTTP method":      `type h struct{}; func (h) ServeHTTP() {}`,
	}
	for name, body := range trips {
		t.Run(name, func(t *testing.T) {
			src := []byte("package trigger\n" + strings.ReplaceAll(body, "; ", "\n"))
			assert.NotEmpty(t, listenerViolations(t, "probe.go", src), "the rule must trip on: %s", body)
		})
	}

	allowed := map[string]string{
		"mux in api.go":            `import "github.com/gorilla/mux"; var _ = mux.Vars`,
		"plain net/http":           `import "net/http"; var _ = http.CanonicalHeaderKey; var _ http.HandlerFunc`,
		"List is not Listen":       `func ListTriggers() {}`,
		"word in a string":         `var _ = "ListenAndServe http.Server ServeHTTP"`,
		"lowercase listen":         `func listen() {}`,
		"ServeHTTP plain function": `func ServeHTTP() {}`,
	}
	for name, body := range allowed {
		t.Run(name, func(t *testing.T) {
			file := "probe.go"
			if name == "mux in api.go" {
				file = "api.go"
			}
			src := []byte("package trigger\n" + strings.ReplaceAll(body, "; ", "\n"))
			assert.Empty(t, listenerViolations(t, file, src))
		})
	}
}

// TestHTTPWebhookHandler_RefusesDeliveryWhenNotRunning: a processor that has not
// been started, or has been stopped, refuses a delivery and fires nothing, and
// Stop returns only after an in-flight run has finished.
func TestHTTPWebhookHandler_RefusesDeliveryWhenNotRunning(t *testing.T) {
	workflowTrigger := NewTestWorkflowTrigger()
	handler := NewHTTPWebhookHandler(nil, workflowTrigger)
	ctx := context.Background()
	require.NoError(t, handler.RegisterWebhook(ctx, &Trigger{
		ID: "lifecycle", Name: "lifecycle", Type: TriggerTypeWebhook, Status: TriggerStatusActive,
		WorkflowName: "deploy",
		Webhook: &WebhookConfig{
			Path: "/lifecycle", Enabled: true,
			Authentication: &WebhookAuth{Type: WebhookAuthAPIKey, APIKey: "key-lifecycle"},
		},
	}))
	deliver := func() error {
		_, err := handler.HandleWebhook(ctx, "lifecycle", []byte(`{}`), map[string]string{"X-API-Key": "key-lifecycle"})
		return err
	}

	require.ErrorIs(t, deliver(), errWebhookProcessorNotRunning, "a delivery before Start must be refused")
	assert.Empty(t, workflowTrigger.GetExecutions())

	require.NoError(t, handler.Start(ctx))
	entered, release := workflowTrigger.BlockFires()
	t.Cleanup(release)
	require.NoError(t, deliver())
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the delivery did not reach TriggerWorkflow")
	}

	stopped := make(chan error, 1)
	go func() { stopped <- handler.Stop(ctx) }()
	select {
	case err := <-stopped:
		t.Fatalf("Stop returned (%v) while the run was still in flight", err)
	case <-time.After(50 * time.Millisecond):
	}
	release()
	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the in-flight run finished")
	}
	require.Len(t, workflowTrigger.GetExecutions(), 1, "the in-flight run finished before Stop returned")

	require.ErrorIs(t, deliver(), errWebhookProcessorNotRunning, "a delivery after Stop must be refused")
	assert.Len(t, workflowTrigger.GetExecutions(), 1, "a refused delivery fires nothing")
}

// TestHTTPWebhookHandler_StopRacingDeliveries delivers concurrently with Stop:
// every accepted delivery has fired by the time Stop returns, and none is
// accepted after it.
func TestHTTPWebhookHandler_StopRacingDeliveries(t *testing.T) {
	workflowTrigger := NewTestWorkflowTrigger()
	handler := NewHTTPWebhookHandler(nil, workflowTrigger)
	ctx := context.Background()
	require.NoError(t, handler.RegisterWebhook(ctx, &Trigger{
		ID: "race", Name: "race", Type: TriggerTypeWebhook, Status: TriggerStatusActive,
		WorkflowName: "deploy", Webhook: &WebhookConfig{Path: "/race", Enabled: true},
	}))
	require.NoError(t, handler.Start(ctx))

	var accepted atomic.Int64
	var deliverers sync.WaitGroup
	firstAccepted := make(chan struct{})
	var once sync.Once
	for i := 0; i < 8; i++ {
		deliverers.Add(1)
		go func() {
			defer deliverers.Done()
			for {
				_, err := handler.HandleWebhook(ctx, "race", []byte(`{}`), nil)
				if err != nil {
					assert.ErrorIs(t, err, errWebhookProcessorNotRunning)
					return
				}
				accepted.Add(1)
				once.Do(func() { close(firstAccepted) })
			}
		}()
	}
	<-firstAccepted
	require.NoError(t, handler.Stop(ctx))
	firedAtStop := len(workflowTrigger.GetExecutions())
	deliverers.Wait()

	assert.Equal(t, int64(firedAtStop), accepted.Load(),
		"every accepted delivery fired before Stop returned, and none was accepted after")
	assert.Len(t, workflowTrigger.GetExecutions(), firedAtStop, "nothing fired after Stop returned")
}

// TestControllerTriggerManager_WebhookFiresInProcess starts the factory-built
// manager and delivers a webhook to its handler in-process: the delivery reaches
// WorkflowTrigger.TriggerWorkflow, the fire-time authorization point, with no
// listener involved.
func TestControllerTriggerManager_WebhookFiresInProcess(t *testing.T) {
	workflowTrigger := NewTestWorkflowTrigger()
	manager := NewControllerTriggerManager(NewTestStorageProvider(), workflowTrigger)
	ctx := context.Background()
	require.NoError(t, manager.Start(ctx))
	t.Cleanup(func() { _ = manager.Stop(ctx) })

	handler, ok := manager.webhookHandler.(*HTTPWebhookHandler)
	require.True(t, ok)
	require.NoError(t, handler.RegisterWebhook(ctx, &Trigger{
		ID: "in-process", Name: "in-process", Type: TriggerTypeWebhook, Status: TriggerStatusActive,
		WorkflowName: "deploy",
		Webhook: &WebhookConfig{
			Path: "/in-process", Enabled: true,
			Authentication: &WebhookAuth{Type: WebhookAuthAPIKey, APIKey: "key-in-process"},
		},
	}))

	_, err := handler.HandleWebhook(ctx, "in-process", []byte(`{}`), map[string]string{"X-API-Key": "wrong"})
	require.Error(t, err, "a wrong credential must not fire")
	assert.Empty(t, workflowTrigger.GetExecutions())

	_, err = handler.HandleWebhook(ctx, "in-process", []byte(`{}`), map[string]string{"X-API-Key": "key-in-process"})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return len(workflowTrigger.GetExecutions()) == 1 },
		5*time.Second, 10*time.Millisecond, "the delivery must start the workflow through TriggerWorkflow")
}
