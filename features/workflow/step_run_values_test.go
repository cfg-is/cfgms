// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/modules/stdlib/file"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// The values that the variables of a run have in this test. Each is unusual enough to be
// found wherever it is written.
const (
	runTextValue   = "RunVariableValue"
	runNumberValue = 48215577
)

// stepRunValueCase is one step in a run whose variables are runValueVariables.
type stepRunValueCase struct {
	name  string
	step  Step
	fails string // what the error of a step that fails has, or ""
}

func runValueVariables() map[string]interface{} {
	return map[string]interface{}{
		"text": runTextValue, "number": runNumberValue, "yes": true,
		"items": []interface{}{runTextValue, runNumberValue}, "texts": []interface{}{runTextValue},
		"operands": map[string]interface{}{"text": runTextValue},
		"runners":  "runners", "github": "github",
	}
}

// Every kind of step, when it succeeds and when it fails, writes no value of a run
// variable to the log or to the stored execution. The steps that the controller's own
// executors run (features/workflow/nodes) have the same test there.
//
// Global logging state is process-wide: this test does not run in parallel.
func TestEveryStepKind_LogsAndStoresNoRunValue(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(answerRunValueRequest))
	t.Cleanup(server.Close)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close() // nothing listens there any more
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	cases := stepRunValueCases(filepath.Join(t.TempDir(), "file.txt"), server.URL, closed.URL)

	for kind := range stepRunners {
		if !executedByNodes(kind) {
			assert.NotEmpty(t, cases[kind], "step type %s has no case", kind)
		}
	}
	for kind, steps := range cases {
		for _, tc := range steps {
			t.Run(string(kind)+"/"+tc.name, func(t *testing.T) {
				tc.step.Type = kind
				if tc.step.Name == "" {
					tc.step.Name = "checked"
				}
				assertStepShowsNoRunValue(t, tc, server.URL, store)
			})
		}
	}
}

// executedByNodes reports whether the executor of a step kind is injected. The tests of
// features/workflow/nodes ask for a case of each such kind (TestEveryInjectedStepKind_HasACase).
func executedByNodes(kind StepType) bool {
	switch kind {
	case StepTypeTransform, StepTypeQueryRingHealth, StepTypeSetHARole, StepTypeMoveResourceToCluster, StepTypeScript:
		return true
	}
	return false
}

// answerRunValueRequest is the outside of every request in the test. It repeats the path of
// a request that it refuses, as a web server does.
func answerRunValueRequest(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/app/installations/1001/access_tokens",
		"/repos/" + runTextValue + "/" + runTextValue + "/actions/runners/registration-token":
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprint(w, `{"token":"t","expires_at":"2026-12-31T00:00:00Z"}`)
	case "/repos/" + runTextValue + "/dropped/actions/runners/registration-token", "/dropped/" + runTextValue:
		panic(http.ErrAbortHandler) // ends the connection without an answer
	case "/broken/" + runTextValue:
		// A trailer line without a colon, which the client's error quotes.
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			panic(err)
		}
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nno colon %s\r\n\r\n", r.URL.Path)
		_ = conn.Close()
	case "/ok/" + runTextValue:
		_, _ = fmt.Fprint(w, `{"ok":true}`)
	case "/moved/" + runTextValue:
		http.Redirect(w, r, "https://elsewhere.invalid/"+runTextValue, http.StatusFound)
	default:
		http.Error(w, "nothing at "+r.URL.Path, http.StatusNotFound)
	}
}

// requestingProvider is a provider that returns the error of its request as it is.
type requestingProvider struct{ *GitHubAppProvider }

func (requestingProvider) ValidateConfig(*APIConfig) error { return nil }

func (p requestingProvider) ExecuteOperation(ctx context.Context, config *APIConfig) (*APIResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/dropped/"+config.Operation+"?q="+config.Operation, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	return &APIResponse{Success: true, StatusCode: resp.StatusCode}, resp.Body.Close()
}

// fileModuleLoader loads the real file module, whatever name a step has.
type fileModuleLoader struct{}

func (fileModuleLoader) CreateModuleInstance(name string) (modules.Module, error) {
	if name != "file" {
		return nil, fmt.Errorf("module %q is not here", name)
	}
	return file.New(), nil
}

// assertStepShowsNoRunValue runs the step of tc and looks for the values of the run in each
// line of the log, in the error of the live execution and in the stored execution.
// store holds the executions of every case: each case reads its own run.
func assertStepShowsNoRunValue(t *testing.T, tc stepRunValueCase, serverURL string, store business.WorkflowExecutionStore) {
	t.Helper()
	logDir := pkgtesting.LogToFile(t)
	ctx := execStoreCtx(executionTestTenant)
	secrets := newEmptyTestSecretStore()
	privateKey, _ := testRSAKeyPEM(t)
	for key, value := range map[string]string{
		storeKeyGitHubAppID: "99", storeKeyGitHubInstallationID: "1001", storeKeyGitHubPrivateKeyPEM: string(privateKey),
	} {
		require.NoError(t, secrets.StoreSecret(ctx, &secretsif.SecretRequest{Key: key, Value: value}))
	}
	h := newApprovalHarness(t)
	// The controller gives the engine the logger of its own component.
	e := NewEngine(fileModuleLoader{}, logging.ForComponent("controller"), secrets, nil, nil, nil, nil,
		WithExecutionStore(store), WithApprovalStore(h.store),
		WithHTTPClient(NewHTTPClient(HTTPClientConfig{Timeout: 5 * time.Second, AllowPrivateNetworks: true})))
	t.Cleanup(e.Shutdown)
	provider, err := e.providerRegistry.GetProvider("github")
	require.NoError(t, err)
	github := provider.(*GitHubAppProvider)
	github.baseURL = serverURL
	require.NoError(t, e.providerRegistry.RegisterProvider("requesting", requestingProvider{github}))
	for _, called := range calledWorkflows() {
		e.RegisterWorkflow(called)
	}

	exec, err := runEdited(e, ctx, Workflow{Name: "values-wf", Steps: []Step{tc.step}}, runValueVariables())
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 20*time.Second)
	assert.Equal(t, tc.fails != "", exec.GetStatus() == StatusFailed, "%s: %s", exec.GetStatus(), exec.GetError())
	assert.Contains(t, exec.GetError(), tc.fails)
	assertNoRunValue(t, "the error of the run", exec.GetError())

	record, err := store.Get(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	assertNoRunValue(t, "the stored execution", string(record.Payload))

	require.NoError(t, logging.GetGlobalLoggingManager().Flush(context.Background()))
	entries := pkgtesting.ReadLogEntries(t, logDir)
	require.NotEmpty(t, entries)
	for _, entry := range entries {
		line, err := json.Marshal(entry)
		require.NoError(t, err)
		assertNoRunValue(t, "a line of the log", string(line))
	}
}

func assertNoRunValue(t *testing.T, where, text string) {
	t.Helper()
	assert.NotContains(t, text, runTextValue, where)
	assert.NotContains(t, text, fmt.Sprint(runNumberValue), where)
}

// calledWorkflows are the workflows that a step of the test calls. Their steps have the
// values that the caller gave them.
func calledWorkflows() []Workflow {
	expression := &Condition{Type: ConditionTypeExpression, Expression: "${text}"}
	return []Workflow{
		{Name: "called", Steps: []Step{delayStep("wait", time.Millisecond)}},
		{Name: "called-fails", Steps: []Step{{Name: "inner", Type: StepTypeConditional, Condition: expression}}},
	}
}

func stepRunValueCases(filePath, serverURL, closedURL string) map[StepType][]stepRunValueCase {
	one := []Step{delayStep("wait", time.Millisecond)}
	isText := &Condition{Type: ConditionTypeVariable, Variable: "text", Operator: OperatorEqual, Value: runTextValue}
	// The value alone is no expression.
	broken := &Condition{Type: ConditionTypeExpression, Expression: "${text}"}
	brokenTemplate := &Condition{Type: ConditionTypeExpression, Expression: "{{ index .operands .text .number }}"}
	brokenStep := Step{Name: "broken", Type: StepTypeConditional, Condition: broken}
	mapped := map[string]string{"text": "text", "number": "number"}
	runners := map[string]interface{}{"owner": "{{ .text }}", "repo": "{{ .text }}"}
	const ok, moved, missing = "/ok/{{ .text }}", "/moved/{{ .text }}", "/missing/{{ .text }}?q={{ .text }}"
	auth := &AuthConfig{Type: AuthTypeAPIKey, APIKeyHeader: "{{ .text }} {{ .number }}", APIKey: "{{ .text }}"}
	headers := map[string]string{"X-Value": "{{ .text }}"}

	notImplemented := "provider not implemented"
	if len(providerOverrides) > 0 {
		notImplemented = ""
	}
	const broken200 = "/broken/{{ .text }}"
	retry := &RetryConfig{MaxAttempts: 2, InitialDelay: time.Millisecond, RetryableStatusCodes: []int{http.StatusNotFound}}

	return map[StepType][]stepRunValueCase{
		StepTypeTask: {
			{name: "ok", step: Step{Name: filePath, Module: "file", Config: map[string]interface{}{"content": "x", "state": "present", "allowed_base_path": filepath.Dir(filePath)}}},
			{name: "no module", step: Step{Module: "no-such-module"}, fails: "failed to create module instance"},
			{name: "refused config", step: Step{Module: "file", Config: map[string]interface{}{"state": "present"}}, fails: "AllowedBasePath is required"},
		},
		StepTypeSequential: {
			{name: "ok", step: Step{Steps: one}},
			{name: "fails", step: Step{Steps: []Step{brokenStep}}, fails: "as written"},
		},
		StepTypeParallel: {
			{name: "ok", step: Step{Steps: one}},
			{name: "fails", step: Step{Steps: []Step{brokenStep, brokenStep}}, fails: "parallel step broken failed"},
		},
		StepTypeConditional: {
			{name: "ok", step: Step{Condition: isText, Steps: one}},
			{name: "expression", step: Step{Condition: broken, Steps: one}, fails: "as written"},
			{name: "template", step: Step{Condition: brokenTemplate, Steps: one}, fails: "error calling index"},
		},
		StepTypeHTTP: {
			{name: "broken answer", step: Step{HTTP: &HTTPConfig{Method: "GET", URL: serverURL + broken200}}, fails: "read answer of"},
			{name: "tried again", step: Step{HTTP: &HTTPConfig{Method: "GET", URL: serverURL + missing, Retry: retry}}, fails: "after 2 attempts"},
			{name: "ok", step: Step{HTTP: &HTTPConfig{Method: "GET", URL: serverURL + ok, Headers: headers}}},
			{name: "method", step: Step{HTTP: &HTTPConfig{Method: "{{ .text }}", URL: serverURL + ok}}, fails: "invalid HTTP method"},
			{name: "status", step: Step{HTTP: &HTTPConfig{Method: "GET", URL: serverURL + missing}}, fails: "HTTP status: 404"},
			{name: "redirect", step: Step{HTTP: &HTTPConfig{Method: "GET", URL: serverURL + moved}}, fails: "redirect refused"},
			{name: "not reached", step: Step{HTTP: &HTTPConfig{Method: "GET", URL: closedURL + ok}}, fails: "connection refused"},
			{name: "header name", step: Step{HTTP: &HTTPConfig{Method: "GET", URL: serverURL + ok, Auth: auth}}, fails: "request failed"},
			{name: "other origin", step: Step{HTTP: &HTTPConfig{Method: "GET", URL: "https://{{ .text }}.invalid/"}}, fails: "written literally"},
			{name: "template", step: Step{HTTP: &HTTPConfig{Method: "GET", URL: serverURL + "/{{ index .items .number }}"}}, fails: "index out of range"},
		},
		StepTypeWebhook: {
			{name: "broken answer", step: Step{Webhook: &WebhookConfig{URL: serverURL + broken200}}, fails: "read answer of"},
			{name: "ok", step: Step{Webhook: &WebhookConfig{URL: serverURL + ok, Payload: "{{ .text }}"}}},
			{name: "method", step: Step{Webhook: &WebhookConfig{Method: "{{ .text }}", URL: serverURL + ok}}, fails: "invalid HTTP method"},
			{name: "status", step: Step{Webhook: &WebhookConfig{URL: serverURL + missing}}, fails: "HTTP status: 404"},
			{name: "not reached", step: Step{Webhook: &WebhookConfig{URL: closedURL + ok}}, fails: "connection refused"},
		},
		StepTypeNotify: {
			{name: "broken answer", step: Step{Notify: &NotifyConfig{URL: serverURL + broken200, Title: "{{ .text }}"}}, fails: "read answer of"},
			{name: "ok", step: Step{Notify: &NotifyConfig{URL: serverURL + ok, Title: "{{ .text }}", Message: "{{ .text }}"}}},
			{name: "status", step: Step{Notify: &NotifyConfig{URL: serverURL + missing, Title: "{{ .text }}"}}, fails: "HTTP status: 404"},
		},
		StepTypeAPI: {
			{name: "ok", step: Step{API: &APIConfig{Provider: "{{ .github }}", Service: "{{ .runners }}", Operation: "registration-token", Parameters: runners}}},
			{name: "provider", step: Step{API: &APIConfig{Provider: "{{ .text }}", Service: "users", Operation: "list"}}, fails: "the provider is not registered"},
			{name: "service", step: Step{API: &APIConfig{Provider: "microsoft", Service: "{{ .text }}", Operation: "list"}}, fails: "unsupported service (want graph"},
			{name: "service of google", step: Step{API: &APIConfig{Provider: "google", Service: "{{ .text }}", Operation: "list"}}, fails: "unsupported service (want admin"},
			{name: "service of salesforce", step: Step{API: &APIConfig{Provider: "salesforce", Service: "{{ .text }}", Operation: "list"}}, fails: "unsupported service (want sobjects"},
			{name: "service of connectwise", step: Step{API: &APIConfig{Provider: "connectwise", Service: "{{ .text }}", Operation: "list"}}, fails: "unsupported service (want manage"},
			{name: "service of github", step: Step{API: &APIConfig{Provider: "github", Service: "{{ .text }}", Operation: "list"}}, fails: "unsupported service (want runners"},
			{name: "operation", step: Step{API: &APIConfig{Provider: "github", Service: "runners", Operation: "{{ .text }}"}}, fails: "unsupported operation"},
			// An experimental build has its own provider for this service, and there the operation succeeds.
			{name: "operation of microsoft", step: Step{API: &APIConfig{Provider: "microsoft", Service: "users", Operation: "{{ .text }}"}}, fails: notImplemented},
			{name: "status", step: Step{API: &APIConfig{Provider: "github", Service: "runners", Operation: "registration-token",
				Parameters: map[string]interface{}{"owner": "{{ .text }}", "repo": "missing"}}}, fails: "registration token request: HTTP 404"},
			{name: "connection ends", step: Step{API: &APIConfig{Provider: "github", Service: "runners", Operation: "registration-token",
				Parameters: map[string]interface{}{"owner": "{{ .text }}", "repo": "dropped"}}}, fails: "registration token request: Post"},
			{name: "url", step: Step{API: &APIConfig{Provider: "github", Service: "runners", Operation: "registration-token",
				Parameters: map[string]interface{}{"owner": "{{ .text }}%zz", "repo": "{{ .text }}"}}}, fails: "registration token request: parse"},
			{name: "request of a provider", step: Step{API: &APIConfig{Provider: "requesting", Service: "any", Operation: "{{ .text }}"}},
				fails: "Get \"" + serverURL + "\": request failed"},
		},
		StepTypeDelay: {
			{name: "ok", step: Step{Delay: &DelayConfig{Duration: time.Millisecond, Message: "wait"}}},
			{name: "fails", step: Step{Delay: &DelayConfig{}}, fails: "duration must be positive"},
		},
		StepTypeApproval: {
			{name: "waits", step: Step{Approval: &ApprovalConfig{Message: "go on?", Timeout: time.Hour}}},
			{name: "fails", step: Step{Approval: &ApprovalConfig{Message: "go on?"}}, fails: "positive timeout"},
		},
		StepTypeFor: {
			{name: "break", step: Step{Steps: []Step{{Name: "leave", Type: StepTypeBreak}}, Loop: &LoopConfig{Type: LoopTypeFor, Variable: "i", Start: "${number}", End: "${number}"}}},
			{name: "continue", step: Step{Steps: []Step{{Name: "next", Type: StepTypeContinue}}, Loop: &LoopConfig{Type: LoopTypeFor, Variable: "i", Start: "${number}", End: "${number}"}}},
			{name: "ok", step: Step{Steps: one, Loop: &LoopConfig{Type: LoopTypeFor, Variable: "i", Start: "${number}", End: "${number}"}}},
			{name: "no number", step: Step{Steps: one, Loop: &LoopConfig{Type: LoopTypeFor, Variable: "i", Start: "${text}", End: 2}}, fails: "is not an integer"},
			{name: "fails inside", step: Step{Steps: []Step{brokenStep}, Loop: &LoopConfig{Type: LoopTypeFor, Variable: "i", Start: "${number}", End: "${number}"}}, fails: "for loop failed at iteration 1"},
			{name: "too long", step: Step{Steps: one, Loop: &LoopConfig{Type: LoopTypeFor, Variable: "i", Start: 1, End: "${number}", MaxIterations: 2}}, fails: "exceeded maximum iterations"},
		},
		StepTypeWhile: {
			{name: "ok", step: Step{Steps: []Step{{Name: "leave", Type: StepTypeBreak}}, Loop: &LoopConfig{Type: LoopTypeWhile, Condition: isText}}},
			{name: "expression", step: Step{Steps: one, Loop: &LoopConfig{Type: LoopTypeWhile, Condition: broken}}, fails: "as written"},
		},
		StepTypeForeach: {
			{name: "break", step: Step{Steps: []Step{{Name: "leave", Type: StepTypeBreak}}, Loop: &LoopConfig{Type: LoopTypeForeach, Variable: "item", ItemsVariable: "items"}}},
			{name: "continue", step: Step{Steps: []Step{{Name: "next", Type: StepTypeContinue}}, Loop: &LoopConfig{Type: LoopTypeForeach, Variable: "item", ItemsVariable: "items"}}},
			{name: "ok", step: Step{Steps: one, Loop: &LoopConfig{Type: LoopTypeForeach, Variable: "item", ItemsVariable: "items"}}},
			{name: "no collection", step: Step{Steps: one, Loop: &LoopConfig{Type: LoopTypeForeach, Variable: "item", ItemsVariable: "text"}}, fails: "not a valid collection"},
			{name: "fails inside", step: Step{Steps: []Step{{Name: "inner", Type: StepTypeConditional, Condition: &Condition{Type: ConditionTypeExpression, Expression: "${item}"}}},
				Loop: &LoopConfig{Type: LoopTypeForeach, Variable: "item", ItemsVariable: "texts"}}, fails: "foreach loop iteration"},
		},
		StepTypeSwitch: {
			{name: "case matches", step: Step{Switch: &SwitchConfig{Variable: "text", Cases: []SwitchCase{{Value: runTextValue, Steps: one}}, Default: []Step{brokenStep}}}},
			{name: "default", step: Step{Switch: &SwitchConfig{Variable: "text", Cases: []SwitchCase{{Value: "x", Steps: []Step{brokenStep}}}, Default: one}}},
			{name: "nothing matches", step: Step{Switch: &SwitchConfig{Variable: "text", Cases: []SwitchCase{{Value: "x", Steps: []Step{brokenStep}}}}}},
			{name: "expression", step: Step{Switch: &SwitchConfig{Expression: "${number > 1 ? text : number}", Default: one}}},
			{name: "case condition", step: Step{Switch: &SwitchConfig{Variable: "text", Cases: []SwitchCase{{Condition: broken, Steps: one}}}}, fails: "failed to evaluate switch case"},
			{name: "no variable", step: Step{Switch: &SwitchConfig{Variable: "missing"}}, fails: "does not exist"},
		},
		StepTypeTry: {
			{name: "caught", step: Step{Try: &TryConfig{Try: []Step{brokenStep}, Catch: []CatchBlock{{Steps: one}}, Finally: one}}},
			{name: "caught, then fails", step: Step{Try: &TryConfig{Try: []Step{brokenStep}, Catch: []CatchBlock{{Steps: []Step{brokenStep}}}}}, fails: "unhandled error in try/catch"},
			{name: "fails at the end", step: Step{Try: &TryConfig{Try: []Step{brokenStep}, Finally: []Step{brokenStep}}}, fails: "as written"},
		},
		StepTypeWorkflow: {
			{name: "maps what is missing", step: Step{WorkflowCall: &WorkflowCallConfig{WorkflowName: "called", ParameterMappings: map[string]string{"text": "text", "absent": "absent"}, OutputMappings: map[string]string{"answer": "absent"}}}},
			{name: "ok", step: Step{WorkflowCall: &WorkflowCallConfig{WorkflowName: "called", ParameterMappings: mapped, OutputMappings: map[string]string{"answer": "text"}}}},
			{name: "fails", step: Step{WorkflowCall: &WorkflowCallConfig{WorkflowName: "called-fails", ParameterMappings: mapped}}, fails: "nested workflow 'called-fails' failed"},
		},
		StepTypeErrorWorkflow: {
			{name: "ok", step: Step{ErrorWorkflow: &ErrorWorkflowConfig{WorkflowName: "called", ParameterMappings: mapped, RecoveryAction: RecoveryActionContinue}}},
			{name: "called run fails", step: Step{ErrorWorkflow: &ErrorWorkflowConfig{WorkflowName: "called-fails", ParameterMappings: mapped}}},
			{name: "fails", step: Step{ErrorWorkflow: &ErrorWorkflowConfig{WorkflowName: "missing", ParameterMappings: mapped}}, fails: "workflow 'missing' not found"},
		},
		StepTypeComposite: {
			{name: "ok", step: Step{Composite: &CompositeConfig{Strategy: CompositionStrategySequential, Components: []WorkflowComponent{{Name: "c", WorkflowName: "called", ParameterMappings: mapped}}}}},
			{name: "called run fails", step: Step{Composite: &CompositeConfig{Strategy: CompositionStrategyParallel, Components: []WorkflowComponent{{Name: "c", WorkflowName: "called-fails", ParameterMappings: mapped}}}}},
			{name: "fails", step: Step{Composite: &CompositeConfig{Strategy: CompositionStrategyParallel, Components: []WorkflowComponent{{Name: "c", WorkflowName: "missing", ParameterMappings: mapped}}}}, fails: "workflow 'missing' not found"},
			{name: "skips", step: Step{Composite: &CompositeConfig{Strategy: CompositionStrategySequential, FailurePolicy: CompositeFailurePolicySkip,
				Components: []WorkflowComponent{{Name: "c", WorkflowName: "missing", ParameterMappings: mapped}}}}},
		},
		StepTypeBreak:    {{name: "ends", step: Step{}, fails: "loop control"}},
		StepTypeContinue: {{name: "ends", step: Step{}, fails: "loop control"}},
		StepTypeBarrier: {
			{name: "ok", step: Step{Barrier: &BarrierConfig{Name: "b", Count: 1}}},
			{name: "fails", step: Step{Barrier: &BarrierConfig{Name: "b", Count: 2, Timeout: time.Millisecond}}, fails: "barrier timeout"},
		},
		StepTypeSemaphore: {
			{name: "ok", step: Step{Semaphore: &SemaphoreConfig{Name: "s", Action: SemaphoreActionAcquire, Count: 1, InitialPermits: 1}}},
			{name: "fails", step: Step{Semaphore: &SemaphoreConfig{Name: "s", Action: "other", InitialPermits: 1}}, fails: "invalid semaphore action"},
		},
		StepTypeLock: {
			{name: "ok", step: Step{Lock: &LockConfig{Name: "l", Action: LockActionAcquire, Exclusive: true}}},
			{name: "fails", step: Step{Lock: &LockConfig{Name: "l", Action: "other"}}, fails: "invalid lock action"},
		},
		StepTypeWaitGroup: {
			{name: "ok", step: Step{WaitGroup: &WaitGroupConfig{Name: "w", Action: WaitGroupActionAdd, Count: 1}}},
			{name: "fails", step: Step{WaitGroup: &WaitGroupConfig{Name: "w", Action: "other"}}, fails: "invalid wait group action"},
		},
		StepTypeFanOut: {
			{name: "ok", step: Step{FanOut: &FanOutConfig{DataSource: "items", WorkerTemplate: one[0], ResultVariable: "out"}}},
			{name: "fails", step: Step{FanOut: &FanOutConfig{DataSource: "items", WorkerTemplate: brokenStep, ResultVariable: "out"}}, fails: "2 workers failed"},
			{name: "no array", step: Step{FanOut: &FanOutConfig{DataSource: "text", WorkerTemplate: one[0]}}, fails: "must be an array"},
		},
		StepTypeFanIn: {
			{name: "ok", step: Step{FanIn: &FanInConfig{Sources: []string{"text", "number"}, Strategy: FanInStrategyConcat, OutputVariable: "out"}}},
			{name: "no number", step: Step{FanIn: &FanInConfig{Sources: []string{"text"}, Strategy: FanInStrategySum, OutputVariable: "out"}}, fails: "cannot sum"},
		},
	}
}
