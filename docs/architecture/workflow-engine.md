# Workflow Engine

The workflow engine (`features/workflow`) runs multi-step workflows on the
controller. A workflow is defined in YAML (`Parser.ParseYAML`) or JSON (the
workflows REST API) and stored per tenant.

## Workflow fields

| Field | Purpose |
|-------|---------|
| `name` | Unique workflow identifier |
| `description`, `version` | Documentation and semantic version |
| `variables` | Free-form workflow-level variables available to steps |
| `inputs` | Declared, typed run parameters (see below) |
| `steps` | The execution flow |
| `timeout` | Maximum run time for the whole workflow |
| `on_failure` | Workflow-level failure action |
| `error_workflows` | Workflow-level error workflows. They are stored and count as calls of another workflow (a publication binds them and a run start checks them), but the engine does not run them; an `error_workflow` step runs an error workflow |

## Inputs

A workflow declares the parameters a run accepts in `inputs`:

```yaml
workflow:
  name: patch-group
  inputs:
    - name: environment
      type: enum
      options: [staging, prod]
      default: staging
      description: Target environment
    - name: reason
      type: string
      required: true
    - name: dry_run
      type: bool
      default: true
  steps: [...]
```

Each `InputSpec` has `name`, `type` (`string`, `enum` or `bool`), `required`,
`default`, `options` (enum only) and `description`. The `GET` workflow response
carries the declaration so a client can render a run form.

### Declaration validation

`Parser.ValidateWorkflow` (and the REST create/update handlers) reject:

- duplicate input names, empty names, or names that are not identifiers;
- an unknown type;
- an `enum` without `options`, or `options` on a non-enum input;
- a `default` that does not match the type (an enum default must be an option);
- a name reserved by the engine (`tenant_id`, `execution_id`, `workflow`,
  `steps`, `variables`, `inputs`, ...), compared ignoring case, `_` and `-`.
  The authenticated tenant is carried on the execution from the request
  context and can never be supplied or overwritten by an input.

### Enforcement

`Engine.ExecuteWorkflow` is the single enforcement point. It calls
`Workflow.ResolveInputs` before an execution is created, so triggers and
sub-workflow steps — which start executions without the HTTP handler — are
covered too. `ResolveInputs` applies defaults for omitted optional inputs and
returns an `*InputsError` listing each offending field (missing required,
wrong type, enum value not in `options`). Values for names that are not
declared pass through unchanged, so free-form `variables` keep their meaning.

A rejected run never starts: the engine records an execution with status
`failed` and the error message, and returns it together with the error. The
run endpoint turns an `*InputsError` into a `400` with per-field errors (see
[REST API](../api/rest-api.md)). Error messages name the field and the rule,
never the supplied value. Input values are data: they flow only into the
existing variable and template substitution and are never evaluated as code.

## Approval steps

An `approval` step is a durable human gate. A run that reaches it stops, holds no
goroutine, and resumes only after a decision.

```yaml
- name: sign-off
  type: approval
  on_failure: stop            # stop (default) or continue, applied on rejection
  approval:
    message: Deploy to production?
    approver_permission: workflow:approve
    timeout: 4h
```

`message` and a positive `timeout` are required. `approver_permission` is recorded on the
approval for the decision endpoint to enforce.

### Top-level only

Approval steps must be top-level steps of the workflow. The parser rejects one inside a
sequential, parallel, conditional, loop, try (try, catch or finally), switch block or a
fallback step with `approval steps must be top-level`. The engine enforces the same rule
at run time for workflows that do not go through the parser. A resume replays the
top-level step list after the gate, which is why nesting is not supported. A workflow may
contain several gates.

### What happens at a gate

1. The engine writes a checkpoint and a pending approval record, sets the execution to
   `awaiting_approval`, and returns. If either write fails the run fails; a gate that
   cannot be resumed never looks like a waiting run.
2. The checkpoint holds the workflow snapshot, the gate's index, the variables, the step
   results and the ids of completed steps. It is encrypted by the secrets provider and kept
   under the run's tenant as `workflow-approval-<approval id>`. The
   approval record keeps only the reference (`checkpoint_ref`, `<tenant>/<name>`), so the approval store never
   holds variables or step output. Checkpoint contents are never logged.
3. A decision is written to the approval store. `(*Engine).ResumeFromApproval(ctx,
   tenantID, approvalID)` then claims the approval with the store's compare-and-set
   (`ClaimResume`, with a lease), rebuilds the execution under the same execution id, and
   runs the steps after the gate in the background. When the tail finishes the approval is
   marked resumed and the checkpoint is deleted. `tenantID` is the tenant of the stored
   approval record.

On resume:

- Steps before the gate do not run again. Steps after it see the checkpointed variables.
  Variables and step output come back through JSON, so numbers are `float64`.
- The execution's tenant is taken from the approval record and injected as the
  authenticated tenant. It is never read from checkpointed variables.
- The run uses a context derived from the engine, not from the caller's request, so it
  outlives the decision request. `workflow.timeout` is not re-armed; each step keeps its own
  timeout.
- A rejection fails the run with the decider and justification as the recorded reason,
  unless the gate sets `on_failure: continue`, in which case the steps after it run and the
  gate stays recorded as failed.
- A timeout is a rejection: the approval expires and the run fails with a recorded reason.
  `on_failure: continue` does not apply to a timeout.
- Executions are node-local. The resuming node runs the steps after the gate; the node the
  run waited on then answers its stored state. Authorization of a decision reads the tenant and state from the
  approval record, never from the engine's execution map.

### Cancel at a gate

`(*Engine).CancelExecution` of a run that waits at a gate first closes its approval in the
store (status `cancelled`, a compare-and-set from pending) and deletes the checkpoint. The
approval then leaves the pending list, and no node takes a decision on it or resumes the run.
When the approval cannot be closed the cancel fails and the run still waits. When it was
decided or expired before the cancel, the cancel is refused (`409` `EXECUTION_NOT_WAITING`): the
decision or the expiry stands. So is a cancel on a node whose claim lapsed while its steps still
ran, while another node holds a live claim on the approval: the steps on this node stop, and the
other node runs them.

A node that stops after it closed the approval and before it stored the run leaves the run stored
as it was, `awaiting_approval` or `running`. Its approval is `cancelled`, so no step of it runs any more.

A cancel of a run after its approval marks the approval resumed, so no other node finishes the
run. When the store fails at that moment the run is stopped all the same and the cancel answers
`500`.

### Which ended runs are continued

A run that only a controller shutdown cut short is finished by another node: its approval is not
marked resumed, and its claim lapses. A shutdown stores such a run as `cancelled`, as a cancel does.
Three rules keep every other run from being continued when its approval could not be marked:

- The stored run says that it is over (`over` in its payload): a cancel ended it, or its steps
  after the approval came to their end. No node claims the approval of such a run while its record
  is in the run history, also after a restart. A decision on its approval resumes nothing
  (`ErrRunOver`, answered as `409`). A run that is stored as `cancelled` without `over`, and whose
  approval was never claimed, was cancelled by a controller of an earlier release: it is over too.
- A node that takes over a lapsed claim leaves the run alone when the run stored the approval of a
  later gate: the steps in between are done, and the later approval holds what is left. When the
  checkpoint cannot be read at that moment, the node changes nothing, and a later recovery tries again.
- A node remembers each approval whose steps are over but which it could not mark. It never claims
  that approval again, and each of its recovery sweeps tries the mark again.

A run whose approval expires stays as it is when it had ended before.

Steps can run a second time in these cases. The lease of a claim counts from the resume and is not
renewed, so it must be longer than the steps after a gate: when two nodes run them and both claims
have lapsed, a cancel ends the steps on its own node only. A shutdown at the moment a run ends
does not tell whether a step was cut short. A node that stops when neither the approval nor the run
could be stored leaves nothing that tells. A node of an earlier release does not know `over`.

### Restart and recovery

`(*Engine).RecoverApprovals` runs when the controller starts and then every 30 seconds on
every node. It marks the approvals the node could not mark before (see above), expires
approvals past their deadline (`ExpireDue`) and fails their runs, and resumes decided approvals whose claim is absent or older than the lease
(`ListUnresumed`). The store's compare-and-set decides which node acts on each approval.

- A node that dies mid-resume leaves its claim. Once the lease (default 10 minutes,
  `WithApprovalLease`) lapses, another node re-claims the approval and finishes the run
  from the checkpoint. A run cut short by controller shutdown is not marked resumed. The
  lease must be longer than the longest run of steps after a gate: a claim that lapses
  while those steps are still running lets another node run them again.
- A decided approval whose checkpoint cannot be restored (missing, unreadable, or an
  unsupported version) is marked resumed so it is not retried, and its run is recorded as
  `failed` with the reason and kept in the executions list. After a restart the run is
  recreated from the approval record so it does not disappear.
- Pending approvals need no recovery work: they live in the store, and a later decision
  resumes them.
- `(*Engine).Shutdown` waits for every run, resume and recovery sweep that is under way. Once it
  has begun, the engine starts none of them: a run that is started then runs no step and is stored
  as `cancelled`, and a decided approval stays unclaimed, so another node resumes its run.

An approval step needs the engine to be built with `WithApprovalStore` and a secrets
provider, and the run needs a tenant. Without them the run fails with a clear error.
Approval steps inside a workflow that another workflow calls are not supported: the called
run would stop at the gate while its caller waits for it.

## Outbound destinations

An `http`, `webhook` or `notify` step sends a request to the URL it names. The scheme, host and port of that URL are written literally in the workflow version. No run input, variable (including the workflow's own `variables:`), trigger payload or earlier step output may set them; the path, query and fragment, and the body and headers, may still use `{{ }}` templates:

```yaml
url: "https://hooks.acme-corp.example:8443/deploy/{{ .env }}"   # allowed
url: "https://{{ .host }}/deploy"                               # refused
url: "{{ .base_url }}/deploy"                                   # refused
```

The rule is the same for every run, however it started (run now, schedule, event or automation grant), and it is enforced in two places:

- **At save.** Creating or updating a workflow whose step, at any depth, builds the scheme, host or port from a template is refused with `400` and an error that names the rule. `POST /api/v1/workflows/validate` and `POST /api/v1/workflows/parse-yaml` report the same defect as an issue. Publishing a stored version that carries such a step is refused with `OUTBOUND_DESTINATION_NOT_LITERAL`.
- **At run time.** Content can reach the engine without the save route (git sync, an older stored version), so every `http`, `webhook` and `notify` step is checked again before its request is made, in one place (`checkOutboundDestination`). The step is refused when its unrendered URL does not start with a literal `http://` or `https://` origin, or when the rendered URL's scheme or `host:port` differs from that origin (compared case-insensitively). The refusal names the rule and does not echo the URL, which may carry a token. A failed request of any of these steps reports only the scheme and host of its URL and a short fixed reason, and a webhook step logs only the scheme and host of its destination.

Because the destination is part of the version's content, changing it changes the content hash that approval and publication bind. The HTTP client's own rules apply on top: certificate verification, no private or loopback destinations unless the client allows them, and no redirect to another origin (up to five same-origin redirects are followed). An `api` step names a built-in provider operation, not a URL, and is not affected.

## Notify steps

A `notify` step sends a structured message to a destination URL. It does not introduce a separate notification service: delivery goes through the same outbound HTTP client as `webhook` steps, so the same URL validation and the [destination rule](#outbound-destinations) apply. Loopback, private, link-local and other internal destinations are refused, as are non-HTTP(S) schemes and URLs carrying credentials.

```yaml
- name: tell-ops
  type: notify
  notify:
    url: https://hooks.acme-corp.example/workflow
    title: "Deploy {{ .env }} finished"
    message: "All hosts converged"
    severity: warning        # info (default) | warning | critical
    headers: {X-Source: cfgms}
    timeout: 10s
    retry:
      max_attempts: 3
      initial_delay: 1s
      retryable_status_codes: [502, 503]
```

`url` and `title` are required, and `severity` must be `info`, `warning` or `critical`; the parser rejects the workflow otherwise. `title`, `message`, `headers` and the path, query and fragment of `url` are rendered as templates against the execution variables; the scheme, host and port of `url` are literal.

The step POSTs this JSON body (a 200, 201, 202 or 204 response is success):

```json
{"title": "...", "message": "...", "severity": "info",
 "workflow": "<workflow name>", "execution_id": "<id>", "step": "<step name>"}
```

`retry` is honoured by the HTTP client, using the same semantics as a webhook step's `retry`. The response status is stored in the `<step>_notify_status` variable.
