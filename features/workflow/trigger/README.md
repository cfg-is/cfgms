# Workflow Trigger System

This package implements a comprehensive workflow trigger system for CFGMS that supports schedule-based triggers, webhook triggers, and SIEM integration triggers.

## Features

### ✅ Schedule-Based Triggers
- **Cron Expression Support**: Full cron syntax with optional seconds field
- **Timezone Support**: Schedule workflows in any timezone
- **Jitter Support**: Add randomness to execution times
- **Time Windows**: Define start/end times and maximum runs
- **Error Handling**: `on_error` (`continue`, `pause`, `disable`) and a limit of failed starts in a row that stops the schedule on every node

### ✅ Webhook Triggers
- **In-process delivery**: `HTTPWebhookHandler.HandleWebhook` takes a delivered payload; the package opens no listener and serves no HTTP route
- **Auth Types**: a trigger can require HMAC, API Key, Bearer token or Basic auth; a payload is checked against the trigger's configured authentication, and a trigger with none configured is not authenticated
- **Auth-failure Rate Limiting**: repeated bearer-token failures for one trigger are refused
- **Payload Validation**: JSON schema and field validation
- **Payload Mapping**: Map webhook data to workflow variables

### ✅ SIEM Integration Triggers
- **Log Analysis**: Pattern matching over the log entries handed to `SIEMProcessor.ProcessLogEntry`
- **Aggregation**: Count, sum, average operations over time windows
- **Thresholds**: Configurable trigger thresholds
- **Event Types**: Filter by log levels, sources, and custom fields
- **Complex Conditions**: Multiple operators and field matching

### ✅ Management
- **REST API**: Create, read, update, delete, enable, disable, claim and run triggers
- **Execution History**: The recent fires of a trigger and their results

## Quick Start

### Creating a Schedule Trigger

```go
trigger := &trigger.Trigger{
    Name:         "Daily Backup",
    Type:         trigger.TriggerTypeSchedule,
    WorkflowName: "backup-workflow",
    Schedule: &trigger.ScheduleConfig{
        CronExpression: "0 2 * * *", // Daily at 2 AM
        Timezone:       "UTC",
        Enabled:        true,
    },
    Variables: map[string]interface{}{
        "backup_type": "full",
    },
}

err := triggerManager.CreateTrigger(ctx, trigger)
```

### Creating a Webhook Trigger

```go
trigger := &trigger.Trigger{
    Name:         "Repository Push",
    Type:         trigger.TriggerTypeWebhook,
    WorkflowName: "deploy-workflow",
    Webhook: &trigger.WebhookConfig{
        Path:    "/hooks/repository-push",
        Enabled: true,
        Authentication: &trigger.WebhookAuth{
            Type:   trigger.WebhookAuthHMAC,
            Secret: "your-webhook-secret",
        },
        PayloadMapping: map[string]string{
            "repository": "repository.name",
            "branch":     "ref",
        },
    },
}

err := triggerManager.CreateTrigger(ctx, trigger)
```

### Creating a SIEM Trigger

```go
trigger := &trigger.Trigger{
    Name:         "Failed Login Detection",
    Type:         trigger.TriggerTypeSIEM,
    WorkflowName: "security-response",
    SIEM: &trigger.SIEMConfig{
        EventTypes: []string{"auth_failure"},
        WindowSize: 5 * time.Minute,
        Conditions: []*trigger.SIEMCondition{
            {
                Field:    "level",
                Operator: trigger.SIEMOperatorEquals,
                Value:    "ERROR",
            },
        },
        Threshold: &trigger.SIEMThreshold{
            Count: 5, // 5 failures in 5 minutes
        },
        Enabled: true,
    },
}

err := triggerManager.CreateTrigger(ctx, trigger)
```

## Architecture

The trigger system is built with a modular architecture:

```
┌─────────────────────┐
│   REST API Handler  │
└─────────────────────┘
           │
┌─────────────────────┐
│  Trigger Manager    │
├─────────────────────┤
│ - CRUD Operations   │
│ - Validation        │
│ - Storage           │
│ - Tenant Isolation  │
└─────────────────────┘
           │
    ┌──────┼──────┐
    │      │      │
┌───▼──┐ ┌─▼───┐ ┌▼────┐
│Sched-│ │Web- │ │SIEM │
│uler  │ │hook │ │Proc │
└──────┘ └─────┘ └─────┘
```

### Components

#### Trigger Manager
- Central orchestration of all trigger operations
- CRUD operations with validation
- Multi-tenant security and isolation
- Storage integration with pluggable providers

#### Scheduler (Cron)
- Custom cron parser supporting 5 and 6 field expressions
- Timezone-aware execution
- Jitter and time window support
- Looks for due schedules once a minute, also for expressions with seconds

#### Webhook Handler
- In-process processor: registers webhook triggers and handles a delivered payload; it opens no listener
- Checks a payload against the trigger's configured authentication (HMAC, API key, Bearer, Basic); a trigger with none configured is not authenticated
- Payload validation and mapping
- Fires the workflow through `WorkflowTrigger.TriggerWorkflow`

#### SIEM Processor
- Processes the log entries handed to `ProcessLogEntry`
- Pattern matching and aggregation
- Threshold-based triggering
- Sliding time windows

## Security Features

### Authentication & Authorization
- **Multi-tenant Isolation**: Complete tenant data separation
- **RBAC Integration**: Role-based access control for triggers
- **Secure Webhooks**: Multiple authentication methods
- **API Security**: Tenant-aware REST API endpoints

### Input Validation
- **Trigger Validation**: An invalid definition is refused before it is stored, with the field and the reason
- **Payload Validation**: JSON schema and field validation
- **SQL Injection Prevention**: Parameterized queries only
- **Auth-failure Rate Limiting**: Repeated bearer-token failures are refused

### Audit & Monitoring
- **Execution Tracking**: The recent fires of a trigger are stored with their results
- **Error Logging**: Structured error logging and reporting

## Testing

Run the trigger system tests:

```bash
go test ./features/workflow/trigger/ -v
```

Run integration tests with the full system:

```bash
make test
```

## Performance Validation

Scheduler precision, webhook throughput, memory use and evaluation latency depend
on configured intervals, workload, storage and host resources. The old numeric
capacity/latency list was not accompanied by reproducible measurements here and
is not a production guarantee. Use the adjacent benchmarks/tests and a named
revision/environment for a capacity claim. Buffer sizes and timeouts are settings,
not evidence that a workload was sustained.

## REST API

The routes, fields and refusals are in [the REST API reference](../../../docs/api/rest-api.md)
(section "Workflow Triggers") and in [the OpenAPI description](../../../docs/api/openapi.yaml).

## Integration Examples

### Integration with CFGMS Workflow Engine

```go
// Create workflow trigger implementation
workflowTrigger := &MyWorkflowTrigger{
    engine: workflowEngine,
}

// Create the trigger manager with its scheduler, webhook handler and SIEM processor
triggerManager := trigger.NewControllerTriggerManager(storageProvider, workflowTrigger)

// Start the system
ctx := context.Background()
err := triggerManager.Start(ctx)
```

### Handing a Log Entry to the SIEM Processor

```go
// The trigger manager hands SIEM triggers to its own processor; one made directly takes them
// with RegisterSIEMTrigger
siemProcessor := trigger.NewSIEMProcessor(triggerManager, workflowTrigger)

// ctx must carry the authenticated tenant (ctxkeys.TenantID)
tenantCtx := context.WithValue(ctx, ctxkeys.TenantID, tenantID)
err := siemProcessor.ProcessLogEntry(tenantCtx, map[string]interface{}{
    "timestamp": entry.Timestamp,
    "level":     entry.Level,
    "message":   entry.Message,
    "fields":    entry.Fields,
})
```

**Tenant scoping:** the SIEM entry's tenant comes from the caller's authenticated
context, never from the payload. A `tenant_id` key in the payload is ignored, and a
call whose context carries no tenant is refused with an error. A SIEM trigger only
evaluates entries from its own tenant (a trigger with an empty tenant matches
nothing), so aggregation windows and thresholds never count another tenant's entries.

**Run inputs:** when the pinned version's script steps read run inputs (a library
script's one-step workflow: `targets` and `param_<name>`), only the trigger's stored
`Variables` set them. `Firer` drops every event datum named like such an input, or
`param_<name>`, before the run starts: a webhook payload or header (even through
`PayloadMapping`), a schedule's or SIEM event's fields and a run-now body never choose the
devices, a parameter value or the tenant. The controller's set-up check refuses stored
variables the version does not take, including a `targets` selector that names a tenant
(`inputs_invalid`). The engine refuses a workflow call, error workflow or component that
maps a variable onto a run input of the called workflow (`CheckMappedRunInputs`).

**Webhook delivery:** a webhook trigger can be set up, and it fires and is tested in-process
through `HTTPWebhookHandler.HandleWebhook`. The handler opens no network listener and serves
no HTTP route, and `TestTriggerPackageOpensNoListener` fails if the package gains one.
Delivering events from outside the controller (an inbound route, or internal events) is a
separate piece of work with its own design and security review.

## Development

### Adding New Trigger Types

1. Add trigger type constant to `types.go`
2. Add configuration struct for the new type
3. Implement the trigger handler interface
4. Add validation logic to the trigger manager
5. Register the handler in the trigger manager
6. Add tests for the new trigger type

### Contributing

- Follow CFGMS coding standards
- Write comprehensive tests
- Update documentation
- Ensure security best practices
- Test multi-tenant scenarios

## License

This code is part of the CFGMS project and follows the project's licensing terms.