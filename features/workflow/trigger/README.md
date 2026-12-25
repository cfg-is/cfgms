# Workflow Trigger System

This package implements a comprehensive workflow trigger system for CFGMS that supports schedule-based triggers, webhook triggers, and SIEM integration triggers.

## Features

### ✅ Schedule-Based Triggers
- **Cron Expression Support**: Full cron syntax with optional seconds field
- **Timezone Support**: Schedule workflows in any timezone
- **Jitter Support**: Add randomness to execution times
- **Time Windows**: Define start/end times and maximum runs
- **Error Handling**: Configurable retry policies and failure actions

### ✅ Webhook Triggers
- **In-process delivery**: `HTTPWebhookHandler.HandleWebhook` takes a delivered payload; the package opens no listener and serves no HTTP route
- **Auth Types**: a trigger can require HMAC, API Key, Bearer token or Basic auth; a payload is checked against the trigger's configured authentication, and a trigger with none configured is not authenticated
- **Auth-failure Rate Limiting**: repeated bearer-token failures for one trigger are refused
- **Payload Validation**: JSON schema and field validation
- **Payload Mapping**: Map webhook data to workflow variables

### ✅ SIEM Integration Triggers
- **Log Analysis**: Real-time log processing and pattern matching
- **Aggregation**: Count, sum, average operations over time windows
- **Thresholds**: Configurable trigger thresholds
- **Event Types**: Filter by log levels, sources, and custom fields
- **Complex Conditions**: Multiple operators and field matching

### ✅ Management & Monitoring
- **REST API**: Complete CRUD operations for triggers
- **Execution History**: Track trigger executions and results
- **Statistics**: Performance and success metrics
- **Health Checks**: Monitor system health and status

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
    Name:         "GitHub Webhook",
    Type:         trigger.TriggerTypeWebhook,
    WorkflowName: "deploy-workflow",
    Webhook: &trigger.WebhookConfig{
        Path:    "/webhook/github",
        Method:  []string{"POST"},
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
- Real-time log processing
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
- **Trigger Validation**: Comprehensive configuration validation
- **Payload Validation**: JSON schema and field validation
- **SQL Injection Prevention**: Parameterized queries only
- **Auth-failure Rate Limiting**: Repeated bearer-token failures are refused

### Audit & Monitoring
- **Execution Tracking**: Complete audit trail of executions
- **Error Logging**: Structured error logging and reporting
- **Performance Metrics**: Latency and success rate monitoring
- **Health Checks**: System health and status monitoring

## Configuration

### Environment Variables

```bash
# Scheduler
SCHEDULER_CHECK_INTERVAL=1m
SCHEDULER_MAX_CONCURRENT=100

# SIEM Processor
SIEM_BUFFER_SIZE=10000
SIEM_CLEANUP_INTERVAL=5m
```

### Storage Configuration

The trigger system integrates with CFGMS's pluggable storage architecture:

```yaml
storage:
  provider: "git"  # or "database"
  config:
    repository: "triggers"
    encryption: true
```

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

## REST API Reference

### Trigger Operations

#### Create Trigger
```http
POST /triggers
Content-Type: application/json
X-Tenant-ID: your-tenant-id

{
  "name": "My Trigger",
  "type": "schedule",
  "workflow_name": "my-workflow",
  "schedule": {
    "cron_expression": "0 9 * * *",
    "timezone": "UTC",
    "enabled": true
  }
}
```

#### List Triggers
```http
GET /triggers?type=schedule&status=active&limit=10
X-Tenant-ID: your-tenant-id
```

#### Update Trigger
```http
PUT /triggers/{id}
Content-Type: application/json
X-Tenant-ID: your-tenant-id

{
  "name": "Updated Trigger",
  "status": "active"
}
```

#### Execute Trigger
```http
POST /triggers/{id}/execute
Content-Type: application/json
X-Tenant-ID: your-tenant-id

{
  "custom_variable": "value"
}
```

#### Get Execution History
```http
GET /triggers/{id}/executions?limit=50
X-Tenant-ID: your-tenant-id
```

## Error Handling

The trigger system provides comprehensive error handling:

### Trigger Errors
- **Validation Errors**: Configuration validation with detailed messages
- **Authentication Errors**: Webhook authentication failures
- **Rate Limit Errors**: Repeated bearer-token failures for one trigger are refused
- **Storage Errors**: Persistent storage operation failures

### Workflow Errors
- **Execution Failures**: Workflow execution errors with context
- **Timeout Errors**: Configurable execution timeouts
- **Variable Errors**: Missing or invalid workflow variables
- **Permission Errors**: RBAC permission failures

### Error Recovery
- **Retry Policies**: Configurable retry with exponential backoff
- **Circuit Breakers**: Automatic failure detection and recovery
- **Fallback Actions**: Configurable fallback behaviors
- **Dead Letter Queues**: Failed execution tracking and analysis

## Monitoring & Metrics

### Key Metrics
- **Trigger Execution Count**: Total number of executions
- **Execution Success Rate**: Percentage of successful executions
- **Execution Duration**: Average and P95 execution times
- **Error Rate**: Percentage of failed executions
- **Queue Depth**: Number of pending executions

### Health Checks
- **Component Health**: Scheduler, webhook handler, SIEM processor
- **Storage Health**: Database/storage connectivity
- **Resource Usage**: CPU, memory, disk usage
- **Performance**: Response times and throughput

### Alerting
- **Execution Failures**: Alert on failed workflow executions
- **Performance Degradation**: Alert on high latency or low throughput
- **Resource Exhaustion**: Alert on high resource usage
- **Storage Issues**: Alert on storage connectivity problems

## Integration Examples

### Integration with CFGMS Workflow Engine

```go
// Create workflow trigger implementation
workflowTrigger := &MyWorkflowTrigger{
    engine: workflowEngine,
}

// Create components
scheduler := trigger.NewCronScheduler(triggerManager, workflowTrigger)
webhookHandler := trigger.NewHTTPWebhookHandler(triggerManager, workflowTrigger)
siemProcessor := trigger.NewSIEMProcessor(triggerManager, workflowTrigger)

// Create trigger manager
triggerManager := trigger.NewTriggerManager(
    storageProvider,
    scheduler,
    webhookHandler,
    siemProcessor,
    workflowTrigger,
)

// Start the system
ctx := context.Background()
err := triggerManager.Start(ctx)
```

### Integration with Logging System

```go
// Forward logs to SIEM processor
logger.AddSubscriber(func(entry logging.LogEntry) {
    logData := map[string]interface{}{
        "timestamp": entry.Timestamp,
        "level":     entry.Level,
        "message":   entry.Message,
        "fields":    entry.Fields,
    }
    // ctx must carry the authenticated tenant (ctxkeys.TenantID)
    tenantCtx := context.WithValue(ctx, ctxkeys.TenantID, tenantID)
    siemProcessor.ProcessLogEntry(tenantCtx, logData)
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