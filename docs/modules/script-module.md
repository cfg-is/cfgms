# Script Module Documentation

## Overview

The Script Module provides cross-platform script execution capabilities for CFGMS, supporting Windows (PowerShell, CMD) and Unix-like systems (Bash, Zsh, sh, Python). It implements the standard CFGMS module interface with comprehensive audit logging and security features.

## Implementation References

- Schema: [`features/modules/stdlib/script/module.yaml`](../../features/modules/stdlib/script/module.yaml)
- Implementation: [`features/modules/stdlib/script/module.go`](../../features/modules/stdlib/script/module.go)
- Configuration type: [`features/modules/stdlib/script/config.go`](../../features/modules/stdlib/script/config.go)
- Execution monitor: [`features/modules/stdlib/script/execution_monitor.go`](../../features/modules/stdlib/script/execution_monitor.go)

## Platform Support

| Platform | Supported shells |
|----------|-----------------|
| Linux    | `bash`, `zsh`, `sh`, `python`, `python3` |
| macOS    | `bash`, `zsh`, `sh`, `python`, `python3` |
| Windows  | `powershell`, `cmd`, `python`, `python3` |

## Table of Contents

- [Basic Usage](#basic-usage)
- [Configuration Options](#configuration-options)
- [Security Features](#security-features)
- [Execution Environment](#execution-environment)
- [Audit and Monitoring](#audit-and-monitoring)
- [Examples](#examples)

## Actions

`action: execute` (default) stages content to a file and executes it. This is
not shell-evaluated inline command execution. `action: stage` resolves a library
script and records staged state without running it.

### Stage action

The stage action looks up a versioned library script and stages it for delivery to the endpoint without executing inline content. Use this when a workflow needs to make a script available on the host but defer execution.

```yaml
action: stage
stage:
  id: "my-setup-script"
  version: "1.2.3"
param_bindings:
  - name: api_token
    from: secret-store
    key: my-api-token-key
  - name: environment
    from: literal
    value: "production"
```

#### Required Fields (stage action)

- **`action`** - Must be `"stage"`
- **`stage.id`** - The library script identifier to look up in the `ScriptRepository`
- **`stage.version`** - The semantic version to stage (e.g. `"1.2.3"`)

#### Optional Fields (stage action)

- **`param_bindings`** - Parameter bindings resolved at staging time (see [Parameter Bindings](#parameter-bindings) below). `content` and `shell` are **not** used on this path.

#### Stage execution status

When the stage action completes successfully the resource status is set to `StatusStaged` (`"staged"`). No `ExecutionResult` is produced (the script was not run). Downstream steps can observe `"staged"` status to confirm a script is ready for delivery.

## Parameter Bindings

`param_bindings` declares how script parameters receive their values at execution time. Bindings are resolved on both the `execute` and `stage` paths via the module's secret store. Resolved values are injected as environment variables — secrets are never written to the command line or script block content.

```yaml
param_bindings:
  - name: db_password       # parameter name
    from: secret-store      # resolve from the steward secret store
    key: prod/db/password   # secret store lookup key
  - name: region
    from: literal           # use the value field directly
    value: "us-east-1"
```

### ParamSource values

| `from` value | Description | Required field |
|---|---|---|
| `secret-store` | Fetches the value from the steward secret store at execution time. The plaintext value is never stored in the config. | `key` (secret store lookup key) |
| `literal` | Uses the `value` field directly. Suitable for non-secret runtime variables. | `value` |

### Environment variable naming

Resolved parameter values are injected as environment variables. The variable name depends on the shell and whether the parameter is a secret:

| Shell | Secret (`from: secret-store`) | Literal (`from: literal`) |
|---|---|---|
| PowerShell / CMD | `CFGMS_SECRET_<PARAM_UPPER>` | `CFGMS_PARAM_<PARAM_UPPER>` |
| Bash / Zsh / Sh / Python | `<PARAM_UPPER>` | `CFGMS_PARAM_<PARAM_UPPER>` |

### Library script parameters

A library script declares its parameters with a name, an optional default, a `required` flag and an optional `dna_path`. The controller resolves each declared parameter for each target device when the run is queued, in this order: a value supplied with the run or workflow step, the admin-configured DNA path for the parameter, the parameter's own `dna_path`, then its default. When the controller needs the stored DNA of a device and cannot read it, a parameter with a DNA source and no supplied value refuses the step, and nothing is queued. DNA paths are read from the target device's DNA. The DNA path `tags` also holds the [tags the controller keeps](../architecture/controller-operating-model.md#controller-side-tag-store-issue-2542) for the device. When the controller cannot read those, a parameter with no supplied value also refuses the step when its resolution gets to `tags`, because the list can be incomplete. Unread tags do not refuse a parameter that gets its value from an admin-configured path other than `tags`. A required parameter with no value from any source refuses the run before anything is queued.

The resolved values reach the script as the environment variables `CFGMS_PARAM_<NAME_UPPER>` (see `script.ParamEnvVarName`), for every shell. The controller never changes the script text: there is no placeholder substitution in the script body, and the signed content that runs is the content that was approved. Parameter values are never logged.

## Basic Usage

### Module Configuration

Examples wrapped in `script:` below show the script payload, not a complete
steward configuration. In a delivered desired-state document, put the payload
under a named resource's `config`, with `module: script`. The Go ConfigState
contract and the full document envelope are separate.

```yaml
script:
  content: |
    #!/bin/bash
    echo "Hello from CFGMS!"
    echo "Current user: $(whoami)"
  shell: bash
  timeout: 30s
  description: "Basic system information script"
  signing_policy: none
```

## Configuration Options

### Core Configuration

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `content` | string | Yes | The script content to execute |
| `shell` | string | Yes | Shell/interpreter to use (see [Platform Support](#platform-support)) |
| `timeout` | duration | No | Maximum execution time. Default: **5 minutes** (`5m`). |
| `description` | string | No | Human-readable description |
| `working_dir` | string | No | Working directory for execution (otherwise inherited from the steward process) |
| `environment` | map | No | Environment variables injected into the script process |
| `signing_policy` | string | No | Script signing requirement: `none` (default), `optional`, `required` |
| `execution_context` | string | No | User context for execution: `system` (default) or `logged_in_user` |
| `metadata` | map | No | Arbitrary key-value metadata stored with the execution record |

#### `execution_context`

Controls the user account under which the script runs:

- `system` (default): runs as SYSTEM on Windows or as the steward process user (typically root) on Linux/macOS. No credential switching.
- `logged_in_user`: runs as the currently logged-in console user. If no interactive user is logged in, execution returns `ErrNoUserLoggedIn` so the caller can queue the request for retry rather than failing permanently.
  - Linux and macOS: the interpreter runs directly with the user's UID, primary GID and supplementary groups; the steward must run as root, and a console account with UID 0 is refused. The environment is not the steward's: `PATH`, `LANG`, `LC_*`, `TZ` and `TERM` are passed, `HOME`, `USER`, `LOGNAME` and `SHELL` are set for the user, and the script's own entries (the `environment` entries, parameters, the API relay variables) are added, so secrets and parameters bound to the script are visible to that user's processes. The script is staged in a new steward-owned directory (0755) as a file given to the user, read-only (0500 for bash, sh and zsh, 0400 for other interpreters): no other account can read it and the user cannot replace it.
  - Windows: the script runs with the session user's token (`WTSQueryUserToken`, SYSTEM only); the session user is resolved before the script is staged, and the run is refused when the token's user is not that account. The script is staged in its own new directory of `%ProgramData%\cfgms\script-user-staging`, a base in the steward data directory that only SYSTEM and Administrators can write. The directory and the script grant the session user's SID read and execute only (no write, delete, rename, `WRITE_DAC` or `WRITE_OWNER`); other non-administrator accounts get no access. The directory is created in a subdirectory of the base for the staging process and removed after the run (see [Script API Relay](../architecture/steward-operating-model.md#script-api-relay) for the base checks and removal).

PowerShell scripts run as `powershell.exe` / `pwsh` with `-NoProfile -NonInteractive -File <staged script>`, zsh with `-f`, and python with `-I`: profile, startup-file and user-site code is not part of the approved script.

#### API relay

A library script that declares an API scope gets a per-run relay (`CFGMS_API_SOCKET`). The relay serves only the run's own process tree, in every execution context: the script process and its descendants on Linux and macOS, the members of the run's Job Object on Windows. A connection from any other process is closed before its request is read. A connecting process must also run as the run's account (Linux, macOS). For `logged_in_user` the socket (Linux, macOS: given to the user, 0600, in a steward-owned directory; Windows: a pipe ACE for the user's SID) and the helper directory (Linux and macOS: inside the 0711 helper base; Windows: read and execute for the user's SID in the user staging base) are made usable by the session user; the run fails at relay start when the user cannot reach them. The peer rule does not protect a run from the session user's own processes. See [Script API Relay](../architecture/steward-operating-model.md#script-api-relay).

### Security Configuration

```yaml
script:
  content: |
    # This script requires validation
    Get-Service | Where-Object Status -eq Running
  shell: powershell
  signing_policy: required
  signature:
    algorithm: RSA-SHA256
    signature: "base64-encoded-signature"
    public_key: "-----BEGIN PUBLIC KEY-----..."
    thumbprint: "cert-thumbprint-optional"
```

### Environment Variables

```yaml
script:
  content: |
    echo "Backup path: $BACKUP_PATH"
    echo "Log level: $LOG_LEVEL"
  shell: bash
  environment:
    BACKUP_PATH: /var/backups
    LOG_LEVEL: INFO
```

## Security Features

### Signing Policies

The effective policy is the more restrictive of the resource policy and the
steward-wide `script_signing.policy`. A resource cannot weaken an inherited
`required` floor. The values below describe the resource request before that
floor is applied:

1. **None** (`none`): Requests no signature validation (resource default)
2. **Optional** (`optional`): Validate signature if present; execute without validation if absent
3. **Required** (`required`): Signature must be present and cryptographically valid

The steward trust mode also restricts acceptable signers: `any_valid`,
`trusted_keys`, or `trusted_keys_and_public` with public-CA acceptance enabled.
Cryptographic validity alone is not proof the signer is allowed by the configured
trust policy. See [signing configuration](../../features/modules/stdlib/script/signing.go)
and the [configuration schema](../reference/config-schema.md).

### Supported Algorithms

| Value | Description |
|-------|-------------|
| `RSA-SHA256` | RSA with SHA-256 digest |
| `RSA-SHA512` | RSA with SHA-512 digest |
| `ECDSA-SHA256` | ECDSA with SHA-256 digest |
| `ECDSA-SHA384` | ECDSA with SHA-384 digest |

Algorithm matching is case-insensitive (`RSA-SHA256` and `rsa-sha256` are equivalent).

For PowerShell scripts on Windows, Authenticode verification is used instead of detached signature verification.

### Example with Signature

```yaml
script:
  content: |
    # Production deployment script
    systemctl restart my-service
  shell: bash
  signing_policy: required
  signature:
    algorithm: RSA-SHA256
    signature: "MEQCIBxQ7..."
    public_key: |
      -----BEGIN PUBLIC KEY-----
      MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...
      -----END PUBLIC KEY-----
```

## Execution Environment

### Process Management

- **Timeout Handling**: Graceful termination with SIGTERM, followed by SIGKILL
- **Resource Isolation**: Each script runs in its own process
- **Working Directory**: Configurable via `working_dir`; defaults to system temp
- **Environment**: Clean environment with configurable variables via `environment`

### Output Capture

- **Stdout**: Captured and returned in execution results
- **Stderr**: Captured separately for error analysis
- **Exit Code**: Process exit code for success/failure determination

## Audit and Monitoring

The script module maintains an in-process `AuditLogger` (capped at 1000 records per steward by default) and an `ExecutionMonitor` for cross-device execution tracking. These are internal components accessible via the `Module` struct's `GetExecutionHistory`, `QueryExecutions`, and `GetExecutionMetrics` methods — they are not exposed as REST endpoints.

### Execution Records

Every script execution generates a comprehensive audit record:

```json
{
  "id": "audit-record-uuid",
  "steward_id": "steward-123",
  "resource_id": "backup-script",
  "execution_time": "2025-07-28T10:30:00Z",
  "duration": 5000,
  "status": "completed",
  "exit_code": 0,
  "script_config": {
    "shell": "bash",
    "timeout": 30000,
    "content_hash": "sha256:abc123...",
    "content_length": 256,
    "signing_policy": "none"
  },
  "metrics": {
    "start_time": "2025-07-28T10:30:00Z",
    "end_time": "2025-07-28T10:30:05Z",
    "duration": 5000,
    "process_id": 12345
  },
  "user_id": "admin",
  "tenant_id": "tenant-456"
}
```

### Performance Metrics

Aggregated metrics include:

- **Success Rate**: Percentage of successful executions
- **Average Duration**: Mean execution time
- **Shell Usage**: Distribution of shell usage
- **Failure Analysis**: Common failure patterns

## Examples

### 1. System Information Script

```yaml
modules:
  system_info:
    type: script
    config:
      content: |
        #!/bin/bash
        echo "=== System Information ==="
        echo "Hostname: $(hostname)"
        echo "Uptime: $(uptime)"
        echo "Disk Usage:"
        df -h / | tail -1
        echo "Memory Usage:"
        free -h | grep '^Mem:'
      shell: bash
      timeout: 10s
      description: "Collect basic system information"
```

### 2. Windows Service Management

```yaml
modules:
  service_check:
    type: script
    config:
      content: |
        # Check critical services status
        $services = @('Spooler', 'BITS', 'Themes')
        foreach ($service in $services) {
            $status = Get-Service -Name $service -ErrorAction SilentlyContinue
            if ($status) {
                Write-Output "$service : $($status.Status)"
            } else {
                Write-Output "$service : Not Found"
            }
        }
      shell: powershell
      timeout: 15s
      description: "Check status of critical Windows services"
```

### 3. Database Backup Script

```yaml
modules:
  db_backup:
    type: script
    config:
      content: |
        #!/bin/bash
        set -e
        
        BACKUP_DIR="${BACKUP_PATH}/$(date +%Y%m%d)"
        mkdir -p "$BACKUP_DIR"
        
        echo "Starting database backup to $BACKUP_DIR"
        mysqldump -u"$DB_USER" -p"$DB_PASS" "$DB_NAME" > "$BACKUP_DIR/backup.sql"
        
        if [ $? -eq 0 ]; then
            echo "Backup completed successfully"
            gzip "$BACKUP_DIR/backup.sql"
        else
            echo "Backup failed"
            exit 1
        fi
      shell: bash
      timeout: 300s
      environment:
        BACKUP_PATH: /var/backups/mysql
        DB_USER: backup_user
        DB_PASS: "${SECRET:db_backup_password}"
        DB_NAME: production_db
      description: "Automated database backup with compression"
      signing_policy: required
```

### 4. Python System Audit

```yaml
modules:
  security_audit:
    type: script
    config:
      content: |
        import os
        import json
        import subprocess
        from datetime import datetime
        
        def check_file_permissions():
            sensitive_files = ['/etc/passwd', '/etc/shadow', '/etc/sudoers']
            results = {}
            
            for file_path in sensitive_files:
                if os.path.exists(file_path):
                    stat = os.stat(file_path)
                    results[file_path] = {
                        'permissions': oct(stat.st_mode)[-3:],
                        'owner': stat.st_uid,
                        'group': stat.st_gid
                    }
            
            return results
        
        def main():
            audit_result = {
                'timestamp': datetime.now().isoformat(),
                'hostname': os.uname().nodename,
                'file_permissions': check_file_permissions()
            }
            
            print(json.dumps(audit_result, indent=2))
        
        if __name__ == '__main__':
            main()
      shell: python
      timeout: 60s
      description: "Security audit using Python"
```

### 5. Configuration Validation

```yaml
modules:
  config_validate:
    type: script
    config:
      content: |
        # Validate nginx configuration
        nginx -t
        if [ $? -eq 0 ]; then
            echo "Nginx configuration is valid"
            
            # Check if reload is needed
            if [ -f /var/run/nginx.pid ]; then
                echo "Reloading nginx configuration"
                nginx -s reload
            else
                echo "Starting nginx"
                systemctl start nginx
            fi
        else
            echo "Nginx configuration is invalid"
            exit 1
        fi
      shell: bash
      timeout: 30s
      description: "Validate and reload nginx configuration"
      signing_policy: optional
```

### Example: Simple idempotent health-check script (no signing)

**Use Case:** Run a lightweight health check on every convergence cycle to verify that a critical service is running. The resource requests no signing; it still must meet the steward-wide signing floor and authorization policy. Read-only script content is not a signing-policy exception.

**Configuration:**

```yaml
modules:
  service_health_check:
    type: script
    config:
      content: |
        #!/bin/bash
        set -e
        SERVICE=my-service
        if systemctl is-active --quiet "$SERVICE"; then
          echo "$SERVICE is running"
        else
          echo "$SERVICE is NOT running" >&2
          exit 1
        fi
      shell: bash
      timeout: 10s
      description: Verify that my-service is active
      signing_policy: none
```

**Expected Outcome:** The script exits 0 when `my-service` is active. If the service is stopped the script exits 1 and the steward records an execution failure in the audit log. Because the script is idempotent (read-only), re-running it on every cycle is safe and produces no side-effects.

### Example: Production deployment with script signing

**Use Case:** Restart a service after a deployment. The script is signed with an RSA key so the steward rejects any unsigned or tampered version before execution.

**Configuration:**

```yaml
modules:
  deploy_restart:
    type: script
    config:
      content: |
        #!/bin/bash
        set -e
        systemctl restart my-service
        systemctl is-active --quiet my-service
        echo "my-service restarted successfully"
      shell: bash
      timeout: 30s
      description: Restart my-service after deployment
      signing_policy: required
      signature:
        algorithm: RSA-SHA256
        signature: "MEQCIBxQ7..."
        public_key: |
          -----BEGIN PUBLIC KEY-----
          MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...
          -----END PUBLIC KEY-----
```

**Expected Outcome:** The steward validates the RSA-SHA256 signature against the script content before executing. If the signature is missing or invalid the script is rejected with a signing error and no `systemctl` call is made. A valid signature triggers the restart and returns exit 0; the result is recorded in the audit log.

## Best Practices

### 1. Script Design

- **Idempotent Operations**: Design scripts to be safely run multiple times
- **Error Handling**: Use `set -e` in bash scripts for early failure detection
- **Clear Output**: Provide informative output for monitoring and debugging
- **Resource Cleanup**: Clean up temporary files and resources

### 2. Security

- **Principle of Least Privilege**: Run scripts with minimal required permissions
- **Input Validation**: Validate all external inputs and environment variables
- **Sensitive Data**: Use CFGMS secret management for passwords and keys
- **Code Signing**: Use signing for production and critical scripts

### 3. Performance

- **Appropriate Timeouts**: Set realistic timeouts based on expected execution time. The default is 5 minutes; set an explicit `timeout:` for scripts that should complete faster.
- **Resource Management**: Monitor CPU and memory usage for long-running scripts
- **Caching**: Cache expensive operations when possible

### 4. Monitoring

- **Comprehensive Logging**: Use structured logging for better searchability
- **Alert Configuration**: Set up alerts for script failures and performance issues
- **Regular Audits**: Review script execution patterns and audit logs

## Troubleshooting

### Common Issues

1. **Timeout Errors**
   - Increase timeout value (default is 5 minutes — adjust downward to fail fast or upward for long operations)
   - Optimize script performance
   - Break long operations into smaller chunks

2. **Permission Denied**
   - Check script execution permissions
   - Verify user has required system permissions
   - Review signing policy configuration

3. **Shell Not Available**
   - Verify shell is installed on target system
   - Check shell path and availability
   - See [Platform Support](#platform-support) for supported shells per platform
   - Use cross-platform compatible commands

4. **Environment Variable Issues**
   - Verify environment variable names and values
   - Check for special characters that need escaping
   - Use CFGMS secret management for sensitive values

### Debug Mode

Enable debug logging for detailed execution information:

```yaml
script:
  content: |
    set -x  # Enable bash debug mode
    echo "Debug: Starting script execution"
    # Your script content here
  shell: bash
  timeout: 30s
```

## Integration with CFGMS

### Steward Integration

Scripts are executed through the steward's module system:

1. Configuration received from controller
2. Script module validates configuration (including shell availability and signature if required)
3. Executor prepares execution environment
4. Script runs with timeout enforcement
5. Results and audit data stored in the in-process audit logger
