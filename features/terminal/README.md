# Terminal Module - Secure Remote Access System

## Overview
The Terminal module provides secure remote terminal access to managed Stewards through a WebSocket-based proxy system. It integrates with the existing CFGMS architecture to enable real-time interactive shell access while maintaining security and audit compliance.

## Architecture

### Component Design
```
[Web Client] <--WebSocket--> [Controller Terminal API] <--QUIC--> [Steward Terminal Handler]
     |                              |                                    |
     |                              |                                    |
 xterm.js                    Session Manager                      Process Manager
                                   |                                    |
                            Session Recorder                     Shell Executor
                                   |                                    |
                            Audit Storage                     bash/zsh/PowerShell/cmd
```

### Integration Points
1. **Controller REST API** ([routes_terminal.go](../controller/api/routes_terminal.go)): Registered terminal routes
2. **gRPC-over-QUIC transport** (via `pkg/transport/quic`): Terminal data streaming over existing QUIC connections
3. **gRPC Control Plane**: Terminal session management commands
4. **RBAC System** (`pkg/rbac`): Terminal access permissions
5. **Certificate Management** (`pkg/cert/manager.go`): mTLS for terminal streams

## Controller Relay (Issue #2761)

The controller-side relay is wired as of Issue #2761:

- `GET /api/v1/terminal/ws/{steward_id}` is registered by `features/controller/api/routes_terminal.go` behind `requirePermission("terminal", "create")` with `Min: AssuranceStrong` (ADR-021).
- The browser leg authenticates via the ADR-018 session cookie, the assurance gate and the one-time operator-proof ticket, **not client certificates**. `CreateBrowserSession` in `auth_integration.go` is the browser entry point and does not perform any mTLS or cert checks.
- The steward leg (`HandleGRPC` in `features/controller/transport/terminal_handler.go`) extracts the mTLS peer CN and verifies it matches the relay's `steward_id`. The `AuthenticatedTerminalManager` mTLS settings (`RequireMTLS`, `ClientCertRequired`, `IPBindingEnabled`, `TLSFingerprintCheck`) are unchanged.
- Session recording and audit events (start + end) are produced for every browser terminal session. The relay records **both** legs: steward output via `Session.HandleOutput`, and operator keystrokes and resizes via `Session.RecordInput` / `Session.RecordResize` before they are queued for the steward. Both are fail-closed — a frame that cannot be recorded tears the relay down, which ends the steward stream and therefore the endpoint's PTY.
- Sessions are correlated by `session_id`, generated at WS-session creation and carried in the `COMMAND_TYPE_OPEN_TERMINAL` params to the steward.

## Security Model

### Authentication & Authorization
- **Browser WebSocket** (`GET /terminal/ws/{steward_id}`): ADR-018 session cookie + ADR-021 AssuranceStrong gate, plus a one-time ticket (`cfgms.ticket.<ticket>` in `Sec-WebSocket-Protocol`) minted for a verified operator proof. The route redeems the ticket after the tenant gate and binds it to the caller, tenant, web session and steward; `ServeWebSocket` refuses (403) without the verified proof and forwards it to the steward in `COMMAND_TYPE_OPEN_TERMINAL`. No client certificate required.
- **Steward gRPC** (`Terminal` bidi RPC): mTLS peer CN verified against relay's steward_id. RequireMTLS enforced.
- **RBAC Integration**: `terminal.session.create` permission (resourceType `terminal`, action `create`)
- **Session Isolation**: Per-user/per-steward session boundaries

### Audit & Compliance
- **Session Recording**: Terminal I/O is captured for audit on both legs — input (keystrokes and resizes, recorded by the controller before they reach the shell) as well as shell output, so the audit trail is never composed solely of bytes a potentially compromised endpoint chose to return. Recording is fail-closed: if `RecordSessions` is true and the recorder cannot be initialized (bad storage path, symlink/permission hijack rejected by `ensureSecureRecordingDir`), `NewSessionManager` returns an error instead of running unrecorded; if an individual session's recording cannot be started, `CreateSession` fails rather than serving that shell without a captured audit trail. `CreateSession` is the only place that starts a recording. The recording accepts a frame or refuses it. An accepted frame is always written, also when the recording ends at that moment, with two exceptions: a frame that does not fit under the maximum size of a recording (`MaxRecordingMB`), and, after a disk write error, the failed frame and the frames queued behind it. The log reports both. A frame that arrives while 4096 frames wait for the disk is dropped with a warning. A frame for an ended session is refused (`ErrNoActiveRecording`) and creates no file. After a disk write error the recording refuses every further frame (`ErrRecordingWriteFailed`), and the first refused frame terminates the session. See [Session Recording Integrity](SECURITY.md#session-recording-integrity).
- **Recording Storage**: `Config.RecordingStoragePath` is **required** when `RecordSessions` is true — `NewSessionManager` fails rather than falling back to a shared path. Recordings hold cleartext keystrokes and output (passwords, tokens, key material), so the controller stores them under its data directory (`<data-dir>/terminal-recordings`) as an owner-only (`0700`) directory holding owner-only (`0600`) files, created with `O_EXCL` and rejected if the path is a symlink.
- **Audited Client IP**: The `client_ip` detail on `terminal.session.start` is the TCP peer address. `X-Forwarded-For` / `X-Real-IP` are honored **only** when the peer is inside `registration.trusted_proxies` (controller.cfg), and then the rightmost non-proxy hop is used — so a client cannot forge the recorded source IP of a privileged shell. With no trusted proxies configured, forwarding headers are ignored entirely.
- **Access Logging**: Who accessed which steward and when
- **Command Filtering**: Optional command validation/blocking
- **Session Timeout**: Automatic cleanup after inactivity

## Protocol Design

### WebSocket Messages
```go
type TerminalMessage struct {
    Type      MessageType `json:"type"`
    SessionID string      `json:"session_id"`
    Data      []byte      `json:"data,omitempty"`
    Error     string      `json:"error,omitempty"`
}

type MessageType string
const (
    MessageTypeData   MessageType = "data"
    MessageTypeResize MessageType = "resize" 
    MessageTypeClose  MessageType = "close"
    MessageTypeError  MessageType = "error"
)
```

### gRPC-over-QUIC Protocol Extensions

**gRPC Control Messages** (Session Management):
- `TerminalStart` RPC — Start terminal session command
- `TerminalEnd` RPC — End terminal session command
- `TerminalStatus` RPC — Terminal session status updates

**gRPC Data Streams** (Terminal I/O):
- Bi-directional gRPC streams for terminal data transfer
- Low-latency terminal I/O over existing QUIC connection
- Multiplexed streams for concurrent terminal sessions

## Performance Targets
- **Latency**: <100ms for typical terminal commands
- **Concurrency**: Support 100+ concurrent sessions per controller
- **Resource Usage**: <10MB memory per session
- **Session Recording**: Accepted frames are written before the recording ends, except after a disk write error or over the maximum size of a recording

## Implementation Phases
1. **Core Terminal Module**: Session management, WebSocket handling
2. **Transport Integration**: Controller-Steward terminal communication via gRPC-over-QUIC
3. **Shell Support**: Multi-platform shell execution (bash, zsh, PowerShell, cmd)
4. **Security Features**: Session recording, access control, encryption
5. **Performance Optimization**: Session multiplexing, resource cleanup

## File Structure
```
features/terminal/
├── README.md                    # This file
├── manager.go                   # Session manager
├── manager_test.go              # Session manager tests
├── websocket.go                 # WebSocket handler
├── websocket_test.go            # WebSocket tests
├── session.go                   # Terminal session
├── session_test.go              # Session tests
├── recorder.go                  # Session recording
├── recorder_test.go             # Recording tests
├── shell/                       # Shell executors
│   ├── executor.go              # Base executor interface
│   ├── unix.go                  # Unix shell support
│   ├── windows.go               # Windows shell support
│   └── executor_test.go         # Executor tests
└── proto/                       # Protocol definitions
    ├── terminal.proto           # Terminal service definitions
    └── terminal.pb.go           # Generated Go code
```

## Dependencies
- `github.com/gorilla/websocket`: WebSocket implementation
- `github.com/creack/pty`: Cross-platform PTY support
- Existing CFGMS components: RBAC, certificates, logging, telemetry
## RBAC integration and verification

[AuthenticatedTerminalManager](auth_integration.go) owns terminal authentication
and continuous-authorization integration. Its revocation, session-token and JIT
helpers must be evaluated through their actual call sites; a helper existing is
not proof every terminal path invokes it. The browser relay and steward leg above
have separate authentication boundaries.

Run the tests beside `auth_integration.go`, `security.go` and the controller relay
when changing these paths. Preserve empty-tenant refusal, cross-tenant/device
checks, token binding, recording failure behavior and revocation cases. Do not
carry forward the old completed-story report's 95% reliability or microsecond
latency claims as current production guarantees.

[Terminal security](SECURITY.md) owns controls/limitations;
[ADR-021](../../docs/architecture/decisions/021-identity-assurance-levels.md) owns
assurance requirements and [ADR-018](../../docs/architecture/decisions/018-web-session-semantics.md)
the browser-session contract.
