# Service-Level Signals and Markers

This is the canonical list of the service-level signals a controller exports and
of the marker routes that annotate them. Tooling and operators use these names.
`TestSignalDocMatchesRegistry` fails when this document and the controller's
signal registry disagree, so a signal is not added, renamed or removed without
changing this page.

## Where to read them

| Surface | Route | Listener | Permission |
|---|---|---|---|
| Signals | `GET /api/v1/health/metrics/prometheus` | Private metrics listener only | `monitoring:read-metrics` |
| Record a marker | `POST /api/v1/monitoring/markers` | Private metrics listener only | `monitoring:write-markers` |
| List markers | `GET /api/v1/monitoring/markers` | Private metrics listener only | `monitoring:read-markers` |

None of these routes exists on the public product listener. See
[Controller Monitoring](../monitoring.md) for the listener, credentials and how
to query it.

The signals route returns the Prometheus text exposition format. It renders the
built-in collector series first, then the registered signals below ordered by
metric name and label values.

## Signals

Every registered signal declares its label names and the closed set of values
each label may take. A sample that names an undeclared label or value is
rejected and records nothing, so series cardinality is fixed by the code. No
signal carries a tenant, steward, command or path identifier.

| Metric | Type | Labels | Buckets (seconds) | Meaning |
|---|---|---|---|---|
| `cfgms_api_request_duration_seconds` | histogram | `route_class`, `status_class` | 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30 | API request duration in seconds by route class and status class. |
| `cfgms_api_requests_total` | counter | `route_class`, `status_class` | — | API requests by route class and status class. |
| `cfgms_build_info` | gauge | `revision`, `version` | — | Build information of the running controller; the value is always 1. |
| `cfgms_command_completion_seconds` | histogram | `command_type`, `outcome` | 0.01, 0.05, 0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300 | Seconds from command send to a terminal steward event or timeout, by command type and outcome. |
| `cfgms_command_send_total` | counter | `command_type`, `outcome` | — | Commands handed to the control plane, by command type and send outcome. |
| `cfgms_config_apply_failed_total` | counter | — | — | Config push deliveries the steward reported as failed to apply. |
| `cfgms_config_convergence_seconds` | histogram | — | 0.1, 0.5, 1, 2, 5, 10, 30, 60, 120, 300, 600, 1800, 3600 | Seconds from a config push delivery row being issued to the steward reporting its command completed. |
| `cfgms_dna_history_removed_records_total` | counter | — | — | Historical DNA records this controller node removed because they were over the age or count limit. |
| `cfgms_dna_history_sweep_failures_total` | counter | — | — | DNA history sweeps on this controller node with a fault, on one or more devices or while listing them. |
| `cfgms_has_leadership` | gauge | — | — | 1 when this controller holds cluster leadership (lease-backed), 0 otherwise. |
| `cfgms_leadership_changes_total` | counter | — | — | Leadership changes observed on this controller at the sampler interval; a change that reverts within one interval is not counted. |
| `cfgms_osquery_queries_total` | counter | `outcome` | — | Live fleet osquery requests that reached dispatch, by outcome: ok (every steward answered), partial (some) or failed (none). |
| `cfgms_osquery_query_duration_seconds` | histogram | — | 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60 | Duration of live fleet osquery fan-outs, from dispatch to the last steward response. |
| `cfgms_osquery_steward_results_total` | counter | `result` | — | Per-steward results of live fleet osquery requests: steward_ok or steward_failed. |
| `cfgms_process_start_time_seconds` | gauge | — | — | Start time of the controller process in seconds since the Unix epoch. |
| `cfgms_storage_connected` | gauge | — | — | Whether the last storage probe reached the database (1) or not (0). |
| `cfgms_storage_probe_duration_seconds` | histogram | — | 0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5 | Duration of storage probes in seconds, including failed and timed-out probes. |
| `cfgms_storage_probe_failures_total` | counter | — | — | Total storage probes that failed or exceeded their deadline. |
| `cfgms_stewards_heartbeat_fresh` | gauge | — | — | Stewards whose latest heartbeat was received on this controller node within the steward offline timeout. |
| `cfgms_transport_delivery_failures_total` | counter | — | — | Total message delivery failures on this controller node's control plane transport. |
| `cfgms_transport_events_dropped_total` | counter | — | — | Total steward events shed on this controller node's control plane transport. |
| `cfgms_transport_heartbeats_dropped_total` | counter | — | — | Total steward heartbeats shed on this controller node's control plane transport. |
| `cfgms_transport_responses_dropped_total` | counter | — | — | Total steward responses shed on this controller node's control plane transport. |

A histogram is exported as `<name>_bucket` (with an `le` label, cumulative, plus
`+Inf`), `<name>_sum` and `<name>_count`.

### Label values

| Label | Metrics | Values |
|---|---|---|
| `command_type` | `cfgms_command_send_total`, `cfgms_command_completion_seconds` | `sync_config`, `sync_dna`, `reconnect`, `execute_script`, `relay_response`, `push_signing_cert`, `push_steward_binary`, `open_terminal`, `steward_action`, `observe_modules`, `advertise_transport_address`, and `other` for any command type outside this set |
| `outcome` | `cfgms_command_send_total` | `sent`, `send_failed` |
| `outcome` | `cfgms_command_completion_seconds` | `completed`, `failed`, `timeout` |
| `outcome` | `cfgms_osquery_queries_total` | `ok`, `partial`, `failed` |
| `result` | `cfgms_osquery_steward_results_total` | `steward_ok`, `steward_failed` |
| `route_class` | `cfgms_api_requests_total`, `cfgms_api_request_duration_seconds` | `accounts`, `alerts`, `api-keys`, `audit`, `automation`, `billing`, `cases`, `certificates`, `cli-login`, `cli-presence`, `cluster`, `clusters`, `commands`, `compliance`, `config`, `configs`, `credential-renewal`, `credential-requests`, `deleted-accounts`, `directory`, `enrolment-tokens`, `entities`, `fleet`, `ha`, `health`, `hyperv`, `installer`, `jobs`, `launcher-rollout`, `modules`, `monitoring`, `notifications`, `operator-payload`, `osquery`, `public`, `query`, `rbac`, `ready`, `register`, `registration`, `reports`, `rollback`, `roles`, `rollout`, `rollout-credentials`, `rollout-settings`, `runs`, `scripts`, `sessions`, `signing-credential`, `software-authenticator`, `stewards`, `tenant-crossings`, `tenants`, `terminal`, `triggers`, `web`, `webauthn`, `webhooks`, `workflows`, `static`, `other`. The first segment after `/api/v1` of the matched route when it is in this set (every value but `static` and `other`), `static` for the web application fallback route, and `other` for every route outside the set, an unmatched path and a method mismatch |
| `status_class` | `cfgms_api_requests_total`, `cfgms_api_request_duration_seconds` | `2xx`, `3xx`, `4xx`, `5xx` |
| `revision` | `cfgms_build_info` | A hex commit id, optionally suffixed `-dirty`, or `unknown`; any other build value is exported as `unknown` |
| `version` | `cfgms_build_info` | The controller version string |

### Built-in collector series

The same route also renders the controller health collector's snapshot. These
series are unlabeled and are not registered signals; a signal cannot take one of
these names.

| Metric | Type |
|---|---|
| `cfgms_transport_connected_stewards` | gauge |
| `cfgms_transport_stream_errors` | counter |
| `cfgms_transport_messages_sent` | counter |
| `cfgms_transport_messages_received` | counter |
| `cfgms_transport_reconnection_attempts` | counter |
| `cfgms_storage_pool_utilization` | gauge |
| `cfgms_storage_query_latency_avg_ms` | gauge |
| `cfgms_storage_query_latency_p95_ms` | gauge |
| `cfgms_storage_slow_queries` | counter |
| `cfgms_workflow_queue_depth` | gauge |
| `cfgms_script_queue_depth` | gauge |
| `cfgms_active_workflows` | gauge |
| `cfgms_active_scripts` | gauge |
| `cfgms_cpu_percent` | gauge |
| `cfgms_memory_percent` | gauge |
| `cfgms_memory_bytes` | gauge |
| `cfgms_goroutines` | gauge |
| `cfgms_heap_bytes` | gauge |

A storage series the configured provider does not instrument is omitted rather
than reported as zero. `cfgms_memory_percent` and `cfgms_memory_bytes` are
omitted when the controller cannot read host memory statistics (as under the
shipped service unit). Before the collector's first snapshot only the registered
signals are rendered.

## Limits

- **Per controller node.** Every value describes the controller that served the
  scrape. Cluster totals are summed by the collector across nodes.
  Counters and histograms restart from zero with the process; use
  `cfgms_process_start_time_seconds` to detect a restart.
- **Leadership and storage resolution is 30 seconds.** The controller's health
  collector samples every 30 seconds. `cfgms_has_leadership` and
  `cfgms_leadership_changes_total` see leadership only at those ticks, so a
  change that reverts inside one interval is not counted. The storage probe
  runs once per tick, with a 5 second deadline per probe; a probe still running
  at the next tick is recorded as a failure. The heartbeat-fresh gauge, the
  transport counters and the DNA history counters are also refreshed on these
  ticks.
- **Absent is not zero.** A signal whose backing component is missing is not
  registered: no heartbeat service means no `cfgms_stewards_heartbeat_fresh`, no
  control plane means no `cfgms_transport_*_total`, no command publisher means
  no `cfgms_command_*`, no controller service means no `cfgms_storage_*`, and
  no DNA storage means no `cfgms_dna_history_*`.
- **DNA history counters count on the node that removes.** In a cluster only
  the node that holds the maintenance lease sweeps, so the counters of the other
  nodes do not move. On SQLite the removed records include those that go after a
  store. That a node loses the lease or stops during a sweep does not by itself
  count as a failure. See
  [DNA History Retention](../architecture/controller-operating-model.md#dna-history-retention).
- **Command signals cover every command, on the node that delivers it.**
  `cfgms_command_send_total` and `cfgms_command_completion_seconds` count every
  command a controller node hands to a steward, whichever component sent it,
  including a command a peer node forwarded to this node. `outcome="sent"` and the completion are
  recorded on the node that handed the command to the steward's connection.
  `outcome="send_failed"` is recorded once, on the node where the send started,
  when neither that node nor a peer delivered the command. A command is tracked
  from the hand-off until the steward's command-completed or command-failed
  event. The tracking window is 5 minutes. A command sent with a caller timeout
  (batch jobs, rollbacks, upgrades, the signing migration) and delivered by the
  sending node is tracked for that timeout instead. A command with no terminal
  event inside its window, such as a script that runs longer, is recorded once
  as `outcome="timeout"`. A terminal event that arrives after the window, a
  duplicate event, and an event for a command no node is tracking record
  nothing. A node tracks at most 1024 commands in flight per steward; a command
  beyond that is sent and counted as `sent`, and its completion is not
  recorded. Tracking is held in memory, so a restart forgets the commands in
  flight without recording them.
- **A steward that reports to another node is recorded on the delivering
  node.** A steward's terminal event arrives on the node that holds its
  connection at that moment. That is another node than the one that delivered
  the command when the steward reconnected in between: after a `reconnect`
  command, whose completion the steward reports on its new connection, and for
  a completion the steward could not send before its connection ended and
  reports from its offline queue on the next connection, such as a
  `push_steward_binary` completion after the restart. A node that receives a
  terminal event for a command it is not tracking passes the event to the
  other nodes of the cluster over the internal delivery listener, and the node
  that delivered the command records
  the completion once, measured from its own send to the arrival of the passed
  event. The receiving node records nothing. Events are passed on in batches,
  at once on a quiet node and at most one batch every 250 milliseconds under
  load. A node holds at most 4096 such events waiting to be passed on, and at
  most 8 for one steward; an event beyond that is not passed on, and the
  command is recorded as `outcome="timeout"` on the delivering node when its
  window ends. The same happens when the delivering node cannot be reached
  when the event is passed on.
- **A command the steward refuses is recorded as failed at once.** A steward
  that refuses a command on receipt reports the reason instead of a terminal
  event. For the reasons `unauthenticated`, `wrong_steward`, `stale_timestamp`,
  `invalid_command`, `params_too_large` and `duplicate_id` the command is
  recorded as `outcome="failed"` when the refusal arrives. A refusal of a
  repeated send under the same command ID does not end a command whose earlier
  delivery is still running; that command is recorded by its own terminal
  event. A repeated send of a command that has already been recorded is tracked
  as a new command, and its refusal is recorded as `outcome="failed"`. A command
  refused as `term_fenced` stays tracked, because the controller sends it again
  under the same command ID, and is recorded by the terminal event of the
  repeated send or as `outcome="timeout"`.
- **Config push has three signals.** The send outcome is
  `cfgms_command_send_total{command_type="sync_config"}`.
  `cfgms_command_completion_seconds{command_type="sync_config"}` is the time
  from handing one `sync_config` command to the steward to its terminal event
  or the end of the tracking window, for every `sync_config` command a node
  delivers, with failures and timeouts as outcomes. Convergence time is
  `cfgms_config_convergence_seconds`, measured from the delivery row being
  issued to the steward's command-completed event, and only for pushes that
  have a delivery row. It includes the time a push waited for its steward to
  connect, which the command histogram does not. On-connect and periodic
  applies, and stewards that do not emit the event, record nothing in the
  convergence histogram. A command-failed event increments
  `cfgms_config_apply_failed_total` and is not observed in the convergence
  histogram. The convergence dedupe is durable: the row is marked terminal
  before anything is recorded, so a duplicate or redelivered event, including
  after a restart, records nothing. The issued and receipt times can come from
  different nodes' clocks; a negative difference is recorded as 0.
- **API request signals record the matched route, not the path.** `route_class`
  comes from the route template mux matched, never from the request path, so no
  tenant, steward, credential or other identifier is ever a label value. The
  signals are recorded on the public and the private metrics routers, and a
  request refused with 401 or 403 is counted. A response whose status is outside
  200-599 has no `status_class` and records nothing. A request on a hijacked
  connection (a WebSocket) is counted in `cfgms_api_requests_total` but adds no
  observation to `cfgms_api_request_duration_seconds`, because the connection
  lives as long as the session. The instruments register on the first request a
  controller serves, so a controller that has served none exports no
  `cfgms_api_*` series.
- **Live-query signals register on the first fan-out.** The three
  `cfgms_osquery_*` instruments register the first time the controller
  dispatches a live fleet osquery request, so a controller that has dispatched
  none exports no `cfgms_osquery_*` series. A request rejected before dispatch
  records nothing. A steward that returned only a part of its rows counts as
  `steward_ok`. No catalog identifier, query text or steward identifier is a
  label value.
- **Tenant-scoped rollouts write a marker as well as an audit event.** A rollout
  scoped to a tenant writes its audit event under the owning tenant and a
  marker under the system tenant, so the marker list shows it. Markers are
  platform signals recorded under the system tenant.

## Markers

A marker is a time-stamped platform event used to line a change up against the
signals. Markers are audit events under the system tenant, so they carry no
tenant path and survive a restart.

`POST /api/v1/monitoring/markers` records a marker. The body is JSON with
unknown fields rejected and a maximum size of 4 KiB:

| Field | Required | Rule |
|---|---|---|
| `kind` | yes | One of `deploy`, `rollback`, `chaos_start`, `chaos_end` |
| `revision` | yes | A hex commit id of 7 to 64 digits or a semantic version, at most 64 characters |
| `note` | no | At most 256 characters, no control characters |

The response is `201` with `id`, `time`, `kind`, `revision`, `principal`,
`resource` (the marker id) and `note`. The principal is the authenticated
caller. `monitoring:write-markers` requires a strong-assurance session or an
API key.

The controller itself writes nine more marker kinds for rollout, upgrade and
launcher rollout events. `POST /api/v1/monitoring/markers` does not accept them:

| Kind | Written when |
|---|---|
| `rollout_started` | A rollout starts |
| `rollout_completed` | A rollout completes |
| `rollout_halted` | An operator halts a rollout |
| `rollout_auto_halted` | The controller halts a rollout on its own |
| `upgrade_dispatched` | A steward upgrade is dispatched |
| `upgrade_rolled_back` | A steward upgrade is rolled back |
| `launcher_rollout_started` | A launcher version is declared on a steward or tenant |
| `launcher_rollout_halted` | A launcher declaration is removed |
| `launcher_rolled_back` | An older launcher version is declared with the launcher downgrade authorized |

These are written under the system tenant for every rollout, including a
tenant-scoped one, which also writes its audit event under the owning tenant.
A marker carries only the revision, the principal and the rollout or upgrade
identifier, or for a launcher rollout the target (`steward/<id>` or
`tenant/<id>`). The audit action name of an upgrade event
(`steward_upgrade_dispatched`) differs from its marker kind; a launcher rollout
event's audit action and marker kind are the same. This page lists marker kinds.

`GET /api/v1/monitoring/markers` lists markers oldest first, with optional
`since` and `until` (RFC 3339, inclusive) and `kind` (lowercase letters, digits
and underscores) filters. It returns the audit rows whose action is
`marker_<kind>` (any of the ten kinds above) or `controller_start`; the
controller records `controller_start` at each startup. At most 1000 markers are returned; when more match, the newest
are kept. `resource` is a marker or rollout identifier, never a tenant path.
