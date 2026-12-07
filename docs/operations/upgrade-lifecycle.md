# Upgrade Lifecycle Reference

Use this reference to distinguish upgrade status sources. For execution, start
with the [controller](controller-upgrade.md), [rolling cluster](rolling-cluster-upgrade.md)
or [fleet steward](../deployment/fleet-upgrades.md) procedure.

## Which status describes which operation?

| Operation | Status/evidence | Limits |
|---|---|---|
| Supported controller restart | CLI result, service logs, HTTPS `/api/v1/ready`, steward reconnect/query checks | Does not append to the cutover history file or create an experimental quarantine slot. |
| Steward upgrade dispatch | Returned `upgrade_id` and `GET /api/v1/stewards/upgrade/{upgrade_id}` | Durable dispatch/status records are distinct from launcher event ingestion. |
| Ringed fleet rollout | `rollout_id` and `GET /api/v1/rollout/{rollout_id}` | Stored progress does not establish automatic resumption after controller restart. |
| Unattended test-cell rollout | Same `rollout_id` status plus audit events and `marker_*` rows | See [Test-Cell Deploy Agent](test-cell-deploy-agent.md); every deploy, rollback and halt is audited with principal and revision. |
| Steward launcher | Local launcher state and upgrade flag events | Local retention and failure counters are not controller cutover history. |
| Experimental controller port swap | Local `cutover.history.jsonl` and cutover state | Frozen experimental path; not the supported production procedure. |

## Local experimental cutover history

`cfg controller upgrade history` reads the local cutover JSONL file, not a
fleet-wide or cluster-wide history API. It does not report supported restart
upgrades. A missing/empty history file is not evidence that no restart occurred.

```bash
cfg controller upgrade history --limit 5
cfg controller upgrade history --json
```

Select a non-default file with `--history`. Defaults are
`/var/lib/cfgms/cutover.history.jsonl` on Linux and
`%ProgramData%\cfgms\cutover.history.jsonl` on Windows.

The experimental orchestrator emits staged, smoketest-passed/failed, committed,
rolled-back, quarantine-expired and aborted transitions. A smoketest checks
HTTPS `/api/v1/ready`, including durable storage. Records include `event_type`,
`timestamp`, binary paths and, where applicable, `reason` and `duration_ms`.
The event schema also defines validation/pruning event types; a defined type
alone does not prove a production producer or scheduled task is wired.

The controller cutover retention helper is not called by a production retention
scheduler. Do not schedule a nonexistent prune CLI or apply its quarantine
promises to the supported restart path. Follow the selected procedure's backup
and rollback instructions.

## Dispatching and rolling back steward upgrades from the console

Steward upgrades can also be dispatched from the **Installer** page of the web
console, under *Upgrade stewards*, instead of `POST /api/v1/stewards/upgrade`:

1. Enter a target selector, the version, the platform (`windows`, `darwin`,
   `linux`) and the architecture (`amd64`, `arm64`), then choose
   **Dispatch upgrade**. Dispatch needs a fresh passkey tap; cancelling the
   prompt sends nothing.
2. The page shows the returned `upgrade_id` and the steward count, and checks
   `GET /api/v1/stewards/upgrade/{upgrade_id}` every 3 seconds until the status
   is `committed`, `rolled_back` or `failed`.
3. To roll back, enter the version to restore and choose **Roll back**, then
   **Confirm** (the request is sent only on Confirm; **Cancel** abandons it).
   This calls `POST /api/v1/stewards/upgrade/{upgrade_id}/rollback` and needs no
   passkey tap.

## Starting and halting a fleet rollout from the console

A ringed fleet rollout can be driven from the **Installer** page, under *Fleet
rollout*, instead of calling `POST /api/v1/rollout` directly:

1. Enter the target version (and, optionally, a tenant path; blank uses your
   own tenant) and choose **Start rollout**. Start needs a fresh passkey tap;
   cancelling the prompt sends nothing.
2. The page shows the `rollout_id` and checks `GET /api/v1/rollout/{rollout_id}`
   every 3 seconds until the rollout is no longer `in-progress`. When the
   controller cannot query ring health the page says *metrics unavailable* with
   the reason, and shows no on-version, failed or pending numbers — they are
   unknown, not zero.
3. To stop it, choose **Halt**, then **Confirm** (the request is sent only on
   Confirm; **Cancel** abandons it). This calls
   `POST /api/v1/rollout/{rollout_id}/halt` and needs no passkey tap.

## Steward launcher state and retention

`cfgms-steward-launcher` supervises the steward and records startup failures in
its local `state.json`. Inspect an installed launcher's configured root:

```bash
cfgms-steward-launcher status --root /opt/cfgms
```

The launcher commits a steward version once that version has stayed running for
the startup window (`--startup-window`, default 30 s). The commit runs while the
steward is still running; the steward does not have to exit first. A commit does
four things, in this order:

1. It resets `ConsecutiveFailures` to 0.
2. It records the version and the SHA-256 of its binary as known-good
   (`known_good` and `known_good_hash` in `state.json`).
3. It prunes old version directories (see the limits below).
4. It writes the `upgrade-committed` flag file.

A known-good version that fails later is restarted in place and is not rolled
back. A version that is not known-good and fails (a non-zero exit, or an exit
inside the startup window that staged no new version) is rolled back to the
previous version when one is recorded and the rollback budget
(`--max-rollbacks`, default 1) is not used up.

A commit applies only to the version that is still `current` in `state.json`.
When the steward staged a new version before the startup window ended, the
launcher commits nothing for the running version, and the new version is
committed on its own run. The launcher and the `swap` and `rollback` subcommands
take the lock file `state.lock` in the launcher root for every update of
`state.json` and wait up to 10 s for it.

`ConsecutiveFailures` increments on startup-window failures or non-zero exits.
Repeated failures require local service/log inspection; a counter alone does not
identify the underlying defect.

Pruning keeps the active version and versions younger than the quarantine
window. Older versions are subject to both count and byte limits:

| Flag | Default |
|---|---|
| `--quarantine-window` | `1h` |
| `--max-versions` | `3` old versions |
| `--max-bytes` | `524288000` bytes (500 MiB) |

This is launcher-local pruning, not a controller scheduled sweep. Configure the
flags on the installed launcher service when overriding these defaults.

The launcher writes the flag files `upgrade-committed` and `upgrade-rolled-back`
into its `--cert-store-dir`. The steward reads them once at each start, after it
has connected and attempted its first DNA publish: it publishes
`steward.upgrade.committed` or `steward.upgrade.rolled_back` and deletes the
file. A flag written while the steward runs is therefore published at the next
steward start. The controller's
current event handler does not persist these event types into upgrade history.
Do not equate their publication with a completed end-to-end event history view;
the durable upgrade dispatch/status API is a separate mechanism.
