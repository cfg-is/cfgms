# Changelog

All notable changes to CFGMS will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The Triggers page of the web console (Epic #6490), `/workflows/triggers`, lists every trigger of
  your tenant, also those of library scripts, with the actions of a workflow's Schedule tab: claim,
  edit, enable, disable, run and delete.
- An active trigger whose pinned workflow or script version was deleted is marked `cannot_run`
  before it fires (Epic #6490), in `cfg workflow trigger list`, the web console and the API;
  `cfg workflow trigger show`, the web console and the API say why. `?attention=cannot_run` and `any`
  list it. A pinned version that cannot be read is not marked, and a fire then says
  `authorization_unavailable`, not `version_not_found`.
- An active trigger whose schedule is off (`schedule.enabled` false) is marked `schedule_off` in the
  API, `cfg workflow trigger list` and `show`, and the web console (Epic #6490). The web console's
  trigger form ("Schedule is on") and `cfg workflow trigger set --schedule-enabled` turn it on.
- `GET /api/v1/triggers?attention=any`, `cfg workflow trigger list --attention any` and the web
  console's "Needs attention" also list an active trigger whose `pinned_publication` does not verify
  (Epic #6490), for example one whose pinned version is stored and not published.
- A scheduled start that is refused with `authorization_unavailable`, because a check could not be
  made, no longer counts as a failed start for a trigger's `error_handling` (Epic #6490), so a store
  that cannot be read when the trigger's owner or pinned version is read does not stop a schedule.
- A steward that registered but never opened its control connection says so (Epic #7531):
  `cfg steward list`, `cfg steward status`, the web console and the API show it as never connected,
  with the time it registered and how long it has waited. While HTTPS reaches the controller, the
  steward reports why its control connection fails, for example a port that does not answer, and
  that reason shows with the time of the last attempt. State and reason go away when it connects.
  `cfg migrate --provider storage` keeps the registration, last-seen and last-heartbeat times of a
  steward.
- `cfgms-steward uninstall --purge --all` removes the agent completely (Epic #7516): program and
  module folders, certificates, device keys, secrets, the controller CA file, logs, the `cfgms`
  account on Linux, and the installer registration on Windows and macOS. The device's identity goes
  last, and only when the steps before it succeeded. What modules configured on the device stays.
  Next to a controller only the steward's own files go. On a Linux or macOS host with a controller,
  `uninstall --purge` now removes only the launcher's own files below `/opt/cfgms`.
- `cfg steward run-result` shows each device's exit code, output and error text under the job
  table (Epic #6900), and with `-o json` prints the run and its jobs. Control characters in a
  device's text (other than line ends and tabs) are shown as `?`, and a text longer than 64 KB
  is cut with a line that says so. A script that failed without an exit code (it timed out, for
  example) says that; the web run detail showed `0` for it and now shows no exit code.
  `cfg steward exec` also shows a bidirectional control in a device's error text as `?`, and its
  64 KB cut splits no character. The one-line texts of `cfg steward` and `cfg module` (health
  reasons, launcher state, run results, module names) show a bidirectional control as `?` too.
- A run a person signed names the signer by username beside the account ID, in `cfg steward
  run-status`, `run-result` and the web run detail (Epic #6900). `GET /api/v1/runs/{run_id}`
  carries it as `signed_by_name`, only for the signer and for a caller who may read the account.
- The run list reaches the runs of a client tenant and more than the newest 50 (Epic #6900).
  `cfg steward run-list` is new and takes `--tenant`, `--limit` and `--offset`; Run history in the
  web UI has a Runs of select, opens on the tenant of the last run and has pages; `GET /api/v1/runs`
  takes `?tenant=`. Without a tenant the list is the same as before. `cfg steward run-result
  --device` with a device the run has no job for is now an error.
- The web Scripts view publishes a script version into your own tenant's library with one
  passkey tap: **Publish a script version**, or **Publish a new version of** a selected script.
  `cfg` is not needed.
- Live questions no longer end with an error on every Windows device (Epic #6542): the steward passes
  only flags that the osquery of the platform knows. `osquery-release bundle` refuses a binary that does not hold the name of each
  flag the module passes.
- In these cases a device has the outcome `not_available` with a reason, and no rows, because it
  cannot tell the live fact (Epic #6542): `firewall_state` where macOS gives
  no state, `security_products` where Windows Security Center names no product (it does not exist on
  Windows Server), `disk_encryption` where Windows names no BitLocker volume, and on Linux `software`
  without a dpkg or rpm package and `services` without a systemd service. A volume whose encryption
  macOS cannot tell has an empty `encrypted`. The state of `security_products` on macOS is `unknown`
  when osquery gives none. On Windows `network_interfaces` gives the name
  of an adapter, not its index, `dns` gives the servers without the DNS suffixes, and `routes` gives
  the gateway of an IPv4 route only for a default route.
- The osquery module checks every query against a review of all 295 osquery tables and runs it
  inside hard limits (Epic #6542). A query is one `SELECT` over reviewed safe tables; a closed
  or risky table (97 tables, and more on one platform) or an unreviewed table is refused with the
  reason. A run has limits on time, memory, scratch files, output and rows, and starts only the
  pinned osquery binary. `go run
  ./scripts/osquery-release bundle` builds the signed bundle from the official release files.
- A Windows device reports its installed software as DNA, in a new fragment `host:software`
  (name, version and publisher of the programs installed for the whole machine; store apps and
  programs installed for one user are not included). The steward no longer reports the
  attributes `installed_program_count` and `installed_programs_sample`.
- A Windows device reports the state in force of its domain, private and public firewall
  profiles as DNA, in a new fragment `host:firewall` (Epic #6542). Each is `on`, `off` or
  `unknown`, also when group policy sets the state.
- Live queries reach the stewards (Epic #6542). A steward keeps a query stream
  open, checks each query itself, runs it with the installed osquery bundle and answers. Before, no
  steward opened the stream and no steward answered a live query. A steward runs one query at a time and at
  most 30 in a minute, and ends its stream after 120 requests in a minute. An answer over 5000 rows or
  4 MiB is cut and has the new outcome `partial` with a `reason`, and the summary has a `partial`
  count. The rows of all devices of one question share 32 MiB, 8 MiB for one device; what does not
  fit is left out and those devices are `partial`. A controller node answers at most 8 live questions
  at a time and refuses one more with 503 `QUERY_BUSY`. A device whose certificate is revoked
  loses its query stream, and a device in report-only mode has none. The path was run with the real
  osquery on Linux, and live fact kinds also on a Windows Server host; macOS is built and unit-tested only.
- A steward reads a risky osquery table for a live query only with an opening (Epic #6542): the
  passkey signature of a person over the table, the query set and the tenant of the set, which the
  steward verifies itself against a list of passkeys that the controller signs. Whoever cannot use the
  controller's signing key cannot open a table; a thief who runs the controller or has that key can.
  Closed tables are refused in every case. In the query check, a query over `file`, `hash`,
  `extended_attributes`, `yara_file`, `mdls`, `plist` or `signature` takes only one plain text
  without `~` and `{` after `LIKE` and `GLOB`; `pid` in `process_envs` follows the rules of `pid` in
  `processes`; and a query over `yara_file`, `yara_process`, `magic` or a `device_` table has no
  other table and names no file in a folder `dev` or `proc`, except a disk in the `device_` tables. The Windows table
  `programs` is risky and was closed.
- Opening a risky table for a query set (Epic #6542). A person who holds the new permission
  `rbac:open-risky-table` for the tenant of a custom set can let that set read one risky osquery
  table, such as `file`, with a passkey tap: `POST
  /api/v1/rbac/query-sets/{id}/tables/{table}/open/begin` and `/finish`. Before the tap the person
  sees the reason text of the table. Raw queries of the holders of the set then read the table on the
  devices of that tenant and the tenants below it. The opening stops counting when the account of the
  person is disabled or loses the permission or the passkey. Opening a table is audited
  (`query_set.open_table`), and the record of a question names the opened tables that it read.
  Automation and agent accounts cannot open a table. An update of a controller cluster must be complete before tables are
  opened: a controller of an earlier version refuses a query over an opened table, and its change of a
  query set closes the tables of the set.
- Query sets. A query set names the fact kinds and osquery tables a caller may ask for, and
  whether it allows raw queries: with such a set a person and an agent account alike may write
  one, API keys and scripts may not. `minimal-technician`, `agent-default` and `all` ship
  read-only; a tenant can add its own with `/api/v1/rbac/query-sets` or
  `cfg query-set`. Every role names a set (`query_set_id`, `minimal-technician` unless an
  operator chose another; `cfg role set-query-set`). Creating, changing and deleting a set
  and changing a role's set need a presence tap and are audited, changing a role's set needs
  a justification, and automation can do none of them. The question route below enforces the fact
  kinds of a set. `cfg query-set kinds` and
  `GET /api/v1/rbac/query-sets/kinds` also list the risky tables with their reasons.
  The web console manages the sets on the page `/query-sets`, and the Roles tab of Accounts shows
  and changes the set and question limit of a role.
- Query limits. A role has a limit on the questions one holder may ask in a minute
  (`query_limit`, 1 to 6000, 60 unless another is chosen), changed with
  `PUT /api/v1/rbac/roles/{id}/query-limit` or `cfg role set-query-limit`: a presence tap, a
  justification and an audit record, people only. Each new tenant gets the read-only role
  Tenant Agent (`agent-default` set, 600 per minute). `GET /api/v1/rbac/subjects/{id}/roles`
  and `cfg role assigned` show each role's set and limit. A query set is no longer created for
  a tenant that does not exist. The question route below counts the questions and enforces the limit.
- Questions about the fleet. `POST /api/v1/query` takes a fact kind, filters and a selector or
  device ids, and answers with one entry and outcome for each device: stored facts without
  contacting a steward, live facts from the connected ones. It enforces the fact kinds of the
  query sets and the query limit of the caller's roles, and stores a `fleet.question` audit
  record before anything is read or asked. `POST /api/v1/query/raw` takes one read-only SQL query
  in place of the kind and the filters, over the tables of the query sets that allow raw queries,
  and checks it for each device with the tables of its tenant; the audit record holds its text.
  `GET /api/v1/query/kinds` lists what the caller may ask, with the tables for raw queries.
  People and agent accounts only. `cfg query raw` and the **Raw query** choice on `/query` send
  raw queries. `cfg query` and
  `cfg query kinds` take the place of `cfg osquery query` and `cfg osquery catalog`: one table of
  all rows, the devices without a whole answer listed by outcome, and `--within <answer>` to ask
  only the devices that had rows. The web page `/query` takes the place of `/osquery` and narrows
  an answer in the same way.
- A device whose last configuration run failed to apply a resource is no longer called compliant
  (Epic #7420). It is at least `warning` in the compliance endpoints, the web app and `cfg steward
  status`, and the compliance report, the Compliance tab and `cfg steward status` name such
  resources (up to 100) with module and reason. A resource whose module did not load counts as
  failed. `GET
  /api/v1/stewards/{id}` has a new part `compliance` with the verdict and these resources, or an
  `error` for a caller without `steward:read-compliance`, so `cfg steward status` sends one
  request for each steward. The compliance summary and the tenant device list do not count
  decommissioned stewards.
- An alarm for unusual use of the fleet questions (Epic #6542). When one account asks more than
  5 times its query limit of questions within one hour, or its questions have more than 1000
  times that limit of target devices, the controller stores a critical `fleet.question_alarm`
  audit record, writes a warning to its log and mails the administrator contacts of the
  account's tenant with the email settings of the controller. The questions are not stopped.
- A live question reaches a device that is connected to another controller node of a cluster
  (Epic #6542). This holds for `POST /api/v1/query` with a live kind and for
  `POST /api/v1/query/raw`. It needs `internal_delivery_listen_addr` on every node.
  When the other node cannot be asked, the device has the outcome `failed` with that reason.
  The reason text of `not_reached` is now "no connection of the device for live questions was
  found".
- The fact kind `software` is answered for Windows devices (Issue #6542). `POST /api/v1/query`,
  `cfg query software` and the web page `/query` read their installed programs from the DNA that
  the controller holds, without contacting them. Linux and macOS devices are asked live. The
  Windows list holds the programs installed for the whole machine; store apps and programs
  installed for one user only are not included, and the answer says so in `notes`.
- The fact kind `firewall_state` is answered for Windows devices, servers and clients alike, from
  the DNA that the controller holds (Epic #6542): one row for each of the profiles domain, private
  and public with the state `on`, `off` or `unknown`. No Windows device is contacted. A device
  whose steward does not report `host:firewall` has the outcome `no_data`. macOS devices are asked
  live. The steward no longer collects the attributes `windows_firewall_domain_profile`,
  `windows_firewall_private_profile` and `windows_firewall_public_profile`: they never reached the
  controller, so no selector could use them.
- An account can hold an RBAC role. Every account has an RBAC subject with the account ID,
  so `GET`, `POST` and `DELETE /api/v1/rbac/subjects/{id}/roles` (and `cfg role assign`,
  `revoke` and `assigned`) work for it, on every controller node and after a restart.
  Accounts stored earlier get a subject at controller start, with no role. A reset that
  moves an account to another tenant and a delete remove its role assignments. Assigning is
  audited as `account.role_assigned`. A role grants an account no permission: those still come
  from its own permission list.
- A schedule does not fire again when another controller node takes over the scheduler, for
  example when the leading node restarts (Epic #6490). The node that fires claims the due time
  in the trigger store first (new table `cfgms_trigger_schedule_claims`, migration 022). The
  next node still fires, late, a due time that no node claimed, when it had armed the schedule
  before that time. While nodes of the previous release still run, a takeover can fire the
  last due time again.
- A schedule runs only at the times it names. A cron expression whose next date is more than a
  year away (`0 0 29 2 *`) ran every hour until then; it now waits for its date, and one whose
  date never comes (`0 0 31 2 *`) is refused.
- A refused schedule says why (Epic #6490). A create, an update or an enable with a schedule
  that cannot run answered `500` with no reason; it now answers `400` `schedule_invalid` with
  the reason, which `cfg` and the web show. An enable was accepted before, and the trigger
  showed `active` and never fired. A stored trigger with such a schedule shows the reason in
  the new `status_reason` and the new `attention` value `cannot_run`; `cfg workflow trigger
  claim` and `set` print the reason too.
- A change to an active schedule trigger no longer loses a run that is due (Epic #6490). Each
  controller node armed the schedule again from the moment it took the change over, so a time
  that had passed by then, and had not started its run yet, was dropped. Such a run now starts
  once, with the trigger as changed, also when the change is to the schedule (unless the
  changed schedule may not run then); from the change on only the new schedule's times are due. The first run of a new trigger, or of one made
  active, is kept in the same way. A trigger answers when its schedule was set
  (`scheduled_at`).
- A create, and an update that changes the time zone, refuse `Local` (`400`
  `schedule_invalid`): it was the time zone of whichever node ran the schedule (Epic #6490). A
  stored one still runs that way.
- `cfg workflow trigger create --cron ""` names `--cron` in its error, not `--webhook-path`.
- The trigger form of the web console has a time zone for a schedule (Epic #6490), so a trigger
  whose time zone is not known can be repaired there. Empty means UTC.
- Editing a trigger in the web console no longer stops it (Epic #6490). The edit sends no
  `status`, and the controller stored none, so an active trigger did not fire again. An
  update whose body has no `status`, or has `error`, now keeps the stored one. **Action for
  administrators:** a trigger that such an update stopped showed an empty status, or `error`.
  It now shows `inactive`; enable it to make it fire again.
- A query set can be applied to one account (Epic #6542).
  `PUT /api/v1/rbac/subjects/{id}/query-set` sets or removes it, and `GET` on the same path reads
  it. The own set decides alone what the account may ask, in place of the sets of its roles, in
  the tenants that a role of the account reaches. The query limit still comes from the roles. A
  change takes `rbac:update-role` with a passkey tap and a justification, is made by a person, and
  is recorded as `subject.query_set_change`. A query set that an account uses is not deleted; the
  refusal names the number of roles and of accounts that use it. While nodes of the previous
  version still run, such a node answers from the sets of the roles, so an own set limits an
  account only when every node is upgraded. The own set stays when the roles are revoked, and
  counts again when the account gets a role.
  `cfg account set-query-set` sets or removes the own set, `cfg account show-query-set` shows it,
  and `cfg role assigned` names it. The web console shows and changes it in the expanded row of
  an account.
- Every controller node answers when a trigger's schedule is due next
  (`schedule.next_execution`), also before its first run, and when it last started a run
  (`schedule.last_execution`); `cfg workflow trigger list` and `show` and the web trigger
  list show the next run (Epic #6490). Before, only the node that had fired the schedule
  answered them.
- Publishing a workflow names the published callers it stops, before the tap (Epic #6490).
  When a version is published again with other workflow bindings, `publish/begin` returns
  `stopped_callers`: the published workflows of the tenant that bind it, directly or through
  others, and stop until each is published again, in that order, with `enabled_trigger` on the
  ones an enabled trigger pins. `cfg workflow publish` prints them before it signs and the web
  console lists them before the passkey prompt. The publish is not refused for them. The web
  builder now offers "Publish again" for a verifying published version that calls other
  workflows, which binds their newest published versions.
- A trigger says why its last fire was refused or failed, on every controller node
  (Epic #6490). A node answers the stored `last_fire` on its next list or read, whichever node
  fired. A start the engine refuses is recorded with its reason (`step_not_permitted`,
  `step_permissions_unavailable`, `inputs_invalid`, `version_not_verified`,
  `grant_run_refused` or `start_failed`), the refused execution's id and, for a refused step or
  refused inputs, one sentence (`error_detail`); the executions route lists it as `failed`, and
  a run now answers its reason code as `error` where the answer may not name called workflows.
  `GET /api/v1/triggers/{id}` answers `pinned_publication` as the list does, every trigger
  answer follows one rule for who sees the names of called workflows, and `cfg workflow trigger
  show` and the web console show these. The publication message reads right for one workflow to
  publish first.

- The scheme, host and port of an outbound step's URL are written literally in the workflow
  (Epic #6900). For every `http`, `webhook` and `notify` step of every run, whether run now,
  schedule, event or automation grant, no input, variable, trigger payload or earlier step output
  can set them; the path, query, body and headers may still use `{{ }}` templates. Creating or
  updating a workflow that builds them from a template is refused with `400` naming the rule,
  `POST /api/v1/workflows/validate` and `/parse-yaml` report it as an issue, a stored version with
  such a step cannot be published (`OUTBOUND_DESTINATION_NOT_LITERAL`), and the engine refuses the
  step at run time when its raw URL has no literal origin or the rendered URL goes to another
  origin. A notify step of a grant-started run now follows same-origin redirects like every other
  run; cross-origin redirects are refused for all runs. A failed `http` or `webhook` request now
  reports the scheme and host of its URL and a short fixed reason, as a failed notify already did,
  and a webhook step logs only the scheme and host of its destination. The `cirunner-provision`
  example names its controller host literally. Upgrading: a stored workflow version whose outbound
  step templates its host, and any schedule or trigger pinned to it, fails that step at run time
  and cannot be published; save a version that writes the host literally.

- A trigger's fire history is durable and lists every fire (Epic #6900).
  `GET /api/v1/triggers/{id}/executions` and `cfg workflow trigger executions <id>` list the
  trigger's 50 most recent fires from the controller's stored trigger record, newest first:
  schedule firings, run now, webhook calls and refused fires, one entry per run with its
  tenant. The history is kept across a restart and, with a trigger store that updates
  conditionally (the SQLite and database stores), shared by every controller node; a store
  without that update keeps it on the node that fired. Before, the list held only run now
  calls of this node and was lost on restart. Enable, disable, update and claim keep the
  stored history as read just before their write (a fire recorded in that gap can still be
  lost), and during a rolling upgrade a node one version behind drops the history when it
  records a fire. `cfg` prints a TENANT column.

- A schedule or an event trigger of a library script, from `cfg` and the web UI (Epic #6900).
  `cfg workflow trigger create <name>` sets up a schedule (`--cron`, `--timezone`) or an event
  (`--webhook-path`) trigger through `POST /api/v1/triggers` (a tap) and prints the trigger id
  and its pinned version and content hash; `--workflow` with `--input name=value` names any
  workflow, and `--script <id> --target <selector> [--param name=value]` names the script
  version's published one-step workflow and stores the targets and parameter values as the run
  inputs. The web script run panel offers Schedule and On event for a published one-step
  workflow, with the selector and parameter values the panel holds, and lists that workflow's
  triggers. Only a trigger's stored variables set the run inputs of a script step: event data
  (a webhook payload or headers, even through `payload_mapping`, a schedule's or SIEM event's
  fields, a run-now body) is dropped where it names `targets`, a `param_<name>` or another run
  input, and the tenant comes only from the scope. Set-up refuses stored inputs the pinned
  version does not take, and a `targets` selector that names a tenant or does not parse, with
  `400` `inputs_invalid`. A workflow step, error workflow or component that maps a variable onto
  a run input of the called workflow fails before the called workflow starts.
  Webhook triggers fire only through the controller's internal webhook handler, which has no
  external route yet.

- `cfg` and the web UI run a library script now through its published one-step workflow
  (Epic #6900). `cfg steward run-script` keeps its flags (`--script`, `--version`, `--target`,
  `--param`, `--tenant`, `--wait`, `--json`) but reads the workflow's state first: when it is not
  published it runs nothing and names the command that publishes it; otherwise it executes the
  workflow at that exact version with `targets` and `param_<name>` inputs (a tap), waits at most a
  minute for the execution's `run_id`, and prints it, so `run-status`, `run-result` and
  `run-cancel` work on it unchanged (`run-status` also names the workflow execution).
  `--target` must select inside the run tenant (a tenant-prefixed selector is refused; use
  `--tenant`), `--skip-offline` is refused for a library script, and `--json` adds the
  `execution_id`. The new `cfg script run-workflow publish <id> --version <v> --authenticator
  <name>` saves the workflow version when missing or stale (a tap), publishes it with the publish
  ceremony (refusing to sign other content than the state named), and sets the workflow
  version's list to the script version's items when they go beyond the basic set (a tap). The
  web script run panel shows the workflow's state, offers Publish (the same three acts) to a
  person who may publish, and runs only a published workflow (one tap) before showing the run,
  its per-device results and cancel in RunDetail; the run list and run detail name the workflow
  of such a run. Neither client calls `POST /api/v1/runs/script` any longer (the route is
  removed, see Changed); Run command is unchanged.
- Running a library script now is a trigger of a published one-step workflow (controller,
  Epic #6900). `GET /api/v1/scripts/{id}/versions/{version}/run-workflow` shows the state of the
  script version's workflow `script-run-<id>` (`missing`, `saved`, `published`, `stale`,
  `foreign`) and whether the caller may publish; `POST` on the same path saves it
  (`workflow:write`). It is published with the workflow publish ceremony and its list set with the
  workflow version permissions route. `POST /api/v1/workflows/{id}/execute` takes an optional exact
  `version` and refuses one that is not the latest, not present or not published. The run inputs
  are `targets` (a selector inside the run tenant) and `param_<name>` (literal values of declared
  parameters); an undeclared or non-literal parameter is refused at start (`400`). The step starts
  its run through `run.StartScriptStep`: one run record
  (with `workflow_execution_id` and `workflow_name`) and one job per device, pinned to the script
  version and the workflow version, not operator-origin. The execution's `run_id` variable names
  the run, and `GET /api/v1/runs/{id}`, its jobs and `DELETE` also admit `workflow:read` /
  `workflow:execute` for a run a workflow execution started. The step reads its targets and
  parameter values only from the inputs admitted at start, and only declared inputs (a save or
  start naming another is refused). The `script-run-` name prefix and the `run_id` input are
  reserved. A selector naming a device the run tenant does not hold refuses the run. Reading the
  state also needs `script:admin`.
- A running controller, single-node and cluster, now serves script API relay calls: `server.New`
  builds the relay handler with the run manager, the full API router and the same signer, signing
  version source and fencing term source the script dispatcher uses, gives the dispatcher the run
  manager as its grant manager, and `startTransportServices` starts the handler after the dispatcher
  on every start (a control plane restart drops its subscription). The call is served on the node
  holding the steward's session; in a cluster the run's grant is read from the shared script run
  store. A `relay_response` carries the current term, request and response bodies use the
  `b64:<base64>` form the steward sends, and an answer the steward would refuse for size (over its
  64 KiB command params limit) is sent as a 502 with a short body.
- A script run's relay grant now lives as long as the script may run (its declared timeout, else
  the steward's default, at most 60 minutes, the same value sent as `timeout_seconds`) and ends
  when the run reports done, when the send fails, when the run is cancelled and when the lock sweep
  gives up on it. A later send of the same execution never revives an ended grant or extends a
  live one.
- Every workflow trigger has an owner and one pinned, published workflow version, and every fire
  (schedule, webhook, SIEM event, run now) passes one fire-time check before a run starts: the
  trigger is active, owned and pinned, the owner's account exists (or the owner was deleted without
  having been root-bound), and the pinned version exists and its publication verifies. A change to
  the owner's access (disabled, a permission or role removed) does not stop the trigger; a
  revocation of what the owner set up does. The check reads the trigger and the owner's account fresh from the store,
  and an owner account in the root tenant needs a tenant crossing for any other tenant. The pin is
  the content (`workflow_hash`): a pinned version overwritten in place and published again does not
  run until it is pinned again. The run executes the pinned version on the owner's authority. A
  deleted owner who cannot be shown not to have been root-bound stops a trigger outside the root
  tenant after five minutes of being missing (each fire in between is refused); each fire is shown as `last_fire` (`started`,
  `refused` or `failed`), a stop as `stopped`, and audited as `trigger.fire`.
  `POST /api/v1/triggers/{id}/claim` takes a trigger over (it requires `workflow_version` and makes a
  trigger the check stopped active again), and
  `GET /api/v1/triggers?attention=` lists triggers with no owner, no pinned version or a stop
  (Issue #6490).
- A workflow trigger's scope can name several tenants: `{"mode": "tenants", "tenants": [...]}` (at
  most 200 tenants of the trigger tenant's subtree) or `{"mode": "clients"}` (the active direct
  child tenants, resolved at each fire). Each fire starts one run per tenant on the owner's
  authority, each recorded and audited (`trigger.fire`) in its own tenant, as a fan-out readable
  through `GET /api/v1/workflows/fanouts/{fanout_id}` (`last_fire.fanout_id`, `last_fire.runs`);
  one failed start does not stop the others. Set-up needs `workflow:execute` in every named tenant
  (one identical `404` `scope_tenant_unavailable` otherwise); root accounts and root-tenant
  triggers keep scope `own` (`scope_root_unsupported`). At each fire a tenant that is gone,
  suspended or moved out of the subtree (`tenant_unavailable`), one the owner can no longer run in
  (`owner_lost_access`) and `clients` past 200 (`over_limit`) are dropped and recorded; with none
  left the fire is refused (`no_target`) (Issue #6490).
- A workflow trigger can run under a named automation grant (`authority: {"kind": "grant",
  "grant_id": ...}`): each target becomes a restricted grant run of that grant (read plus
  pre-approved content). Binding needs `automation-grant:create` in the grant's tenant, a usable
  grant covering the scope and a version approved for automation (one identical `404`
  `grant_unavailable` otherwise). Each fire re-reads the grant: revoked (`grant_revoked`) or expired
  (`grant_expired`) stops the trigger, a missing grant stops it after five minutes, and targets
  outside the grant's reach are dropped (`outside_grant_reach`). An event mapped to a client tenant by
  trusted ingress narrows a fire to that tenant (`event_tenant_outside_scope` when it is not in the
  scope) (Issue #6490).
- An MSP-scoped caller runs one of its own tenant's workflows across all of its active client tenants
  (`"all_clients": true`) or chosen tenants of its subtree (`"tenants": [...]`, at most 200) with
  `POST /api/v1/workflows/{id}/fanout` (`workflow:execute`, the same tap and API key rules as
  execute). The controller starts one run per tenant, each locked to its tenant with its own run
  record (new `fanout_id` field), outcome and `workflow.run` audit event; one `workflow.fanout`
  event under the caller's tenant lists every target and its outcome. Every target is checked first:
  a tenant outside the caller's subtree or unknown refuses the whole request with the same `404`
  `TENANT_NOT_FOUND` and nothing starts; root-scope and root-tenant callers get `409`
  `FANOUT_UNAVAILABLE`. A durable fan-out record (`workflow-fanouts`) is written before the first
  run and after each target; `GET /api/v1/workflows/fanouts` lists them and
  `GET /api/v1/workflows/fanouts/{fanout_id}` shows each run's live status. Each target is decided
  again before its start (`target_unavailable` otherwise). The runs start inside the request, which
  is not idempotent; the body is capped at 256 KiB and one fan-out per tenant can be starting at a
  time on a node (`409` `FANOUT_IN_PROGRESS`) (Issue #6490).
- `workflow.run.finished` is audited under the run tenant when a run that carries a run record
  (manual, fan-out or automation-grant run) reaches a terminal state: the final status, execution
  ID, who started it and the fan-out ID when set (Issue #6490).
- Each workflow version carries a permission list of existing permission ids, read with
  `GET /api/v1/workflows/{id}/versions/{version}/permissions` (`workflow:read`) and set with `PUT`
  on the same path (`workflow:write`, a person only, a presence tap), bound to the version's content.
  A run never does more than its version's list: before any step runs the engine checks every step,
  and refuses the run with `403` `STEP_NOT_PERMITTED` naming the step and the permission.
  `set_ha_role` and `move_resource_to_cluster` need `steward:write-config`; `workflow`, `composite`
  and `error_workflow` need `workflow:execute` (the child runs under its own list);
  `query_ring_health` needs `steward:list`; `task`, `http`, `api`, `webhook`, `notify` and
  `approval` run only in a version a person set a list on. Control flow and `script` steps always
  run. `cfg workflow permissions show` and `set`, and a **Permissions** tab in the workflow drawer,
  read and edit the list; `cfg workflow promote-hv-role` puts `steward:write-config` on the list of
  the version it saves.
- Each script version carries a permission list of existing permission ids, read with
  `GET /api/v1/scripts/{id}/versions/{version}/permissions` and set with `PUT` on the same path
  (`script:admin`, strong assurance, a person only, a presence tap on `PUT`). A direct run
  (`POST /api/v1/runs/script`) takes its relay scope from the effective list of the exact version it
  pins, and automation refuses a version whose list holds a permission beyond the basic set. The
  controller relay still applies its own refusal lists on every call. `cfg script permissions show`
  and `set`, and the script privilege panel in the web console, read and edit the list.

### Changed

- Hyper-V module (Issue #7756): the create of a VM stops with an error when a file that can hold
  data is at a path that it needs (`vhd_path`, the temporary file of a raw cloud image, the seed
  disk of a linux source), and leaves that file as it is. Before, a VM from a cloud image replaced
  a file at `vhd_path` with no message. The error names the file and says what to do. A new try
  still replaces the unfinished files of an earlier try of the same VM, except a disk from which the
  VM was started. With `on_existing: recreate` the check comes before the VM is removed, and the
  VM's disk at `vhd_path` is replaced when the provisioning record names it, now also for an ISO
  source. A VM that an earlier build made has no disk in its record: a rebuild at the same
  `vhd_path` is refused, so use another path, and remove a seed disk file that the earlier build
  left. When a VM that this build made on this host is gone during its install, the create is
  refused while the disk is there; before, the module waited with no error. The clean-up of the seed
  disk still goes by its file name. When `ha_role` is added to a VM on a Cluster Shared Volume, the
  host that has the VM takes its provisioning record to that volume before it registers the cluster
  role, so a rebuild still finds the disk that the record names. After `ha_role` is removed from a VM
  with its record there, a rebuild at the same `vhd_path` is refused.
- The configuration and reboot-window routes of a steward, the launcher rollout writes that name a
  steward and the rollback routes answer `500` when the recorded tenant of the steward cannot be
  read (Issue #7477). A write then stores, deletes and sends nothing.
- The `cfg steward` commands that rotate credentials, move an identity and ban a steward say which
  certificates they revoked, which were revoked before, and whether the steward's current certificate is revoked.
- The controller refuses an installer upload for any tenant but the root tenant with
  `403 INSTALLER_UPLOAD_ROOT_ONLY` (Issue #7458). The public download serves only the root
  tenant's installers, so such an upload was stored and never served. Listing, reading and
  deleting what a tenant stored before still work.
- The controller removes a historical DNA record of a device when it is older than 90 days, or when
  the device has more than 1000 historical records, the oldest first (Epic #7429). The rule is the
  same on SQLite and PostgreSQL; before, PostgreSQL kept every record. The current DNA record of a
  device is never removed; before, SQLite removed it when the device was silent for 90 days. Two new
  counters, `cfgms_dna_history_removed_records_total` and `cfgms_dna_history_sweep_failures_total`,
  show the work. Upgrading: on PostgreSQL the first sweep, minutes after the start of the new
  version, removes the older history for good. To keep that history, make a database backup before
  the upgrade. PostgreSQL uses the freed space again but does not give it back to the operating system.
- The controller's file log keeps the entries that stewards send in files with the prefix
  `steward-events`, beside its own log files with `file_prefix` (Epic #7443). `max_files` holds for
  each of the two sets, so the log directory can hold twice as many files. `GET
  /api/v1/stewards/{id}/logs` still finds steward entries in the files written before. After a
  return to an older version it does not find those written since; the files stay.
- A steward reports Windows 11 by its own name, and the version of Windows with its update revision
  (Epic #6542). With a steward of this version the DNA value `windows_caption` of a device with Windows 11 is for
  example `Windows 11 Pro`; before, it was `Windows 10 Pro`. The edition and the names of Windows 10 and
  Windows Server stay. `windows_version` is for example `10.0.26200.6584`; before, it was `10.0.26200`. When the
  revision cannot be read, the version ends in the build and the steward logs which value it could not read.
  **Action before you upgrade the stewards:** a selector compares the whole value, so
  `dna.windows_caption:"Windows 10 Pro"` stops matching the devices with Windows 11, and
  `dna.windows_version:10.0.26200` stops matching the devices with a revision. A device that a role no longer
  matches does not get what the role holds. For a role with the old name, add a role with the new name of
  Windows and the same content, and keep the old one as long as a device needs it. Roles apply in the order
  of their own names, so give the new one a name that sorts beside the old one. Replace a term on
  `windows_version` by one on the build, `dna.windows_build_number:26200`: the upgrade does not change that
  value. Look for the two values in the other places that hold a selector too, such as the steps of workflows
  and scripts that call `cfg`, and in scripts that ask `cfg query os` with a filter on `name` or `version`.
- `logging.config.max_file_size` of the controller counts (Epic #7443). As a number in YAML it was
  ignored and a log file grew to 100 MB. **Action:** check that the value is the number of bytes you
  want: `max_files` files of that size are kept. The example configurations have 10 MB.
- A trigger with an invalid definition is refused with `400`, code `trigger_invalid` and a message
  that names the field and the reason (Epic #6490, #7266): on a create and on an update, also for a
  trigger that is not active. Before, the answer was `500` with no reason, and an inactive `siem`
  trigger with an invalid condition or threshold was stored. The `id` of a trigger with a webhook
  credential that no secret can be named after is refused in the same way.
- A trigger that asks for a notification on an error (`error_handling.on_error` `notify`, or
  `error_handling.notification_channels`) is refused with `400` `notify_unsupported` on a create and
  an update (Epic #6490). Before, it was stored and no notification was sent. A stored one still
  loads and runs, and is answered with no channels and with `on_error` `continue` in place of
  `notify`.
- `cfg steward run-script --wait` ends with the results `cfg steward run-result` shows, and
  `run-script --wait --json` now waits for the run and prints its results (Epic #6900).
  **Action for scripts:** with both flags cfg returned at once with the run ID; leave out `--wait`
  to keep that. The exit status now reflects the run, and is also non-zero when the run has no
  job for a matched steward.
- A refused manual workflow start (`POST /api/v1/workflows/{id}/execute`, including a script's run
  now and a start a script asks through the relay) answers each definite reason of the one start
  check with its own status and code: `403 START_NOT_PERMITTED`, `409 SHARED_VERSION_NOT_VERIFIED`,
  `409 APPROVAL_PENDING` or `403 CONTENT_NOT_APPROVED` (a run under an automation grant starting a
  version not approved for automation), `403 OUTSIDE_GRANT_REACH` (its run tenant is unavailable or
  outside the grant's reach), `403 RUN_ORIGIN_ENDED` (the asking run's trigger or grant
  no longer allows it) and `403 START_REFUSED` for any other. `503 START_CHECK_UNAVAILABLE` is now
  only for a check that could not be made. `cfg` and the web UI say each in a sentence.
- A run that an automation grant's run starts by running a trigger of a person's authority now
  stays under that grant: a script of it starts through the relay only content approved for
  automation, and nothing once the grant is revoked.
- A start made by a run passes every grant that applies: a start that a script asks through the
  relay, for a run of a trigger bound to one automation grant that a run under another grant ran
  now, needs both grants usable and the run tenant in the reach of both. A trigger such a script runs
  now must run only in tenants both grants reach; a refusal that comes from the asking run's own
  trigger or grants is the caller's: it is audited, never stored on the trigger run now, and never
  stops it.
- A change of a tenant's administrator contacts (`PUT /api/v1/tenants/{id}/admin-contacts`) needs
  a fresh presence tap (Epic #6542). The addresses that were on the list before get one mail that
  says who changed the list and when, sent with the email settings of the controller, and the
  outcome is recorded as `tenant.admin_contacts_change_notified`. `PUT /api/v1/tenants/{id}` takes
  no tap.
- **Breaking:** one way in: a library script is put on the execution queue only for a step of a
  workflow run (Epic #6900). `POST /api/v1/runs/script`, `POST /api/v1/automation/runs/{run_id}/scripts`
  and `POST /api/v1/stewards/{id}/scripts/executions/{execution_id}/retry` are removed: run a library
  script now or on a schedule or event as a trigger of its one-step workflow
  `script-run-<script id>`, and a grant runs one as a step of a workflow it starts. The dispatcher's
  own retry of an idempotent queued step stays. The execution queue refuses a library script from
  any other path (`ErrLibraryScriptNeedsStep`); only the workflow script step holds the capability
  to queue one, and an architecture test fails on any other caller. Inline commands
  (`POST /api/v1/runs/command`) and steward actions keep their own routes. The automation audit
  event `automation.script.run` is no longer written, and `GET /api/v1/automation/runs/{run_id}/results/{result_run_id}`
  and its `/jobs` are removed with it, since only the removed script route recorded a result run.
- **Breaking:** every workflow run start passes one start check (`authorizeRunStart`): a person's
  manual run and each fan-out target, every trigger fire (schedule, webhook, SIEM event, run now)
  and an automation grant's workflow start. It checks only that the origin is not revoked, that it
  may trigger the content in the run tenant (`workflow:execute`, or a grant's reach) and that the
  content is the pinned, published content; a refused start never reaches the engine. A manual
  run by a caller who may not trigger it in the run tenant is refused `403` `START_NOT_PERMITTED`
  (`503` `START_CHECK_UNAVAILABLE` when the check cannot be made); a person is decided per tenant
  from the account read fresh, so each fan-out target is decided on its own. A person may still run
  an unpublished version of their own or an inherited library; triggers pin a published version and
  grants an approved one, and a grant's run tenant must be active. A trigger's run now by a person
  who is not its owner needs that person to hold `workflow:execute` in every tenant the trigger
  runs in, decided before anything about the trigger is read (`403` `run_now_not_permitted`,
  audited, not recorded as the trigger's last fire, never a stop); every run now's `trigger.fire`
  event names the caller (`run_now_by`). What a run may
  do comes from its content version's permission list, never from the trigger: the trigger set-up
  grant is removed from the API, the trigger store, the run record, `cfg` (`--grant-permission`,
  `--clear-grant`, the SETUP GRANT column) and the web console. A create, update or claim body that
  still sends `setup_grant` is refused `400` `removed_field`; a trigger stored with one loads with
  the field ignored (Epic #6900).
- The six workflow step kinds that had no permission now need one on the workflow version's
  permission list, replacing the open row (refused when received, allowed when edited): `task`
  needs `workflow:run-module`; `http`, `api` and `webhook` need `workflow:call-external`; `notify`
  needs `workflow:notify`; `approval` needs `workflow:create-approval`; and
  `move_resource_to_cluster` needs `cluster:write-policy` as well as `steward:write-config`. The
  five ids are registry permissions an editor must hold to put them on a list. An edited version
  that ran these steps under an empty or narrow list is now refused until a person adds them; no
  default role in the stored role catalog held any workflow permission, so none changes, and
  accounts and API keys gain the ids only when granted. `cfg workflow promote-hv-role` now puts
  `cluster:write-policy` on its version's list too.
- A script run's relay serves exactly its content's permission list, decided when its command is
  dispatched: a run outside a workflow (a direct library run, an automation grant's script run)
  gets the script version's list; every workflow script step (plain, published or grant-started)
  gets the items on both the script version's and the workflow version's lists, plus the script
  basic set (a received script or workflow version, or a run that names no stored version,
  contributes the basic set only). Workflow script steps and grant runs now get a relay grant with
  that scope instead of no API access, and automation no longer refuses a script version that has
  a list. A list narrowed after
  a run was queued reaches it at dispatch, also when a failed send is retried (the revived grant
  takes the new scope); a person's library run never holds more than it was queued with. A list
  that cannot be read leaves the run queued; a damaged list ends it `not_delivered`. The relay no
  longer refuses never-list, held or presence-gated permissions that are on the list: the person
  who set the list held them, with a presence tap. Unknown ids and anything not listed are still
  refused. (Epic #6900).
- **Breaking:** a run's access ends on any revocation of its origin, also for a run that already
  fired. Every run records its origin when it starts (the person's account or API key of a manual
  or direct script run, the trigger with its tenant and the owner it fired for, or the automation
  grant) on its run record, every command it queues and every relay grant (a new `origin` column on
  the grant tables). The liveness part of the one start check is read fresh on every relay call
  (a revoked origin: `403` and the grant ends; a check that cannot be made: `503`), before each
  queued command is sent (a revoked origin: the command is cancelled, nothing is sent, and its job
  ends `not_delivered`) and before each workflow step (the run ends `cancelled` and its next step
  does not run). Revoked means the trigger was disabled, deleted
  or claimed by someone else, its owner was disabled or deleted, the grant was revoked or expired,
  or the person or key that started the run was disabled, deleted or lost `workflow:execute`
  (`steward:execute-scripts` for a direct script run) in the run tenant, or the trigger was set up
  again (claimed by anyone, or deleted and created again). A revocation is permanent for a started
  run: triggers and accounts record when they were last disabled, so enabling them again never
  revives it. Readers see a generic reason; the code is logged. A script already running on an
  endpoint is not killed. A relay grant stored before this release has no origin and is
  refused; a run with no origin to check (the registration workflow, a credential with no account
  or key record) gets no relay access (Epic #6900).
- What the controller stores about a connected steward follows one clock, the convergence run
  (Epic #7423). At the end of each run the steward reads what can change on the device and sends
  its facts in one message when one changed; before, with the default intervals, a change could wait up
  to 90 minutes for a separate DNA refresh.
  A change that a module monitor reports is normally sent within seconds. These sends and the
  sends of scheduled runs are together at most one a minute and 20 an hour; a run whose last send is 30
  minutes old is not held back.
  After an event of a Hyper-V virtual machine the steward reads the machine again 5, 20 and 45 seconds
  later, so a state on the way, such as `starting`, normally does not stay stored until the next run.
  Processor, memory and BIOS facts and the boot time are read after each start and once a day. A
  steward with a `converge_interval` above 30 minutes reads its facts as often as it converges.
  `cpu_count` is the number of processors of the system, no longer of the steward's process.
- `steward.dna_refresh_interval` is retired (Epic #7423). A steward ignores it in its local file and,
  when it is connected to a controller, reports the path of the file once per start. Nobody has to
  act; an admin can delete the setting at any time.
- **Breaking:** a workflow version whose permission list no person set (git sync, MSP share-down,
  import, never edited, or content changed after its list was set) runs only script steps and
  control flow. Its `task`, `http`, `api`, `webhook`, `notify`, `approval`, child-workflow,
  `set_ha_role`, `move_resource_to_cluster` and `query_ring_health` steps are refused before any
  step runs, on manual runs, triggers, automation grant runs (`403` `STEP_NOT_PERMITTED`), the
  registration approval hook and approval resumes. Set the list once per version with
  `cfg workflow permissions set` or the drawer's Permissions tab. A run suspended at an approval gate
  before this change resumes under the received rule.
- A question about the fleet needs no presence tap (Epic #6542). `POST /api/v1/query` and
  `POST /api/v1/query/raw`, and with them `cfg query` and the web page `/query`, need a strong
  sign-in and `osquery:execute`. API keys and scripts are refused.
- **Breaking:** `PUT /api/v1/scripts/{id}/privilege` takes only `param_platform_bindings` and refuses
  `required_api_scope` with `400` `INVALID_REQUEST`; `cfg script set-privilege` has no `--scope`.
- A library script's declared parameters now reach the script as environment variables
  `CFGMS_PARAM_<NAME>`: the controller resolves them per device (run literal, admin DNA binding,
  `dna_path`, default; a value outside the parameter's allowed values refuses the run) for direct
  runs and for every workflow script step, the dispatcher sends them with `execute_script`, and the
  steward sets them for library scripts only. Before, resolved values never reached the steward.
  The controller never rewrites script text: the `$DNA.` text injection and the script step's
  controller-local execution path are removed; a script step without an execution queue refuses.
- The steward no longer prepends the API relay helper to a library script: the shell runs exactly
  the bytes the command carried, so a signed or constrained-language script is not changed. For
  each relay the steward writes the helper into a private directory and removes it when the relay
  stops: on Linux and macOS in the steward-owned base `/var/lib/cfgms-script-helpers` (0711; macOS:
  `/Library/Application Support/cfgms-script-helpers`), outside the steward's data directory and
  never in the temporary directory; on Windows in the admin-only script staging base. bash, sh and
  zsh get `cfgms_api`, first on
  `PATH`; powershell and pwsh get the `CfgmsApi` module exporting `Invoke-CfgApi`, first on
  `PSModulePath`, so scripts call them without an import line. The module files are not signed,
  so where policy requires signed PowerShell code (execution policy `AllSigned`, or
  ConstrainedLanguage mode) `Invoke-CfgApi` is not usable. `cfgms_api` now runs in its own
  process and reports through its exit code only: `CFGMS_API_STATUS` is removed.
- A script run's API relay serves only that run's process tree, in every execution context: the
  executor reports the script's root process to the relay as soon as it starts, and before a
  request is read the relay identifies the connecting process from the socket (`SO_PEERCRED` on
  Linux, `LOCAL_PEERPID` and `LOCAL_PEERCRED` on macOS, `GetNamedPipeClientProcessId` on
  Windows). On Linux and macOS it must run as the run's account and be the script process or a
  descendant, with start times checked at every step of the parent walk so a reused process id
  is refused; on Windows it must be a member of the run's Job Object and created before the
  connection was accepted. A connection that arrives before the script process is reported is
  held for up to 30 seconds and then judged; any other connection is closed unread. The first
  refusal of a run is logged at warning level with the execution ID, later ones at debug level.
  The rule does not protect a `logged_in_user` run from the session user's own processes.
- A controller node in a cluster marks the client certificate it makes for its calls to the other
  nodes. A command of an operator that one node forwards to another keeps its operator only when
  the calling node has such a certificate (Issue #6542). Upgrading: until every node of the cluster
  runs the new version, an operator's command to a locked-down device can be refused when it goes
  through a node of the version before. Commands to other devices are not affected.
- The REST API issues no certificate for a steward (`POST /api/v1/certificates/provision`) or for an
  operator with the ID of a controller cluster node as its name: the answer is 403 `FORBIDDEN`,
  or 503 `SERVICE_UNAVAILABLE` when the cluster membership cannot be read (Issue #6542). The
  command `controller bootstrap-admin` on the controller host does not check the name. A
  collected operator certificate without a marker carries the ID of its account.
- A device in the answer of `POST /api/v1/query` is `failed`, with a reason that ends with "the
  query could not be checked, try again", when the controller could not check the query of its
  platform, for example within the time limit of the check (Issue #6542).
- `logged_in_user` scripts on Linux and macOS run the interpreter directly with the user's UID,
  primary GID and supplementary groups instead of through `sudo -u`, and a console account with
  UID 0 is refused. The script's environment is an allowlisted base (`PATH`, `LANG`, `LC_*`, `TZ`,
  `TERM`, and `HOME`, `USER`, `LOGNAME`, `SHELL` for the user) plus its own entries (parameters,
  `CFGMS_API_SOCKET`, the helper search path), not the steward's environment. The staged script,
  the relay helper files and the relay socket are created by the steward and then given to the
  user's UID, read-only (0500 shell scripts and `cfgms_api`, 0400 other files, 0600 socket),
  inside directories that stay the steward's (0755; socket directory 0711), so no other account
  can read them and the user cannot replace them; before, the script and the helper were
  unreadable by the user. The helper base is 0711 in every context; a run whose staging base,
  helper base or socket directory the user cannot reach (possible only with a `ScriptHelperDir`
  override) fails before the script starts. The session user is resolved once per run and the
  same account is used for the relay and the script.
- Windows `logged_in_user` scripts can read their staged script and the relay's PowerShell
  helper. Before, the script was staged in the admin-only `%ProgramData%\cfgms\script-staging`,
  which the session user cannot read, so the interpreter failed to open it, and a powershell or
  pwsh library script with an API scope failed at relay start. Each run's script and helper are
  now written by the steward into their own directory of a base in the steward data directory,
  `%ProgramData%\cfgms\script-user-staging`, and only then shared with the session user's SID,
  read and execute only: the user cannot create, change, rename or delete anything there or change
  its owner or DACL, and other non-administrator accounts get no access. The steward creates the
  base admin-only at start and every stage checks it: it holds admin-only process subdirectories,
  and those hold run directories with at most one read and execute ACE for a user account, all
  owned by SYSTEM or the Administrators group; a file or reparse point at any level is refused. A
  repair resets this subtree without opening files in run directories. The steward's data-directory check at install, start and repair
  (`security.AdoptStewardDataDir`) judges exactly this subtree by that user-readable rule, without
  opening files in run directories and skipping a run directory still being deleted, and keeps the
  admin-only rule everywhere else. Each staging process (the steward, the script module binary)
  works in its own subdirectory and removes only its own entries and those of processes that no
  longer run. A run directory is removed after the run without holding the staging lock, by at
  most 4 background workers with a 5-second wait; a removal the user delays by holding a file is
  logged and retried by later runs. The user's SID must be a user account. The session user is
  resolved before staging also for scripts run by the script module. The relay pipe grants the session user's SID read and
  write (not `FILE_CREATE_PIPE_INSTANCE`).
- No interpreter reads code from the user's home before the approved script: PowerShell runs with
  `-NoProfile` (`powershell.exe`, `pwsh.exe`, and `pwsh` on Linux and macOS), zsh with `-f`,
  python and python3 with `-I` (also `python.exe` and `python3.exe` on Windows), and `cfgms_api`
  calls `curl -q`, so no `~/.curlrc` is read.
- A person's library script run names the exact version it runs. `POST /api/v1/runs/script`
  refuses a request with an empty or missing `script_version` (`400` `MISSING_SCRIPT_VERSION`)
  and one that is not a single exact version, such as `latest`, a leading `v` or build metadata
  (`400` `INVALID_SCRIPT_VERSION`), before anything is created. The web Run panel's confirm step
  shows the version and the request sends it; a script with no version cannot be run from the
  panel. `cfg steward run-script` requires `--version` and fails before any request without it.
  A version published between the operator's choice and the run never runs in its place
  (Issue #6857).

- Creating and changing a workflow trigger have their own permissions. `POST /api/v1/triggers`
  needs `trigger:create` and `PUT /api/v1/triggers/{id}` needs `trigger:update`; the other eight
  trigger routes keep `trigger:manage`. Holders of `trigger:manage` need `trigger:create` and
  `trigger:update` granted to create or change a trigger; no permission implies another. Both new
  permissions need a presence tap and API keys can no longer create or change triggers: an API key
  is refused with `403` on those two routes even when it holds the permission. Create and update
  still also need `workflow:execute` (Issue #6490).
- `GET /api/v1/workflows/approvals` and `POST /api/v1/workflows/approvals/{approval_id}/decision`
  take `?tenant=` for a tenant-scoped caller, decided as on the workflow read and run routes, so the
  operator who started a run in a client tenant lists and decides its approval. Before, the
  parameter was ignored for such a caller; a value outside its subtree now answers `404`
  `TENANT_NOT_FOUND` (Issue #6490).
- The path segment `fanouts` is reserved for reads: `GET /api/v1/workflows/fanouts` lists fan-outs and
  `GET /api/v1/workflows/fanouts/{x}` reads a fan-out record, so a workflow named `fanouts` can no
  longer be read or have its executions listed through them. Create, update, delete and execute of
  such a workflow are unchanged (Issue #6490).
- **Breaking:** existing workflow triggers have no owner and no pinned version and stop firing until
  a person claims them (`POST /api/v1/triggers/{id}/claim`) and pins a published version; the
  creator is not taken as the owner. `POST /api/v1/triggers` and the claim need `workflow_version`, an
  exact published version of the workflow, and a trigger runs that version instead of the latest. Run now
  of a trigger the check refuses answers `409` with the reason as `code` (Issue #6490).
- A refused start or trigger fire of a published workflow version whose publication does not
  verify now, or does not bind the workflows it calls, says why and what to publish (Issue #6490).
  The refusal carries a `publication` state with a `reason` (`calls_not_bound`,
  `called_not_verified`, `called_bindings_hash_missing`, `called_bindings_changed`,
  `calls_over_limit`, `revoked`, `not_verified`, `not_published`, `unavailable`,
  `pinned_content_changed`) and, where the caller acts in the tenant that holds the version, the
  called workflow at fault with its bound version and the workflows to publish first (bottom up, in
  order, for the reasons about a bound version; in no particular order for `calls_not_bound` and
  `not_published`); on the automation grant route and for a start or trigger run now a script asks
  through the relay, only when the run's authority also holds `workflow:list` there. A client
  running a version through a share sees none of it, and an answer without names reads `revoked` as
  `not_verified`. It is on the execute route (top-level `publication`), the automation grant route
  (`error.details.publication`), trigger run now and setup refusals, and a trigger's
  `last_fire.publication`. A trigger set-up or claim of a version whose own publication does not
  verify still answers `version_not_published`, and a refusal the engine makes at admission
  carries no state. `GET /api/v1/workflows` gives each listed published version, other than one
  an ancestor shares, its `publication_state`, and `GET /api/v1/triggers` gives each active
  trigger with a pinned version, other than a script's one-step workflow or a pinned version that
  cannot be read, its `pinned_publication` (`pinned_content_changed` when the pinned version was
  published again with other content). `cfg workflow list` shows it in NOTE, `cfg workflow trigger
  list` in ATTENTION, `cfg workflow execute` and the `cfg workflow trigger` commands print the
  message, and the web workflow list, trigger panel and builder show it; the builder offers to
  publish again a version whose publication no longer counts (not one whose check could not be
  made). The controller keeps a computed state for 30 seconds for the lists and a trigger's
  refusals; a start always checks again. What is refused, the refusal codes, the audit records and
  the run-record texts are unchanged. Upgrading: a version published before publications bound the
  workflows it calls (`calls_not_bound`), or that binds a called version that itself calls
  workflows without the hash of that version's bindings (`called_bindings_hash_missing`), stays
  refused until it is published again; publish the called workflows first, from the bottom up, then
  each caller.
- An enrolled steward stays with the controller root CA it is pinned to; to move it, enroll it again on the
  device (`docs/deployment/steward-refresh-management.md`).

### Fixed

- A steward run that a monitor event starts gives the module the same configuration, with the same
  values and types, as a normal run (Issue #7755). Such a run for a Hyper-V VM found no `memory_mb`,
  `cpu_count` and `generation` and failed, so a VM that somebody switched off stayed off until the
  next normal run. A whole number of one million or more now reaches a module as an integer in
  every run.
- The steward no longer changes a delivered text when it writes the configuration as YAML (Issue
  #7755). A text that starts with a line break before an indented line could lose that line break. A
  text of several lines that starts with a tab, and in a list also one with such a line break, made
  the whole configuration fail. A block with the key `<<` was merged into the block around it, or
  made the configuration fail. The controller still writes a stored configuration in the old way, so
  it can change such a text, or fail to read it, before it delivers it.
- `cfgms-steward uninstall` on Windows accepts a steward service that is stopped and already
  marked for deletion, and `status` shows it as not installed (Epic #7516). `install` over such a
  service waits up to 30 seconds for Windows to remove it. A service that exists but cannot be
  opened is now an error of `uninstall`; it read as not registered. On Linux an enabled unit whose
  file cannot be deleted is enabled again, so that it starts at the next boot.
- The controller never advertises a wildcard transport address to stewards (Issue #7513).
  `transport.listen_addr` written as `[::]:4433` or `:4433` is treated like `0.0.0.0:4433`: the
  external address (`transport.external_address`, else `CFGMS_EXTERNAL_HOSTNAME`) replaces it, and
  the controller refuses to start when there is none, when it is a wildcard itself or holds a port
  or a URL, or when the wildcard bind has no port. An external IPv6 literal, with or without
  brackets, is advertised as `[2001:db8::10]:4433` and is an IP address in the transport
  certificate. **Action:** if `listen_addr` is `[::]:<port>` or `:<port>`, set one of the two
  before the upgrade; with any wildcard bind, write it without a port. For `cfg controller upgrade
  restart`, give `cfg` the variables of the service: the candidate runs in its environment.
  `cfgms-controller --listen-transport-addr :4434` changes only the port and keeps the configured
  host, so the candidate of a controller on a specific address needs no external address.
- `cfgms-steward status` shows the controller address of the installed service, and says whether it
  comes from the service or is built into the binary (Issue #7421). It showed only the built-in one,
  so a steward installed with `--controller-url` was reported with none. A new `Controller CA:` line
  shows the path and SHA-256 fingerprint of the installed controller CA certificate. A value that
  the user may not read is reported as such, and on Windows a shell without elevation no longer
  shows an installed steward as not installed.
- The controller no longer loses entries that a steward sent when its two file logs share a directory
  (Epic #7443). With one prefix for both, the controller's own log compressed or removed the open
  file of the steward log after an hour without an entry, or when `max_files` was reached, and
  later entries were not on disk. A start now uses one file of each log, where it could
  use two of the same `max_files`, so a series of failed starts keeps the log of its first one longer.
- A controller on PostgreSQL stores an audit entry that holds a client address (Epic #6542), so it
  answers questions to the fleet; it refused them with `503` and `AUDIT_UNAVAILABLE`. An entry without
  changes that is read from PostgreSQL passes the integrity check. The address of an entry is stored
  in one spelling: that of RFC 5952, IPv4 for an IPv4-mapped address, and without a zone. A text that
  is no address, or has a zone, is in the details as `ip_address_text`.
  A text that is no address or has another spelling is in the new PostgreSQL column
  `audit_entries.ip_address_text`, so an entry that `cfg migrate --provider storage` copies there keeps
  the address that its checksum covers.
- A Windows device without `wmic` collects its logical drives under the names of a device with
  `wmic` (`logical_drive_<letter>_*`), with the drive type and `logical_drive_count` (Issue #7424).
  The names `ps_drive_<letter>_*`, which held the size as the file system, are gone. On a device with
  `wmic`, a comma in a motherboard or disk text no longer moves parts of it into the next facts.
- A workflow run with an approval step waits for its approval on a controller (Epic #6490). The run
  failed at the step with "checkpoint could not be stored", because the controller's secret store
  does not take the name the checkpoint had.
- The nodes of a controller cluster share the tags of stewards (Issue #7477). Each node kept the tags
  that were set through it in its own SQLite file, so a role config that selects by tag was only in
  the configuration that this node resolved. The tags are now in the shared PostgreSQL database. When
  a cluster node starts, it adds the tags of its file that it has not added yet to the shared ones,
  and logs a warning for each steward whose shared list was another one; it does not start when it
  cannot read them. See the
  [rolling upgrade runbook](docs/operations/rolling-cluster-upgrade.md#steward-tags-during-the-rollout).
  A single-node controller keeps its tags in its SQLite file.
- In a cluster a selector picks stewards by the DNA stored last (Issue #7477). A node loads all
  stewards when it starts and used the DNA of that time for a steward attached to another node, so a
  config push, a job, an upgrade or a rollout could miss a steward or pick one that no longer
  matched. When that stored DNA cannot be read, the steward is not picked by its DNA: the response reports it
  in the header `X-Stewards-Undecided`, `cfg` prints a warning, the web UI shows a notice, the
  steward list has `dna_unreadable`, and a workflow script step lists it as `undecided_devices`.
  A library script with a DNA-bound parameter is then refused for such a device, unless the run
  gives the value. It does not run with the default of the parameter.
- A selector on tags (`tag:` or `dna.tags:`) reports the stewards it could not decide because the
  controller cannot read their tags (Issue #7477). Such a steward counted as one without tags of the
  controller, so a `tag:` selector could leave it out and no answer said so. Unread tags pick no
  steward, and a `dna.tags:` term no longer matches such a steward by the tags of its DNA alone. When
  the steward does not match, but matches every term that is not on tags, the response names it in the
  header `X-Stewards-Undecided-Tags`, `cfg` prints a warning, the web UI shows a notice, a workflow
  script step lists it in `undecided_devices`, and the answer to a question of a run has a note.
  A script step with a parameter that takes its value from the DNA path `tags` is refused when one of
  its devices has unread tags, and nothing is queued, unless the run gives the value. It does not run
  with the default of the parameter or with the tags of the DNA alone.
- A role edit sends the config sync to the matching stewards of every controller node (Issue #7477).
  A steward that the node of the edit knew only from its durable record, for example because it is
  attached to another node, got the change only when it next fetched its configuration. A deregistered
  or revoked steward no longer gets a config sync from a role edit. The request no longer waits for
  the sends. A node now selects the role configs and cluster policies of a steward that is not
  connected to it by the DNA stored last, not by the DNA it loaded at its start.
- A controller node that could not store a steward's full DNA sync requests the DNA again at a later
  heartbeat that the steward sends to it (Issue #7477). Such a sync counted as stored, so the stored
  DNA could stay older than the device until a later sync was stored. A controller node that knows
  the steward only from its durable record reads the stored DNA.
- A controller node answers the configuration reads of a steward that is attached to another node
  (Issue #7477). A node that knew
  a steward only from its durable record, for example because it is attached to another node,
  answered `GET /api/v1/stewards/{id}/config` with 400 and the `reboot-window` routes of the steward
  with 404, and left the role configs out of `/config/effective`. `GET
  /api/v1/tenants/{tenant_id}/reboot-window` answers a caller of a tenant above it (below root),
  who got 500. A steward that pulls its configuration from a node that has its record and no
  registry entry is served too. For a steward without a registry entry on the node, these reads
  fail with 500, and the pull with an error that leaves the steward's configuration in force, when
  the node cannot know which cluster policies and role configs apply: no DNA attributes of the
  steward are stored, or a role config that can apply to it selects by tag (`tag:` or `dna.tags:`)
  and the node has no tag store.
- A cancelled workflow run stays cancelled (Epic #6490). A run that was cancelled while it waited at
  an approval step continued when the approval was approved later. The cancel now closes the
  approval, which then takes no decision (`409`), and an approval that is still pending for a run
  cancelled before the upgrade starts nothing: a decision on it is answered `409`. A cancel of a
  waiting run is refused with `409` `EXECUTION_NOT_WAITING` when its approval was decided or has
  expired. A run cancelled right
  after its start no longer shows `running` for a moment.
- A workflow run that ended, or that waits at a later approval step, is not continued from an
  earlier approval after a controller restart (Epic #6490). It could run its steps a second time
  when the approval store had failed at the end of those steps.
- An approval decision that was stored although the store answered an error is now audited and
  answered as made (Epic #6490).
- A run whose second approval expires keeps the results of the steps before it (Epic #6490).
- The state of a run that waited at an approval step is the same on every controller node after the
  approval (Epic #6490). The node that started it kept showing `awaiting_approval`.
- Running a trigger now with no input no longer logs a warning about the request body (Epic #6490).
- The `error_handling`, `tags`, `monitoring` and `workflow_path` of a trigger are kept after a
  controller restart and on every node (Epic #6490). They were lost when a trigger was loaded from
  the store, and the first fire after that removed them from the store too. **Action:** read the
  triggers that should have them and set them again where they are missing. A trigger that still has
  them stored acts on them after the upgrade: with `on_error` `pause` or `disable`, or a
  `max_consecutive_failures`, its schedule can stop at a failed start.
- `max_consecutive_failures` of a trigger counts the failed starts of its schedule in a row: a
  scheduled run that starts begins the count again (Epic #6490). Before, every failure since the trigger was last changed counted. The
  count is no longer taken from a request body.
- A trigger edited in the web console keeps the settings that the form does not show, such as
  `tags`, `error_handling`, `timeout`, `concurrency` and the `siem` block (Epic #6490).
- A schedule that `error_handling` stopped is stopped on every controller node, and stays so after
  a restart and a scheduler takeover (Epic #6490). Before, only the node that ran it knew. A read
  answers it with `attention` `stopped` and a `status_reason`, in the API, `cfg` and the web console;
  an update, a claim or an enable starts it again. A schedule stopped before the upgrade runs again
  after it. While nodes of the previous release run, one of them can start a stopped schedule.
- A create or an update of a trigger with a value the controller does not know is refused with
  `400` `trigger_invalid` and the field (Epic #6490): `status`, `error_handling.on_error`,
  `webhook.authentication.type`, a SIEM `operator`, a `regex` that is not a regular expression, a
  `threshold` or a `max_consecutive_failures` below 0, an empty `event_types` entry and a `name` of
  only spaces. Before, such a value was stored and did nothing. A stored trigger keeps the value it
  has.
- A refused create or update of a trigger is one warning in the controller log, not two errors
  (Epic #6490).
- Deleting a trigger answers `204` with no body, and the controller logs no error for it (#7312).
- The help of `cfg workflow execute` and `cfg workflow fanout`, the trigger form of the web
  console, and the API and architecture documents say what a run may do: your permissions, or the
  grant, authorize the start, and the run acts with the permission list of its version (Epic #6490).
  `docs/api/openapi.yaml` describes the `/triggers` routes and fields.
- A connected steward installs the modules that `required_modules` names (Epic #6542). The
  controller checked and approved them, but the list was missing in the message that carries the
  configuration, so the steward never saw it and installed nothing. Both sides need this version;
  an older steward still accepts the configuration and installs nothing. After the upgrade a steward
  whose configuration already has the list installs the modules, also with `drift_mode: monitor`.
  Take names that the steward installer provides, such as `firewall`, off the list first: resources
  of such a module fail while it is listed. A module that cannot be installed is reported as `ERROR`
  also when no resource uses it, and one install ends after 15 minutes at the latest.
- A new module version takes effect without a steward restart (Epic #6542). The steward ends the
  old module process after its current call and the next use starts the new version. A module whose
  call does not end within 2 minutes, or that is in use and whose new version does not start, is
  reported as `ERROR`, and the next apply tries again. A module process that ended by itself is started again at the next
  use. The module processes of a steward stop when it disconnects.
- A workflow step that runs another workflow and waits for it (`workflow`, `error_workflow` and every
  `composite` strategy) ends only after that run has ended, also when a timeout or a failed component
  cancels it (Epic #6900). It returned at the cancel, so the cancelled run could still be going while
  the next step ran. A run cancelled at a debugger breakpoint also ends, and the step it was paused on
  does not run.
- Cancelling a run frees the device for its next command (Issue #7439). The device's next queued
  command is now sent within one dispatcher poll interval (30 seconds by default) after the cancel, on
  a single controller and on a cluster, whichever node served the cancel. The same holds after the
  controller closes an expired job. Before, the next command waited until the lock of the cancelled
  execution ended: two times the execution timeout for a script.

- A steward's configuration fetch that gets no answer no longer waits without end (Issue #7384). It
  fails when its stream does not open within 10 seconds or an open stream delivers nothing for 15
  seconds. A fetch at connect, after a re-admission or after a change of the trusted signing
  certificates is then repeated, three attempts in all. A data connection that was not
  established is dialed again for that.

- Stewards reconnect at once after a controller stop (Issue #7364). A controller that stops now closes
  the connection of every connected steward. Before, a steward noticed the stop only when its idle
  timeout ended, 30 to 40 seconds later in measured runs, and a `sync_config` or `sync_dna` that
  arrived in that time failed.

- The controller serves a steward's calls only while the steward's record is in a state in which it may
  connect, on every controller node.

- A selector that gives a single-value term more than once is refused (Issue #7334). `name:` (a bare
  hostname included), `os:`, `platform:`, `arch:` and each `dna.<key>:` take one value. Before, the
  last value silently replaced the earlier ones, so the selector acted on other stewards than the one
  who wrote it meant; a tenant path with a space before its separator (`client-1 / name:web-01`) was
  read this way too. Every route and command that takes a selector now refuses it like any selector
  that does not parse, and nothing runs. Upgrading: a stored role config with such a selector applies
  to no steward. Its resources leave the resolved configuration and are no longer enforced; what is
  already on a host is not removed. `GET /api/v1/roles`, `GET /api/v1/roles/{name}`, `cfg role ls` and
  `cfg role show` report such a role, and any stored role whose selector does not parse, with
  `not_applied`. Create the role again with a corrected selector, or correct the file at the git
  origin when git sync wrote the role. A stored schedule or trigger whose `targets` input repeats a
  term fails at each fire with nothing queued; correct its `targets` with
  `PUT /api/v1/triggers/{id}`, or delete the trigger and create it again.

- A role config applies only where its selector says, within its own tenant (Issue #7302). Before, a
  selector with a tenant path was accepted and the path was ignored, so the role reached every
  steward of its own tenant that the rest of the selector matched. `POST /api/v1/roles` and `cfg
  role create` now refuse a selector that carries a tenant path with `400` `INVALID_SELECTOR`, and
  git sync refuses such a role file: it is not stored, the role already stored under that name is
  kept, and the refusal is logged and audited as `git_sync_config_refused`. Remove the path from the
  selector of a synced role file, also one that names the role's own tenant, before you change or
  rename the file: until then a change is not imported, and a renamed file loses the role.
  Upgrading: a stored role whose path names a tenant other than its own is applied to no steward.
  Its resources leave the resolved configuration and are no longer enforced; what is already on a
  host is not removed. `GET /api/v1/roles` and `GET /api/v1/roles/{name}` report such a role with
  `not_applied`, and `cfg role ls` and `cfg role show` print a warning. Create the role again with a
  selector without a tenant path, or correct the file at the git origin when git sync wrote the
  role.

- On a controller with several nodes, a steward that was moved to another tenant is listed, and
  matched by a target selector, under its new tenant on every node (Issue #7316). Before, a node
  that did not handle the move could keep the former tenant until it restarted. A config push is
  refused with `500` when the steward records, which hold the tenants, cannot be read.

- On a controller with several nodes, a steward that was moved to another tenant gets the
  configuration and the roles of its new tenant from every node, at its next sync, and the routes
  for one steward show and use the new tenant on every node (Issue #7358). Before, a node that did
  not handle the move used the former tenant for them until it restarted. When a node cannot read
  the steward's tenant, a configuration sync fails and the steward keeps the configuration it has.
  A sync that runs while the steward is moved may fail in the same way, or may still deliver the
  former tenant's configuration, never a mix of the two; the next sync delivers the new tenant's.

- A selector with a tenant path (`msp-a/client-1/all`) selects the stewards of the named tenant and
  of every tenant below it, on every controller route that takes a target selector (Epic #7297).
  Before, a path of several segments matched nothing, a single tenant ID left out its child
  tenants, and an ad-hoc command ignored the path and reached the caller's whole subtree. A
  tenant-scoped caller gets one `403` for a path outside its subtree and for one that does not
  resolve. `docs/administration/cli-selectors.md` has the path forms and the answers a root
  caller gets.

- A configuration change reaches its steward also when the steward's connection had gone silent
  before the controller noticed (Epic #6896). Before, a config sync sent into such a connection
  was recorded `delivered` and never sent again, so a config upload, a config push, a tag or role
  change or a launcher rollout, halt or rollback was lost until the next change or a steward
  restart. A `sync_config` delivery now stays `pending` until the steward reports that it fetched
  and ran its configuration, is then `acknowledged`, and is sent again when the steward
  reconnects without having reported it. **API change:** `PUT /api/v1/stewards/{id}/config` and
  `POST /api/v1/config/push` normally answer `pending` where they answered `delivered`, with the
  reason in `delivery_detail` (`detail` for a push); read `GET /api/v1/commands/{id}` for the
  outcome. For these deliveries `delivery_detail` holds a fixed code instead of the raw send error.
  It works with stewards already installed, and in a cluster once every node is upgraded. The
  workflow steps `set_ha_role` and `move_resource_to_cluster` now record a delivery too.

- A tenant-level launcher rollout, halt or rollback reaches a steward that was `lost` when it was
  written (Epic #6896). Before, the write left such a steward out and it heard nothing when it
  connected again. The controller now records a config delivery for every steward of the tenant's
  subtree together, also for a lost one, and sends it when the steward reconnects; the
  steward does not need a restart. The deliveries are recorded before they are sent, so
  a controller shutdown in between no longer drops them. Deregistered, revoked, quarantined and tampered stewards are still
  left out.

- A DNA store that is closed answers every call with one error, `ErrStoreClosed` (Issue #7493), and
  closing it waits for the calls that are already running. Before, a DNA record written while a
  controller stopped could panic, or fail with an error of the database driver.

- A steward that connects or heartbeats again is no longer shown as `lost` (Epic #6896). A
  controller that restarted while a steward was lost kept that status after the steward was back,
  and in a cluster a node the steward had left could record it lost after it connected to another
  node. A status set by an operator, and `tampered`, do not change, and one set through another
  node of the cluster now shows on every node.

- A steward stops enforcing a configuration the controller no longer assigns to it (Epic #6896).
  When its last config document is deleted, or a launcher halt removes a declaration that was its
  only configuration, the controller answers its config pull "no configuration"; the steward now
  drops the configuration it had instead of applying it again on every convergence tick: it stops
  that configuration's monitors, places no launcher it declared (a halted launcher version is no
  longer placed after it is approved again), no longer converges its `desired_version`, and
  reports the launcher placement state `none`. Nothing applied on the host is reverted. The
  removal of a configuration that was in force is logged at warning level. While no configuration
  is in force after such a removal, each convergence tick pulls the configuration again, so a
  removal caused by a transient controller fault ends within one convergence interval; a steward
  that never had a configuration keeps waiting for a `sync_config`. Every other failed pull keeps
  the configuration in force. A config sync or removal that arrives while a configuration is being
  applied (by a sync or a convergence tick) waits for that apply, and the result of a pull that
  started before a pull whose result was already applied is discarded. Once the steward accepted a
  launcher halt or a removal, it places no launcher of the earlier declaration, also when a
  download or a settle wait is in progress or the halt's own apply is still running. `DELETE /api/v1/stewards/{id}/config`
  now sends the steward a `sync_config`, as a config update does. The controller shows a stored
  launcher placement error for version V as `ok` once the steward's launcher change committed V
  and the steward reports V as its running launcher, so `cfg steward status` no longer shows a
  stale "Launcher error" next to "Launcher change: committed"; after a reinstall with an older
  launcher the error stays. When the controller evicts a git config source's clone, a read already
  in progress through that source finishes before the clone is removed and any later read through
  it fails, and a document read that finds the clone gone fails, instead of reporting the
  documents absent. A launcher placement interrupted by the steward stopping is logged at info
  level, not as a placement failure. The `cfg steward launcher halt` and web halt texts say what
  the stewards do after a halt.

- A steward's config pull fails, instead of answering "no configuration", when the controller
  cannot read what the answer depends on: the flat-file config store root directory is gone (an
  existing but empty root, such as the mount point of a volume that is not mounted, still reads as
  no configuration), the DNA store its cluster membership is read from fails, or the tag store a
  role selector needs cannot be read. The steward keeps its configuration in force and pulls again
  (Epic #6896). After a controller restart, a steward whose stored DNA cannot be read gets a failed
  pull until that DNA can be read again or the steward syncs its DNA.

- A Windows device without `wmic` reports the processor name, manufacturer, clock speed and core
  counts and the total memory in its DNA (Epic #6542). On a Windows host with more than one
  processor socket the core counts are the sum over all sockets, and with `wmic` the processor
  manufacturer and the clock speed are no longer exchanged. With `wmic`, a comma in the
  processor, BIOS or baseboard texts or in the manufacturer or model of the computer no longer moves values into
  other attributes. Windows and macOS devices report the
  serial number of the machine (`system_serial_number`), and macOS devices the manufacturer
  (`system_manufacturer`). `system_serial_number` is left out when it holds only
  zeros or one of eight known placeholder texts of firmware, such as "To Be Filled By O.E.M.".

- The time of a stored fact (`observed_at` of `POST /api/v1/query`) and `collected_at` of a device's
  DNA are right after a full DNA sync (Epic #6542): the time the sync arrived, which a reconnect or a
  status change does not move. `collected_at` was missing then. A record stored before the upgrade
  gets its time with the next DNA update of the device.
- `greater` and `less` in a question about the fleet compare versions part by part (Epic #6542): 1.10
  is greater than 1.9, and 159.0.4402.78 is less than 160. They take only columns of numbers or
  versions. The answer, `cfg query` and the web page say for each device how many rows could not be
  compared, for example a package version with letters. In the kind `os` they also compare a version
  with more text after its numbers, when the numbers decide: `13 (trixie)` is greater than `12`, and the
  kernel `6.1.0-18-amd64` is less than `6.6`. A Windows version without the update revision, such as
  `10.0.26200`, is not compared with a revision of the same build.
- The tabs of the Accounts page of the web console look like the tabs of the other pages and mark
  the active one, and the left and right arrow keys go to the tab beside it (Epic #6542).
- While the DNA of one steward is written to the durable store, a controller node goes on recording
  heartbeats and reading its steward registry (Issue #7494). Before, every heartbeat and registry
  read of the node waited for that write. The DNA syncs of one steward still run one after the
  other, and a status change of a steward (`tampered`, for example) made through the node while its
  DNA is synced takes effect in the node's registry, and is stored with the DNA, after that write.
  When a steward connects, sends a heartbeat or registers on a node that has no registry entry for
  it, a DNA sync made at that moment is stored after the DNA that the node stores with the new
  entry. Before, the older DNA could be stored last and count as the steward's current DNA until its
  next sync.

- A second, different inline command run (`POST /api/v1/runs/command`, `cfg steward exec` and
  `cfg steward run-command`) for a device whose queue still holds an earlier inline command is no
  longer dropped (Epic #7178). The queue now counts an inline command as a duplicate only when its device, text, shell and
  parameters are all the same, so both commands run. The job of an identical command ends at once
  as `cancelled` with result code `deduplicated`, as a de-duplicated library script job does,
  instead of staying `pending`. An inline command queued before the upgrade keeps its old key, so
  one identical command queued after the upgrade is not folded into it. `cfg steward exec` now
  prints `Result:` and the controller's reason, as `cfg steward run-result` does, in place of the
  exit code for a host whose job the controller ended without running it (de-duplicated, refused
  or rejected; a de-duplicated host showed `Exit code: 0`), and its `--json` payload carries
  `result_code` and `result_detail` for such a job.

- An inline command or library script run queued after the upgrade whose queue entry expires (24
  hours after it was queued, by default) no longer leaves its job `pending` and its run `running`
  (Epic #7178). The job ends `no_result` ("sent, no result reported") when the controller recorded
  sending the command, and otherwise `expired` ("expired in the queue, no record that it was
  sent"), and the run is recomputed. A script job now shows `dispatched_at`, the time its command
  was first handed to the steward. The retry of an idempotent run is now recorded on its job, so
  cancelling the run also cancels a queued retry.

- A database failure while the outcome of a script job is recorded, or in a cluster a stop of the
  node that records it, no longer leaves the job `pending` or its run `running` for good (Epic
  #7178). In a cluster, one timed-out execution with an identical one already queued no longer keeps
  the timed-out executions of every device from being sent again or expiring, and a failure of the
  queue maintenance is logged. A run whose jobs have all ended is finished by the next sweep. A
  script job queued after the upgrade whose outcome could not be stored is closed after the queue
  limit (24 hours by default), with the result code already stored for it or else as `no_result`
  ("its queue entry ended, the controller holds no result"). A script job whose run was still being
  started when the controller stopped, and that has no queue entry, is closed the same way
  ("starting its run did not finish, the controller holds no result"). Cancelling a run no longer
  overwrites the outcome of a job that ended in the meantime. A failed idempotent script whose retry
  cannot be queued ends `failed` instead of staying `pending`.

- A library script run started for a device whose queue already holds the same execution, not
  yet sent, no longer stays `running` (Epic #7176). The new run's job for that device ends at
  once as `cancelled` with result code `deduplicated` ("not run: the same script run was already
  queued for this device"), and the run ends by the normal rules. A run whose jobs are all
  cancelled now ends `cancelled` instead of `completed`. `cfg steward run-result` shows that
  text, and names the code in plain words for a job that carries no detail.

- A steward that has no configuration assigned yet no longer logs `Failed to retrieve
  configuration` at ERROR on every start and reconnect (Issue #7034). The controller answers
  its config sync with the gRPC code `NotFound`, and the steward logs at Info that no
  configuration is assigned yet. Other config sync failures now carry a real gRPC code instead
  of `Unknown`: an unknown steward is `FailedPrecondition`, a cross-tenant refusal
  `PermissionDenied`, a bad request `InvalidArgument`, and a service or storage fault
  `Internal` with a fixed message. A cascade read fault on a tenant with a full tenant record is
  now returned as an error instead of being answered as "no configuration"; on the REST API,
  `GET` of a steward's configuration answers such a fault with `500` instead of `400`.
- The web trigger form creates a schedule or webhook with `"enabled": true` (Epic #6900): a
  schedule created there was stored disabled and never fired, and a webhook trigger answered
  every event as disabled. An edit in the form, a full replace, now sends the stored
  `variables`, schedule and webhook back whole (authentication, allowed IPs, methods,
  payload validation, rate limit and `enabled` as stored) with only the edited cron
  expression, time zone or path; before, it sent only the expression or path and lost the rest.

- `GET /api/v1/stewards/{id}/dna` gives the same DNA on every controller node of a cluster: the DNA
  that was stored last for the steward (Issue #7367). Before, a node without the steward answered
  `500`, and a node that had loaded the steward earlier answered with the DNA of that time. In a
  cluster (PostgreSQL) a DNA record stored after a controller restart, or after the steward connected
  to another node, now follows the newest stored one; before, it could replace an older record and
  the older DNA was still read as the latest. A status change of a steward (a claimed registration, a
  tamper alarm or restore, a repair) no longer stores the older DNA of the node that handles it as
  the newest. The `steward.launcher.*` attributes in the answer come from the durable steward record
  first, so they are the same on every node too. A steward that is known and has sent no DNA is `404 DNA_NOT_FOUND` on every node (before,
  a node that held the steward could answer `200` with empty DNA), and stored DNA that cannot be read
  is `500`, never an older answer.

### Removed

- **Breaking:** `POST /api/v1/osquery/query`, `GET /api/v1/osquery/catalog` and the query catalog
  are removed (Issue #6542). They did not use the query sets and the query limits of roles. Both
  routes answer `404`. Ask with `POST /api/v1/query` or `POST /api/v1/query/raw`, and list what may
  be asked with `GET /api/v1/query/kinds`. These need an account with a role. A script on a device
  that listed `osquery:execute` or `osquery:list-catalog` could use the old routes; the new ones
  refuse it with `403 SCRIPT_CANNOT_ASK`. An API key with `osquery:list-catalog` could read the
  catalog; `GET /api/v1/query/kinds` refuses it with `403 CALLER_CANNOT_ASK`. An API key could not
  run a catalog query, and on both `POST` routes it gets `403 INSUFFICIENT_PERMISSIONS`.
  The audit action `osquery.query.dispatch` is not written any more; a question is recorded as
  `fleet.question`.

- The catalog query `file_info` is removed from the osquery catalog, the web page and the
  documents (Epic #6542). It read a path that the caller chose, which the review of the osquery
  tables blocks. It never gave an answer, because no steward opened the query stream.

- **Breaking:** the external public API certificate source is removed (Issue #7294). Stewards and
  `cfg` trust only the controller CA, so they could not use a listener with a certificate from
  another CA. The controller now refuses to start when `certificate.public_api.source` or
  `CFGMS_CERT_PUBLIC_API_SOURCE` is anything but `internal`; a mistyped value used to mean
  `internal` without a word. `certificate.public_api.cert_path` and `key_path`,
  `CFGMS_CERT_PUBLIC_API_CERT_PATH` and `CFGMS_CERT_PUBLIC_API_KEY_PATH` are gone, and so are
  `certificate.public_api.common_name` and `dns_names`, which nothing read. Upgrading: set
  `source: internal` or remove it, and set the names of the API certificate under
  `certificate.server`.

- **Breaking:** the four per-steward script read routes are removed (Epic #7265):
  `GET /api/v1/stewards/{id}/scripts/executions`,
  `GET /api/v1/stewards/{id}/scripts/executions/{execution_id}`,
  `GET /api/v1/stewards/{id}/scripts/metrics` and `GET /api/v1/stewards/{id}/scripts/status`.
  No running controller wired the components they read, so every call answered `503` "Script
  module not available"; they now answer `404`. Library script runs are read through the run
  routes: `GET /api/v1/runs` requires `steward:read-scripts`; `/runs/{run_id}` and
  `/runs/{run_id}/jobs` require `steward:read-scripts`, or `workflow:read` for a run a workflow
  execution started.

- The tenant notify channel registry is removed (Epic #6900): `POST`, `GET` and `DELETE
  /api/v1/automation/notify-channels`, the permissions `notify-channel:create`, `notify-channel:delete`
  and `notify-channel:read`, `cfg automation notify-channel add|list|remove` and the **Notify
  channels** screen in the web console. Nothing at run time read the registry. Where a step may
  send is decided by the workflow itself: its version's declared list must hold the act and the
  URL's scheme, host and port must be written literally. Entries already stored under the
  `notify-channels` config namespace are no longer read. A custom role or API key that still names
  a `notify-channel:*` permission carries an unknown permission id: remove it from the role or key.

## [0.10.6] - Unreleased

### Added

- A tenant-scoped caller can name one tenant in its own subtree with `?tenant=<id>` on the
  workflow list, get, execute, execution list, execution get and cancel routes, and acts there with
  its own permissions. A workflow name resolves from that tenant up to the caller's own tenant,
  nearest holder first; list and get mark entries inherited from an ancestor with `origin_tenant`
  and `inherited: true`. A tenant outside the caller's subtree, or unknown, answers the same `404`
  `TENANT_NOT_FOUND`; a caller whose own tenant is the root tenant needs an ADR-025 crossing for any
  tenant below the root. In a targeted request a name held by more than one tenant of the chain
  answers `409` `WORKFLOW_NAME_AMBIGUOUS` until `?origin=<tenant>` names the holder (a single holder
  is used without `origin` only when it is the caller's own tenant), and the list shows every
  holder's entry. Execution reads and cancel show a run only to requests for which its definition
  owner holds the name; a root-tenant caller is refused with `503` when its root-tenant membership
  cannot be confirmed. A refused target is audited. The write and trigger routes ignore the
  parameter for such a caller (Issue #6490).
- Manual and automation-grant workflow executions carry a durable `run_record`: who started the run
  (`user`, `api_key` or `automation_grant`, with the ID), the authority (`caller` or `grant`), the
  version that ran and the owner tenant when it differs from the run tenant. A manual run is audited
  as `workflow.run` (Issue #6490).
- An MSP (any tenant below the root) can share one published version of a workflow it owns with all of its
  descendant tenants: `PUT /api/v1/workflows/{id}/share` with `{"version":"<semver>"}` and
  `DELETE /api/v1/workflows/{id}/share`, under the new permission `workflow:share` (Strong with a
  presence tap to share, no tap to withdraw, never an API key). Only a version whose Publication
  verifies in the owner tenant can be shared; sharing again moves the pin. The share record is
  stored durably in the config store (`workflow-shares`). A descendant's user lists and reads the
  pinned version (`origin_tenant`, `inherited`, `shared_version`, `read_only`) and, with
  `workflow:execute`, runs it in their own tenant; the Publication is verified again in the owner
  tenant before every run, and a version that no longer verifies is refused with `409`
  `SHARED_VERSION_NOT_VERIFIED`. A descendant cannot edit the workflow or the share, a name it
  holds itself and an ancestor shares, or two sharing ancestors, are `409`
  `WORKFLOW_NAME_AMBIGUOUS` without `?origin=`, and an unshared workflow is indistinguishable from an unknown one.
  The run record of such a run carries `shared: true`; `workflow.share` and `workflow.unshare` are
  audited under the owner tenant. A version that calls other workflows cannot be shared or run
  through a share (`409` `WORKFLOW_NOT_SHAREABLE`). The root tenant is not a sharing ancestor and
  cannot share (`409` `WORKFLOW_SHARE_UNAVAILABLE`) (Issue #6490).

### Changed

- `POST /api/v1/workflows/{id}/execute` refuses a request with no authenticated principal with
  `401` `AUTHENTICATION_REQUIRED`, and its `202` body gains `tenant_id` and `run_record`
  (Issue #6490).
- For a run whose workflow version is owned by another tenant (an ancestor's version run in a
  descendant), nested workflow references resolve in the owner tenant's store, and published script
  steps read, pin and dispatch their scripts from the owner tenant's library. Automation-grant runs
  are unaffected: restricted runs refuse nested workflow steps (Issue #6490).
- A client's name-only request (no `?origin=`) answers `409` `WORKFLOW_NAME_AMBIGUOUS` from the
  moment an ancestor shares a workflow with a name the client already uses; the client names which
  one it means with `?origin=`, and its own list entry carries `origin_tenant` (Issue #6490).
- Workflow execution reads show a run of a workflow a tenant reaches only through a share only
  when the run was started through that share, and the workflow list's `last_execution` of an
  entry counts only runs of that entry's definition, so a same-named workflow of another holder
  no longer appears there (Issue #6490).

### Removed

- The public installer download no longer falls back to an artifact uploaded under a tenant
  literally named `root`; it serves only the root tenant's own artifacts, so public installers must
  be uploaded as root. The seeded `CFGMS_API_KEY_INSTALLER` key is no longer assigned the literal
  `root` tenant when no root tenant resolves: it is not seeded and a warning is logged
  (Issue #4673).
- A script run is never given an API key. The workflow script step keys `generate_api_key` and
  `api_key_ttl` are gone: creating or updating a workflow whose `script` step sets either one, with
  any value, answers `400`, and a stored workflow with such a step fails at that step. Remove the
  keys from the step `config`. The script environment no longer carries `CFGMS_API_KEY`,
  `CFGMS_EXECUTION_ID`, `CFGMS_DEVICE_ID`, `CFGMS_TENANT_ID` or `CFGMS_CONTROLLER_URL`
  (Issue #6621).

### Fixed

- On Windows, securing the admin-only script staging directory no longer fails a script run when
  another process removes its own staged file between the directory listing and the check of that
  entry. A removed entry is skipped; every entry still present is checked as before.
- `POST /api/v1/workflows` and `PUT /api/v1/workflows/{id}` now accept and store
  `preapproved_for_automation`. It was dropped on save, so no workflow could opt in to automation
  grants and every grant start answered `409 APPROVAL_PENDING`. `cfg workflow run` sends the flag from
  a workflow file, the YAML parse and render routes keep it, and the workflow builder has a "Request
  automation use" checkbox and sends the stored value back on save. A save that changes the flag
  changes the version's content hash, so an existing publication or approval no longer applies
  (Issue #6490).
- Execution reads no longer return Go stack traces. A running or just-finished execution served by
  `GET /api/v1/workflows/{id}/executions`, `.../executions/{exec_id}` and the automation-run
  execution reads carried `error_details.stack_trace` (function names and source paths of the build
  host) and `variable_state`; only stored records were scrubbed. A live read now returns errors
  without stack frames or variable snapshots, including errors anywhere in the returned
  `variables` (fan-out `<step>_errors`, an error workflow's `error_details`, composite component
  results and values copied through output and data-flow mappings), and the engine log keeps the full error. A
  live read still returns the run's `variables`; a stored read returns none (Issue #6490).

## [0.10.5] - 2026-10-07

Stable snapshot promoted to `main`, covering the v0.10.0–v0.10.5 roadmap milestones. Bundles the
controller-served web console, passkey-first operator identity with step-up and operator-signed
endpoint payloads, the clustered controller (shared Postgres, lease-backed authority, any-node
service), the DNA fragment model and Entity Graph, the stdlib module set, Hyper-V failover-cluster
management, and a fleet-wide tenant-containment hardening pass. See
[`docs/product/roadmap.md`](docs/product/roadmap.md) for the full narrative.

### Added

- **Web console foundation** — React + TypeScript + Vite SPA in `web/` (Issue #2488) served by
  the controller from its single TLS endpoint with a strict CSP (Issue #2494); authenticated app
  shell with tenant switcher, search and alerts (PR #2678), client router and steward asset page
  (PR #2740), and the fleet overview table with live filter, sort, DNA columns, saved views and
  an asset-DNA drawer (Issues #2497, #2498) (Epic #2344).
- **Web management & visibility** — fleet-wide search with the `cfg` selector grammar
  (Issue #2726), audit log browse/filter (Issue #2727), fleet health aggregate tiles
  (Issue #2729), configuration management (Issue #2730), workflow management (Issue #2731),
  module review queue (Issue #2732), and account/role administration (Issue #2733) (Epic #2713).
- **Web enrollment & fleet operations** — registration console with token lifecycle, IP-trust,
  and approve / approve-all / approve-by-CIDR with dry-run preview (Issues #2935, #2936, #2969,
  #2970, #2971); refresh-request queue (Issues #2941, #2973); installer artifacts and deploy
  hand-off page (Issue #2937); row actions, bulk selection, bulk tag edit, move-tenant and
  decommission (Issues #2938, #2939, #2972); Logs and Modules asset tabs (Issue #2940); session
  probe on mount (Issue #2933) (Epic #2857).
- **Web tenant & access administration** — tenant list/update REST and tenant tree view
  (Issues #3125, #3131); account get/update with edit, password reset and enable/disable
  (Issues #3126, #3132); role create/edit/delete and subject↔role binding REST + UI
  (Issues #3128, #3133, #3134); certificate get/revoke REST and lifecycle view (Issues #3129,
  #3135); tenant deletion pipeline with dual-control approval (Issue #3182) and suspend/restore
  cascade with provenance tracking (Issue #3158) (Epic #2858).
- **Web operator completeness** — create config for an unconfigured steward (Issue #2980),
  structured diff in rollback preview (Issue #2981), per-steward push results (Issue #2982),
  Config/Tenant ID pickers (Issue #2983), structured workflow step authoring and variable inputs
  (Issues #2984, #2985), read-only workflow flowchart and browse drawer (Issues #3037, #3039),
  trigger schedule/webhook configuration (PR #3011), and a scripts/runs/jobs surface with a
  confirm-before-run gate backed by new `GET /runs` and `GET /jobs` (Issues #2987, #2988)
  (Epic #2859).
- **Web visibility surfaces** — `/reports` dashboard with KPI tiles, trend chart and template
  generation (Issues #3270, #3271); fleet-wide and per-steward compliance views (Issues #3272,
  #3273) derived from a real drift signal (Issues #3264, #3265); monitoring health and anomalies
  view (Issue #3274); alert center with acknowledge/silence (Issues #3266, #3267, #3275); chart
  and stat-tile design conventions (Issues #3268, #3269) (Epic #2860).
- **Live operations: remote shell and task manager** — steward Terminal RPC dial-out PTY bridge
  (Issue #2760), controller WebSocket route with relay session brokering (Issue #2761) and an
  asset-page Shell tab (Issue #2762); cross-platform process/service snapshot collector, telemetry
  subscribe/stream RPC, web fan-out and Task Manager tab (Issues #2763, #2764, #2765, #2766)
  (Epic #2738).
- **Troubleshooting cockpit** — case store and case CRUD/pin REST with tenant-subtree filtering
  (Issues #3602, #3605, #3606), intake device-claim resolution (Issue #3604), `/cases` route,
  index and cockpit shell (Issues #3608, #3614), and an evidence canvas with drift-diff,
  blast-radius, change-timeline and remediation cards (Issues #3607, #3609–#3612) fed live by a
  Watch-cursor WebSocket fan-out (Issue #3613) (Epic #2854).
- **Passkey web authentication** — web session core with HttpOnly SameSite cookies and
  double-submit CSRF (Issues #2492, #2493, ADR-018); WebAuthn passkey registration establishing
  `AssuranceStrong` (Issue #2782); first-passkey enrollment via single-use magic link
  (Issues #2966, #2968); self-service passkey management with an anti-lockout guard
  (Issue #2992); passkey bootstrap and recovery through the mTLS admin certificate (Issue #2783).
- **Identity assurance and step-up** — graduated assurance levels with a per-permission registry
  replacing the `IsAdmin` bit (Issues #2780, #2781, #2787), step-up challenge with user-presence
  enforcement (Issue #2784), silent WebAuthn session continuity with IP-change downgrade
  (Issue #2788), `cfg` step-up client (PR #2843), web step-up modal and `Manager.Elevate`
  (Issues #2786, #2965, #2967), and per-tenant assurance policy (Issues #2839, #2845)
  (Epics #2737, #2931, ADR-021).
- **Unified administrator identity** — one account per operator across passkey and mTLS: admin
  certificates bound to accounts by serial (Issues #3578, #3580), CLI session scope resolved from
  the bound account (Issue #3576), atomic resumable certificate rotation (Issue #3579),
  offboarding cascade revoking certificates and sessions (Issues #3575, #3581), and `cfg` account
  lifecycle verbs (Issue #3582) (Epic #3178).
- **Zero-standing-privilege `cfg` sessions** — auth-tier middleware with mTLS-only Tier 3
  (Issues #2222, #2224, #2225, #2226), controller session-token issuance/revocation
  (Issue #2232), OS-keychain token storage (Issue #2233), encrypted-at-rest admin credential
  (Issue #2231), `cfg connect`/`disconnect` with rolling renewal (Issue #2248), connection
  registry (Issue #2217), and install-to-PATH targets (Issue #2216) (Epics #2213, #1419, ADR-014).
- **Browser-authenticated CLI enrolment** — enrolment tokens and a pending credential-request
  queue (Issue #3717), approval with marker authority (Issue #3718), headless enrolment
  (Issue #3720), single-use collection (PR #3738), unattended renewal (Issue #3724), revocation
  and containment (Issue #3725), `cfg` browser login via controller rendezvous (PR #3744), and
  web confirmation and approval screens (Issues #3722, #3723) (Epic #3711).
- **Operator-signed endpoint payloads** — canonical signed envelope binding target, nonce and
  expiry (Issues #3690, #3694), CSR-based zero-custody signing credentials (Issues #3692, #3693,
  #3696), WebAuthn payload signing (PR #3734) verified by the steward (Issue #3697), signed
  operator-certificate revocation manifest consumed and delivered to stewards (Issues #3691,
  #3699, #4400), blast-radius bound with audit trail (Issue #3698), and a CLI presence relay for
  user-presence commands (Issue #4287) (Epic #3571).
- **Clustered controller** — complete Postgres provider and shared DNA/fleet state
  (Issues #2117, #2118), cluster-mode storage selection and second-node bootstrap (Issue #2119),
  shared CA trust anchor from OpenBao (Issue #2018), durable shared session store
  (Issues #2736, #2775), cluster-mode startup gates (Issues #2272, #2286), and node membership,
  drain and decommission with CLI (Issues #2278, #2288, PR #2284) (Epics #2051, #2735).
- **Any-to-any provider migration** — `cfg migrate` engine (Issue #2258) covering
  flatfile/SQLite ↔ Postgres (Issue #2265), file ↔ OpenBao secrets including the CA key
  (Issue #2270), local ↔ S3 installer blobs (PR #2285), and a generalized
  `cfg storage migrate` with dry-run reports (Issue #2321) (Epic #2256).
- **Lease-backed leadership authority** — `HasLeadership()` on a monotonic-clock leader lease
  (PR #3448, ADR-029), commands stamped with a fencing term (Issue #3390) and fenced on the
  steward with a persisted ratchet (Issues #3436, #3437), and authority gating on certificate,
  drain, bundle-approval, rollout, installer and decommission endpoints (Issues #3538–#3544)
  (Epics #3386, #3411).
- **Cluster service model** — fenced database lease primitive backing leadership
  (Issues #3756, #3760), lease-claimed singleton scheduling (Issue #3762), transactional delivery
  rows (Issue #3757), shared steward-routing table with controller-to-controller delivery
  (Issue #3764), a node registry (Issue #3763), durable nonce store (Issue #3755), one database
  pool per node (Issue #3758), per-tenant admission control (Issue #3759), and cluster-visible
  revocation and abuse counters (PRs #3860, #3899) (Epic #3751, ADR-031).
- **SaaS topology foundations** — realm-qualified tenant IDs (Issue #3782), path-length-aware CA
  init with subordinate-CA signing (Issue #3777), and CSR-based registration and
  registration-refresh signing (Issues #3780, #3781) (Epic #3752, ADR-032).
- **Cluster fleet durability and store completeness** — durable enrollment state (Issue #3403),
  fleet list and inventory served from the shared store (Issues #3480, #3494, #3495),
  collision-free steward IDs (Issue #3526); subsystems declare required stores and composition
  fails closed, with absent optional capabilities surfaced in health (Issues #3407, #3408, #3409)
  (Epics #3400, #3406).
- **Audit sink architecture** — configurable audit sink selection (Issue #4036), `AuditStore`
  required and fail-closed (Issue #4035), and a forward-only WORM shipper with Object Lock probe
  and buffer-and-flush on outage (Issues #4037, #4039) (Epic #4033, ADR-033).
- **Steward module foundation** — `features/modules/` split into `stdlib/` and `extended/`
  (Issue #2469), canonical-fragment contract with `owns:` declaration (Issue #2471), stdlib
  completeness gate (Issue #2473), and new stdlib modules `user`, `cert_trust`, `time` and
  `hostname` (Issues #2474, #2475, #2476, #2460) plus the `patch` Windows backend (Issue #2472)
  (Epic #2460, ADR-016).
- **Module runtime and trust** — installed bundle modules run through the module runtime and are
  verified on read-back (Issues #4410, #4425), unified Windows module transport (Issue #4393),
  git source resolver pinned to the requested ref (Issue #4409), `additional_publishers`
  resolved in strict mode (Issue #4398), `script_signing.policy` as a fleet-wide floor
  (Issue #4399), and all three `module_trust` modes proven on the load path (Issue #4426).
- **New and extended modules** — `github_runner` (Issues #2188, #2427), local `activedirectory`
  extended module registered (Issue #4445), Microsoft Entra ID `entra_user` and `entra_group`
  with tenant-partitioned execution credentials (Issues #4325, #4420), and the `package` module's
  declarative provider allowlist with SYSTEM-context installs (PR #2821).
- **Capability-driven observation** — `observe_when` manifest field and resolution against
  baseline DNA (Issues #3101, #3103), a Tier-2 whole-domain observe sweep (Issue #3104), and an
  observe read-only conformance helper (Issue #3102) (Epic #2890, ADR-024).
- **osquery integration** — safe query invocation (Issue #3562), `always_pull` activation
  (Issue #3563), curated `host:*` facts (Issues #3564, #3565, #3568), and ad-hoc fleet queries
  via catalog RPC and gated REST dispatch (Issues #3566, #3569) (Epic #2855).
- **Module Monitor and event stream** — event-driven Monitor wired into the convergence loop
  (Issues #2112, #2113, #2435), pluggable EventBus with correlation IDs (Issue #2139),
  convergence outcome events, per-call module timeouts and streamed script output
  (Issues #2141, #2142, #2143), and `GET /stewards/{id}/logs` (Issue #2144) (Epics #2110, #2135,
  ADR-012).
- **Reboot windows** — `reboot_window` schema, tenant cascade and timezone resolution
  (Issues #2975, #2976), steward-side reboot Gate with a deferred outcome (Issues #2977, #4411),
  fail-closed patch Gate (Issue #2978), and authoring endpoints and CLI (Issue #2979)
  (Epic #2898, ADR-026).
- **Registration refresh** — device identity key and refresh handshake so stewards offline past
  certificate expiry can recover (Issues #2093, #2094, #2095, #2096), with admin CLI and refresh
  policy (Issue #2097) (Epic #1845, ADR-011).
- **Steward install and version management** — launcher-managed installs on Linux, macOS and
  Windows MSI (PR #2346, Issues #2379, #2380), build-time publisher key and version stamping
  (Issue #2377), canonical log directories (Issue #2378), controller-trust anchoring
  (Issue #1517, ADR-013), `desired_version` auto-converge with self-fetch (Issue #2260,
  PR #2863), deployment rings and a rollout API with ring-advance and halt (Issues #2271, #2339,
  #2340), and steward move and decommission (Issues #2341, #2408) (Epics #2257, #2376).
- **Timeout-safe long module operations** — `sync_config` apply decoupled from the command
  deadline, bounded auto-retry, and a distinct retry-exhausted status (Issues #3801, #3802,
  #3803) (Epic #3799).
- **DNA sync and history** — current-state heartbeat hashing and snapshot sync (Issues #2521,
  #2522), durable history with retention (Issues #2525, #2526), divergence-triggered full sync
  (PR #2555), data-plane DNA persistence with a write-integrity guard and required-field contract
  (Issues #2616, #2617, #2618, #2642), periodic refresh (Issue #1915), and Hyper-V host and
  virtualization attributes (Issue #1950) (Epics #2520, #1932).
- **DNA fragment model** — fragment proto, canonical serialization, two-level Merkle hash,
  assembler with authority resolver, and partial-sync protocol (Issues #2901, #2902, #2903,
  #2905, #2906), with host facts partitioned into `host:*` fragments (Issues #2910, #3332)
  (Epics #2852, #2911, ADR-017).
- **Entity Graph** — `pkg/entitygraph` contract and store with edges, claim-scoped ingest,
  drift/desired-state, temporal reads, durable Watch feed and retention (Issues #2871, #2873–#2878,
  ADR-022, ADR-023); REST read API and operator-asserted edges (Issues #2880, #3374); populated
  by DNA fragments, drift-diff and apply-outcome records, the tenant tree, a MAC/GUID correlator
  and Hyper-V topology edges (Issues #2907, #3368, #3369, #3370, #3373, #3375, #4413)
  (Epics #2851, #2853).
- **Hyper-V provisioning from install media** — VM create from ISO or cloud image with seed
  VHDX, unattended-profile model, Debian preseed and Windows autounattend profiles, existence
  gating and a completion reconciler (Issues #2043–#2048, #2050, #2080), and post-enrollment
  cleanup (Issue #2081) (Epics #1851, #2077, ADR-009, ADR-010).
- **Hyper-V failover-cluster management** — cluster resource read/write with CNO gating
  (Issues #2199, #2202), membership Monitor (Issue #2241), HA-role VMs with declarative role
  properties and cluster-access lifecycle (Issues #2240, #2314, #2319, #2330), `cluster.cfg`
  cascade with owner-gated convergence (Issues #2420–#2425, #2577), durable provisioning records
  (Issues #2371, #2447), and the `promote-hv-role` workflow and CLI (Issues #2667–#2671)
  (Epics #2198, #2306, #2418, #2576, #2657).
- **`hyperv.vm` resource** — live storage relocation (Issue #2411), checkpoint-aware comparison
  and declarative checkpoint policy (Issues #2626, #2627), in-place rename via `old_name`
  (Issue #2776), configurable `secure_boot` (Issue #3169), whole-domain observe (Issue #2891),
  and an operator write path for profile overrides (Issue #3785) (Epic #2625).
- **Fleet targeting and orchestration** — unified selector surface with hostname, `id:`,
  tenant-path and tag keys (Issues #1913, #2438–#2444), durable steward tags and `cfg steward tag`
  (Issues #2542, #2544, #2545), role-based config targeting (Issues #2543, #2546), rolling batch
  jobs with quorum awareness and rollback (Issues #2294–#2299), config broadcast with push status
  (Issue #2366), and connection/session monitoring APIs (Issues #2367, #2368) (Epics #2359,
  #2537, #2343, #415).
- **Workflow engine** — in-controller runtime for controller-kind modules (Issue #1914),
  parameterized descriptor execution (Issue #2659), GitHub App runner-token provider
  (Issue #2191), and `cfg workflow list/status/cancel` (Issue #2276).
- **Architecture decisions** — ADR-009 through ADR-033 record the work above, including
  ADR-019 third-party module inclusion and delegated publisher trust (PR #2357), ADR-020 DNA
  required-field declaration, ADR-025 tenant access boundary and ADR-027 tenant suspension and
  cascading deletion (PR #3152), and ADR-030 controller secret material at rest.

### Changed

- **Public installer download serves the root tenant's artifacts** — `GET
  /api/v1/installer/download/{platform}/{arch}` resolves the deployment's root tenant by position
  (the single parentless tenant) instead of a tenant literally named `root`, and a root admin's
  uploads land in that tenant by default (Issue #4634). An upgraded deployment whose top tenant
  has a different ID starts serving its root-uploaded artifacts publicly, where it previously
  served nothing; upload to a client tenant with `?tenant=<id>` to keep an artifact out of the
  public download.
- **Controller HA no longer uses Raft.** Leadership is a fenced database lease and membership is
  a node registry; any node serves requests and inline leadership gates were removed from the
  request path (Issues #3760, #3761, #3763, ADR-031).
- Steward registration and registration refresh use a CSR-based signing flow; the steward's
  private key no longer crosses the wire (Issues #3780, #3781).
- Tenant scope is an explicit three-state value instead of "empty string means root", with one
  canonical tenant context key (Issues #4316, #4326).
- `cfg` fleet configuration files standardize on the `.cfg` extension (Issue #2532).
- The controller refuses to start on a `0.0.0.0` bind without an external address (Issue #1901),
  includes `external_address` in its certificate SANs (Issue #2017), and no longer defaults
  `external_url` to localhost (Issue #3196).
- Smoketest-gated in-place restart is the supported controller upgrade path; the port-swap
  orchestrator is frozen as experimental (Issues #2015, #2019).
- Heartbeat staleness is measured by controller receipt time and persisted durably
  (Issues #2037, #2463); the steward `UpgradeStore` is durable SQLite (Issue #2464).
- `patch` rejects a declared `maintenance.window` at validation in favor of reboot windows
  (Issue #2892).
- Shipped container images move to Alpine 3.24 and Debian 13 trixie and drop curl
  (Issues #3842, #4236); Go toolchain 1.27.1 (Issues #3627, #3836).
- Canonical documentation rewritten to current state: product vision, regenerated config schema,
  corrected storage default, repaired links and runbooks (PRs #4201–#4217).
- Development infrastructure: CI split between pull request and merge queue with native
  Windows/macOS unit tests on the PR side (Issues #2595, #4219), blocking golangci-lint and
  log-injection gates (Issues #3442, #4086), a dead-package and no-Python architecture check
  (Issues #4317, #4303), and pipeline/agent tooling including a multi-lab security-review sweep
  (Epics #3026, #3900).

- An empty tenant is never root (Issue #4665, ADR-025 Amendment 7):
  - A credential that is neither root nor bound to a tenant is refused with `403 NO_TENANT_SCOPE`.
  - An API key, a non-root account or a case created without a tenant belongs to the caller's own
    tenant rather than `default`.
  - Per-steward config get/put/delete use the steward's own tenant.
  - Config and deployment listings accept a `?tenant_id` the caller is authorized for.
- Certificate provisioning always issues steward certificates. A request with a custom
  `organization`, or a `steward_id`/`common_name` naming a controller cluster node, is refused with
  `403`; scripts that set `organization` must drop it (Issue #4665).
- Signing-CA rotation requires an admin certificate; a root web or `cfg` session is refused
  (Issue #4665).

### Fixed

- **RC end-to-end validation fixes** (v0.10.5 RC, 2026-10-02 – 2026-10-06):
  - Root tenant resolved by position instead of the hard-coded `default`; a second parentless
    tenant is refused (Issue #4542).
  - A healthy steward that loses its identity re-registers instead of stranding: bounded
    stored-identity reconnect with a re-admission handshake (Issue #4532); a decommissioned
    steward releases its `device_id` for re-enrollment (Issue #4534).
  - Commands published by any cluster node carry the current lease fencing token, so stewards no
    longer reject commands from non-holder nodes (Issues #4566, #4502, #4510); runs and the
    execution queue are shared across nodes (Issue #4528); internal delivery is enabled at
    bootstrap (Issue #4512).
  - Workflows work for root-scoped admins: stored under the root tenant (or a crossed client
    tenant), executions run under that tenant (Issue #4576); `cfg workflow run` accepts the
    shipped examples, duration strings and the `workflow:` wrapper, and create/update keep
    `on_failure` and `error_workflows` (Issue #4577).
  - Workflow triggers work for root-scoped admins, triggered executions carry the trigger's
    tenant (Issue #4640), and triggers persist in the durable trigger store with credentials in
    the secret store, re-arming on restart (Issue #4641); every cluster node reconciles its
    trigger registrations with the shared store, so a trigger created, changed or deleted
    through one node takes effect on all of them (Issue #4660).
  - Workflow executions started through the API or a trigger run to completion instead of being
    cancelled when the starting request or callback returns; a trigger timeout bounds the
    execution it starts (Issue #4658).
  - The web console Installer page no longer loops on passkey re-login; installer artifacts
    resolve a root admin's tenant instead of answering `401` (Issue #4634).
  - Passkey enrollment and login work against a real controller (Issue #4505); `cfg` runs the
    presence relay on admin mTLS bundle clients (Issue #4508).
  - Certificates are back-dated so they verify on trailing clocks (Issue #4536); schema init
    upgrades pre-#3754/#3757 Postgres databases (Issue #4499).
  - Cluster mode honours `storage.cluster.s3` for the installer blob store (bucket, region,
    S3-compatible endpoint, credentials via `${VAR}`/`<VAR>_FILE`), with each
    `CFGMS_S3_INSTALLER_*` variable overriding its key; it was documented but ignored, leaving
    installers failing against the default AWS endpoint (Issue #4662).
  - Root accounts act as root on every credential path: a root-scope account's web, passkey and
    `cfg` sessions and the bootstrap admin certificate are bound to the deployment's root tenant
    and carry root scope from the account's `root_scope` flag, instead of an empty tenant that
    some handlers refused and others read as unrestricted (Issue #4665).
  - Public installer downloads keep serving artifacts uploaded under a tenant literally named
    `root`, as the earlier documentation instructed, when the deployment's root tenant has another
    ID: the root tenant's own artifact wins, and the legacy one is read as a fallback, logged at
    WARN (Issue #4667). Re-upload public installers as root; the fallback is removed in 0.10.6. On
    a deployment where a non-root tenant is itself named `root`, that tenant's installers are
    served publicly through the fallback until then.
  - A steward waiting on operator approval of its re-admission checks about every 15 seconds
    (jittered), so an approval takes effect promptly instead of after up to five minutes of connect
    backoff (Issue #4669).
  - A steward that was offline during a signing-cert rotation trusts the new cert when it
    reconnects. Commands that reach a steward before it has subscribed for them — the on-connect
    signing-cert refresh and queued deliveries — are held and delivered in arrival order instead of
    being dropped; the lost refresh had left such a steward rejecting every config and command
    until re-enrolled. A config transfer refused because its signer was not yet trusted is fetched
    again once a pushed signing cert is applied (Issue #4678).
  - A controller's first signing-cert rotation records the certificate it replaces, so stewards
    that are offline during it accept the refreshed certificate when they reconnect; previously
    only rotations after the first did, and a steward that missed the first one was stranded. A
    rotation that cannot load the certificate it replaces is refused (Issue #4686).
- RBAC `DeleteRole`/`DeleteSubject` deadlocks on the non-reentrant mutex (Issues #4322, #4351).
- Flatfile storage renames with POSIX semantics on Windows so readers are never blocked
  (Issue #4262); file logging provider no longer leaks handles after Close on Windows
  (Issue #4145); SQLite retries `SQLITE_BUSY` and normalizes DNA timestamps to UTC
  (Issues #2068, #3306, #4189).
- Postgres: session timestamps rounded to microsecond precision (Issue #3864), audit-chain head
  seeding type error (Issue #3863), NULL-safe RLS unscoped reads (Issue #3478), and tenant-scoped
  `device_id` uniqueness across providers (Issues #3506, #3508, #4350).
- Script timeouts kill the whole Windows process tree via a Job Object (Issue #2715); WMI and
  PowerShell subprocess cleanup is bounded on cancellation (Issue #3600); `time` module works in
  non-admin Windows sessions (Issue #4147); `hostname` handles a missing `wmic.exe` (PR #2707).
- Steward: on-connect 30s context no longer truncates `module.Set` (Issue #2480), Monitor
  create-retry loop is bounded (Issue #3876), failed mTLS config is fatal (Issue #1662), and
  convergence fixes for `script`, `package` (apt) and `github_runner` (Issues #2478, #2479,
  #2481).
- Control plane: refused stewards keep an escalating reconnect backoff (Issue #3481), the initial
  dial retries until the context expires (Issue #3849), and leaked QUIC goroutines are closed
  (Issue #2160).
- Controller config: `certificate.ca_path` honored (Issue #3171), REST `cert_path` resolved from
  the config file directory (Issue #3197), and root-anchored paths no longer re-anchored on
  Windows (Issue #3460).
- API routing: dead `POST /api/v1/webhooks/git-push` route restored (Issue #3263), `GET
  /api/v1/modules` registered and `cfg module approve` routed (Issue #4270), detailed
  health/metrics routes wired (Issue #4208), and config upload validation returns `400`
  (Issue #2482).
- DNA and Entity Graph: persist rejections surface as errors instead of silent acceptance
  (Issue #2641), DNA sync now writes to the Entity Graph (PR #4449), timestamp comparison across
  UTC midnight (Issue #3707), and directory DNA query filters applied (Issue #4368) with O(1)
  indexer stats (Issue #4239).
- Hyper-V: seed VHD mounts no longer leak and are dismounted after a deadline kill (Issue #3168),
  and seed-phase failures are gated and diagnosable (Issue #2467).
- osquery batch-mode semicolon requirement and `cpu_family` mapping (Issue #3570).

### Security

- **RC end-to-end validation fixes** (v0.10.5 RC):
  - Tenant-crossing boundary (ADR-025) applied to tenant-selected writes — role configs, Hyper-V
    profiles, registration tokens and IP trust (Issue #4571) — to ad-hoc run dispatch
    (Issue #4554), and with the boundary's root-scope predicate in crossing handlers
    (Issues #4545, #4549). A selected tenant is carried onward by its stored ID.
  - Composed workflows (nested steps, error workflows, components) resolve by name from the
    executing tenant's store only; a definition referencing a workflow by filesystem path is
    refused and the controller never loads workflow definitions from disk; composition depth,
    cycles and per-execution breadth are bounded (Issue #4638).
  - API keys are listed and revoked against the store on every cluster node (Issue #4574);
    in-memory WebAuthn ceremony and throttle state is bounded (Issue #4572); the client IP is
    resolved through `trusted_proxies` and IPv6 is bucketed by /64 (Issue #4573).
  - Credentials carried in URL paths are redacted from request and audit logs (Issue #4520).
- **CodeQL triage and fixes** — M365 OAuth callback values are escaped against reflected XSS
  and the page is now rendered with `html/template` (Issues #4489, #4495); `DeleteSecret` no
  longer returns the key or storage path, so API-key hashes stay out of errors and logs
  (Issue #4489); controller command publisher log fields are sanitized against log injection
  (Issue #4494).
- **Maintenance lease renewal** — a transient renewal error is retried within the lease's
  latency budget instead of being treated as a lost lease, preventing duplicate maintenance runs
  across controllers (Issue #4487).
- **go-winio Close/Accept deadlock** — module pipe listeners upgraded past the upstream race
  that could hang steward module shutdown on Windows (Issue #4459).
- **Dependency CVE updates** — pyjwt 2.15.0 and urllib3 2.8.0 in the scanner image (PR #4462)
  with semgrep 1.179.0 (Issue #4491); undici 7.30.0 and brace-expansion in `web/` (PR #4463);
  grpc v1.83.2 for CVE-2026-84445 (PR #3989); `golang.org/x/net`/`x/crypto` HIGH CVEs
  (Issue #2130); nanoid 3.3.18 for CVE-2026-67213 (PR #3250).
- **Tenant containment** — registration, token, role, trust-admin, credential, identity and
  operational handlers enforce tenant containment (Issues #4334, #4335, #4336); service,
  transport, terminal, workflow executors and config paths tenant-scoped (Issues #4337, #4338,
  #4340, #4346); RLS write policies (Issue #4321); access-level fail-open and suspend race closed
  (Issue #4347); Entity Graph `owning_tenant` bound to the authenticated peer (Issue #4319).
- **Tenant-subtree scoping** of tenants, roles, certificates, accounts, stewards, compliance,
  reports, secrets, sessions and config listing (Issues #2869, #3137–#3147, #3281, #3310, #3347,
  #3429, #3438), with session scope derived from actual tenant scope (Issue #3194).
- **Fail-closed defaults** — stewards fail closed without mTLS material (Issue #4318) and enforce
  module trust and script signing against configuration downgrade (Issue #4324); controller never
  leaves a cleartext bootstrap admin credential (Issue #4342), seals credentials instead of
  passing them through `EnvironmentFile=` (Issue #3462), and fails closed on an ephemeral secret
  store (Issue #2998).
- **Input and log hygiene** — path validation, integrity verification and cache-key scoping
  (Issue #4348); path containment checked before symlink resolution (Issue #2120); LIKE
  metacharacters escaped in tenant predicates (Issues #4074, #4320); audit checksum covers every
  field with nested secret redaction (Issue #4098); sanitized logged errors (Issues #4073, #4341);
  registration token redaction (Issues #2173, #2932); passkey-management IDOR fixed
  (Issue #2992); HttpOnly on logout cookie deletion (Issue #2687); security headers on 404/405
  responses (Issue #4183).
- **Security tooling** — OWASP ZAP DAST baseline (Issue #2950), OpenSSF Scorecard (Issue #2951),
  CodeQL and Dependabot for `web/` (Issue #2949), and Go native fuzz targets for config, DNA
  transport, EIDs, certificate PEM and CIM/WMI parsing (Issues #2952, #2953) (Epic #2861).

- **Tenant-crossing boundary on actions** (Issue #4665):
  - A root operator subject to the ADR-025 boundary needs an active grant or break-glass crossing
    to act on a client tenant's records. Without one the request gets the tenant-crossing
    challenge; bulk approvals skip those records instead.
  - Covered: accounts, certificates and cert bindings, tokens, registrations and refreshes,
    credential requests, API keys, roles, cases, sessions, rollouts, runs, rollbacks, steward
    config, push, move, visibility and decommission, and selector-driven jobs, upgrades, osquery
    and signed operator payloads.
  - Lists and record reads keep their existing breadth.
  - Background jobs and fleet-wide internal reads run under an explicit system context, and a
    context with no caller is refused.
  - An architecture rule keeps every other root-allow decision annotated with its reason.

### Removed

- **BREAKING**: Raft consensus (`go.etcd.io/raft/v3`) removed from the controller; clustered
  deployments use the database lease and node registry (Issue #3763).
- **BREAKING**: Password web login removed — web login is passkey-only (Issue #2993) — and `cfg`
  no longer authenticates with API keys (Issue #3688).
- **BREAKING**: `commonpb.DNA.attributes` and the flat `DNARecord` store removed from the DNA-sync
  wire protocol in favor of fragments (Issues #3322, #3329, #3331).
- Steward install `hyperv`/`winrm` flags (Issue #1894) and unconsumed `steward.mode` and
  `steward.logging.format` config keys (Issue #4209).
- Unreachable code deleted after capability mapping: `features/siem` (Issue #4327), RBAC JIT and
  delegation paths (Issue #4328), the orphan reports implementation (Issue #4332), the network
  Active Directory module (Issue #4447), and stale `api/proto` duplicates, the git config
  provider and the workflow transform engine (Issue #4405).
- Loopback WebAuthn ceremony relay in `cfg` (Issue #3728).

### Known limitations

- **Module distribution is not yet end to end.** Listing and approving cached modules works, and a
  steward runs a correctly signed bundle installed in its module directory, but there is no shipped
  bundle signing tool, the controller does not fetch from module sources or cache module binaries,
  and stewards cannot pull modules from the controller. Tracked by Epic #4654.
- **Workflow execution status is node-local.** A workflow execution's status and step results are
  held in memory on the controller node that ran it: on a clustered controller, other nodes answer
  `404` for it, and a restart forgets it. Workflow definitions and triggers are shared. Tracked by
  Issue #4675.
- **Clustered controllers: each node has its own config-signing certificate.** A steward trusts
  the signing certificate of the node it enrolled through. On a clustered controller, keep stewards
  connecting through the node they enrolled through, and do not rotate the signing certificate.
  Single-node controllers are unaffected. A cluster-wide signing identity is tracked by Epic #4687.

## [0.9.7] - 2026-06-15

Stable snapshot promoted to `main`. Bundles the controller in-place upgrade work (now proven
live), the steward fleet-upgrade system, installer distribution, Hyper-V host onboarding, real
DNA collectors, and architecture decisions ADR-006/007/008. See
[`docs/product/roadmap.md`](docs/product/roadmap.md) for the full narrative.

### Added

- **Controller upgrade & state externalization** — smoketest-gated in-place restart upgrade
  (real-state `/api/v1/ready` gate, keep-previous-binary rollback) and the GA host/container
  blue-green target; documented in ADR-007 (Epic #2014).
- **Steward fleet upgrade system** — `push_steward_binary` command handler (Issue #1943),
  selector-based steward upgrade dispatch API with tenant isolation (Issue #1945),
  `cfg steward upgrade/status/rollback` CLI (Issue #1947), `UpgradeStore` interface for upgrade
  state (Issue #1941), and fleet steward upgrade integration tests (Issue #1948).
- **Installer distribution** — multi-platform installer artifact upload and storage API
  (Issues #1702, #1704), `cfg installer upload`/`download-url` commands (Issue #1705),
  Linux `install.sh` with interactive fingerprint TOFU (Issue #1708), and a fleet
  install-package docker-compose harness (Issue #1709).
- **Hyper-V host onboarding** — Start-VM/Stop-VM/Set-VM lifecycle module (Issue #1842),
  `install-hyperv-host.ps1` orchestrator (Issue #1854), and onboarding runbook (Issue #1855).
- **Real DNA collectors** — Linux and Windows security collectors (Issue #1939) and network
  collectors (Issue #1946).
- **cfg CLI additions** — `cfg config diff` against live steward config (Issue #1938),
  `cfg config rollback` (Issue #1942), `cfg steward dna` with `--attribute` filter (Issue #1933),
  `cfg steward logs` + controller log-pull API (Issue #1937), `cfg steward modules` endpoint and
  command (Issue #1949), and `cfg steward exec` for single-steward ad-hoc runs (Issue #1934).
- **Control-plane protocol** — `execute_script` command (Issue #1992) and `script_completed`
  plus wire-crossing events (Issue #1997) added to the proto enums; `CommandPushStewardBinary`
  and `EventStewardUpgrade*` constants (Issue #1940).
- **Architecture decisions** — ADR-006 module packaging and distribution (Issue #1879),
  ADR-008 durable execution substrate for the workflow engine.

### Changed

- Container images add `HEALTHCHECK` and `--no-install-recommends`; CI hardened with
  `persist-credentials: false` and action SHA pinning. `.gitattributes` forces LF on shell
  scripts and Go sources.

### Removed

- **BREAKING**: The `git` storage provider has been removed (Issue #664). Existing git-backed
  deployments must migrate to the OSS composite (flatfile + SQLite) using
  `cfg storage migrate --from git --to flatfile` before upgrading. The controller now rejects
  `storage.provider: git` at startup with actionable instructions.

## [0.9.6] - 2026-05-24

Consolidation + AGPL governance release. Bundles the v0.9.0–v0.9.5 work that has shipped to `develop` since v0.8.1 (2026-01-25) but was never tagged, plus the AGPL-3.0 relicense (Epic #1716). See [`docs/product/roadmap.md`](docs/product/roadmap.md) for the full list of bundled v0.9.x epics.

### Changed

- **BREAKING (licensing)**: CFGMS is now licensed under **AGPL-3.0-only**. The previous Apache-2.0 + Elastic License v2 dual-license model has been retired (Epic #1716). Every file in the repository — controller, steward, protocol, integrations, CLI, workflow engine, and HA clustering — is now AGPL-3.0. A separate commercial-embedding license is available via cfg.is for third parties wishing to embed CFGMS in proprietary products without AGPL obligations; see [commercial licensing](LICENSING.md#commercial-agreement-and-repository-license).
- **CLA upgraded to v2.0** (Issue #1744, PR #1753). §3 / §4 broadened to "any license selected by the Copyright Holder at its sole discretion" so future license changes do not require re-papering. §5(f) adds AI-assisted contribution disclosure. §1 copyright assignment retained.
- **High Availability (HA) is now in every build.** The `commercial/` build-tag split has been removed (Issue #1745, PR #1780). `pkg/ha` is the unified package — controllers built from the public source tree include Raft consensus, failover, and split-brain protection by default.

### Added

- `LICENSE` — full GNU AGPL-3.0 text (Issue #1747).
- `LICENSE.CommercialLicenses.md` — describes the outbound commercial-embedding license offering (Issue #1747).

### Removed

- `LICENSE-APACHE-2.0` and `LICENSE-ELASTIC-2.0` (Issue #1747).
- `commercial/` directory and the `commercial` build tag (Issue #1745).
- `docs/architecture/ha-commercial-split.md` and `docs/product/feature-boundaries.md` (Issues #1748, #1750).
- `"AGPL"` from `.github/workflows/license-check.yml` forbidden-dependency-licenses list (Issue #1747) — AGPL dependencies are now compatible with the project's own AGPL-3.0 license.

### Migration notes

- **Embedding CFGMS in a proprietary product**: contact licensing@cfg.is. The public repository remains AGPL-3.0 for all users.
- **Self-hosting CFGMS for your own organization** (including as an MSP serving clients via the public network): AGPL-3.0 permits this. If you modify CFGMS and expose those modifications via the network, AGPL-3.0 §13 requires you to make corresponding source available to your users.
- **Existing forks** as of the migration date are grandfathered under their original Apache-2.0 license. Future merges from upstream after the relicense carry AGPL-3.0 terms.

### Added
- Semantic versioning policy documentation
- CHANGELOG.md for tracking version history
- Public-facing roadmap for community visibility
- Controller `--config` CLI flag for specifying custom configuration file path
- `CFGMS_CONTROLLER_CONFIG` environment variable for configuration file path
- Production-ready configuration file search paths with priority order

### Changed
- Roadmap version numbering updated for clearer progression
- **BREAKING**: Controller configuration file renamed from `config.yaml` to `controller.cfg` (Issue #290)
  - Migration: Rename your `config.yaml` to `controller.cfg` or use `--config` flag
  - New search priority: CLI flag → `CFGMS_CONTROLLER_CONFIG` env → `/etc/cfgms/controller.cfg` → `./controller.cfg`
  - All configuration files remain in YAML format despite `.cfg` extension
  - Aligns with CFGMS naming convention (steward uses `<hostname>.cfg`)

## [0.7.0] - Unreleased

### Added

#### Open Source Preparation
- **Dual Licensing**: Apache 2.0 for open source, Elastic License v2 for commercial features
- **License Headers**: SPDX headers added to all 802 source files
- **Community Documentation**: CONTRIBUTING.md, CODE_OF_CONDUCT.md, SECURITY.md
- **User Documentation**: QUICK_START.md, DEVELOPMENT.md, ARCHITECTURE.md
- **Feature Boundaries**: Clear documentation of OSS vs Commercial features

#### Security Hardening
- Security audit with 9/9 findings remediated (100%)
- SQL identifier whitelist validation
- Regex timeout mechanism
- Admin operation audit controls
- API key persistence to durable storage
- PostgreSQL Row-Level Security (RLS) for tenant isolation
- Central Provider Compliance Enforcement System (6-layer defense)

#### Architecture Improvements
- Dual-CA bug fix for production mTLS
- SOPS storage provider configuration fix
- Cache migration to centralized `pkg/cache` (681 lines removed)
- gRPC removal - migrated to MQTT+QUIC protocol
- Renamed cfgctl to cfg for better discoverability

### Changed
- High Availability (HA) code moved to commercial tier with build tags
- Security rating improved from A- to A (0 High/Medium vulnerabilities)
- Upgraded to Go 1.25.3 for security and performance
- Updated golangci-lint to v2.x

### Removed
- gRPC dependencies and service definitions
- 18 internal documentation files before OSS launch
- 9 test binaries from repository
- 24 unfinished TODO items (6 fixed, 18 removed)

## [0.6.0] - 2025-10-21

### Added

#### Endpoint Management
- **Advanced Script Execution**: Git-versioned scripts with semantic versioning
- **DNA Parameter Injection**: Dynamic `$DNA.OS.Version` and `$CompanySettings` variables
- **Ephemeral API Keys**: Secure script-to-controller callbacks
- **Multi-Platform Scripts**: PowerShell, Bash/zsh, Python, batch/cmd support

#### Configuration Templates
- Template marketplace infrastructure with 3 example templates
- OSS template marketplace (GitHub-based, community contributions)
- Template testing framework with unit tests and scenarios
- Compliance validation via DNA + drift detection

#### Windows Patch Compliance
- Policy-driven patching with declarative configuration
- Patch type policies (Critical: 7 days, Important: 14 days)
- Major version upgrade support (Win 10->11, 23H2->24H2)
- Windows Update COM API integration (no WSUS dependency)
- Patch configs declaring maintenance.window or maintenance.schedule are rejected at validation with a clear error (reboot windows are not yet implemented)

#### Performance Monitoring
- Endpoint performance metrics (CPU, memory, disk, network)
- Top 10 CPU/memory consumers per device
- Process/service watchlist with auto-start option
- Threshold-based alerting (warning/critical levels)
- Time-series storage interface ready for InfluxDB/TimescaleDB

#### Controller Health Monitoring
- Controller metrics (MQTT broker, storage, queues, resources)
- Workflow/script queue depth monitoring
- Email alerting via SMTP
- Request tracing for troubleshooting
- Health API endpoints (simple + detailed + Prometheus)
- CLI tools: `cfg controller status`, `cfg trace <request_id>`

## [0.5.0] - 2025-09-15

### Added

#### Global Logging
- Pluggable logging provider with File and TimescaleDB backends
- RFC5424 structured logging fields
- Syslog forwarding support
- Complete component migration to structured logging

#### Advanced Workflow Engine
- Conditionals, nested workflows, loops
- Try/catch error handling
- Cron scheduling and webhooks
- SIEM integration API
- Transform functions and Go templates
- JSONPath/XPath support
- Interactive debugging (pause/resume, breakpoints)
- Workflow versioning and templates

#### Reporting Framework
- DNA and audit integration
- 8 compliance report templates
- Multi-format export (JSON/CSV/PDF/HTML/Excel)
- Report scheduling and pagination

#### Platform Capabilities
- Internal platform monitoring with anomaly detection
- Lightweight SIEM engine (10k+ events/sec)
- Production security hardening (HIPAA/SOX/PCI/GDPR)
- High availability with Raft clustering (1.3s failover)
- QA infrastructure consolidation with unified Docker testing

#### MQTT+QUIC Communication
- Complete gRPC to MQTT+QUIC migration
- NAT traversal support
- 2,738 lines of integration tests
- 60+ test scenarios with 79% coverage increase
- TLS/mTLS security validation (98/100 rating)
- Multi-tenant isolation testing

## [0.4.6.0] - 2025-08-20

### Added

#### Complete Storage Migration (Epic 6)
- RBAC storage migration to pluggable architecture
- Audit and compliance storage with retention policies
- Configuration and rollback storage migration
- Session and runtime storage migration
- Storage provider testing infrastructure
- Memory storage backend eliminated from global registry
- Shared cache utility consolidation
- SQLite DNA storage as default backend

## [0.4.5.0] - 2025-08-01

### Added

#### Core Global Storage Foundation (Epic 5B)
- Pluggable storage architecture with provider interfaces
- Enhanced Git storage provider with SOPS encryption
- Enhanced database storage provider with PostgreSQL
- Foundation storage migration maintaining backward compatibility

## [0.4.0] - 2025-07-15

### Added

#### Advanced Module System
- Module dependency management with circular detection
- Complete module lifecycle (init, startup, shutdown)
- Module versioning with semantic versioning support

#### Advanced RBAC + Zero-Trust
- Role inheritance with override capabilities
- Fine-grained permissions with resource-level controls
- Enhanced multi-tenant security with tenant isolation
- Just-In-Time (JIT) access framework
- Risk-based access controls
- Continuous authorization engine
- Zero-trust policy engine

#### M365 Foundation
- Multi-tenant consent flow implementation
- Delegated permissions OAuth2 authentication
- MSP admin consent flow with client onboarding

#### Unified Directory Management
- Directory service abstraction (AD + Entra ID)
- Directory DNA integration with drift detection
- Active Directory provider with LDAP operations
- Entra ID provider with Microsoft Graph API

## [0.3.2] - 2025-06-15

### Fixed
- Critical security vulnerabilities (CVE-2025-21613, CVE-2025-21614)
- GitHub Actions gosec installation issues
- Terminal session race conditions with mutex synchronization

### Changed
- Updated go-git from v5.12.0 to v5.13.0

## [0.3.1] - 2025-06-01

### Added
- Local security scanning (Trivy, Nancy, gosec, staticcheck)
- Unified `make security-scan` and `make test-with-security` targets
- GitHub Actions parallel security workflow (60-70% performance improvement)
- Production deployment gates blocking critical/high vulnerabilities

## [0.3.0] - 2025-05-15

### Added

#### Workflow Engine & SaaS Foundation
- Comprehensive WorkflowError with debugging
- Enhanced condition evaluation (AND/OR/NOT)
- Loop constructs (for, while, foreach)
- M365 Virtual Steward prototype
- API Module Framework with universal provider interface

#### Enterprise Configuration Management
- Git backend with SOPS encryption
- Configuration rollback with risk assessment
- Configuration templates with DNA integration
- Version comparison tools with semantic diff

#### DNA-Based Monitoring
- Enhanced DNA collection (161 attributes)
- DNA storage with content-addressable deduplication
- Drift detection engine
- Comprehensive reporting system

#### Remote Access & Integration
- Terminal core implementation
- Terminal security controls
- E2E test framework for cross-platform testing
- Production readiness validation

## [0.2.1] - 2025-04-01

### Added
- BMAD agent sprint planning implementation
- GitHub CLI automation for project board management
- Test infrastructure cleanup (98%+ success rate)

### Fixed
- Pre-existing test failures (config service, monitoring deadlocks)
- Race conditions in export manager

## [0.2.0] - 2025-03-01

### Added
- Configuration data flow implementation
- gRPC upgrade with configuration push
- DNA-based sync verification
- Configuration validation
- Basic RBAC/ABAC
- Certificate management
- Basic API endpoints
- Configuration inheritance
- Basic monitoring
- Basic multi-tenancy
- Script execution capabilities
- Workflow engine with HTTP client, webhooks, delays

## [0.1.0] - 2025-01-15

### Added
- Core architecture definition
- Component interaction design
- Security model establishment
- Initial documentation
- Module system framework
- Basic Steward functionality
- Basic Controller functionality
- Steward-Controller integration validation

---

## Version Types

- **Alpha** (0.x.x): Active development, API may change
- **Beta** (0.x.x-beta): Feature complete, testing phase
- **Stable** (1.x.x): Production ready with backward compatibility

## Links

- [Roadmap](docs/product/roadmap.md)
- [Versioning Policy](docs/development/versioning-policy.md)
- [Contributing](CONTRIBUTING.md)
