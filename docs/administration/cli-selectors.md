# CLI Selector Reference

The `cfg steward` command tree accepts a common selector grammar across every
verb. This document describes the full grammar, per-shell quoting rules,
tenant-path scoping, the `--yes` confirmation gate, and `--json` output format.

Use `cfg steward list <selector>` as a dry-run before any mutating command:
`list` is read-only and shows every steward the selector matches. It also shows
deregistered and revoked stewards, which an action leaves out, so `list` can show
more stewards than the action targets. See
[Which stewards an action targets](#which-stewards-an-action-targets).

> **Web UI:** The fleet overview search box (Story #2726) uses the same
> selector grammar via `GET /api/v1/stewards?q=<selector>`. Results are
> fleet-wide and paginated — not limited to the currently loaded page. See
> the inline syntax hint in the search box for a quick key reference.

---

## Grammar

A selector is a space-separated sequence of terms. All terms AND together:
every steward in the result must satisfy every term. A single term is the most
common form; additional terms narrow the match set.

| Form | Matches |
|------|---------|
| `hostname` | Stewards whose hostname equals `hostname` exactly (case-insensitive) |
| `'hostname*'` | Stewards whose hostname matches the glob pattern (prefix, suffix, or arbitrary `*`) |
| `name:hostname` | Same as a bare token; explicit form of the hostname match |
| `name:'web-*'` | Explicit glob via the `name:` key |
| `id:steward-abc123` | Steward with exactly this steward ID |
| `id:abc,def,ghi` | Stewards whose ID is any of the comma-separated values (OR within `id:`) |
| `os:linux` | Stewards reporting OS `linux` (exact, case-sensitive) |
| `platform:linux` | Stewards whose DNA reports the Go operating system name `linux` (`linux`, `windows`, `darwin`; the DNA `os` value; exact, case-sensitive) |
| `arch:amd64` | Stewards whose DNA reports the Go architecture name `amd64` (`amd64`, `arm64`; the DNA `cpu_arch` value; exact, case-sensitive). A steward that has not reported it matches no `arch:` term |
| `tag:canary` | Stewards that carry the tag `canary` |
| `dna.<key>:value` | Stewards where DNA attribute `<key>` equals `value` exactly |
| `all` | Every steward in the caller's authorized tenant subtree |

**Terms that take one value.** `name:` (a bare token included), `os:`, `platform:`,
`arch:` and each `dna.<key>:` take one value. A selector that gives one of them more
than once does not parse, also when the values are equal: `name:a name:b`,
`web-01 web-02` and `dna.role:db dna.role:web` are refused, and nothing runs. Use a
glob, `id:a,b` or a tag to reach several stewards. `id:`, `tag:` and `dna.` terms with
different keys can repeat.

Every route and command that takes a selector refuses one that does not parse. The
message names the repeated term, except where the route answers with a fixed text: the
steward list with `?q=` (the web search box), a question about the fleet, the set-up of a
workflow trigger, and the step of a script run that reads its targets.

---

## Which stewards an action targets

A selector matches stewards of every status. An action then leaves out the two that
can never receive it:

- `deregistered`: the steward was decommissioned. The device comes back only as a new
  registration, with a new steward ID.
- `revoked`: the steward is permanently denied re-entry.

| Command | Deregistered and revoked stewards |
|---------|-----------------------------------|
| `cfg steward exec`, `run-command`, `run-script`, `upgrade`, `service`, `process`; `cfg job submit`; `cfg query`; `cfg workflow promote-hv-role` | Never a target. They are not in the confirmation, the signed target list or the counts |
| `cfg steward list`, `status`, `dna`, `logs`, `modules`, `move`, `decommission` | Matched like any other steward. `move` accepts a deregistered steward and refuses a revoked one |

A selector that matches only deregistered or revoked stewards, `id:<steward id>`
included, gets the answer of a selector that matches nothing: a `cfg steward` action
fails with "matched no stewards".

A steward in any other status stays a target, a `lost`, `archived` or `dormant` one
included, because it can come back. A command or a script queued for it waits until it
connects or the entry expires.

The controller applies the same rule to the API routes, a config push and a script
step of a workflow included; see
[Targets of an action](../api/rest-api.md#action-targets).

A selector on DNA, such as `os:linux`, cannot decide a steward whose stored DNA the
controller needs and cannot read. Such a steward is left out. When the answer of the
controller reports that, `cfg` prints a warning to stderr:

```
Warning: 2 stewards were left out because their stored DNA cannot be read: steward-a, steward-b
```

When the controller cannot read the tags it keeps for a steward, a `tag:` term matches the steward
only by a tag in its DNA, and a `dna.tags:` term does not match it. A steward that does not match,
but matches every term that is not on tags, has a warning of its own:

```
Warning: 1 steward was left out because its tags cannot be read: steward-c
```

`cfg steward list` shows `(DNA unreadable)` in the HOSTNAME column of a steward with unread DNA. See
[Stewards a selector could not decide](../api/rest-api.md#undecided-stewards).

---

## Bare hostname vs. glob

A bare token with no `:` is an **exact hostname match**. Globbing is
explicit and opt-in — a `*` character in the value activates `path.Match`
pattern matching:

```sh
# Exact: only the host named exactly 'web-01' (case-insensitive)
cfg steward list web-01

# Glob: any host whose name starts with 'web-'
cfg steward list 'web-*'

# Glob: any host whose name ends with '-prod'
cfg steward list '*-prod'

# Glob: any host matching 'db-?-east' (single-character wildcard)
cfg steward list 'db-?-east'
```

A bare token can only ever match zero or more hosts exactly — it never fans
out to unexpected hosts. Globbing requires an explicit `*` or `?` in the value.

A bare token shaped like a steward ID (`steward-<hex>` or
`steward-<unixnano>-<hex>`, as printed by `cfg steward list`) is an **ID
match**, equivalent to `id:<token>`. A hostname that happens to have that shape
must be written with the `name:` key to force a hostname match:

```sh
# ID match: same as id:steward-1787449304425826730-0a1b2c3d4e5f6a7b
cfg steward status steward-1787449304425826730-0a1b2c3d4e5f6a7b

# Hostname match despite the steward-ID shape
cfg steward status name:steward-abc123
```

---

## Tenant-path scoping

Prefix any selector with a tenant path followed by `/` or `\` to restrict
matching to that tenant's subtree: the named tenant and every tenant below it.
Both separators are accepted and treated identically:

```
<tenant-path>/<selector>
<tenant-path>\<selector>
```

The path is a chain of tenant IDs in which each segment is the parent of the
next. The last segment is the tenant the selector names. The chain may start at
any tenant, so these all name `client-1`, a child of `msp-a`:

| Path | Form |
|------|------|
| `client-1` | The tenant ID alone |
| `msp-a/client-1` | From a tenant above it |
| `root/msp-a/client-1` | The full path from the root, as `cfg tenant list` prints it |

```sh
# Exact hostname in a child tenant (forward slash, no quotes needed)
cfg steward list acme-corp/web-01

# Glob in a child tenant (must quote for glob)
cfg steward list 'acme-corp/web-*'

# Deep path, forward slash (equivalent on all shells)
cfg steward list msp-a/client-1/web-01

# Deep path, backslash form (must quote on bash/zsh; works unquoted in PowerShell)
cfg steward list 'msp-a\client-1\web-01'

# All stewards in a child tenant
cfg steward list acme-corp/all

# Attribute filter scoped to a child tenant
cfg steward list 'acme-corp/os:linux arch:amd64'
```

Write no space before the separator. A path that contains a space is not a tenant path:
its words read as bare hostnames, so `client-1 / name:web-01` gives `name` more than
once and is refused.

The caller must have authorization at or above the named tenant node.

**When a path is refused.** A tenant-scoped caller gets the same answer, `403`
with the code `CROSS_TENANT`, for:

- a tenant outside the caller's own subtree
- a tenant that does not exist
- a chain in which a segment is not the parent of the next (`msp-a/site-1` when
  `site-1` is a child of `client-1`)
- a path with an empty segment (`msp-a//all`)

`POST /api/v1/config/push` measures the path against the tenant of the
configuration and answers `403` with a message and no code.

If the controller cannot read the tenant hierarchy to resolve the path, the
answer is `503`. No steward is matched and nothing runs.

**Root-scoped callers.** `cfg steward list` and selector resolution leave out
stewards the caller may not read, and a path that does not resolve matches no
steward. A command that resolves its selector first therefore reports that it
matched no stewards. An API request that acts on stewards (a batch job, an
upgrade, a question about the fleet, an ad-hoc command, a config push, an operator-payload
signature) needs an active crossing into the MSP the path names, or into a
tenant below it that is the named tenant or above it. Without one, a root caller
subject to the tenant-crossing boundary gets the crossing challenge for that
MSP, whether or not the tenant below it exists. A path that starts below the MSP (`client-1/all`,
`client-1/site-1/all`) is judged on the tenant it names, the last one in the
path: the challenge when that tenant exists, `403` when it does not. A path whose
first tenant does not exist gets `403`.

A config push is first judged on the tenant of the configuration, which can give
the challenge for that tenant. After that, a path that names a tenant outside its
subtree gets `403`, whatever crossing the caller holds on the MSP the path names.

Role config selectors (`cfg role create --selector`) take no tenant path. A role
config applies to stewards of its own tenant only, so a selector that names a
tenant, the role's own included, is refused with 400. A global admin names the
role's tenant with `--tenant`. A stored role config whose selector does not parse
applies to no steward; `cfg role ls` and `cfg role show` warn about it.

---

## Per-shell quoting

| What to quote | bash / zsh | PowerShell |
|---------------|-----------|------------|
| Glob (`*`, `?` in value) | **Must quote**: `'web-*'` | **Must quote**: `'web-*'` or `"web-*"` |
| Backslash tenant separator | **Must quote**: `'acme\host'` | Unquoted works: `acme\host` |
| Forward-slash separator | Quote optional: `acme/host` works unquoted | Quote optional: `acme/host` works unquoted |
| AND composition (spaces) | **Must quote**: `'os:linux tag:prod'` | **Must quote**: `"os:linux tag:prod"` |
| Bare hostname, no special chars | Quote optional | Quote optional |
| `id:`, `os:`, `tag:`, `dna.*:` (no spaces) | Quote optional | Quote optional |

**Quick rule for bash/zsh:** quote any selector that contains `*`, `?`, `\`, or spaces.

**Quick rule for PowerShell:** quote any selector that contains `*`, `?`, or spaces.
Backslash separators work unquoted in PowerShell.

---

## AND composition

Space-separated terms narrow the match set. Every term must be satisfied:

```sh
# Linux stewards tagged 'prod'
cfg steward list 'os:linux tag:prod'

# Linux amd64 stewards in a child tenant
cfg steward list 'acme-corp/os:linux arch:amd64'

# Glob narrowed by OS
cfg steward list 'web-* os:linux'

# DNA attribute filter combined with OS
cfg steward list 'dna.role:db os:linux'

# Multiple tags (all must be present)
cfg steward list 'tag:prod tag:us-east'
```

Multi-term selectors always contain spaces and must be quoted.

---

## `--yes` behavior

`--yes` (`-y`) is a persistent flag on the `cfg steward` command tree, accepted
by every subcommand unconditionally. Its effect is limited to suppressing the
interactive confirmation prompt that appears when a **mutating** verb
(`exec`, `run-command`, `run-script`, `upgrade`, `move`, `decommission`,
`service`, `process`) is about to act on more than one steward.

**Boundaries:**

- **Read-only verbs** (`list`, `status`, `dna`, `logs`, `modules`): `--yes` is
  accepted but has no visible effect. These verbs never prompt regardless.
- **Single-match mutating runs**: no prompt, no effect from `--yes` — except
  `service ... stop` and `process ... end`, which prompt even for one steward
  (fail closed on a non-interactive stdin) unless `--yes` is given.
- **Multi-match mutating runs with `--yes`**: prompt is suppressed; the command
  proceeds immediately.
- **Multi-match mutating runs without `--yes`** on a non-interactive stdin: the
  command fails closed — "operation targets N stewards; pass --yes/-y to
  confirm, or run interactively".
- **`--yes` never suppresses errors.** A selector that matches zero stewards
  always fails immediately — "selector matched no stewards" — even when
  `--yes` is present. Zero matches is not a confirmation question; it is an
  error.

```sh
# --yes on a read-only verb: accepted, has no effect
cfg steward list os:linux --yes

# --yes skips the multi-host prompt on a mutating verb
cfg steward decommission 'tag:decom' --yes

# --yes with a 0-match selector still fails fast:
cfg steward exec nonexistent-host --command "uptime" --shell bash --yes
# → error: selector "nonexistent-host" matched no stewards
```

---

## `--json` output

Every `cfg steward` verb accepts `--json`. Multi-host output is a JSON array of
entries keyed per steward. The key format is `hostname#steward-id`; when DNA is
unavailable the key falls back to `#steward-id`.

```json
[
  {
    "key": "web-01#steward-abc123",
    "success": true,
    "payload": { "...verb-specific fields..." },
    "error": ""
  },
  {
    "key": "web-02#steward-def456",
    "success": false,
    "payload": null,
    "error": "steward def456 not found"
  }
]
```

The `payload` field is verb-specific:

| Verb | `payload` fields |
|------|-----------------|
| `status` | `data`: full steward status record. Its `compliance` holds `status`, `resources_not_applied` and `resources_not_applied_omitted`, or only `error`: `not_permitted` (without `steward:read-compliance`), `assurance_required` or `unavailable`. A controller of an earlier version sends no `compliance` |
| `dna` | DNA snapshot record |
| `modules` | Module list: the modules that own at least one resource on the steward, derived from DNA fragment authorities |
| `exec` | `exit_code`, `output`, `stderr`, `status`, `result_code`, `result_detail` — all six on every entry with a job record. `result_code` and `result_detail` are empty for a job whose steward reported a result; a non-empty `result_code` marks an outcome the controller assigned itself. With `deduplicated` nothing was queued for the job. With `refused`, `rejected` or `not_delivered` the delivery was refused and did not start the command. With `no_result` it may have run and the controller holds no result; with `expired` it waited in the queue until it expired and the controller has no record that it was sent. `result_detail` is the controller's text for the code when it has one (otherwise the reason, if any, is in `stderr`). Strings are as the controller returned them, not truncated |
| `move` | `steward_id`, `tenant_id`, `previous_tenant`, `status` |
| `decommission` | `status: "decommissioned"` |
| `upgrade`, `run-command` | `upgrade_id` or `run_id` (dispatch ID shared across all targets). A steward that `run-command --skip-offline` left out has no payload ([below](#run-command---skip-offline)) |
| `run-script` | `run_id` (shared across all targets) and `execution_id` (the workflow execution that started the run). With `--wait` also the job's `exit_code` (`null` when the script reported none: the job has a `result_code`, was cancelled or has not ended, or the script timed out or did not start), `output`, `stderr`, `status`, `result_code`, `result_detail` and, when it has one, `note`; `success` is true only for a job that ended `completed`, a device `cfg` could not list has its steward ID as `key`, and a matched steward the run has no job for has an `error` and no `payload` |

### Exit status of `exec` and `--wait`

`cfg steward exec` exits 0 only when every matched steward's job ended
`completed` and the run ended `completed`. When any job ended in another way,
a matched steward has no job record, or the run ended `failed` or
`cancelled`, it exits non-zero — after it has printed every steward's block, or
the whole `--json` array, so the output of the stewards that did complete is
never lost. The command's own exit code on the endpoint is shown in the block
and the payload; it does not become cfg's exit code.

In text mode each block shows `Exit code:` for a job whose steward reported a
result, or `Result:` with the same text as `cfg steward run-result` for a job the
controller ended or that was cancelled. A job's stderr
goes to cfg's stderr stream under `=== <key> stderr ===`, capped at 64 KB with a
truncation warning, with every control character other than newline, carriage
return and tab, and every Unicode bidirectional control, replaced by `?`.

`cfg steward run-command --wait` and `cfg steward run-script --wait` exit
non-zero when the run does not end `completed` with every job completed; the
`Status:` and `Jobs:` lines are printed first. `run-script --wait` then prints each
device's exit code, output and error text as `cfg steward run-result` does, and also
exits non-zero when the run has no job for a steward it matched. With `--json` it prints
the results as JSON when the run has ended, its progress goes to stderr, and the exit
status is the same. When the run has not ended within `--wait-timeout`, it prints no
results and exits non-zero; the run goes on.

`run-script --json` without `--wait`, and `run-command --json` with `--target`, print
the run ID and return at once without waiting, so their exit status does not reflect
the run.

### `run-command --skip-offline`

By default `cfg steward run-command` queues the command for every matched steward,
and an offline one runs it if it comes back in time. With `--skip-offline` nothing is
queued for a matched steward that is offline: its fleet status is `lost`, `dormant`,
`archived` or `registered`. A `deregistered` or `revoked` steward is offline too, but it
is [never a target](#which-stewards-an-action-targets), so it is not reported as left
out. A steward that has just lost its connection may not show `lost` yet and still gets
the command.

Each steward that was left out is named on stderr:

```
skipped web-02#steward-def456: offline, nothing was queued for it
```

With `--json` its entry has `success` false, an `error`, and no `payload`; the other
entries have `success` true and the `run_id`:

```json
[
  {
    "key": "web-01#steward-abc123",
    "success": true,
    "payload": { "run_id": "..." }
  },
  {
    "key": "web-02#steward-def456",
    "success": false,
    "error": "skipped: the steward is offline; nothing was queued for it"
  }
]
```

A steward that was left out does not make the command fail, and `--wait` does not wait
for it. When every matched steward is offline, no run is created and the command exits
non-zero with `NO_CONNECTED_TARGETS`. `exec` has no such option, and `run-script`
refuses it.

---

## Worked examples

### Preview before acting

```sh
# See which stewards match before running a mutating command. An action leaves out
# the ones whose STATUS is deregistered or revoked.
cfg steward list 'os:linux tag:prod'
cfg steward list 'acme-corp/web-*'
cfg steward list msp-a/client-1/all
```

### Target by hostname

```sh
# Single host — exact match, no quotes needed
cfg steward status web-01

# DNA for a host in a child tenant
cfg steward dna acme-corp/web-01

# Fan out to all hosts starting with 'db-' (glob must be quoted)
cfg steward status 'db-*'

# What the controller holds of the log of a specific host, newest 50 entries
cfg steward logs web-01 --tail 50
```

### Target by attribute

```sh
# All Linux stewards
cfg steward list os:linux

# Linux amd64 stewards
cfg steward list 'os:linux arch:amd64'

# Stewards with a specific DNA attribute
cfg steward list 'dna.role:db'

# Stewards carrying a tag
cfg steward list 'tag:canary'

# Modules loaded by all stewards in a child tenant
cfg steward modules 'acme-corp/os:linux'
```

### Tenant-path scoping

```sh
# All stewards in a child tenant
cfg steward list acme-corp/all

# Status for a specific host in a deeply-nested tenant
cfg steward status msp-a/client-1/web-01

# Upgrade all Linux stewards in a child tenant
cfg steward upgrade 'acme-corp/os:linux' --version v0.5.12 --yes
```

### Mutating verbs with confirmation

```sh
# Single-host exec — no confirmation prompt
cfg steward exec web-01 --command "hostname" --shell bash

# Multi-host exec with explicit confirmation skip
cfg steward exec 'os:linux' --command "uname -r" --shell bash --yes

# Move a glob match to another tenant
cfg steward move 'acme-corp/web-*' --to-tenant acme-corp/us-east --yes

# Decommission stewards matching a tag, with JSON output
cfg steward decommission 'tag:decom' --yes --json

# Run an exact library script version on every matched steward
cfg steward run-script --target 'os:linux tag:prod' --script disk-cleanup --version 1.2.0 --yes

# Restart a service on every matched steward (prompts: more than one match)
cfg steward service 'tag:print' restart --name spooler --justification "stuck queue"

# End a process on one steward (prompts: end always asks)
cfg steward process web-01 end --pid 4120 --image notepad.exe --justification "hung"
```

`run-script` requires `--version`: the exact library version to run, in the form
`major.minor.patch` or `major.minor.patch-prerelease`. It names no "latest", so a
version published after you chose one never runs in its place. Without `--version`
the command fails before it sends any request.

`run-script` runs the one-step workflow of a script version a person published with a tap
(`script-run-<script id>`; see
[Running a library script now](workflows.md#running-a-library-script-now)). Its
`--target` selects stewards inside the run tenant only: a selector that names a
tenant (`acme-corp/web-01`) is refused before any request. Name a child tenant with
`--tenant acme-corp --target web-01`; the confirmation count is then resolved inside
that tenant. `--skip-offline` is not available for a library script. With `--json`
each entry's payload carries the `run_id` and the workflow `execution_id`.

Publish the version first with `cfg script publish <file> --id <id> --version <version>
--shell <shell> --platform <platform>`, or with **Publish a script version** on the web
Scripts page; `run-script` names the command when the version is not published. A steward that is not locked runs the version only with a detached signature
from a key it trusts, made with `rsa-sha256`, `rsa-sha512`, `ecdsa-sha256` or
`ecdsa-sha384`. A PowerShell file signed only with Authenticode counts as unsigned. See
[Publishing a script version](workflows.md#publishing-a-script-version).

`service <selector> <start|stop|restart> --name <service>` and
`process <selector> <end|suspend|resume> --pid <n> --image <name>` sign one
operator envelope per matched steward and print a result per steward. Both
require `--justification`; `--wait-timeout` (default 90s) bounds the wait for each
steward's result. See the
[operator guide](../deployment/cfg-operator-guide.md#acting-on-a-service-or-process).
