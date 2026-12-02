# ADR-026: Reboot Windows — device-scoped reboot gating with tenant inheritance and structured schedules

**Status:** Accepted (2026-07-22)

**Deciders:** Founder + Architecture session (2026-07-22)

**Amended:** 2026-11-16 — [Amendment 1](#amendment-1-2026-11-16--window-scope-and-override):
the window governs autonomous user-impacting actions (v1 gates OS reboots; an action's author
may opt other user-impacting actions in), and interactive operator-console actions may
override it under a distinct permission plus an audit event. Decisions 1 and 6 are rewritten
in place.

**Amended:** 2026-11-24 — [Amendment 2](#amendment-2-2026-11-24--who-the-window-governs):
whether a person is in the loop decides how the window applies. Scheduled and triggered
scripts and workflows, and calls made under an agent identity, are governed by the window. A
person's action from `cfg` or the web console obeys the window unless the person asks for the
override explicitly. Remote shell is not gated. Decision 6 is rewritten in place.

**Related:** [ADR-016](016-steward-module-foundation.md) (module foundation — every module that can reboot a host consults this gate). [ADR-006](006-module-packaging-and-distribution.md) (module packaging — the gate is a steward-side capability, not a per-module reimplementation). [ADR-022](022-entity-graph-model-and-access-contract.md) / [ADR-023](023-entity-graph-storage-shape.md) (entity graph — a guest VM is a first-class device/asset, which this ADR depends on for VM-scoped windows). Epic #2898 (implements this ADR). The `patch` stdlib module (`features/modules/stdlib/patch`) whose fail-open window gate this ADR replaces.

---

## Context

CFGMS has no mechanism to gate reboots to declared time windows. The `patch` module accepted a `maintenance.window` field that silently did nothing until #2892 closed the noop by rejecting the field at validation. Every module that causes a reboot — `patch`, `hyperv.vm` power-cycles, driver installs — fires at any hour. MSPs cannot promise a client that servers only reboot inside an agreed window.

The design was settled in a founder + architecture session on 2026-07-22. This ADR records those decisions as the authoritative reference. Epic #2898 is the implementation plan; Stories #2975–#2979 and future stories in that epic all cite this document.

### The gate exists in name only, and it fails open

CFGMS already has the *shape* of a reboot/maintenance gate, but it does nothing in production:

- `pkg/maintenance` **does not exist** — there is no central provider for windows.
- The only gate is a `WindowManager` interface local to the patch module
  (`features/modules/stdlib/patch/types.go:293`: `CanReboot`, `CanPerformMaintenance`,
  `GetNextWindow`, `IsInWindow`).
- Its **only implementation is test-only** — `InMemoryWindowManager` lives in
  `features/modules/stdlib/patch/inmemory_window_manager_test.go:47`. No production code
  constructs a `WindowManager`, so `m.windowManager` is `nil` on every real steward.
- The gate **fails open, twice**. `PatchModule.isInMaintenanceWindow`
  (`module.go:397-411`) and `canReboot` (`module.go:415-426`) each `return true` when the
  manager is `nil` *and* when the check errors:

  ```go
  if m.windowManager == nil {
      return true // "backwards compatibility"
  }
  inWindow, err := m.windowManager.IsInWindow(ctx, m.deviceID)
  if err != nil {
      // logs a warning, then:
      return true
  }
  ```

The net effect: **a declared reboot window silently permits every reboot, at any time.**
An operator who configures a window gets no protection and no error — the worst kind of
security control, one that looks present and isn't.

### The existing schedule model can't express real cadences

The only window type today is `TimeWindow` (`features/modules/stdlib/patch/upgrade.go:107-116`):
a `DaysOfWeek []int` list plus a start, scoped to Windows *version upgrades* only. It cannot
express **"the second Tuesday of each month"** — the shape of most vendor patch cadences —
because a day-of-week list has no ordinal-within-month concept. Standard 5-field cron has the
same gap. Any real reboot policy needs to name *"the nth weekday of the month."*

### Two words hid two different concepts each

- **"Maintenance window"** conflated reboot gating with everything else a maintenance pass
  might do (drift apply, config push). Those have different risk profiles and shouldn't share
  one gate.
- **"local"** (as in the workflow scheduler's timezone default) concealed **device** (an
  endpoint's own zone) versus **tenant default** (an MSP-account-level policy, inherited by
  descendants). Resolving "local" to the controller host's clock is wrong for a multi-tenant
  SaaS and disagrees across HA nodes.

### Threat-model framing

Per the CFGMS threat model, rarely-touched settings should *bound the blast radius* of admin
or controller compromise. A reboot is one of the highest-disruption declarative actions on a
fleet. The window is exactly such a bound — but only if it fails **closed** and cannot be
bypassed by a compromised admin through a convenient override on the declarative path.

---

## Decisions

### Decision 1 — Name and scope: `reboot_window`, autonomous user-impacting actions

The policy is named `reboot_window`. It governs **autonomous user-impacting actions**. v1 gates
**OS reboots** — not drift apply, not config-push fanout. An action's author may opt other
user-impacting actions (for example restarting a user-facing app during an upgrade) into the
window. The module-consult mechanism is general (every module checks the window before
rebooting); the v1 policy is reboots.

### Decision 2 — Device-scoped; a guest VM is a device

One window per device, governing all activity on it. The Hyper-V host has its own window; each
guest VM has its own. `hyperv.vm` operations that power-cycle a guest consult **the guest's**
window. A stewardless VM's window is evaluated by the Hyper-V host's steward on the guest's
behalf. This is why the guest must be a first-class device/asset in the entity graph
(ADR-022/023). A forced guest power-cycle (e.g., `Set-VM -MemoryStartupBytes`, which requires
the guest off) counts as a reboot and is gated.

### Decision 3 — Inheritance: cascade with free override, controlled by permission + audit

Windows cascade down the tenant tree (root MSP default → children inherit). A child may
override **in either direction** — looser *or* tighter patch cadence. The control is a distinct
edit permission plus an audit event keyed to the cfg resource id — not a narrow-only lattice.

The founder's decisive counter-example: a client that needs *tighter* patching — say Monday
**and** Thursday weekly — expresses it through **more frequent** windows. A "narrower-only"
rule rejects that as "wider." "Narrower" is ill-defined because window **duration** and patch
**cadence** move in opposite directions: more windows can mean more reboots but each smaller.
The lattice can't encode the operator's intent; a permissioned, audited override can.

### Decision 4 — Timezone: `device` vs tenant default

The word "local" is retired. Resolution order: explicit timezone on the window → tenant default
(inherited) → `device` (endpoint's own zone). This same model repairs the workflow-trigger
scheduler (tenant default → UTC, not controller-host local; tenant default is *data*, so HA
nodes agree by construction). The `timezone` field in the schema is the window-level explicit
value only; empty means "not set at this level."

### Decision 5 — Notation: structured YAML, not cron

Cron cannot express "nth weekday of month" (vendor patch cadences) and names an instant, not
an interval. The schema uses `start`/`end` (makes DST handling a non-question) and
`after: {weekday, nth}` / `before: {weekday, nth}` anchors so the top-level `weekday:` always
names the day the window opens. No new Go module dependency. Semantics are anchored to RFC 5545
(RRULE) for the plain cases; the anchored `after:`/`before:` case is a deliberate,
more-legible divergence. A **midnight-wrap** predicate is required (a window may open before
and close after midnight).

### Decision 6 — Whether a person is in the loop decides how the window applies

Whether a person is in the loop decides how the window applies, not which tool runs the
action.

- **Declarative policy** (modules, convergence) obeys the window. It has no override.
- **Scheduled and triggered scripts and workflows.** A script or workflow that runs on a
  schedule or a trigger with no person in the loop is autonomous. The window governs it when
  it reboots a device or runs an action that its author opted in.
- **Agent identities.** A call made under an agent identity is autonomous, and the window
  governs it. An agent identity cannot use the override. The controller tells an agent from a
  person by the kind of identity. Where the controller cannot tell, the call is treated as a
  person's action. Hardware-bound credentials are not required as proof that a caller is a
  person.
- **A person's action from `cfg` or the web console** obeys the window by default. To act
  outside the window, the person must hold the distinct override permission, ask for the
  override explicitly, and leave an audit event. In `cfg`, the explicit request is the flag
  `--override-reboot-window`, one name on every verb that can act outside the window.
  `--yes` / `-y` and `--force` are not this flag. In the web console, it is a check box in the
  action's own dialog, off by default, with no second prompt and no typed word. The check box
  is shown every time the action is started, not only when a target is outside its window at
  that moment.
- **Remote shell** is not gated by the window. Its own authorization, a passkey tap for each
  session and its audit govern it.

The window is evaluated when the action runs on each endpoint, not when the person starts it.
Two choices are made when a person starts an action, and both stay with that action for every
endpoint it reaches, whenever it reaches it: the override (asked for, or not), and what to do
with offline devices (skip them, or run when they come back online). An override does not
lapse with time. An action started without the override follows the window on each endpoint
when it runs there.

The resolved window is exposed as a readable value in script/workflow context.

Having no override on the declarative path is a **security decision**, not an ergonomics
oversight: such an override is precisely the bypass a compromised or phished admin would reach
for. Not building it removes that bypass surface from the declarative path, consistent with
bounding admin-compromise blast radius. The same bound covers unattended scripts and
workflows: a pushed workflow cannot disrupt a fleet at any hour. Remote shell does not bypass
this bound: each session needs a fresh passkey tap from a person, so a shell always has a
person in the loop and cannot run unattended.


### Sequencing

Not urgent — there is no production fleet yet, so the fail-open gate is not currently exposing
anyone. It sequences **behind** the Entity Graph program (ADR-022/023, epics
#2851/#2852/#2853/#2854), which supplies "VMs as first-class assets" that Decision 2 depends
on. The gate must, however, be **replaced with a fail-closed implementation** as part of that
work — the current fail-open behavior must not survive into production.

---

## Schema (authoritative)

```yaml
reboot_window:
  timezone: device             # omit to inherit tenant default; or an IANA zone e.g. "America/Chicago"
  schedules:
    - freq: monthly
      weekday: thursday        # the day the window OPENS
      after: { weekday: tuesday, nth: 2 }   # anchor; nth: -1 = last; before: also valid
      start: "02:00"
      end: "04:00"
    - freq: monthly
      weekday: thursday
      nth: 2                   # plain case: the 2nd Thursday
      start: "02:00"
      end: "06:00"
    - freq: weekly
      days: [saturday, sunday]
      start: "01:00"
      end: "06:00"
```

Field notes:
- `timezone`: empty = not set (inherit); `"device"` = use device's own zone; any IANA tz string = use that zone.
- `freq`: `"monthly"` or `"weekly"`.
- `weekday` (monthly): the day the window **opens** — always present for `freq: monthly`.
- `days` (weekly): list of weekday names — valid only with `freq: weekly`.
- `nth` (monthly): the Nth occurrence of `weekday` in the month. `-1` = last occurrence.
- `after` / `before` (monthly): anchor the window to the first occurrence of `weekday` after/before the Nth occurrence of the anchor weekday.
- `start` / `end`: 24h clock strings (`"HH:MM"`). `end: "24:00"` means end-of-day.

---

## Evaluation semantics (authoritative)

```
if end > start:   inWindow = start <= now.time <= end
else:             inWindow = now.time >= start || now.time <= end   # window wraps midnight
```

- The day selector applies to the **start** day.
- `end: "24:00"` = end-of-day (the window never wraps midnight in this case).
- For a midnight-wrapping window (`start > end`): if `now.time >= start`, check that today is the scheduled start day; if `now.time <= end`, check that yesterday was the scheduled start day.
- DST: `start`/`end` are wall-clock times, not durations, so DST falls out correctly. A window whose entire span falls inside a spring-forward skipped hour never opens that day — emit a **validation-time warning** (not an error). This cannot affect a normal multi-hour window.

---

## Validation rules (authoritative)

1. `nth` and `after`/`before` are mutually exclusive. With `freq: monthly` + `weekday:`, exactly one of `nth`, `after`, or `before` must be present.
2. `after`, `before`, and `nth` are valid **only** with `freq: monthly`. `days:` is valid **only** with `freq: weekly`.
3. **Same-weekday rule:** if the top-level `weekday:` equals the `after:` anchor weekday, the resolution is `anchor + 7 days` (after = strictly later). For `before:`, same weekday resolves to `anchor - 7 days`.
4. Offsets crossing a month boundary (e.g., the Thursday `after` the last Tuesday of January falls in February) are legal and well-defined — the anchor is an occurrence, not a calendar constraint.
5. Timezone must be empty, `"device"`, or a valid IANA timezone string; any other value is a validation error.
6. `start` and `end` must be valid `"HH:MM"` strings (or `"24:00"` for `end` only).

---

## Out of Scope

- **Gating anything other than reboots** — other user-impacting actions enter by author opt-in (Decision 1), not through this epic.
- **Cluster-aware reboot concurrency** (min-nodes-up, max-concurrent) — tracked in roadmap as "Cluster-Aware Patching."
- **`Remove-VMSwitch -Force`** and other non-reboot guest disruption — named known gap.
- **workflow-trigger scheduler DST/timezone fix** — surfaced during design, tracked separately.

---

## Consequences

### Positive

- A declared window becomes a real, fail-closed control.
- Every module has a single, testable check before rebooting.
- Multi-tenant inheritance and per-device override match how MSPs actually run patch cadences.
- VM windows work even for stewardless guests.
- No declarative bypass for a compromised admin.
- The `nth weekday` expression maps directly to vendor patch cadences (e.g., "second Tuesday" Patch Tuesday windows).
- No new Go module dependency; pure standard library.
- DST-safe by construction (`start`/`end` are wall-clock, not duration-based).

### Negative

- Requires a new central provider (`pkg/maintenance`), a structured-schedule parser with
  ordinal-weekday + midnight-wrap semantics, a resolver implementing
  `explicit → tenant default → device` with cascade/override, and rewiring the patch module's
  gate from fail-open to fail-closed. The Hyper-V module must evaluate a guest's window on the
  host steward.
- Monthly anchor computation is more complex than cron.
- Tenants that need per-device timezone resolution must wait for Story 2 (cascade + resolution).

### Migration

The patch module's `WindowManager` fail-open branches (`module.go:399, 416`) are replaced; a
`nil` manager or a check error must **deny** the reboot (fail closed), not allow it.
`TimeWindow`'s day-list model is superseded by the structured schema.

### Neutral

- Cron is explicitly rejected for this use case; the schema is purpose-built and not general-purpose.

---

## Alternatives Considered

### Cron expression syntax

Rejected. Cron cannot express "nth weekday of month," the primary use case (Patch Tuesday —
second Tuesday of the month). Cron also names an instant, not an interval, complicating
`start`/`end` semantics. No Go cron library in the dependency tree; adding one for this would
be disproportionate.

### Duration-based windows (start + duration)

Rejected. Duration makes DST ambiguous (does "2 hours" include or exclude the skipped hour?).
`start`/`end` wall-clock makes this a non-question.

### `before:` / `after:` as relative day offsets

Rejected. Named weekday + nth is more readable and maps directly to how MSPs express their
patch windows ("first Thursday after Patch Tuesday").

### Narrower-only override (lattice semantics)

Rejected: "narrower" is ill-defined when duration and cadence move oppositely; it rejects
legitimate tighter-cadence intent. Replaced by permissioned, audited free override.

### One "maintenance window" gating reboots, drift apply, and config push together

Rejected: conflates controls with different risk profiles. A general mechanism with a narrow v1
policy, widened only by author opt-in (Decision 1), keeps the gate's semantics stable.

### An emergency "reboot now" override on the declarative path

Rejected: it is the exact bypass an admin-compromise threat would use. A person's action from
`cfg` or the web console provides the escape, under a distinct permission, an explicit request
and an audit event (Decision 6).

---

## Amendment 1 (2026-11-16) — Window scope and override

**Status:** Accepted · **Deciders:** Founder · **Amends:** Decisions 1 and 6

The founder decided what the window governs and what may act outside it (statement of
2026-11-15, decision recorded 2026-11-16). Decisions 1 and 6 above are rewritten in place and
state the current rule. This section records what changed.

### A1.1 — Decision 1: scope

- **Previously:** `reboot_window` gated "OS reboots only". Any future widening was to be a
  separate window type alongside `reboot_window`, never a redefinition of a deployed field.
- **Now:** the window governs autonomous user-impacting actions; v1 gates OS reboots; an
  action's author may opt other user-impacting actions (for example restarting a user-facing
  app during an upgrade) into the window.

### A1.2 — Decision 6: override

- **Previously:** "No emergency override, by design". The declarative path had no way to
  ignore the window, and imperative paths (scripts, workflows, `cfg` CLI, remote shell) were
  ungated.
- **Now:** no override for declarative policy; interactive operator-console actions may
  override under a distinct permission plus an audit event.

"Override" in Decision 6 means acting outside the window. It is a different thing from the
cascade override of Decision 3, where a child tenant replaces the window it inherits.

### A1.3 — Why

The window exists to govern autonomous user-impacting actions: what configured policy does on
its own. An app upgrade that forces a user-facing app to restart is such an action, so its
author can keep it inside the window. An action that an operator runs from the console is not
autonomous, so it may override the window, under permission and audit.

### A1.4 — What this amendment does not decide

The amendment sets the rule for declarative policy and for interactive operator-console
actions. It takes no position on whether scripts, workflows, the `cfg` CLI or remote shell
count as operator-console actions, or on how the window applies to them otherwise.
[Amendment 2](#amendment-2-2026-11-24--who-the-window-governs) decides these points.

### A1.5 — Text aligned with the amended decisions

- Context, threat-model framing: the closing sentence now names an override on the
  declarative path as the bypass to exclude.
- Out of Scope, first entry: gating beyond reboots comes by author opt-in, where it named a
  future second window type.
- Alternatives Considered, the single "maintenance window" entry: the closing sentence now
  names author opt-in, where it named additional window types.
- Alternatives Considered, the declarative "reboot now" entry: the closing sentence now names
  interactive operator-console actions, where it said imperative paths already provide the
  escape.

### A1.6 — Unchanged

Decisions 2 to 5, the schema, the evaluation semantics and the validation rules: device scope
(a guest VM is a device), cascade with permissioned override, timezone resolution and the
structured YAML schedule.

---

## Amendment 2 (2026-11-24) — Who the window governs

**Status:** Accepted · **Deciders:** Founder · **Amends:** Decision 6

The founder decided how the window applies to scripts, workflows, agent identities, actions a
person starts from `cfg` or the web console, and remote shell (decisions of 2026-11-22,
2026-11-23 and 2026-11-24). Decision 6 above is rewritten in place and states the current
rule. This section records what changed.

### A2.1 — The test

- **Previously:** the original Decision 6 said imperative paths (scripts, workflows, `cfg`
  CLI, remote shell) were ungated. Amendment 1 set the rule for declarative policy and for
  interactive operator-console actions, and took no position on the imperative paths.
- **Now:** whether a person is in the loop decides how the window applies, not which tool runs
  the action. The rule that imperative paths are ungated does not hold.

### A2.2 — Scripts, workflows and agent identities

- **Previously:** ungated (original Decision 6); no position (Amendment 1).
- **Now:** a script or workflow that runs on a schedule or a trigger with no person in the
  loop is autonomous, and so is a call made under an agent identity. The window governs both.
  The controller tells an agent from a person by the kind of identity; where it cannot tell,
  the call is treated as a person's action.

### A2.3 — A person's action from `cfg` or the web console

- **Previously:** interactive operator-console actions may override the window under a
  distinct permission plus an audit event (Amendment 1).
- **Now:** such an action obeys the window by default. Acting outside it needs the permission,
  an explicit request (`--override-reboot-window` in `cfg`; a check box, shown every time, in
  the web console) and an audit event.

### A2.4 — Remote shell

- **Previously:** ungated (original Decision 6); no position (Amendment 1).
- **Now:** not gated by the window. Its own authorization, a passkey tap for each session and
  its audit govern it.

### A2.5 — Late runs

- **Previously:** not stated.
- **Now:** the window is evaluated when the action runs on each endpoint. The override choice
  and the offline-device choice stay with the action for every endpoint it reaches, whenever
  it reaches it. An override does not lapse with time.

### A2.6 — Why

The window exists to govern autonomous user-impacting actions (A1.3). A person acting in the
moment exercises judgment and is accountable through permission and audit; an unattended run
is not. The kind of identity is the signal the controller can trust without requiring
hardware-bound credentials, which cannot be forced on the expected customer base. Acting
outside the window must be a choice the person makes, not a result of the permissions the
person holds, so the override is an explicit request. A shell always has a person in the loop,
and most shells are opened during the work day, outside most windows; gating shell would give
nearly every technician the override permission and empty it of meaning. The check box is
shown every time because the time an action runs on an endpoint is not known when it is
started.

### A2.7 — Unchanged

Decisions 1 to 5, the schema, the evaluation semantics and the validation rules.
