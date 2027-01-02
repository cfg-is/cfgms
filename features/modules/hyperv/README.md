# Hyper-V Module

**Kind:** steward

Hyper-V management for CFGMS. Manages VMs, virtual switches, and (read-only)
failover-cluster state on the Windows Server host the steward runs on. The
module is a **steward** module: it runs in-process on the Hyper-V host's own
steward and drives Hyper-V through a persistent in-host PowerShell host
(`psHostTransport`) — a long-lived `powershell.exe` subprocess on the local
host. It is **not** an outpost module and does **not** manage remote hosts. The
in-host PS host is the only transport. A config that still asks for the removed
remote transport (by `transport` value or by its leftover connection keys) fails
in `Configure` with an error that names the removal; no other transport is tried.

## Purpose and scope

The Hyper-V module provides desired-state management of Hyper-V resources on the
Windows Server host the steward runs on, and emits whole-domain Hyper-V inventory
DNA — cluster membership, VM inventory, and vSwitch inventory — unconditionally,
with no `hyperv.*` resource declared (story #2891, ADR-024).

### Whole-domain observation (declaration-independent)

On any Hyper-V host where the module is active, the steward emits Hyper-V domain
DNA best-effort, regardless of whether any `hyperv.*` resource is declared:

- **Cluster membership:** every cluster member — not only the CNO owner — emits
  `cluster:<name>` DNA including `member_nodes`. This is sourced from
  `Get-Cluster` with no `-Name` filter (self-discovery), run locally on the
  member. No `hyperv.cluster` resource needs to be declared for this to happen;
  the emission is fully decoupled from `hyperv.cluster` reconciliation.
- **VM inventory:** all VMs visible to `Get-VM` are enumerated and reported,
  including identity-claim attributes (VM GUID and per-adapter MAC addresses)
  used as entity-graph join keys (ADR-022 §3).
- **vSwitch inventory:** all virtual switches visible to `Get-VMSwitch` are
  enumerated and reported.

This observe path is **read-only** (enumerate + `Get`-equivalent, never `Set`),
uses `-ErrorAction SilentlyContinue` on anything absent, and is independent of
convergence. See ADR-024 for the observation-vs-convergence design rationale.

### Convergence (declared resources)

The module also enables CFGMS to create, start, stop, resize, and remove virtual
machines, configure virtual switches, and read failover-cluster topology and
ownership — all by invoking host-native Hyper-V / Failover-Clustering PowerShell
cmdlets through the in-host `psHostTransport`. A VM's network connection is
declared on the VM itself (`switch_name`); the module converges its adapters to
match. No user-supplied value is ever composed into script text. Each call
writes its values to a per-call JSON args file (UTF-8, created with a generated
temp name and removed when the call ends), and the only script text sent to
PowerShell is the fixed `Cfgms-Invoke -Verb '<verb>' -ArgsFile '<path>'`, where
the verb is a constant from the module's dispatch table. `Cfgms-Invoke` parses
the file as JSON, refuses any value that is not a string, number or boolean, and
binds the values to the verb's named, typed parameters, so PowerShell never
parses a value as code. Integer parameters are parsed in Go first; a value that
is not an integer is refused before PowerShell runs.

The module's scope includes:

- **VM lifecycle**: create (`New-VM`), start (`Start-VM`), stop (`Stop-VM`), remove (`Remove-VM`)
- **VM resize**: update CPU count (`Set-VMProcessor`) and startup memory (`Set-VM -MemoryStartupBytes`) on stopped VMs
- **Virtual switches**: create and remove External, Internal, and Private vSwitches
- **VM networking**: declared on the VM (`switch_name`); the module connects the VM's adapter to the named switch

Out of scope: Hyper-V role installation, storage pool management, live migration, replication policies. Steward-on-host wiring and controller dispatch wiring are delivered by epic #1790 (see `docs/operations/hyperv-host-onboarding.md`).

## Configuration options

The module accepts the following configuration options via `Configure(cfg)`:

| Option | Type | Required | Description |
|--------|------|----------|-------------|
| `transport` | string | No | `ps-host` (the default and only value). Any other value fails in `Configure`. |
| `tenant_id` | string | No | Tenant identifier recorded on audit events and DNA (not used to alter host-side resource names) |
| `steward_id` | string | No | Steward identifier for audit records (defaults to `<tenantID>/hyperv`) |
| `audit_manager` | `*audit.Manager` | No | Audit manager for recording Hyper-V operations |
| `cluster_name` | string | No | Failover-cluster **scope cap** (S5): the single cluster this steward is permitted to read. When set, `Get("cluster:<name>")` and the ownership helper reject any other cluster name with `ErrClusterNotDeclared` **before** touching the transport. Empty disables the cap. |
| `cluster_role_names` | list of strings | No | Bounds the set of clustered VM role names in scope (S5). |

VM resource configuration fields (`vm:<name>`):

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `memory_mb` | integer | Yes (create) | Startup memory in MiB |
| `cpu_count` | integer | Yes (create) | Number of virtual processors |
| `vhd_path` | string | Yes (create) | Absolute Windows path to VHD/VHDX. A file that is already there stops the create of a VM. For the exceptions see [An existing file at `vhd_path`](#an-existing-file-at-vhd_path). |
| `switch_name` | string or list | Yes (create) | The VM's full desired network. One switch name (back-compat) or a list of switch names (multi-NIC). Converged declaratively. |
| `generation` | integer | No | VM generation (`1` or `2`; omit for default `2`) |
| `state` | string | No | Desired state: `running`, `stopped`, or `absent` |
| `source` | object | No | ISO boot-provisioning parameters. When present, the module provisions the OS from install media. See [VM provisioning from install media](#vm-provisioning-from-install-media). |

The `source` block (present only when provisioning a VM from install media):

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `source.image` | string | One of `image`/`iso` (linux) | Absolute Windows path to a **cloud image** (`.raw` or `.vhdx`) on the Hyper-V host (e.g. `C:\images\debian-13-generic-amd64.raw`). Selects the **cloud-init** path (the default/recommended Linux path): the module prepares the VM's boot disk from this image and delivers enrollment via a NoCloud `CIDATA` seed — no boot-media repack, Secure Boot intact. Ignored for `os_family: windows`. See [Linux provisioning: cloud-init](#linux-provisioning-cloud-init-default). |
| `source.iso` | string | Yes (windows); legacy (linux) | Absolute Windows path to the installation ISO on the Hyper-V host (e.g. `C:\ISO\server.iso`). Required for `os_family: windows` (autounattend). For `os_family: linux` it selects the legacy netinst + preseed path (use `image` instead unless you specifically need ISO install). Never repacked or re-signed. |
| `source.resize_gb` | integer | No | Cloud-init path only: grow the converted boot disk to this many GB (cloud-init `growpart` expands the root filesystem on first boot). `0`/omitted leaves the image at its native size. |
| `source.os_family` | string | Yes | Installer family: `linux` or `windows`. Selects the answer-file format and the Gen2 secure-boot template. |
| `source.unattend` | string | No | Reference to a stored unattended-install profile as a `profile://<name>` URI. Omit to use the built-in default profile for the media kind (`debian-cloudinit-base` for a linux cloud image, `debian-12-base` for a linux ISO, `windows-server-default` for windows). |
| `source.edition` | string | No | Windows only: the exact image name the autounattend `ImageInstall` step selects (the `/IMAGE/NAME` value, e.g. `Windows Server 2025 SERVERSTANDARD`). Omit to use the built-in default. |
| `source.completion` | object | No | How the module detects provisioning succeeded. `completion.mode` accepts only `steward-registration` (the v1 value); `completion.timeout` is a Go duration string (e.g. `60m`) bounding the wait. |
| `source.on_existing` | string | No | Behaviour when the VM already exists. `never` (default) leaves an existing VM untouched; `recreate` is an explicit opt-in to destroy and re-provision. It replaces a disk at `vhd_path` only when the provisioning record names it. See [An existing file at `vhd_path`](#an-existing-file-at-vhd_path). |

## Usage examples

The resource type is selected via the `module` field as `hyperv.<type>`
(`hyperv.vm`, `hyperv.vswitch`). The `name` field is the plain object name
(strict `[a-zA-Z0-9_-]`). The steward executor translates `module: hyperv.vm`
+ `name: web-01` into the module's internal `vm:web-01` resource ID.

### Create and start a VM

```yaml
- name: web-01
  module: hyperv.vm
  config:
    memory_mb: 4096
    cpu_count: 2
    vhd_path: C:\VMs\web-01.vhdx
    switch_name: External
    generation: 2
    state: running
```

### Stop a VM

```yaml
- name: web-01
  module: hyperv.vm
  config:
    state: stopped
```

### Resize an existing VM (stop → resize → start)

```yaml
- name: web-01
  module: hyperv.vm
  config:
    cpu_count: 4
    memory_mb: 8192
    state: running
```

### Highly-available (clustered) VM

Add an optional `ha_role` block to register the VM as a clustered HA role on a
failover cluster. `ha_role` is **fully convergent on every path** (#2372): it
promotes a freshly-created VM, an already-existing VM (on the next converge),
and a source-provisioned VM (during provisioning finalize) — and **removing**
the block demotes the VM (the clustered role is removed; the VM is never
touched, so no destructive opt-in is needed). Registration and demotion reuse
the **CNO ownership gate** and **existence idempotency** — mutations run exactly
once cluster-wide and a non-owner node is a no-op. Standalone (non-HA) VMs omit
`ha_role` and behave exactly as before. This is the **single surface** for VM
cluster-role membership — see *Single surface* under the cluster section below;
promote/demote drift detection requires the module-level `cluster_name` scope
cap. The primary VHDX lives on a Cluster Shared Volume
(`C:\ClusterStorage\...`) so it is reachable from every node — required for real
failover.

```yaml
- name: ci-runner-01
  module: hyperv.vm
  config:
    memory_mb: 8192
    cpu_count: 4
    # Primary VHDX on a Cluster Shared Volume — reachable from every cluster node.
    vhd_path: C:\ClusterStorage\CSV01\ci-runner-01.vhdx
    switch_name: External
    generation: 2
    state: running
    ha_role:
      # Must equal the module-level cluster_name scope cap.
      cluster_name: lab-hv
      # Optional cluster resource-group name; defaults to the VM name.
      resource_group_name: ci-runner-01
```

> **CSV seed-dir constraint.** When `vhd_path` is on a Cluster Shared Volume, the
> module-level **`seed_dir`** (configure-time) must be set and **host-local** —
> not under `C:\ClusterStorage\`. A CSV (or empty) seed directory would hang the
> provisioning build, so the resource is rejected at validate time with
> `ErrInvalidHARoleSeedDir`. Set `seed_dir` to a per-node path such as
> `C:\ProgramData\cfgms\seed`.

> **VM configuration files must also be on cluster storage** —
> `Add-ClusterVirtualMachineRole` refuses a VM whose configuration lives on
> non-clustered storage. Since #2411 this is satisfied **by config alone**: the
> directory of the declared `vhd_path` is the VM's storage home (see
> *Declarative storage location* below), so a VM declared with a CSV `vhd_path`
> plus `ha_role` is created with its configuration files on the CSV and reaches
> clustered-role membership with **zero operator steps**. A pre-existing VM
> whose configuration sits elsewhere converges the same way: the module detects
> the location drift and performs a live storage migration, then completes the
> registration on a subsequent converge.

#### Owner-gated lifecycle convergence (#2422)

For an `ha_role` VM, the module gates **all** lifecycle convergence — power
state, CPU/memory resize, NIC reconcile, and the #2411 storage-move — on cluster
**role ownership**: it runs only on the node that `Get-ClusterGroup` currently
reports as the role's owner. On every convergence tick the module reads the
per-role owner map and, if the map affirmatively names a **different** node as
the VM's owner, takes **no** lifecycle action and goes quiet (the skip is audited
as `vm-lifecycle-skip-not-owner`).

This matters most **immediately after a failover**. When the cluster moves a role
from node A to node B, node A's local `Get-VM` view may transiently still show
the VM. Without the owner gate, node A's next convergence cycle could issue
power/resize/NIC calls against a VM the cluster has already reassigned. The gate
makes the previous owner go quiet and lets the **new** owner converge — even in
the window where local `Get-VM` visibility lags cluster-role ownership.

A **missing** owner-map entry (the role is not registered anywhere yet) does
**not** skip: local possession decides. This is the first-time promote of an
existing standalone VM to `ha_role` — the node that holds the VM locally proceeds
so the promote path can register the role. Standalone (non-HA) VMs are wholly
unaffected: the owner check is never invoked and no cluster query is issued.

A transient owner-probe failure is **fail-safe-quiet** — the module skips that
cycle (logs a warning, no error) and retries on the next tick, rather than either
blocking a legitimate owner or letting a non-owner act. This deliberately differs
from the first-creation CNO gate (#2421), which fails loud: that call happens
once, at create time; the owner gate runs on every tick of every existing HA VM,
where a hard error would spam the steward's error state on a known-transient
condition.

#### Promote procedure (founder ruling 2026-07-08)

Promoting an **existing standalone** VM to `ha_role` is done on the host that
owns the VM **first**: add the `ha_role` block to the VM's definition in **that
host's steward config**. Only after the role is registered does the definition
move from the steward config into the **cluster config** (the cascade). Moving an
unpromoted-but-existing VM's definition straight into the cluster config is
**unsupported** — the cluster-wide existence gate (#2420) cannot see a VM that is
not yet a registered role on any node, so no node would ever create or adopt it.

#### One-reporter rule (#2418)

The node currently hosting an `ha_role` is the **sole reporter** of the VM's
observed state. A non-hosting member's `Get("vm:<name>")` returns `state: absent`
with `HARole` populated and no other VM object fields, and its `Set` path is a
no-op (audited as `vm-set-skip-hosted-elsewhere`, #2420). One logical VM, one
reporter — a precursor to ADR-017's shared typed entity identity (A1.2).

### Declarative storage location (#2411)

The directory containing the declared `vhd_path` is the VM's **home** — its
configuration files, checkpoints, smart-paging files, and virtual disks all
belong there. There is no separate config key:

- **Create:** `New-VM` receives `-Path <dir(vhd_path)>` and the create path
  homes the configuration files at exactly `dir(vhd_path)` — a fresh VM starts
  with zero location drift.
- **Converge:** changing `vhd_path`'s directory on an existing VM (or a VM
  whose configuration files sit outside the home) starts a **live,
  non-destructive `Move-VMStorage`** migration: configuration + checkpoints +
  smart paging + all attached disks, each landing at `home\<its current file
  name>` — for the primary disk that is exactly the declared `vhd_path` in the
  normal case where the file name matches. The move works on running and
  stopped VMs; the VM is **never stopped, deleted, or recreated** by this path.
- **Async:** the migration can run for minutes-to-hours, so it is dispatched as
  a detached process and tracked through a durable move record (the #2371
  record machinery). Converge cycles observing an in-flight move are cheap
  no-ops (never a duplicate dispatch); completion is judged by re-observing the
  VM's location; a move in flight survives a steward restart.
- **Safety:** a free-space preflight on the destination volume (CSV mounts
  resolved) fails the move loudly *before* dispatch when the disks won't fit.
  A failed or interrupted migration leaves the VM running at its original
  location (Hyper-V semantics), surfaces the error on the record, and the next
  converge retries — bounded to one attempt per converge cycle.
- **Observed state:** `Get`/DNA report the VM's configuration-file location as
  `configuration_location` (observed-only; the desired location is always
  derived from `vhd_path`).

Limitations: location convergence is **directory-level** — `Move-VMStorage`
refuses a destination whose file name differs from the source, so renaming a
VHD file via `vhd_path` does not converge (recreate or rename out-of-band
instead; a checkpointed VM's current `.avhdx` likewise keeps its name and
moves directory-wise). Cross-host migration (`Move-VM` between cluster nodes)
and per-disk differential placement (multiple VHDs on different volumes) are
out of scope; secondary disks follow the primary into the home directory.

### Checkpoints and `vhd_path` (#2626)

A VM **checkpoint** layers a differencing disk (`.avhdx`) as the VM's *active*
disk; the configured base `.vhdx` becomes the read-only **root** of the parent
chain. The VM is therefore still running on its configured disk — a checkpoint is
a layer, not a replacement.

`Get` reflects this: it resolves the active disk to the **root of its parent
chain** (walking `Get-VHD.ParentPath`) and reports that as `vhd_path`. So a
checkpointed VM whose chain root is the declared `.vhdx` reports **no
`vhd_path` drift** — checkpoints do not make a VM non-compliant with its disk
declaration. A VM whose chain root genuinely differs from the declared path still
drifts (real drift preserved).

Checkpoints are surfaced as **observed-only DNA**: `checkpoint_count` appears on
the `Get`/DNA surface but is absent from the managed fields, so it is *visible*
fleet-wide yet never counts as drift. Declaratively *managing* checkpoints
(policy-driven merge-to-clean) is a separate, opt-in capability — see below.

### Declarative checkpoint policy (#2627)

A VM may **declare a checkpoint policy** the module converges to — true
self-healing to a clean checkpoint state. It is **opt-in**: with no `checkpoints`
block the module stays observe-only (the #2626 default above — checkpoints are
reported as DNA and never touched).

Cleanup is **merge-only**. `Remove-VMSnapshot` folds a checkpoint's differencing
disk (`.avhdx`) into its parent, committing that data upward — it flattens the
chain **without reverting** the VM's current running state. Reverting
(`Restore-VMSnapshot`, destructive) is deliberately **out of scope** and is never
issued.

The `checkpoints` block (a top-level key of the resource `config:`, alongside
`memory_mb`, `vhd_path`, etc.):

```yaml
resources:
  - name: db-vm
    module: hyperv.vm
    config:
      memory_mb: 4096
      vhd_path: "C:\\VMs\\db-vm.vhdx"
      state: running
      checkpoints:
        policy: retain   # none | retain
        max: 3           # retain the newest N; 0 (or policy: none) = merge all
        max_age: 168h    # retain checkpoints younger than this Go duration
```

Semantics:

| Declaration | Effect |
|---|---|
| *(no `checkpoints` block)* | **Observe-only** — checkpoints reported as DNA, never merged (#2626 default). |
| `policy: none` **or** `max: 0` | **Merge all** — "this VM should have no checkpoints." |
| `policy: retain`, `max: N` | Retain the newest **N**, merge the rest (oldest-first). |
| `policy: retain`, `max_age: D` | Retain checkpoints younger than **D**, merge the older ones. |
| `max`/`max_age` set with no `policy` | Implicit `retain` (a bound with no policy means retain-with-bound). |
| `max` **and** `max_age` together | A checkpoint is retained only if it satisfies **both** bounds; anything violating either is merged. |
| `policy: retain` with **neither** `max` nor `max_age` | **Invalid config** (`ErrInvalidCheckpointPolicy`) — indistinguishable from observe-only, so rejected fail-closed rather than silently no-op. |

Merges always run **oldest-first** (from the base of the chain upward). Because
`Remove-VMSnapshot` is a non-destructive merge, the VM's current state and data
are preserved; only the stray checkpoint layers are collapsed.

Convergence trigger (drift-free at steady state): the authored `checkpoints`
block is a managed config key, so it is compared against what `Get` reports.
`Get` is **policy-aware** — it evaluates the live checkpoint set against the
declared policy and **echoes the block back only when the VM already complies**.
So a compliant VM reports the block that matches desired (no drift), while a VM
with stray checkpoints omits it (drift → reconcile → merge → compliant next
cycle). A VM with no `checkpoints` block has no managed key to compare, so
opting out costs nothing. This mirrors the observed-block pattern the `ha_role`
setting already uses, and means a compliant checkpointed VM does **not** report
false drift every cycle. (For a `max_age` policy, `Get` issues one extra
read-only `Get-VMSnapshot` to judge per-checkpoint ages; `none`/`max` policies
are judged from the observed count with no extra call.)

### Create an external virtual switch

```yaml
- name: External-Switch
  module: hyperv.vswitch
  config:
    switch_type: external
    net_adapter_name: Ethernet0
    state: present
```

## VM provisioning from install media

Adding a `source` block to a `hyperv.vm` resource turns a bare hypervisor into a
managed endpoint: the module creates the VM, attaches the install ISO and an
unattended answer file, powers the VM on, and lets the OS install unattended.
Provisioning is a declarative extension of the existing `hyperv.vm` resource —
there is no separate imperative "provision" verb, and there is exactly one way to
make a VM (ADR-009). Convergence makes the declared VM exist; the OS install is an
implementation detail inside the create path.

### Existence-gating (safety invariant)

The `source` block is acted on **only when the VM does not exist by name** on the
host. Health and bootability are never the trigger. This is the single most
important safety property of the feature:

- VM **absent** → provision from `source`.
- VM **exists** (and has no in-progress provisioning record of ours) → `source`
  is **inert**; the existing VM is never touched, resized, or rebuilt.
- VM **exists but broken / won't boot** → surfaced as `degraded`; the module
  **does not** delete-and-rebuild a VM just because it is unhealthy.
- Destroying and re-provisioning an existing VM is **explicit opt-in** only, via
  `source.on_existing: recreate` (default `never`). The default convergence path
  can never destroy a VM.

To distinguish "my own incomplete provisioning attempt" from "a real existing
VM", the module keeps a per-VM **provisioning record** (the state machine below).
The module destroys a VM only when the declaration asks for it (`state: absent` or
`on_existing: recreate`).

### An existing file at `vhd_path`

The create of a VM does not overwrite or remove a virtual disk file that can hold
data. The one exception is `on_existing: recreate`, for the disk of the VM that it
replaces. Before the module makes anything from `source`, it looks at each path that
the create needs:

| File | Needed for |
|------|----------|
| `vhd_path` | every VM |
| `<name of vhd_path>.fixed.vhd`, next to the disk. It is removed when the disk is made from it. | a raw cloud image |
| `cfgms-seed-<vm-name>.vhdx`, in `seed_dir` or next to the disk | a linux source. A recreate also looks for the one of the old VM. |

A file at one of these paths that is not covered below stops the create. The error
names the file, and no VM, no seed disk and no cluster role is made. To go on, use
another `vhd_path`, or move or remove the file by hand; the next convergence cycle
then creates the VM. A seed disk file has to be moved or removed: with `seed_dir` set,
its path does not depend on `vhd_path`. `vhd_path` itself cannot have the
file name of the VM's seed disk. The create also leaves a file alone that appears after
this first look, but what the create has made by then stays. When the volume of a path is
not available, the create stops as well.

So the create is also refused for:

- a disk that `state: absent` has left. `state: absent` removes the VM and keeps its
  disk, so a new declaration at the same `vhd_path` is refused;
- the disk of a VM that was started and then removed outside CFGMS, also during the
  install. An `ha_role` VM whose cluster role is still registered counts as one on
  another host: the module makes nothing and reports no error.

**Do not keep a file of your own at the seed disk path.** The seed disk can hold a join
token, so its clean-up goes by the file name: when the install completes, on
`state: absent`, and 24 hours after the last change of the provisioning record,
whatever is at that path is deleted.

Two kinds of files are replaced:

- **A file that this VM's own create made and that holds no data of a guest**: the
  half-made disk of a failed attempt from which no VM was started, the temporary file
  and the seed disk. The provisioning record claims each of these files before it is
  made. Afterwards it notes the creation time of the file, and for the disk and the
  temporary file also the last write time and the size. A file that does not have
  these values is not replaced. When the module could not note them, for example
  because the steward stopped, the claim is good only for a file that was created
  within two minutes and last written within ten minutes of it. (Windows can give a new
  file the creation time of one that was just removed from its path; that time counts
  too.) The disk and the temporary file are also kept when a VM on this host has the file
  as a disk, or as a parent of a disk or checkpoint, and when a checkpoint disk
  (`<name>_<GUID>.avhdx`) that is not older than the file is next to it. When the module
  cannot find this out, the create stops with an error.
  The claim on the disk ends before CFGMS starts the VM, when the module sees the VM
  running, and after a storage move.
- **The old disk, with `on_existing: recreate`**: the file at `vhd_path`, when the
  provisioning record names it and it is the first disk of the VM that is removed. Any
  other file that stops the create is found *before* the VM is removed. When a rebuild
  stops after the VM was removed, the next convergence cycle goes on with it while
  `on_existing` is still `recreate`. When the steward itself stops while it removes the
  VM, the old disk is refused afterwards.

A provisioning record that an earlier build wrote names no disk and no seed disk. A
rebuild of such a VM at the same `vhd_path` is refused; use another `vhd_path`, and
remove a seed disk file that is left.

For an `ha_role` VM on a Cluster Shared Volume the hosts share the record. A host
replaces the half-made disk of another host only when the attempt there has failed
before its VM was made, and it does not go on with a rebuild that another host began.
When a rebuild stops after the VM was removed, the cluster role can still be registered.
The module then takes the VM for one on another host and makes nothing until the role is
removed by hand.

The record follows the disk: after a rename (`old_name`) it still names the file, and
after a storage move that CFGMS made it names the file at the new place. When `ha_role`
is added to a VM on a Cluster Shared Volume, the host that has the VM takes the record
to the [shared volume](#cluster-visible-provisioning-record-for-ha_role-vms-2447-adr-009-a14-option-a)
before it registers the cluster role. When `ha_role` is removed, the record stays there
and the module no longer reads it: a rebuild at the same `vhd_path` is then refused,
before the VM is removed. So rebuild such a VM while `ha_role` is still declared, or use
another `vhd_path` and remove a seed disk file that is left.

On a Cluster Shared Volume, a new try finds the files of a failed create only when
`ha_role` is as it was. When `ha_role` was added or removed in between and no VM is there,
the new try stops at each file that the failed create left at a path it needs: the disk,
the temporary file and the seed disk. The error names them. Move or remove them by hand;
the next convergence cycle then creates the VM.

A VM that never had a `source` block has no provisioning record, so its create is refused
by any file at `vhd_path`.

### Provisioning state machine

The module advances the provisioning record **one step per convergence cycle** —
it never blocks the convergence loop on a multi-minute install. A controller
restart or a slow install simply resumes from the recorded state.

```
absent ── create VM + disks + NICs, attach install ISO + seed VHDX ──▶ creating
creating ── power on ──▶ installing ── (unattended install runs) ──▶ finalizing
finalizing ── (detach seed, first boot, steward registers) ──▶ ready

installing ── timeout / install marker = fail ──▶ failed
existing-but-unhealthy real VM ──────────────────────────────────▶ degraded
```

| State | Meaning |
|-------|---------|
| `absent` | No VM exists by this name; `source` will provision it. The record of a create is in this state while the VM and its disk are made. |
| `creating` | VM, disks, and NICs created; install ISO + seed VHDX attached; secure-boot template selected (Gen2). |
| `installing` | VM powered on; the unattended OS install is running inside the guest. |
| `finalizing` | Install judged complete; the seed VHDX is detached so the answer file is gone on subsequent boots; the guest's first boot installs and enrolls the steward. |
| `ready` | The provisioned VM's steward has registered with the controller. |
| `failed` | The install exceeded `completion.timeout`, or a host-side provisioning step failed. |
| `degraded` | An existing real VM is unhealthy; the module surfaces this and takes no destructive action. |

When the VM is made, but its seed or install media or its first start fails, later cycles
repeat these steps on the same VM, with new seed media. `source.retry_max` is the number of
tries in all, the first one included (3 when not set; 0 also means one try). After the last
one the VM stays off and the resource reports the last error. With `on_existing: recreate`
each cycle makes the VM again instead.

**`ready` is determined controller-side.** The `hyperv` module runs on the
*host's* steward, which cannot see the controller's registry. The host-side module
therefore advances the record only as far as `finalizing` (OS installed, seed
detached, first boot underway). The transition to `ready` is made by the
controller-side completion reconciler when a newly-registered steward's mTLS CN
matches the **correlation identity** baked into the rendered answer file. The
provisioning record carries this correlation value; the controller also flips the
record to `failed` when `completion.timeout` elapses with no matching registration.

### Cluster-visible provisioning record for `ha_role` VMs (#2447, ADR-009 A1.4 Option A)

For a standalone VM the provisioning record is **host-local** — it lives only on
the node doing the install. For an `ha_role` VM whose primary VHD is on a Cluster
Shared Volume, the record is instead **cluster-visible**: it is persisted as JSON
beside the VM's VHD at

```
<dir(vhd_path)>\.cfgms-provision\<vm_name>.json
```

Because the CSV is mounted on **every** member node, this record is readable
across the cluster. That closes a mid-provision failover window: if the CNO owner
fails over **while an install is in flight**, the new owner's convergence reads
the non-terminal record (`creating`/`installing`/`finalizing`) on the shared CSV,
recognises the role as an in-progress attempt owned elsewhere, and
**surfaces-and-waits** — it issues no `New-VM` and audits the skip as
`vm-provision-skip-in-progress-elsewhere`. Without the shared record the new owner
would see an absent VM with no local record and create a **duplicate** — exactly
the failure Option A prevents. There is **no auto-resume** of another node's
attempt; surface-and-wait is the only behavior on an unattributable in-progress
record.

Routing is automatic and scoped: only `ha_role`+CSV VMs use the CSV store; every
other VM keeps the configured host-local store, unchanged. When `ha_role` is added to
a VM that exists, the host that has the VM takes the record from its host-local store to
the CSV before it registers the role, unless a record of another node is there. The
record is written
crash-safely (temp file + atomic rename) so a failover reading it mid-write never
observes a truncated record. Reads of the **cluster-visible** record are
**fail-loud** — if it cannot be read, creation does not proceed while the cluster
record state is unknown. A host-local record that cannot be read stops the creation
too, because the record decides which existing files may be replaced. (Cluster-visible ≠ controller-visible: the
controller-side completion reconciler still reads its own store — that wiring is a
separate, pre-existing concern.)

### How the answer file is delivered (host-native seed VHDX)

The unattended answer file is delivered on a **secondary VHDX seed disk** attached
to the VM, built on the Hyper-V host with native cmdlets only (`New-VHD` →
`Mount-VHD` → `Format-Volume` → copy), then detached at `finalizing`. The seed is
a FAT32 volume labelled `CFGMS_SEED` created next to the VM's primary VHD
(`<vhd-dir>\cfgms-seed-<vm-name>.vhdx`).

- Windows Setup auto-discovers `autounattend.xml` from the root of attached
  removable media; debian-installer reads `preseed.cfg` from the labelled seed
  volume.
- The seed VHDX works on **both Gen1 and Gen2** VMs (no floppy needed). For Gen2,
  the secure-boot template is selected by `os_family` (`MicrosoftWindows` for
  windows, `MicrosoftUEFICertificateAuthority` for linux); Gen1 has no secure boot.
- The create replaces a file at the seed path only when it is this VM's own; the
  clean-up of the seed goes by the file name. See [An existing file at `vhd_path`](#an-existing-file-at-vhd_path).
- **The install ISO is never repacked or re-signed.** It is attached as-is from
  its host path. Repacking signed UEFI boot media breaks the boot chain.

### Linux provisioning: cloud-init (default)

For Linux, the **default and recommended** path boots a prebuilt **cloud image**
(`source.image`) and enrols via **cloud-init**, rather than running a netinst
installer. This is how Linux VMs are idiomatically provisioned on every cloud and
hypervisor, and it sidesteps the netinst constraint that the kernel command line
(the only way to point an installer at a preseed) can only be set by repacking the
boot media — which breaks the signed shim under Secure Boot.

How it works (all host-native — no `qemu-img`, no `xorriso`, no WSL, no external
tool added to the host):

1. **Boot disk from the cloud image.** A `.raw` cloud image is wrapped with a
   fixed-VHD footer and converted to a dynamic VHDX with the Hyper-V `Convert-VHD`
   cmdlet (a `.vhd`/`.vhdx` image is converted/copied directly), optionally grown
   with `source.resize_gb`. The cloud image's **signed bootloader is never
   modified**, so Secure Boot stays on (Gen2 uses the
   `MicrosoftUEFICertificateAuthority` template).
2. **Enrollment via a NoCloud `CIDATA` seed.** A small FAT32 VHDX labelled
   `CIDATA` carrying `user-data` + `meta-data` (plus the steward binary and the
   controller CA) is attached as a data disk. cloud-init **auto-detects the
   `CIDATA` volume by label on first boot — no kernel command line, no boot-media
   repack.** Its `user-data` `runcmd` (list/exec form only — no shell-string
   composition) copies the `regtoken` file from the seed volume to a root-only path and runs
   `cfgms-steward install --regtoken-file … --controller-ca … --fingerprint
   …`, which on a live system stages the binary (launcher-managed), writes the
   systemd unit, and starts enrollment.
3. The seed is detached at `finalizing`; the OS disk is the first boot device.

**Host prerequisite:** the cloud image (`source.image`) must already be on the
host, exactly like an ISO — stage it with the `file` module or out of band. Debian
publishes suitable **generic** cloud images (`.raw`) at
`https://cloud.debian.org/images/cloud/<release>/latest/` (use the `generic`
variant, which ships cloud-init — **not** the `nocloud` variant, which has no
cloud-init). No ISO-builder, no Linux toolchain, and no answer-file repack are
required on the host.

```yaml
- name: stw-lin-01
  module: hyperv.vm
  config:
    generation: 2
    cpu_count: 2
    memory_mb: 2048
    vhd_path: C:\VMs\stw-lin-01.vhdx                          # the converted boot disk
    switch_name: HVSwitch_1G
    state: running
    seed_dir: C:\cfgms-seeds                                  # local (non-CSV) seed dir
    source:
      image: C:\images\debian-13-generic-amd64.raw           # cloud image; signed bootloader untouched
      os_family: linux                                        # selects cloud-init + UEFI-CA template
      resize_gb: 20                                           # grow rootfs on first boot (optional)
      unattend: profile://debian-cloudinit-base               # omit to use the built-in default
      completion:
        mode: steward-registration                            # the only v1 mode
        timeout: 60m
      on_existing: never                                       # default; never destroys an existing VM
```

The enrollment join token and CA fingerprint are supplied via the module's
controller-synced config (`enroll_token`, `enroll_ca_fingerprint`), and the
steward binary + CA are staged from `enroll_steward_path` / `enroll_ca_path` (the
linux steward built for the guest). For a launcher-managed (push-upgradeable)
guest steward, also set `enroll_launcher_path` to the host path of
`cfgms-steward-launcher` — it is staged alongside the steward and the guest install
requires it. See [ADR-009](../../../docs/architecture/decisions/009-hyperv-vm-provisioning-from-install-media.md).

Enrollment source paths (`enroll_steward_path`, `enroll_launcher_path`, `enroll_ca_path`) must be local absolute drive-letter paths (`X:\...`); UNC paths, relative paths, `..` segments and the wildcard characters `* ? [ ]` are rejected at config-apply. Immediately before staging, each must be a regular file (not a symlink or reparse point) of the expected type: the CA file must contain only PEM `CERTIFICATE` blocks, and the steward and launcher files must begin with a PE (`MZ`) or ELF header. A failed check fails provisioning without copying anything; the error names the config key only.

Optional provisioning-debug config:

| Key | Purpose |
|-----|---------|
| `enroll_launcher_path` | Host path to `cfgms-steward-launcher`, staged onto the seed so the guest performs a launcher-managed (push-upgradeable) install. |
| `debug_ssh_authorized_key` | An SSH **public** key added to a provisioned Linux guest's `authorized_keys` so an operator can log in and diagnose a failed enrollment. Public key only (not a secret); omit to disable (production default). Must be a single-line `ssh-<type> <base64> [comment]` value — a newline or other character outside the allowlist is rejected at config-apply, since the value is interpolated into a cloud-config YAML list item. |

### Annotated Linux example (legacy netinst ISO + preseed)

The netinst + preseed path remains available for air-gapped or ISO-only sites that
cannot use a cloud image. Set `source.iso` (instead of `source.image`) for a linux
source to select it. It uses a `CFGMS_SEED` preseed seed VHDX and the install ISO
attached as a DVD; the ISO is never repacked or re-signed.

```yaml
- name: stw-lin-01
  module: hyperv.vm
  config:
    generation: 2
    cpu_count: 2
    memory_mb: 4096
    vhd_path: C:\ClusterStorage\CSV01\stw-lin-01.vhdx
    switch_name: HVSwitch_1G
    state: running
    source:
      iso: C:\ClusterStorage\CSV01\iso\debian-12.iso   # host path; never repacked
      os_family: linux                                  # with iso (not image) → preseed + UEFI-CA template
      unattend: profile://debian-12-base                # omit to use the built-in default
      completion:
        mode: steward-registration                      # the only v1 mode
        timeout: 45m
      on_existing: never                                 # default; never destroys an existing VM
```

### Annotated Windows example (Windows Server, autounattend)

```yaml
- name: stw-win-01
  module: hyperv.vm
  config:
    generation: 2
    cpu_count: 4
    memory_mb: 6144
    vhd_path: C:\ClusterStorage\CSV01\stw-win-01.vhdx
    switch_name: HVSwitch_1G
    state: running
    source:
      iso: C:\ClusterStorage\CSV01\iso\windows-server-2025.iso  # host path; never repacked
      os_family: windows                                         # selects autounattend + Windows template
      unattend: profile://windows-server-default                 # omit to use the built-in default
      completion:
        mode: steward-registration
        timeout: 60m
      on_existing: never
```

In both examples, `unattend` may be omitted entirely — the module then uses the
built-in default profile for the `os_family`. Operators add new OS editions,
locales, or enrollment variants by authoring a stored profile and referencing it
here, with **no Go code change**. See
[Adding an unattended-install profile without code changes](../../../docs/operations/hyperv-profile-authoring.md).

Profiles are authored, listed, shown, and deleted with `cfg hyperv profile`
(Issue #3785):

```sh
cfg hyperv profile create debian-12-acme-corp --file profile.yaml
cfg hyperv profile ls
cfg hyperv profile show debian-12-acme-corp
cfg hyperv profile delete debian-12-acme-corp
```

Because a stored profile is rendered and executed as **root** by cloud-init/
preseed at guest first boot, `create` and `delete` require an admin session at
strong assurance with a fresh user-presence proof, and the profile is validated
server-side (name, `answer_format`, that `template` parses, and a size cap)
before it is ever stored.

### Install media staging is out of scope

`source.iso` is a path on the Hyper-V host (typically on a CSV). Getting the ISO
onto the host is not this module's concern — an operator stages it, or a
declarative `file` module resource does. This module adds no controller blob
store, large-object transfer, or ISO distribution path.

## Known limitations

1. **CPU/memory resize requires a stopped VM** — Hyper-V does not support hot-resize. The module handles this automatically: when `state: running` with a resize, it stops the VM, resizes, then starts it. A brief outage occurs during this sequence.
2. **Generation is fixed at creation** — VM generation cannot be changed after the VM is created.
3. **VHD path is immutable** — The virtual disk path is set at creation and cannot be changed via this module.
4. **Windows only** — The PowerShell host requires Windows. On other platforms `Configure` returns an unsupported-platform error naming the Hyper-V module.
5. **Integration tests require a live host** — Unit tests use a test implementation of the host-command interface; full end-to-end validation requires `CFGMS_HYPERV_LIVE_PS=1` on a Hyper-V host.
6. **Install media is a host path** — `source.iso` must already exist on the Hyper-V host (typically on a CSV). This module does not download, copy, or distribute ISOs; stage them with the `file` module or out of band. The ISO is attached as-is and is never repacked or re-signed.
7. **No host ISO-builder dependency for the seed** — the unattended answer file is delivered on a host-native VHDX seed disk built with `New-VHD`/`Mount-VHD`/`Format-Volume` (present with the Hyper-V + Storage roles the host already runs), so it needs **no** `oscdimg.exe` (Windows ADK) or `mkisofs` on the host. If you choose to author a profile that ships its answer file via a secondary ISO instead of the VHDX seed, building that ISO on the host would require `oscdimg.exe` or `mkisofs` — neither is present on a stock Hyper-V host, which is why the VHDX seed is the supported mechanism.
8. **Windows enrollment `.ppkg` must be pre-signed** — the Windows path applies a provisioning package (`.ppkg`) at first logon for steward enrollment. The package is referenced by host path (via a secret key) and must be signed ahead of time; this module does not sign `.ppkg` artifacts. An unsigned/self-signed package is acceptable only for lab/dogfood under `module_trust.mode: bypass`.
9. **Provisioning advances one step per convergence cycle** — a long-running OS install does not block the convergence loop. The host-side module advances only as far as `finalizing`; the `ready` transition is controller-side.
10. **A `max_age` checkpoint policy costs one extra read per convergence (#2627)** — judging age-based compliance needs per-checkpoint creation times, so a VM with a `max_age` policy issues one additional read-only `Get-VMSnapshot` in `Get` each cycle. `none`/`max` policies add no extra call (judged from the observed checkpoint count). Checkpoint reconciliation is opt-in, so VMs with no `checkpoints` block are unaffected.

## Host detection

The module activates only on hosts where Hyper-V is actually present, and cleanly declines work on hosts where it isn't. This avoids two failure modes the M2 epic explicitly calls out: a steward on a Linux host crashing when a config pushes a `module: hyperv` resource at it, and a misconfigured `%PATH%` on a Windows host tricking the detector into running Hyper-V cmdlets that don't exist.

### Detection on Windows

1. The detector invokes `powershell.exe` via the absolute path `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`. It never resolves `powershell.exe` through `%PATH%`. Without this, a directory writable by the steward's service account that appears earlier on `%PATH%` than `System32` could host a `powershell.exe` shim that exits 0 with empty output — bypassing the detection gate. The absolute-path resolution closes that bypass.
2. The cmdlet run is `Get-VMHost | ConvertTo-Json`. A successful exit code on its own is not sufficient: the detector parses the JSON output and requires a non-empty `Name` field (the host's own hostname, as reported by Hyper-V). Empty or unparseable stdout is treated as "not a Hyper-V host." This is defense-in-depth against the same shim-bypass scenario, and also fails closed against a degraded Hyper-V install whose cmdlet returns a stub object.
3. Cmdlet-not-found and access-denied errors are classified as soft failures and return `(false, nil)` — the module declines work on those hosts rather than crashing.
4. Positive detection is cached for 5 minutes at the detector level. Negative results are not cached at the detector level. The module wraps the detector with a second 5-minute positive-result cache (`checkDetection` in `module.go`) so that operations within a single steward run don't re-invoke PowerShell on every Set/Get call. A host that gains the Hyper-V role mid-operation is picked up after the longer of the two caches expires.

### Behavior on non-Hyper-V hosts (including all Linux and macOS)

`Get` and `Set` short-circuit at the detection gate and return `ErrHostNotHyperV`. Before returning, both methods emit a structured warning via `slog`:

```
hyperv: declining resource — host is not a Hyper-V host  resource_id=vm:web-01
```

The `resource_id` is sanitised via `logging.SanitizeLogValue()` to defend against log-injection payloads in attacker-controlled resource names. The module does not panic, does not call into the host transport, and does not invoke any Hyper-V cmdlet — operators reading the steward log can immediately see which resource was declined and why.

## Service Account Requirements

The steward service account on the Hyper-V host (LocalSystem for the standard install) needs Hyper-V administration rights, i.e. membership in the **Hyper-V Administrators** local group or equivalent. Domain Admin is not required and must not be granted — follow the principle of least privilege. The module takes no credentials and reads no SecretStore keys for host access.

## Constructor

```go
import "github.com/cfgis/cfgms/features/modules/hyperv"

// New creates a module instance. detector implements HypervDetector to check
// whether Hyper-V is available on the target host. Pass nil during initial
// wiring; full detection is added in a later story.
m := hyperv.New(detector)
```

The module must have a SecretStore injected and be configured before use:

```go
m.(modules.SecretStoreInjectable).SetSecretStore(store)
m.(modules.Configurable).Configure(cfg)
```

## Resource ID Formats

In fleet config, resources select their type via `module: hyperv.<type>` and
carry a plain `name`. Internally the module's `Get`/`Set` receive a typed
resource ID string built by the steward executor:

| `module` | `name` + config | Internal resource ID | Operation |
|----------|-----------------|----------------------|-----------|
| `hyperv.vm` | `name: web-01` | `vm:web-01` | Virtual machine management (create, start, stop, remove) |
| `hyperv.vswitch` | `name: External-Switch` | `vswitch:External-Switch` | Virtual switch management (create External/Internal/Private, remove) |
| `hyperv.cluster` | `name: lab-hv` | `cluster:lab-hv` | Failover-cluster state: `Get` (read-only) member nodes, CNO owner, per-role owners, CSV paths; `Set` clustered VM roles (CNO-gated create + `allow_destructive` removal) |

### VM networking (declarative, multi-NIC)

A VM's full desired network is declared on the VM itself via `switch_name`,
which accepts either a single switch name (the common case) or a list:

```yaml
# Single NIC (back-compat — behaves exactly as before)
- name: web-01
  module: hyperv.vm
  config:
    switch_name: External
    # ...

# Multi-NIC — one adapter per switch in the list
- name: db-01
  module: hyperv.vm
  config:
    switch_name:
      - External
      - Storage
    # ...
```

On every convergence the module reads all of the VM's network adapters and
reconciles them to the desired set:

- a switch in the list with no connected adapter → a new adapter is connected
  (`Add-VMNetworkAdapter`);
- a connected adapter on a switch not in the list → that adapter is removed
  (`Remove-VMNetworkAdapter`);
- when the connected set already equals the desired set, no PowerShell mutation
  runs and drift reports no network change (idempotent).

At create time `New-VM -SwitchName <first>` connects the primary adapter and
each additional switch in the list connects one more adapter. This declarative
model is the replacement for the removed standalone `vmattach` resource
(detach / multi-NIC / reattach — #1903, #2021). If `switch_name` is omitted the
module leaves the VM's existing adapters untouched (it never implicitly strips a
VM down to zero NICs).

## Failover cluster

`hyperv.cluster` exposes and manages the state of a Windows Server **failover
cluster** the host is a member of. `Get` is read-only (member nodes, CNO owner,
per-role owners, CSV paths); `Set` manages **clustered VM roles** — clustering an
existing VM as a highly-available role and (gated) removing one. Cluster
**formation** (`New-Cluster`, `Add-ClusterNode`, `Remove-ClusterNode`, quorum)
remains out of scope. The module reads and writes cluster state by invoking the
host-native Failover-Clustering cmdlets through the in-host `psHostTransport`;
every cluster and role name travels in the per-call JSON args file described
under Convergence, never composed into PowerShell text.

`Get("cluster:<name>")` returns a `ClusterStatus` whose observed fields are:

| Field (`AsMap` key) | Meaning |
|---------------------|---------|
| `name` | The cluster (CNO) name. |
| `member_nodes` | The cluster's member node names (`Get-ClusterNode`). |
| `cno_owner_node` | The node currently owning the core *Cluster Group* (the CNO). Empty when the CNO has no current owner (transient failover). |
| `resource_owner` | Map of each clustered VM role group → its current owner node (`Get-ClusterGroup` where `GroupType -eq 'VirtualMachine'`). |
| `csv_paths` | Cluster Shared Volume friendly volume paths (`Get-ClusterSharedVolume`). |

The four read-only cmdlets the module invokes — `Get-Cluster`,
`Get-ClusterNode`, `Get-ClusterGroup`, and `Get-ClusterSharedVolume` — plus the
two write cmdlets `Add-ClusterVirtualMachineRole` and `Remove-ClusterResource`
(S2) are declared in `module.yaml`'s `behavioral_envelope`. No cluster-formation
cmdlet (`New-Cluster`/`Add-ClusterNode`/`Remove-ClusterNode`/quorum) is declared.

### Single surface: VM cluster-role membership lives on `hyperv.vm` (#2372)

**All VM-scoped settings — including promoting a VM to a clustered HA role and
demoting it back — are `hyperv.vm` settings.** `hyperv.cluster` never creates or
removes VM roles; there is exactly one config surface:

- **Promote:** declare `ha_role:` on the vm resource. Convergent on **every**
  path — a plain-lifecycle create, an already-existing VM (registered on the
  next converge), and a source-provisioned VM (registered during finalize, no
  later than the record's `finalizing` transition).
- **Demote:** remove `ha_role:` from the vm resource. The clustered role is
  removed; **the VM itself is never touched**. Because demotion is role-only,
  it needs no separate destructive opt-in — it converges by default.
- **Idempotent both ways:** an already-registered member is not re-added; an
  already-standalone VM is not re-removed. An *already configured / already
  exists* error from `Add-ClusterVirtualMachineRole` (a post-failover
  existence-check↔Add race) is normalised to `nil`; every other PS error
  surfaces.
- **CNO gate (S1) unchanged:** only the CNO-owner node mutates; a non-owner
  records an *ownership-gated-skip* audit event and returns `nil` —
  coordination, not authorization.
- **Moving a registered VM to a different cluster in one step is undefined** —
  demote first (remove `ha_role`), converge, then promote with the new cluster.

#### Cluster-wide existence gate (#2420)

The identical `hyperv.vm` resource with `ha_role` cascades to **every** member
steward of the cluster, so a steward will routinely converge a VM that is
locally absent (`Get-VM` miss) simply because a *different* node hosts it. The
existence gate closes the duplicate-VM window this creates:

- When the VM is locally absent **and** the clustered role it names is already
  registered cluster-wide (owned by **any** node — the `Get` membership probe
  reports this even for locally-absent VMs), `Set` takes **no create action at
  all**: no `New-VM`, no source provisioning. It records a
  `vm-set-skip-hosted-elsewhere` audit event and converges as a no-op.
- The gate keys on the role's **existence**, not its owner — a non-hosting
  steward never needs to know who hosts the VM, only that someone does.
  (Owner-side creation of a cluster-wide-missing role is the CNO-owner
  creation gate below, #2421.)
- A transient membership-probe failure degrades to "no role observed" for that
  cycle (unchanged from #2372): the gate simply cannot fire, and the pre-#2420
  create logic — whose clustered-role registration is still CNO-gated and
  existence-idempotent — applies for that cycle. The probe retries on the next
  converge; no new error-path behavior is introduced.
- Non-HA VMs (`ha_role` absent) are untouched: a locally-absent standalone VM
  is created exactly as before.

#### CNO-owner creation gate (#2421)

The existence gate answers "someone already hosts this role — don't create".
Its complement is the first-ever create: the role exists **nowhere** in the
cluster (locally absent **and** no clustered role registered), yet the identical
declaration just cascaded to every member steward at once. First-ever creation
of an `ha_role` VM is therefore **CNO-owner-gated**, exactly like
`hyperv.cluster`'s existing role-membership reconcile:

- Only the steward currently owning the cluster's CNO group proceeds to
  create/provision. The gate sits **before** the source/plain dispatch, so a
  source-provisioned VM's expensive provisioning is owner-gated too.
- Every other member records a `vm-set-skip-not-cno-owner` audit event (with
  the observed CNO owner) and returns `nil` — coordination, not authorization,
  the same non-owner shape as the role-membership reconcile. Non-owners
  converge automatically once the owner creates: their next `Get` sees the
  registered role and the existence gate above takes over.
- A transient "CNO has no current owner" cycle (mid-failover) means **no**
  node creates that cycle — creation is delayed one cycle, never duplicated.
- An ownership-read failure is **fail-safe**: it fails the `Set` (surfaced as
  a converge error) rather than being silently swallowed into a skip.

**Drift detection requires the module-level `cluster_name` scope cap.** `Get`
reports a VM's current cluster-role membership by probing the scope-capped
cluster's role-owner map — on demote the desired config no longer carries
`ha_role`, so the module-level `cluster_name` is the only cluster it may ask.
Set `cluster_name` at the hyperv module level (matching each VM's
`ha_role.cluster_name`) or promote/demote drift is not observable and `ha_role`
convergence on existing VMs does not run.

### Reconciling role properties (`Set` on `hyperv.cluster`)

`Set("cluster:<name>", config)` is **cluster-scoped only**: it reconciles the
placement/scheduling **properties** of roles named in `role_names` that already
exist (#2306). Its decision order is:

| Step | Behaviour |
|------|-----------|
| **Scope cap (S5)** | An out-of-scope `<name>` returns `ErrClusterNotDeclared` **before** any cmdlet runs. |
| **CNO gate (S1)** | Only the **CNO-owner** node mutates. A non-owner records an *ownership-gated-skip* audit event and returns `nil` (coordination, not authorization — never an error, never a PS write). |
| **Membership is not managed here (#2372)** | A role named in `role_names` that does not exist on the cluster is skipped with a warning and an audit event — it is **not** created; declare `ha_role` on the `hyperv.vm` resource instead. `state: absent` returns `ErrRoleMembershipNotClusterManaged` without any PS write — demotion is `ha_role` removal on the vm resource. |
| **Property reconcile (#2306)** | Roles that exist get their declared placement/scheduling properties converged. |
| **Drift-not-adopted (S1)** | Only roles named in `role_names` are ever property-reconciled. A role present on the cluster but absent from the config is never touched. |

Every `Set` path records a `pkg/audit` event via the same audit path as `Get`,
carrying the node identity, the CNO-owner decision, the role, and before/after
state maps, with a Go receipt-time `Timestamp` (S8).

```yaml
- name: lab-hv
  module: hyperv.cluster
  config:
    role_names: [web-01, db-01]   # property-reconcile targets (must already exist)
    roles:
      web-01:
        preferred_owners: [NODE1, NODE2]
```

### Ownership gate (coordination, not authorization)

Every downstream cluster operation consults an **ownership helper** that reports
whether *this* node currently owns the CNO group and the per-role owner map. The
gate decides **which** node acts (so a clustered operation runs exactly once
across the members), never **whether** CFGMS may act:

- A **non-owner** node is a *nil skip* — it returns no error and does not block
  CFGMS. Ownership is coordination, not authorization (S1).
- When the CNO group has **no current owner** (a transient failover window), the
  helper returns "not owner" with **no error and no intra-cycle retry**
  (Technical Decision) — the node simply treats itself as non-owner this cycle.
- An **out-of-scope cluster name** (see the scope cap below) returns the
  `ErrClusterNotDeclared` sentinel **regardless of ownership**, before any cmdlet
  runs.

Each ownership decision is recorded as a `pkg/audit` event with a Go
receipt-time `Timestamp` (`time.Now()`, never a PS-reported value) and a
non-empty node identity (the local hostname captured once at `Configure`).

### Scope cap (`cluster_name`)

Set `cluster_name` to bound this steward to a single cluster. With the cap set,
both `Get("cluster:<name>")` and the ownership helper reject any other cluster
name with `ErrClusterNotDeclared` **before invoking any PowerShell cmdlet** — a
host can never be steered into reading a cluster it was not declared against.
`cluster_role_names` further bounds the clustered VM roles in scope.

A cluster resource's `name` and a VM's `ha_role.cluster_name` must be the
cluster's NetBIOS name: letters, digits and hyphens, 1 to 15 characters
(`^[A-Za-z0-9-]{1,15}$`). `Validate` rejects anything else, including an FQDN,
with `ErrInvalidClusterName`.

### Module trust: strict

The `hyperv.cluster` surface requires `module_trust.required_mode: strict` (set
in `module.yaml`). A module that reads failover-cluster ownership and topology —
and (S2) **writes** clustered VM roles — must be **independently verified by the
steward**; the steward must not rely on the controller's word alone for it.

Because S2 extends the `behavioral_envelope` with two write cmdlets
(`Add-ClusterVirtualMachineRole`, `Remove-ClusterResource`), the module bundle
must be **re-signed by the publisher and re-approved** (ADR-006) before
`module_trust: strict` stewards will accept the updated module — a strict steward
re-verifies the signature over the changed manifest independently.

```yaml
- name: lab-hv
  module: hyperv.cluster
  config: {}        # read-only; the steward's cluster_name cap declares scope
```

### Cluster DNA Monitor (`cluster:<name>`)

`Monitor("cluster:<name>", nil)` registers interest in a failover cluster's
membership and ownership and starts a **per-cluster polling goroutine**. Unlike
the VM Monitor (one host-level Event Log subscription), there is no
FailoverCluster event channel, so the module polls the read-only S1 cmdlets on a
ticker and emits a `modules.ChangeEvent` on the `Changes()` channel whenever
ownership or membership changes. The poller stops cleanly on `Close()` (the
goroutine is joined before the channel is closed — no leak, no send on a closed
channel). On non-Windows builds `Monitor("cluster:<name>", …)` returns
`ErrNotSupported`, exactly as it does for `vm:`/`vswitch:`.

- **Poll cadence.** Default **30s**; override with the `cluster_poll_interval`
  Configure key (a Go duration string, e.g. `"15s"`).
- **Anti-flap hysteresis (S8).** A detected change is emitted only after it is
  observed on **two consecutive polls** — a mid-failover CNO transient that
  reverts within one poll interval emits nothing. The first poll establishes the
  baseline and emits nothing (read the initial state via `Get`).
- **Receipt-time (S8).** `ChangeEvent.Timestamp` is `time.Now().Unix()` at
  emission, never a cluster-reported time.

Unlike the VM `ChangeEvent` (`Details: nil` — a re-check signal), the cluster
event carries the observed `*ClusterStatus` as **`Details`** (a
`modules.ConfigState`), the DNA payload the controller-side reconciler (epic
\#415) reads. `Details.AsMap()` exposes the stable keys:

| Key | Meaning |
|-----|---------|
| `member_nodes` | cluster member node names |
| `resource_owner` | per-clustered-VM-role → current owner node |
| `cno_owner_node` | node owning the core Cluster Group (CNO) |
| `csv_paths` | Cluster Shared Volume friendly volume paths |
| `name` | cluster (CNO) name |

```go
// Steward-side consumer (illustrative):
_ = mod.Monitor(ctx, "cluster:lab-hv", nil)
for ev := range mod.Changes() {
    if ev.ResourceID == "cluster:lab-hv" && ev.Details != nil {
        dna := ev.Details.AsMap() // member_nodes, resource_owner, cno_owner_node, ...
        _ = dna
    }
}
```

## Naming Convention

Resources are created on the host with the **exact** name specified in the config — CFGMS never adds a prefix or suffix. A VM named `web-01` in the config appears as `web-01` in Hyper-V; a switch named `External` appears as `External`. Admins specify the name they expect to see on the host.

Names are validated against an allowlist (`^[a-zA-Z0-9_\-]{1,64}$` for VMs, `^[a-zA-Z0-9_\- ]{1,64}$` for switches) purely as an injection-safety guard; the validated name is then used verbatim. Because names are not namespaced, operators sharing a single Hyper-V host across tenants must choose non-colliding names themselves.

## Module Registration

Register the module in the CFGMS module registry:

```go
registry.RegisterModule(&modules.ModuleMetadata{
    Name:    "hyperv",
    Version: "0.1.0",
}, hyperv.New(detector))
```

## Integration Tests

Integration tests require a real Hyper-V host and are excluded from `make test-complete` by the `integration` build tag.

Set the following environment variables before running:

```sh
export CFGMS_HYPERV_LIVE_PS=1
```

Run the integration tests:

```sh
go test -tags=integration -run TestHypervIntegration ./features/modules/hyperv/...
```

The tests exercise:
- **`TestHypervIntegration_VMLifecycle`** — create → start → stop → remove
- **`TestHypervIntegration_VSwitch`** — create external switch → attach adapter → detach → remove

Tests skip automatically if `CFGMS_HYPERV_LIVE_PS` is not `1`; `TestHypervIntegration_VSwitch` also skips if no UP physical network adapter is found on the host.

### Failover-cluster HA tests (`integration && windows`)

The cluster HA tests (`cluster_integration_test.go`) validate the SC6 lab
criterion of epic #2198 against the live **cfg-lab** 3-node S2D failover cluster
(`lab.cfg.is`; CSV at `C:\ClusterStorage\CSV01`). They are tagged
`//go:build integration && windows` — excluded from `make test-complete` (Linux
CI cannot host Failover Clustering) and run **on a cluster node, from an elevated
(cluster-admin) shell** because they create VMs, cluster roles, and force
failovers.

Required and optional environment:

```powershell
$env:CFGMS_HYPERV_CLUSTER       = 'lab-hv'                  # required — failover cluster (CNO) name
$env:CFGMS_HYPERV_CLUSTER_NODES = 'CFG-70-02,CFG-AB-02,CFG-C3-02'  # optional — informational; nodes are also auto-discovered via Get-ClusterNode
$env:CFGMS_HYPERV_CSV_PATH      = 'C:\ClusterStorage\CSV01' # optional — CSV dir for failover-capable VM config (default shown)
$env:CFGMS_HYPERV_SEED_DIR      = 'C:\cfgms-seeds'          # optional — host-local (non-CSV) seed dir (default shown)
```

Run:

```powershell
go test -tags="integration windows" -run TestClusterHA ./features/modules/hyperv/...
```

The tests exercise:
- **`TestClusterHA_CreateFailoverReconverge`** — cluster a VM as an HA role
  (created exactly once), force a node failover via `Move-ClusterGroup`, assert
  the DNA Monitor emits a `ChangeEvent` with the updated `resource_owner`, confirm
  a second converge is an idempotent no-op, then remove the role with
  `allow_destructive: true`.
- **`TestClusterHA_DriftNotAdopted`** (S1) — an out-of-band clustered role absent
  from `cluster_role_names` is observed by `Get` (flagged as drift) but never
  mutated by `Set`.
- **`TestClusterHA_DestructiveGate`** (S6) — `state: absent` with
  `allow_destructive: false` returns `ErrDestructiveOpBlocked`; the role persists.

All audit events recorded during these tests carry receipt-time `Timestamp`
within 5s of the test clock (S8). Each test skips when `CFGMS_HYPERV_CLUSTER` is
unset; `TestClusterHA_CreateFailoverReconverge` also skips on a single-node
cluster. Every test removes the VMs and clustered roles it creates via
`t.Cleanup`, so a failure leaves the lab recoverable.

## Out of Scope

The following are **not** managed by this module:

- Hyper-V role installation or host provisioning
- Storage pool or virtual disk management
- Live migration and replication
- Hyper-V replica policies
- Steward lifecycle integration (see issue #1790)
- Controller dispatch wiring (see issue #1790)
- Load or performance testing
- **Golden-image / template cloning, an image registry, and a branch-build → image pipeline** — these are Phase 3 (#1792). The `source` block provisions either from install media (Windows ISO + autounattend, legacy Linux netinst + preseed) or from a vendor **cloud image** booted with cloud-init (the default Linux path). Booting a stock vendor cloud image is **not** the same as cloning a CFGMS-prepared golden template from an image registry — that pipeline is the later, separate Phase 3 capability.
- Controller-side ISO blob store or ISO distribution (install media is a host path; see [VM provisioning from install media](#vm-provisioning-from-install-media))

## Audit records

Every mutation the module makes to a Hyper-V host is recorded through `pkg/audit` via `recordHypervOp`. An entry is emitted for each PS verb (`New-VM`, `Start-VM`, `Stop-VM`, `Set-VMProcessor`, `Set-VMMemory`, `Remove-VM`, `New-VMSwitch`, `Remove-VMSwitch`, `Add-VMNetworkAdapter`, `Remove-VMNetworkAdapter`).

**Resource identity**: the audit `ResourceID` is always the cfg-declared id (`vm:<name>` or `vswitch:<name>`), never the bare host-side object name.

**Before/after changes**: captured as non-sensitive scalar fields only. The allowed fields per verb are:

| Verb | Before | After |
|------|--------|-------|
| `New-VM` | _(empty)_ | `cpu`, `memory_mb`, `state` |
| `Remove-VM` | `cpu`, `memory_mb`, `state` | _(empty)_ |
| `Set-VMProcessor` | `cpu` | `cpu` |
| `Set-VMMemory` | `memory_mb` | `memory_mb` |
| `Start-VM` / `Stop-VM` | `state` | `state` |
| `Add-VMNetworkAdapter` | _(empty)_ | `switch` (cfg switch id) |
| `Remove-VMNetworkAdapter` | `switch` (cfg switch id) | _(empty)_ |
| `New-VMSwitch` | _(empty)_ | `switch_type`, `state` |
| `Remove-VMSwitch` | `switch_type`, `state` | _(empty)_ |

**Excluded from all records**: live VM names (as bare values), VHD/VHDX paths, live switch names, and any host-side values that could aid lateral movement. Switch names in `Add-VMNetworkAdapter`/`Remove-VMNetworkAdapter` records appear as cfg ids (`vswitch:<name>`), not raw host values.

The before-snapshot for delete operations is captured best-effort immediately before the mutation call. If the snapshot fails (VM/switch already absent, host unreachable), the record is emitted with `before=nil` — the audit record is still correct, just less detailed.

## Security considerations

- **PowerShell injection prevention**: user values travel as typed parameters, bound as data by the in-host PowerShell host, never embedded in script text
- **No credentials**: the module reaches the host through a local subprocess and holds no credentials
- **Log sanitization**: All log values that could contain user input are passed through `logging.SanitizeLogValue()`
- **Least privilege**: The steward account needs only Hyper-V administration rights — Domain Admin must not be granted

## Related Hypervisor Modules

A future Proxmox, VMware, or KVM module would be implemented as a separate, independent module — not as an extension of this Hyper-V module. Each hypervisor module follows the same shape: a `New(detector)` constructor, a `Configure` method for connection details, and `Get`/`Set` operations with typed resource IDs (e.g., `vm:<name>`, `vswitch:<name>`). Tenant-prefix naming uses the same `cfgms-<sanitizedTenantID>__<resourceName>` convention. Modules do not share code beyond the common `modules.Module` interface — each is platform-specific and ships independently as a copy of this shape, not an extension of it.
