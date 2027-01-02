# Steward DNA Collection

Developer entry for the flat host collector and the fragment assembler. The
[steward operating model](../../../docs/architecture/steward-operating-model.md)
owns runtime observation/convergence and sync behavior;
[ADR-017](../../../docs/architecture/decisions/017-dna-composition-and-sync.md) and
[ADR-024](../../../docs/architecture/decisions/024-module-observation-vs-convergence.md)
own fragment/observation decisions. A raw collector field list is not the wire
contract or desired-state comparison schema.

## Sources and lifecycle

[`Collector`](dna.go) reads facts in groups:

| Facts | Read |
|---|---|
| host name, operating system version, kernel, domain membership, directory role | on each `Collect` and each `RawAttributes` |
| Windows firewall profiles | on each `Collect` |
| software, services, processes, Windows features, security, network | network and the installed programs (Windows) at the first collection, the rest in the background run that it starts; then again in each background run |
| processor, memory, BIOS and system identity, boot time | at the first collection; then in the first background run that starts 24 hours or more after the last attempt (`DefaultHardwareInterval`, `WithHardwareInterval`) |
| disks | once, at the first collection; they are in no stored fragment |

**Background runs.** `Collect` starts a background run when none is in progress and the
last one started 30 minutes ago (`DefaultSlowCollectionInterval`,
`WithSlowCollectionInterval`; a non-positive value keeps the default). A run that would be
due within the next minute counts as due (at a shorter interval, within a thirtieth of
it), so that calls 30 minutes apart each start one. `Collect` and `RawAttributes` do not
wait for a run: they return what the last one gave. The attribute `os` comes only from a
background run, so `host:os` has no `os` until the first run has ended.

`BackgroundRuns()` returns how many runs have ended, whether one is in progress, and a
channel that closes when the next one ends. A caller that remembers the number it saw last
misses no end, and several callers can wait at the same time.

`StartBackgroundRun(scheduled)` starts a run that is due now, without a collection. The next one
is counted from `scheduled` when this one was due then, and from its start otherwise. A connected
steward calls it at the end of each
convergence run with the time of that run's tick, waits for the end of the background run, at most
5 minutes, and then calls `Collect`: so when the run ends in that time, the facts of both are in
one message. See
[the clock of the stored facts](../../../docs/architecture/steward-operating-model.md#the-clock-of-the-stored-facts).

**What a failed read keeps.**

- Operating system version and domain: a successful read replaces the values as a whole, so
  a domain name goes when the device leaves the domain, and its values win over the ones in
  the background result. A failed read keeps the values that it did not give, for up to two
  background intervals after the last successful read (one hour by default). After that the
  background result shows until a read succeeds. Each of the two reads has 10 seconds,
  and a command gets a few seconds more to close its output.
- Processor, memory, BIOS and system identity: a read that failed or gave no value for a
  fact keeps the last value. The virtualization facts are left out when their source did not
  answer; the first read then sets a default (`none`, `baremetal`, `false`), a later one keeps
  the last value. A later read has 2 minutes. One that runs out of them changes nothing, and
  the next one comes a hardware interval later.
- Network: a later read without a primary MAC address, when the last one had one, changes nothing.
- A background run that its 5-minute limit ends keeps the previous software and security
  results, and the next one starts one interval after its start. The installed programs and the
  network facts are kept as soon as they are read. The first run is kept with the facts it has.

`cpu_count` is the number of processors that the operating system reports at each hardware
read. The system ID uses `num_cpu`, which is fixed while the process runs.

**Boot time.** `boot_time` in `host:os` is the boot instant that the kernel holds, in UTC, RFC
3339, cut to the whole minute. A new boot ends the process, so while the process runs a
different value can only come from a clock correction: the held value stays unless the new
one differs by 5 minutes or more.

**Stop.** `Stop()` cancels a background run in progress, without waiting for it, and keeps any
new run from starting; a stopped run keeps no software or security attributes, does not
advance `SlowCollectedAt` and is not counted by `BackgroundRuns`, and a stopped first run
still releases `WaitForBackground`. After `Stop`, `Collect` and `RawAttributes` still return
facts. In the steward each full controller connection builds its own `Collector` and stops
it when that connection is disconnected, so repeated connects in one process never leave an
earlier connection's run going; report-only links share one `Collector` for the life of the
process. `SlowCollectedAt()` returns the completion time of the last kept run (zero before
the first completes); it is not written into the attributes or fragments, so it does not
change fragment hashes.

Platform factories choose the concrete hardware, network, software and security collectors.
The `*_linux.go`, `*_windows.go`, `*_darwin.go` sources and their tests own exact field names
and failure/platform availability.

The collector covers host identity/hardware, network interfaces/routing/DNS,
software/packages/services/processes, and local security facts. A platform stub,
permission failure or unfinished background pass can leave facts unavailable;
do not treat a table's GREEN/YELLOW marker as a completeness/freshness guarantee.
Do not duplicate the hundreds of generated keys in a manually maintained matrix. The
one exception is the short table of
[Windows hardware facts](#hardware-facts-of-a-windows-steward), which tests compare
with the code.

[`Assembler`](assembler.go) composes module observations into canonical fragments.
Module Get output must be deterministic and exclude ephemeral runtime fields
from desired-state comparison. Raw host collection can contain timestamps and
process state; that does not make those values valid governed-resource fields.
Observation time, synchronization state and current live state are distinct.

The canonical fragment encoding and decoding, fragment and aggregate hashing,
bucket hashing and the fragment constructors (`CanonicalizeFragment`,
`DecodeCanonicalFragment`, `FragmentHash`, `AggregateRoot`, `BucketRoots`,
`BulkRoot`, `NewFragment`, `FlattenFragments`, `MapState`) live in
[`pkg/dna`](../../../pkg/dna), which the controller imports; this package keeps
the collector, the assembler and the host-fact partitioning.

## Windows firewall profiles (`host:firewall`)

A Windows steward reports the state in force of the domain, private and public
firewall profiles in the fragment `host:firewall`; Linux and macOS stewards send
no such fragment. The reader (`firewall_windows.go`) enumerates
`MSFT_NetFirewallProfile` of `root\StandardCimv2` in the `ActiveStore` over WMI,
so a state that group policy sets is included. Each state is `on`, `off` or
`unknown`. The fragment is the only place of the fact: no attribute holds it, and
a selector cannot match on it. A failed read gives three times `unknown`; no
earlier result is kept. A collection waits at most 10 seconds for the read, and
while a read hangs no second one starts. The fragment shape is in
[`pkg/dna/firewall.go`](../../../pkg/dna/firewall.go).

## Sensitivity and logs

Inventory can expose host identifiers, usernames, addresses and installed software.
Keep it in the authorized tenant scope. PII is not made public by being a DNA field;
never dump an attribute map into an error or diagnostic log. The register below
captures relevant collection/consumption boundaries; callers still sanitize
request/host-derived log values with the central logging helpers.

## Sanitization Register

The following attributes contain raw values that must be sanitized before any log output. Values marked "YES at collection" are sanitized in the collector before being stored in `dna.Attributes`; downstream callers reading `dna.Attributes` directly still receive sanitized strings. Attributes marked "NO — raw" are stored as-is and must be sanitized at the consumption point.

| Attribute | Sanitized at collection? | Source entry |
|---|---|---|
| `default_gateway` | YES | `network_linux.go`, `network_windows.go` |
| `dns_servers` | YES | `network_linux.go:118`, `network_windows.go:156` |
| `dns_search_domains` | YES | `network_linux.go:121` |
| `dns_domain` | YES | `network_windows.go:177` |
| `domain_name` | YES | `collectDomainMembership` in `security_linux.go` and `security_windows.go` |
| `av_products_detected` (Windows) | YES | `security_windows.go:190` |
| `ip_addresses`, `primary_ip` | NO — raw | Callers must sanitize before logging |
| `mac_addresses`, `primary_mac` | NO — raw | Callers must sanitize before logging |
| `hostname` | NO — raw | Callers must sanitize before logging |
| `dns_nameservers` (macOS) | NO — raw | `parseDNSConfig` stores raw; callers must sanitize before logging |
| `dns_servers_wi-fi`, `dns_servers_ethernet` (macOS) | NO — raw | `collectDNSServers` stores raw; callers must sanitize before logging |
| `search_domains_wi-fi`, `search_domains_ethernet` (macOS) | NO — raw | `collectSearchDomains` stores raw; callers must sanitize before logging |
| `regular_users_sample`, `logged_in_users`, `admin_users` | NO — raw | Never log; pii |

---


## Hardware facts of a Windows steward

These are all the facts that a Windows steward puts into the fragments `host:cpu`,
`host:memory` and `host:bios` when its own collector is the source. Facts that the
collector reads with `wmic` are read with `Get-CimInstance` where `wmic` is absent.
`always` marks the facts that Windows has a value for on every device. On a machine with
more than one processor socket, `cpu_name`, `cpu_manufacturer`, `cpu_max_clock_speed` and
`cpu_architecture` are those of the first processor, and `cpu_cores` and
`cpu_logical_processors` are the sum over all sockets.

`fragments_test.go` checks that each key of this table is in the stored list in
`fragments.go`, and `hardware_windows_test.go` compares the table with the facts of a
real Windows host. Change the table and the code together.

| Fragment | Attribute Key | Stored | Value |
|---|---|---|---|
| `host:cpu` | `cpu_count` | always | active processors of the system, in all processor groups |
| `host:cpu` | `cpu_arch` | always | architecture the steward is built for (`amd64`) |
| `host:cpu` | `cpu_name` | always | model name |
| `host:cpu` | `cpu_manufacturer` | always | vendor |
| `host:cpu` | `cpu_max_clock_speed` | always | `<n>MHz` |
| `host:cpu` | `cpu_cores` | always | number of cores, all sockets |
| `host:cpu` | `cpu_logical_processors` | always | number of logical processors, all sockets |
| `host:cpu` | `cpu_architecture` | always | `Win32_Processor` architecture code (`9` is x64) |
| `host:memory` | `memory_total_bytes` | always | physical memory in bytes |
| `host:memory` | `memory_total_gb` | always | the same in GiB, two decimals |
| `host:memory` | `memory_module_count` | when the device reports it | number of memory modules |
| `host:memory` | `memory_modules_total_capacity` | when the device reports it | sum of the module capacities that are readable, in bytes |
| `host:memory` | `memory_module_capacity` | when the device reports it | capacity of the first module in bytes |
| `host:memory` | `memory_module_form_factor` | when the device reports it | form factor code of the first module |
| `host:memory` | `memory_module_type` | when the device reports it | memory type code of the first module |
| `host:memory` | `memory_module_speed` | when the device reports it | `<n>MHz`, first module |
| `host:bios` | `system_manufacturer` | when the device reports it | computer vendor |
| `host:bios` | `system_model` | when the device reports it | computer model |
| `host:bios` | `system_serial_number` | when the device reports it | serial number of the machine; not stored when it holds only zeros or a known placeholder text |
| `host:bios` | `system_uuid` | when the device reports it | system UUID |
| `host:bios` | `bios_manufacturer` | when the device reports it | BIOS vendor |
| `host:bios` | `bios_version` | when the device reports it | BIOS version |
| `host:bios` | `bios_release_date` | when the device reports it | BIOS release date, in the format of the source |
| `host:bios` | `motherboard_manufacturer` | when the device reports it | baseboard vendor |
| `host:bios` | `motherboard_product` | when the device reports it | baseboard product |
| `host:bios` | `motherboard_serial` | when the device reports it | baseboard serial number |
| `host:bios` | `motherboard_version` | when the device reports it | baseboard version |
| `host:bios` | `virtualization_type` | always | `none`, `hyperv`, `vmware`, `virtualbox` or `kvm` |
| `host:bios` | `virtualization_role` | always | `guest`, `host` or `baremetal` |
| `host:bios` | `hyperv_role_installed` | always | `true` or `false` |
| `host:bios` | `hyperv_enabled` | when the device reports it | `true` or `false`; the query needs an elevated steward |

## Must-Collect Attributes

These attributes are the minimum set that a steward binary must collect. Of the
attributes in these tables, the controller gets only those that a `host:*` fragment holds
(the key lists in `fragments.go`), so only those can be used in a selector
(`dna.<key>:<value>`). The others stay in the steward.
[`test/integration/dna_snapshot_test.go`](../../../test/integration/dna_snapshot_test.go)
asserts that each one is present and non-empty on the platforms it covers. Change
this list and that test together.

### All platforms

| Attribute Key | Expected value | Rationale |
|---|---|---|
| `timestamp` | RFC3339 string | Required for cache validity and delta freshness checks; not sent |
| `runtime_os` | `linux`, `windows`, or `darwin` | Platform of the steward binary; not sent |
| `runtime_arch` | `amd64` or `arm64` | Architecture of the steward binary; not sent |
| `hostname` | non-empty string | Required for device display and log correlation |
| `num_cpu` | integer string ≥ 1 | Core identity signal; used in system ID derivation; not sent |
| `primary_mac` | MAC address string | Primary input to `generateSystemID()` — absence produces a time-varying ID; not sent |
| `ip_addresses` | non-empty string | Network baseline; not sent |
| `network_interface_count` | integer string ≥ 1 | Required for connectivity classification; not sent |
| `default_gateway` | IP address string | Required for network topology classification; not sent |
| `os` | non-empty string | Required for OS-level config targeting |

### Linux

| Attribute Key | Expected value | Rationale |
|---|---|---|
| `os_name` OR `os_pretty_name` | non-empty string | Required for distro-specific config targeting |
| `kernel_version` | non-empty string | Required for kernel-version-based policy targeting |
| `memory_total_gb` | decimal string | Required for resource capacity targeting |
| `local_user_count` | integer string ≥ 1 | Security baseline assertion; not sent |
| `domain_joined` | `"true"` or `"false"` | Required for AD-based policy targeting |
| `av_products_detected` | non-empty string | Security compliance baseline (value `"none"` is acceptable); not sent |
| `luks_encrypted_devices` | integer string ≥ 0 | Encryption baseline; not sent |
| `ufw_firewall_state` OR `iptables_rule_count` OR `firewall_state` | non-empty string | At least one firewall signal must be present; not sent |

### Windows

| Attribute Key | Expected value | Rationale |
|---|---|---|
| `windows_caption` OR `windows_version` | non-empty string | Required for Windows version targeting |
| `windows_build_number` | integer string | Required for patch-level targeting |
| `memory_total_gb` | decimal string | Required for resource capacity targeting |
| `local_user_count` | integer string ≥ 1 | Security baseline assertion; not sent |
| `domain_joined` | `"true"` or `"false"` | Required for AD-based policy targeting |
| `av_products_detected` | non-empty string | Security compliance baseline (value `"none"` on Server SKU is acceptable); not sent |
| `bitlocker_enabled` | `"true"` or `"false"` | Encryption baseline; not sent |

`windows_caption` is the name with the edition, for example `Windows 11 Pro`. The registry names a
Windows 11 `Windows 10`; the steward gives a client Windows of build 22000 or higher the name Windows 11,
and takes every other name as it is (`windows_version.go`). `windows_version` ends in the update revision,
for example `10.0.26200.6584`, so each cumulative update changes it. It ends in the build when the revision cannot be read, and the
log of the steward then names the registry value `UBR`.

A selector compares the whole value. `dna.windows_build_number:26200` targets a release of Windows
whatever its updates. A client and a server can share a build: Windows 11 24H2 and Windows Server 2025 both
have 26100. Then add the name, in double quotes:
`dna.windows_build_number:26100 dna.windows_caption:"Windows 11 Pro"`.

A steward of an older version reports Windows 11 as `Windows 10` and a version without the revision.
Before you upgrade the stewards, edit the selectors on these two values, in roles and in every other
place that holds a selector, such as the steps of workflows. A device that a role no longer matches does not get what
the role holds.

- For a role with the old name of Windows, add a role with the new name of Windows and the same content. Keep the old
  role until every device with Windows 11 has the new steward, and as long as it serves devices with
  Windows 10. Roles apply in the order of their own names, so give the new role a name that sorts
  beside the old one.
- Replace a term on `windows_version` by one on `windows_build_number`, which both versions of the
  steward report alike.

### macOS

| Attribute Key | Expected value | Rationale |
|---|---|---|
| `macos_version` | version string (e.g., `14.5`) | Version baseline; not sent |
| `hardware_model` | non-empty string (e.g., `MacBookPro18,3`) | Required for hardware-specific policy targeting |
| `memory_total_gb` | decimal string | Required for resource capacity targeting |
| `total_user_count` | integer string ≥ 1 | Security baseline assertion; not sent |
| `sip_status` | `"enabled"`, `"disabled"`, or `"unknown"` | Security integrity baseline; not sent |
| `gatekeeper_status` | non-empty string | Security integrity baseline; not sent |
| `macos_firewall_state` | non-empty string | Firewall baseline; not sent |

## Verify a change

Run source-adjacent parser/collector/assembler tests and the affected platform
suite. Check missing-tool/permission failures, deterministic fragments, sensitive
error redaction and unchanged/partial observations. A Linux run does not prove
Windows WMI or macOS command behavior; use native evidence for those paths.
