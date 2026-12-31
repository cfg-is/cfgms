# Tier 1 Controller Bring-Up

**M1 deliverable.** This runbook is the source of truth for `scripts/tier1-bootstrap.sh`.
Every Tier 1 rebuild from here on is: provision VM, copy script, run script.

Storage backend: flatfile + SQLite by default (`tier1-bootstrap.sh` has not
changed). No git, no external database out of the box.

**`ctrl-node-01` deviates from this default as of 2026-08-05**: its storage
backend was migrated from flatfile+SQLite to the shared PostgreSQL instance
provisioned in #3124, via the real, live cutover documented in
[backend migration guide](backend-migration.md)
(#3127). The steps below still describe how a *fresh* Tier 1 controller is
bootstrapped (flatfile+SQLite); they do not describe `ctrl-node-01`'s
current running configuration.

---

## 1. Overview

`tier1-bootstrap.sh` orchestrates every step of a fresh Tier 1 controller deployment:
OS baseline, binary install, certificate initialization, systemd service, tenant tree
seeding, and smoke test. It is idempotent — re-running it on a fully-bootstrapped host
exits 0 with no destructive action.

The few steps that flank the script are covered in §4 (run bootstrap), §5 (distribute
admin bundle), and §2 (prerequisites). Everything else is automated.

---

## 2. Prerequisites

**VM specification** (Hyper-V Gen 2):

| Resource  | Minimum          | Notes                          |
|-----------|------------------|--------------------------------|
| OS        | Debian 12         | Bookworm. Other Debian-family distros not tested. |
| vCPU      | 2                 |                                |
| RAM       | 4 GB              |                                |
| Disk      | 40 GB             | `/var/lib/cfgms` grows with fleet size. |
| Secure Boot | Enabled (Gen 2) | Controller binary is unsigned; disable Secure Boot if it blocks execution. |

**Network:**

- SSH access from operator workstation to the VM
- VM outbound HTTPS (port 443) to `github.com` — binary download during bootstrap
- Ports 9080/TCP (REST API) and 4433/UDP (gRPC-over-QUIC) reachable from stewards and the `cfg` CLI

**Files to copy to the VM before running bootstrap:**

```bash
scp scripts/tier1-bootstrap.sh scripts/tier1-smoke-test.sh \
    <operator>@ctrl.cfgms.lab:/tmp/
```

Both scripts must be in the same directory at runtime (the smoke test script is
invoked by the bootstrap script via relative path).

---

## 3. Hostname vs IP and SAN

The TLS certificate generated during initialization embeds the hostname you supply
via `--hostname` in the Subject Alternative Name (SAN). Clients — stewards and the
`cfg` CLI — verify the SAN against what they dial. If they dial an IP address instead
of a hostname, the IP must match an entry in the cert's `ip_addresses` list.

**Default behavior:** the bootstrap script sets `common_name` and `dns_names` to the
`--hostname` value and always includes `127.0.0.1` in `ip_addresses`.

**Operator responsibility for routing:** Stewards and the `cfg` CLI must be able to
reach the controller at the hostname you provide. DNS or `/etc/hosts` entries are the
operator's responsibility — the bootstrap script does not configure network routing.

If the controller is reachable at additional hostnames or IPs (load balancer VIPs,
secondary interfaces), edit `/etc/cfgms/controller.cfg` before running `--init`, or
re-initialize with a `--config` override that includes the additional SANs.

---

## 4. Run Bootstrap

**Single command — run as root on the controller VM:**

```bash
sudo bash /tmp/tier1-bootstrap.sh --hostname=ctrl.cfgms.lab
```

Optional flags:

| Flag                    | Default                 | Purpose                                |
|-------------------------|-------------------------|----------------------------------------|
| `--hostname HOST`       | _(required)_            | Cert SAN + controller config hostname  |
| `--version TAG`         | latest tagged release   | Pin to a specific release tag          |
| `--binary-path PATH`    | _(download)_            | Air-gapped: provide binary locally     |
| `--config PATH`         | _(generated)_           | Provide a custom controller.cfg        |
| `--skip-tenant-seed`    | _(off)_                 | Skip tenant tree seeding               |
| `--skip-smoke`          | _(off)_                 | Skip smoke test                        |

The admin bundle `--init` issues is never written to disk on the controller (Issue
#4342) — it is printed once, at the very end, and nowhere else. Every status line
below goes to stderr — including the lines the script's children print, such as
the `--init` completion banner, `cfg tenant create`'s confirmations and the smoke
test's `[PASS]` results; only the bundle YAML itself goes to stdout, so redirecting
stdout (`... > admin.bundle.yaml`) captures exactly the bundle and nothing else.
The transcript below shows both streams interleaved, as they appear on a terminal.

Expected output (abbreviated):

```
[bootstrap] Step 1: Pre-flight checks
[bootstrap] Pre-flight checks passed.
[bootstrap] Step 2: OS baseline (idempotent)
[bootstrap] Directory layout ready.
[bootstrap] Step 3: Binary fetch
[bootstrap] Installing cfgms-controller version v1.x.y
[bootstrap] Binary installed to /usr/local/bin/cfgms-controller
[bootstrap] Step 4: Config
[bootstrap] Config rendered to /etc/cfgms/controller.cfg
[bootstrap] Step 5: Controller init
[bootstrap] Controller initialized; admin bundle issued (kept on tmpfs only, never persistent storage).
[bootstrap] Step 6: Systemd service
[bootstrap] cfgms-controller service started.
[bootstrap] Step 7: Tenant seed
[bootstrap]   Tenant root: created.
[bootstrap]   Tenant team-root: created.
[bootstrap]   Tenant agent-test: created.
[bootstrap]   Tenant infra-hyperv: created.
[bootstrap] Tenant seeding complete.
[bootstrap] Step 8: Smoke test
[PASS] health: GET /api/v1/health
[PASS] tenant-exists: root
[PASS] tenant-exists: team-root
[PASS] tenant-exists: agent-test
[PASS] tenant-exists: infra-hyperv

Result: 5 passed, 0 failed

==========================================
 Tier 1 Controller Bootstrap Complete
==========================================

Admin bundle: issued for this run and printed to stdout, below — that is
the only copy. It is never written to disk on ctrl.cfgms.lab.
...
controller_url: "https://ctrl.cfgms.lab:9080"
cert_pem: |
  -----BEGIN CERTIFICATE-----
  ...
```

If any step fails, the script exits non-zero and the error message identifies the
failing step. Correct the issue and re-run — the script is idempotent and will skip
already-completed steps.

---

## 5. Distribute Admin Bundle

The admin bundle grants full admin access to the controller REST API. Treat it like
a root SSH key. As of Issue #4342, the bootstrap script never writes it to disk on
the controller — not even transiently past the run — so there is no server-side file
to `scp` or clean up. It exists only in the tmpfs directory `--init` writes it to
while the script is still running, and is printed to the script's own stdout exactly
once, at the very end (§4), as its only copy.

**Step 1 — Capture the bundle (operator workstation):**

If you ran bootstrap over `ssh`, redirect stdout directly so the file contains
nothing but the bundle (every other message the run produces — the script's own
status lines and the output of every command it invokes — goes to stderr, which
your terminal still shows live):

```bash
ssh ctrl.cfgms.lab 'sudo bash tier1-bootstrap.sh --hostname=ctrl.cfgms.lab' \
  > admin.bundle.yaml
```

If you ran it interactively at the console instead, copy the YAML printed after
`Tier 1 Controller Bootstrap Complete` into a local file yourself.

**Step 2 — Connect with `cfg` (recommended):**

```bash
cfg connect --bundle admin.bundle.yaml --url https://ctrl.cfgms.lab:9080
```

This is `cfg`'s normal stateless invoke-and-exit credential model, not a mechanism
specific to this runbook: it stores a session token in your OS-native keychain and
the credential itself SOPS-encrypted under your user config directory
(`os.UserConfigDir()/cfgms/credentials/`), then discards the plaintext. Reconnect in
future sessions with `cfg connect ctrl.cfgms.lab` — no bundle re-import needed.

**Step 3 — Remove the plaintext copy:**

```bash
rm admin.bundle.yaml
```

`cfg connect` has already stored what it needs; the plaintext file served only to
get the bundle from the controller onto your workstation.

**Optional — also store it in the OS keychain for `cfgms-bundle-load`:**

Some workflows in this runbook (§6, §8, §10) use `tier1-smoke-test.sh --bundle
<path>`, which needs the bundle as a raw YAML file rather than a `cfg` session.
If you want those to work without re-running bootstrap, store a second copy via
`secret-tool` (Linux) or `security` (macOS) *before* removing the plaintext copy in
Step 3, then load it on demand with `source scripts/cfgms-bundle-load`:

```bash
# Linux
secret-tool store --label="CFGMS Admin Bundle" service cfgms bundle admin \
  < admin.bundle.yaml
# macOS
security add-generic-password -s cfgms -a admin -w "$(cat admin.bundle.yaml)"
```

`cfgms-bundle-load` retrieves this OS-keychain copy, writes it to a temp file,
exports `CFGMS_ADMIN_BUNDLE`, and registers a `trap` that deletes the temp file it
created when the shell exits — unrelated to and unaffected by `cfg connect`'s own
credential store. The `trap` holds the path of that temp file, fixed when the script
runs: it deletes that file and no other one, whatever happens to
`CFGMS_ADMIN_BUNDLE` afterwards (pointed at another file, or unset). In bash, an
EXIT `trap` the shell already had still runs at exit, after the temp file is
deleted; sourcing the script again creates another temp file, and each one is
deleted at exit. Sourced inside a subshell `( ... )`, the script keeps only a `trap`
that it registered itself in that subshell. The deletion is an EXIT `trap` of that
shell: a `trap ... EXIT` set later in the same shell replaces it, and a shell that is
replaced with `exec` or killed with SIGKILL does not run it.
While `CFGMS_ADMIN_BUNDLE` is set in that shell, `cfg` commands run there
authenticate with this bundle, not with the session that `cfg connect` stored (see
[One-Shot Use Without a Session](../deployment/cfg-operator-guide.md#10-one-shot-use-without-a-session)).
When the bundle-only steps are done, go back to the stored session in one of two
ways: exit that shell, or run `unset CFGMS_ADMIN_BUNDLE` and keep working in it. After
`unset`, the temp file stays until that shell exits and is deleted then; to delete it
at once, run `rm -f -- "$CFGMS_ADMIN_BUNDLE"` before the `unset`.
Windows operators: store it in the platform credential manager instead of `secret-tool`/
`security`; `cfgms-bundle-load` does not support Windows today, so run
`tier1-smoke-test.sh --bundle <path>` with a manually retrieved copy.

**If you did not capture the bundle:** do not re-run `tier1-bootstrap.sh` expecting
a fresh one — it detects the issuance marker at `/etc/cfgms/.admin-bundle-issued` and
skips re-issuing (Issue #4342: re-running must not silently re-expose the
credential). Issue a replacement instead:

```bash
cfgms-controller bootstrap-admin --regenerate
cfgms-controller bootstrap-admin --revoke <old-serial>   # shown when --regenerate ran
```

---

## 6. Manual Upgrade

Verify the candidate's release signature, provenance, and checksum before it
reaches the controller. Read the release notes for state-format compatibility;
if the new release performs an irreversible state migration, a binary-only
rollback is not safe and the cold backup from §8 is required.

Stage the candidate without overwriting either the running binary or the
previous rollback copy:

```bash
sudo install -o root -g root -m 0755 \
  /path/to/new/cfgms-controller \
  /usr/local/bin/cfgms-controller.candidate

sudo systemctl stop cfgms-controller
sudo cp --preserve=mode,ownership,timestamps \
  /usr/local/bin/cfgms-controller \
  /usr/local/bin/cfgms-controller.previous
sudo mv /usr/local/bin/cfgms-controller.candidate \
  /usr/local/bin/cfgms-controller
sudo systemctl start cfgms-controller
```

Run the smoke test after upgrade to confirm the new version operates correctly:

```bash
source scripts/cfgms-bundle-load
bash scripts/tier1-smoke-test.sh
```

If startup or the smoke test fails, capture the journal and roll back immediately:

```bash
sudo journalctl -u cfgms-controller --no-pager -n 200
sudo systemctl stop cfgms-controller
sudo cp --preserve=mode,ownership,timestamps \
  /usr/local/bin/cfgms-controller.previous \
  /usr/local/bin/cfgms-controller.rollback
sudo mv /usr/local/bin/cfgms-controller.rollback \
  /usr/local/bin/cfgms-controller
sudo systemctl start cfgms-controller

source scripts/cfgms-bundle-load
bash scripts/tier1-smoke-test.sh
```

Retain `cfgms-controller.previous` until the upgraded controller has completed
the environment's soak period. For an incompatible state migration, restore the
pre-upgrade archive as described in §8 before starting the previous binary.

Do not re-run `tier1-bootstrap.sh` for upgrades — the `--init` step is idempotent
but binary placement goes through the download path. Use `--binary-path` if you
need to re-run the full bootstrap with a specific binary.

---

## 7. Operator Routing Responsibility

The bootstrap script provisions the controller and its TLS configuration but does not
manage network routing. The operator is responsible for:

- **Steward → controller**: UDP port 4433 must be open from steward network segments
  to the controller IP. Configure firewall rules, security groups, or VLAN policies
  as appropriate for the environment.
- **cfg CLI → controller**: TCP port 9080 must be reachable from operator workstations.
  For lab environments, direct reachability is typical. For production, consider a
  jump host or VPN.
- **DNS / hosts**: If stewards dial the controller by hostname, that hostname must
  resolve to the controller's IP from steward network segments.

The `--hostname` value supplied to bootstrap is embedded in the TLS SAN. If stewards
dial a different address (IP or alternate hostname), either re-bootstrap with the
correct `--hostname` or add the address to the config's `dns_names`/`ip_addresses`
before `--init`.

---

## 8. Recovery

Tier 1 has no online backup command. A complete recoverable copy consists of:

- `/var/lib/cfgms/` — SQLite, flat-file data, CA, server certificate, and audit data
- `/etc/cfgms/controller.cfg` — deployment configuration
- the external encryption key

The key must be backed up at the same consistency point but escrowed separately
from the state archive under equivalent or stronger access control. Loss of it
makes encrypted data unrecoverable; disclosure compromises every secret
protected by it.

**The key is a sealed blob, so it must be exported, not copied.** Since ADR-030
the key lives at `/etc/cfgms/secrets.key.cred`, sealed by `systemd-creds` to this
host's TPM2 (or, under the `--allow-host-key` opt-in, to this host's disk-resident
host key). Archiving that file protects against losing the *file*, not against
losing the *machine*: a rebuilt host, a reset TPM, or a removed vTPM makes the
blob permanently unreadable. The backup below therefore unseals the key and
escrows the plaintext, and the restore re-seals it on the target host. Check
`/etc/cfgms/.bootstrap-record` to see which binding a given host used.

### Cold backup

Stop the controller so SQLite and flat-file state are captured at one consistency
point. Create the archive on an encrypted filesystem, copy the archive and checksum
to encrypted off-host storage, and then remove the staging copy.

```bash
sudo systemctl stop cfgms-controller

sudo sh -eu <<'EOF'
umask 077
install -d -m 0700 /backup/cfgms
backup_base="/backup/cfgms/controller-$(date -u +%Y%m%dT%H%M%SZ)"
state_file="${backup_base}.state.tar.gz"
key_file="${backup_base}.secrets.key"
tar --create --gzip --acls --xattrs --numeric-owner \
  --file "${state_file}.tmp" \
  --directory / \
  var/lib/cfgms \
  etc/cfgms/controller.cfg
systemd-creds decrypt --name=cfgms-secrets-key /etc/cfgms/secrets.key.cred "${key_file}.tmp"
chmod 0600 "${key_file}.tmp"
mv "${state_file}.tmp" "${state_file}"
mv "${key_file}.tmp" "${key_file}"
sha256sum "${state_file}" "${key_file}" > "${backup_base}.sha256"
printf 'Created coordinated backup set %s\n' "${backup_base}"
EOF

sudo systemctl start cfgms-controller
source scripts/cfgms-bundle-load
bash scripts/tier1-smoke-test.sh
```

Test restoration on an isolated host at the same release before relying on a
backup. Never extract an untrusted archive.

### Cold restore

Provision the `cfgms` service account and systemd unit first, but leave the
controller stopped. Verify the checksum and inspect the member list before
extracting:

```bash
sudo systemctl stop cfgms-controller
cd /backup/cfgms
sha256sum --check controller-YYYYMMDDTHHMMSSZ.sha256
tar --list --gzip --file controller-YYYYMMDDTHHMMSSZ.state.tar.gz

sudo tar --extract --gzip --acls --xattrs --numeric-owner \
  --file controller-YYYYMMDDTHHMMSSZ.state.tar.gz \
  --directory /
# Re-seal the escrowed key to THIS host. The blob from the old host cannot be
# unsealed here — that is precisely what sealing it buys.
sudo systemd-creds encrypt --name=cfgms-secrets-key --with-key=tpm2 \
  controller-YYYYMMDDTHHMMSSZ.secrets.key \
  /etc/cfgms/secrets.key.cred
sudo chown -R cfgms:cfgms /var/lib/cfgms
sudo chown cfgms:cfgms /etc/cfgms/controller.cfg
sudo chmod 0750 /var/lib/cfgms /etc/cfgms
sudo chmod 0640 /etc/cfgms/controller.cfg
sudo chown root:root /etc/cfgms/secrets.key.cred
sudo chmod 0400 /etc/cfgms/secrets.key.cred

sudo systemctl start cfgms-controller
source scripts/cfgms-bundle-load
bash scripts/tier1-smoke-test.sh
```

After restore, verify audit-chain integrity, tenant inventory, steward
reconnections, certificate validity, and a signed configuration operation in
addition to the smoke test.

### Rebuild without a backup

If no usable backup exists:

1. Provision a new Debian 12 VM (§2)
2. Copy `tier1-bootstrap.sh` and `tier1-smoke-test.sh` to the new VM
3. Run bootstrap: `sudo bash /tmp/tier1-bootstrap.sh --hostname=<hostname>`
4. Distribute the new admin bundle (§5)
5. Re-register stewards — existing steward registrations are not portable across
   controller reinitializations (new CA means all mTLS credentials are invalid).
   An enrolled steward refuses the new CA until a person enrolls it again on the device;
   see [Moving a steward to another controller root](../deployment/steward-refresh-management.md#moving-a-steward-to-another-controller-root)

---

## 9. Per-Step Deviation Guide

If the bootstrap script cannot run (e.g., no outbound internet, restricted shell),
each step can be performed manually:

**Step 1 — Pre-flight**
The script checks for root, Debian OS, and port 9080 availability. Run manually:
`id` (must be 0), `grep -i debian /etc/os-release`, `ss -tlnp | grep ':9080'`.

**Step 2 — OS baseline**
The script runs `apt-get update && apt-get install -y git curl`, creates the `cfgms`
system user, and creates directories with correct ownership. Manually:
```bash
apt-get install -y git curl
useradd --system --no-create-home --shell /usr/sbin/nologin cfgms
mkdir -p /etc/cfgms /var/lib/cfgms/storage /var/lib/cfgms/certs/ca /var/log/cfgms
chown -R cfgms:cfgms /var/lib/cfgms /var/log/cfgms
chmod 750 /var/lib/cfgms /var/log/cfgms /etc/cfgms
```

**Step 3 — Binary fetch**
The script downloads the latest tagged release tarball from GitHub and extracts
`cfgms-controller` and `cfg` to `/usr/local/bin/`. Manually for air-gapped:
build from source (`make build-controller build-cli`) and copy to `/usr/local/bin/`.
Never use the develop tip for Tier 1 — always use a tagged release.

**Step 4 — Config**
The script renders `/etc/cfgms/controller.cfg` from the canonical template
(`docs/deployment/controller.cfg`) with `--hostname` substituted into
`common_name` and `dns_names`. Manually: copy the template and edit those fields.
Storage backend must be `flatfile_root` + `sqlite_path` (no git, no SOPS). Also set
`admin_bundle_path` to a tmpfs-backed path (e.g. under `/run`) rather than leaving it
unset — an unset value defaults to `/etc/cfgms/admin.bundle.yaml`, a persistent path,
which is exactly what Issue #4342 removed from the scripted flow.

The scripted flow is stricter than that, and deliberately so: it accepts exactly one
value, `/run/cfgms-admin-bundle/admin.bundle.yaml`, the dedicated tmpfs directory it
creates and cleans up itself. Any other value — including one supplied via `--config`
— fails the run in step 4 with a message naming the key, before anything is written
or removed. The script will not create files in, or delete files from, a directory an
operator chose, because that directory can be `/etc/cfgms` (sealed root key, this
config) or `/var/lib/cfgms` (CA, storage). If you need the bundle somewhere else, run
`--init` by hand (below) and take responsibility for capturing and removing it.

A config written before Issue #4342 has no `admin_bundle_path` at all. The script
appends the tmpfs value to it on the next run, so an already-provisioned host
converges without a manual edit; leaving the key unset would let `--init` fall back to
`/etc/cfgms/admin.bundle.yaml` and put the admin certificate and key on persistent
storage. The bundle that earlier version left at `/etc/cfgms/admin.bundle.yaml` is
removed on every run, including runs that fail after step 4.

**Step 5 — Init**
The script runs `cfgms-controller --init --config /etc/cfgms/controller.cfg`. The
init command creates the CA, server certificates, storage backend, and admin bundle
(at `admin_bundle_path` from step 4) in one call. Save the CA fingerprint printed at
this step — stewards need it at registration time. Immediately capture the admin
bundle from wherever you pointed `admin_bundle_path` and remove it — manual `--init`
does not get the scripted flow's automatic stdout delivery or cleanup trap.
Idempotency here is CA-based, not marker-based: re-running `--init` after the CA
exists fails with "controller is already initialized," telling you to remove the CA
directory first if you genuinely mean to re-initialize. (The scripted flow's own
`/etc/cfgms/.admin-bundle-issued` marker is written by `tier1-bootstrap.sh` itself,
not by `--init` — it has no meaning when you run `--init` by hand.)

**Step 6 — Systemd**
The script writes the unit file to `/etc/systemd/system/cfgms-controller.service`
and runs `systemctl daemon-reload && systemctl enable --now cfgms-controller`.
The unit has an `[Install]` section (`WantedBy=multi-user.target`); the script
aborts if `enable` fails or if `systemctl is-enabled cfgms-controller` does not
print `enabled`, so the controller starts at boot. Re-running the script repairs a
node whose unit is `static`.
Manually: copy the unit from `docs/deployment/single-controller/cfgms-controller.service`
and run the same systemctl commands; installing the unit includes enabling it, and
`systemctl is-enabled cfgms-controller` must print `enabled`.

**Step 7 — Tenant seed**
The script runs `cfg tenant create` four times (idempotent):
```bash
cfg tenant create --tenant-id=root
cfg tenant create --tenant-id=team-root --parent=root
cfg tenant create --tenant-id=agent-test --parent=team-root
cfg tenant create --tenant-id=infra-hyperv --parent=team-root
```
The root tenant is the deployment's single tenant with no parent: root-scoped
administrators reach every other tenant through it, and the controller refuses to create
a second tenant without a parent. `root` is only its conventional name — the root is
identified by position, so a controller seeded earlier with a different top-level tenant
(for example `team-root`) keeps that tenant as its root. On such a controller the first
command fails, the existing tree is left as is, and the smoke test's
`tenant-exists: root` check fails.
The `cfg` binary uses `CFGMS_ADMIN_BUNDLE` for authentication. Run these after
the controller is running, using the copy of the admin bundle you captured in step 5
(e.g. `CFGMS_ADMIN_BUNDLE=/run/cfgms-admin-bundle/admin.bundle.yaml cfg tenant create ...`
if it is still where `--init` wrote it, or your own saved copy otherwise).

**Step 8 — Smoke test**
The script runs `scripts/tier1-smoke-test.sh`. Manually run it the same way, using
the same bundle copy as step 7:
```bash
CFGMS_ADMIN_BUNDLE=/path/to/admin.bundle.yaml bash scripts/tier1-smoke-test.sh
```
Expected: 5 checks pass (health + 4 tenant-exists). See §10.

---

## 10. Smoke Test

The smoke test (`scripts/tier1-smoke-test.sh`) validates the bootstrapped controller:

| Check | What it verifies |
|-------|-----------------|
| `health: GET /api/v1/health` | REST API accepts mTLS connections and returns HTTP 200 |
| `tenant-exists: root` | Root tenant seeded successfully |
| `tenant-exists: team-root` | Team tenant seeded under root |
| `tenant-exists: agent-test` | Child tenant seeded under team-root |
| `tenant-exists: infra-hyperv` | Child tenant seeded under team-root |

Expected output:
```
[PASS] health: GET /api/v1/health
[PASS] tenant-exists: root
[PASS] tenant-exists: team-root
[PASS] tenant-exists: agent-test
[PASS] tenant-exists: infra-hyperv

Result: 5 passed, 0 failed
```

To run it manually right after bootstrap, on the controller, while the bundle
`--init` issued is still present on tmpfs (before the bootstrap script's own cleanup
trap removes it — see §4/§5):

```bash
CFGMS_ADMIN_BUNDLE=/run/cfgms-admin-bundle/admin.bundle.yaml bash scripts/tier1-smoke-test.sh
```

Or from an operator workstation after sourcing the bundle (requires the optional
OS-keychain storage step in §5):

```bash
source scripts/cfgms-bundle-load
bash scripts/tier1-smoke-test.sh --controller-url=https://ctrl.cfgms.lab:9080
```

If the smoke test fails, check the controller logs:
```bash
sudo journalctl -u cfgms-controller --no-pager -n 50
```
