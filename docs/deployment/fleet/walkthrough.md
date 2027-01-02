# Fleet Deployment Walkthrough

Deploy a CFGMS controller, register two remote stewards, push a fleet config, and
observe convergence and drift correction — end to end on fresh Linux VMs.

**Time**: ~60 minutes (first-time setup)

**What you'll have when done**:
- A running controller accepting connections from remote stewards
- Two remote stewards registered, receiving configs, and converging
- A fleet config uploaded and applied on both endpoints
- Drift observable via controller logs and metrics

> **This walkthrough is the spec** that the docker fleet test (Epic #1501) validates
> on every PR. Steps are shown as `cfg` commands or REST API calls.

## How this differs from the single-controller walkthrough

The [single-controller walkthrough](../single-controller/walkthrough.md) covers
controller bring-up and the local controller-steward. This walkthrough extends that by:

- Configuring the controller for remote steward access (transport on `0.0.0.0:4433`,
  public hostname/IP in the TLS certificate)
- Building a steward install bundle for each endpoint platform
- Issuing registration tokens and deploying stewards on separate VMs
- Pushing a fleet config and observing convergence across the fleet

Phases 1–2 below are a thin wrapper that delegates most steps to the single-controller
walkthrough. Start there if you haven't deployed a controller yet.

## Architecture

```
┌──────────────────────────────────┐
│        Operator Workstation      │
│  cfg CLI + admin.bundle.yaml     │
└──────────────┬───────────────────┘
               │ HTTPS :9080 (REST API, mTLS)
               ▼
┌──────────────────────────────────┐
│         Controller VM            │
│                                  │
│  REST API (HTTPS)    :9080/TCP   │
│  gRPC-over-QUIC (mTLS) :4433/UDP│
│  Auto-generated CA + certs       │
│  Flatfile+SQLite storage         │
└───────────┬──────────────────────┘
            │ gRPC-over-QUIC :4433 (mTLS)
            ├─────────────────────┐
            ▼                     ▼
┌─────────────────┐   ┌─────────────────┐
│  Steward VM 1   │   │  Steward VM 2   │
│  cfgms-steward  │   │  cfgms-steward  │
│  (systemd)      │   │  (systemd)      │
└─────────────────┘   └─────────────────┘
```

## Prerequisites

**Three Linux VMs** (Debian/Ubuntu recommended):
- `controller` — runs the CFGMS controller
- `steward-1` — first managed endpoint
- `steward-2` — second managed endpoint

**Network requirements**:
- Port `9080/TCP` open on the controller (REST API, for operator CLI and steward registration)
- Port `4433/UDP` open on the controller (gRPC-over-QUIC transport, for connected stewards)
- Both steward VMs can reach the controller on both ports
- Operator workstation can reach the controller on `9080/TCP`

**Build machine** (can be the controller VM):
- Linux, with Git, `curl` and `openssl`
- Go, in the version that the `toolchain` line of `go.mod` names

---

## Phase 1 — Controller Deployment

The controller setup is identical to the single-controller walkthrough, with two
important differences for fleet mode:

1. **Transport must listen on `0.0.0.0:4433`** (the default) — not `127.0.0.1:4433`
2. **The controller's public hostname or IP must be in the TLS certificate** so stewards
   can verify it during gRPC transport connection

Follow all steps in the [single-controller walkthrough](../single-controller/walkthrough.md)
up to and including **Step 4: Validate End-to-End**. When configuring `/etc/cfgms/controller.cfg`,
verify these fields:

| Field | Fleet requirement |
|-------|-------------------|
| `certificate.server.common_name` | Controller's public hostname or IP (e.g. `ctrl.mylab.local`) |
| `certificate.server.dns_names` | All hostnames stewards use to reach the controller |
| `certificate.server.ip_addresses` | All IPs stewards use to reach the controller |
| `transport.listen_addr` | `"0.0.0.0:4433"` (all interfaces, not just localhost) |
| `webauthn.rp_id` / `webauthn.rp_origins` | Optional — required only for browser passkey login. `rp_id` must be the public hostname admins use to reach the controller (e.g. `ctrl.mylab.local`); `rp_origins` must list every `https://` origin they log in from. See the [single-controller walkthrough's WebAuthn section](../single-controller/walkthrough.md#browser-passkey-login-optional). |

> **Storage note**: If `controller.cfg` still has `storage.provider: "git"`, replace the
> `storage:` block before running `--init` — the git provider has been removed. Use:
> ```yaml
> storage:
>   flatfile_root: "/var/lib/cfgms/storage"
>   sqlite_path: "/var/lib/cfgms/cfgms.db"
> ```
> See [#1547](https://github.com/cfg-is/cfgms/issues/1547) to track the canonical config update.

Once the single-controller walkthrough's Step 4 checklist passes, continue here.

---

## Phase 2 — Admin Bundle Access

`cfgms-controller --init` writes an admin credential bundle to
`/etc/cfgms/admin.bundle.yaml` on the controller. This file contains everything
the `cfg` CLI needs to authenticate to the controller REST API via mTLS.

This bundle is the one-time bootstrap exception: a fresh controller has no
account yet for anyone to log in against, so `--init` generates this
certificate's keypair itself and hands you both halves — the one CFGMS
credential whose private key the controller ever holds. It cannot approve a
credential enrolment or renew itself, and is unable to
authorise code execution on a managed endpoint
(see [ADR-021 Amendment 5](../../architecture/decisions/021-identity-assurance-levels.md)). The ordinary
way to obtain every credential after this first one is `cfg login`, a browser
passkey assertion, not another bundle.

> `cfg login` (`cmd/cfg/cmd/login.go`) lodges a login request with the controller,
> opens the approval URL in a browser, and stores the minted session token in the
> OS keychain. The bundle path below is the one-time bootstrap for the first
> operator only.

> Signer verification on both the steward (`features/steward/commands/execute_script.go`)
> and the controller (`features/controller/api/handlers_runs.go`) requires the
> payload-signing marker (`cert.HasPayloadSigningMarker`); an admin-marked bundle
> certificate alone cannot authorise code execution on an endpoint (Issue #3696).
> Protect and transfer every bundle file accordingly.

Copy the bundle from the controller to your workstation:

```bash
# On your workstation — adjust the path/user to match your controller
scp controller-vm:/etc/cfgms/admin.bundle.yaml ~/.config/cfgms/admin.bundle.yaml
chmod 600 ~/.config/cfgms/admin.bundle.yaml
```

When `cfg` authenticates with the admin bundle, it looks for the file in the following
order:

| Priority | Location |
|----------|----------|
| 1 | `cfg --bundle <path>` flag |
| 2 | `CFGMS_ADMIN_BUNDLE` environment variable |
| 3 | `~/.config/cfgms/admin.bundle.yaml` (Linux/macOS) |
| 4 | `/etc/cfgms/admin.bundle.yaml` (Linux) |

In this lookup a bundle named by the flag or the environment variable is the only
candidate: when that file does not exist, the lookup fails with an error and the
default locations (3 and 4) are not tried.

> **Security**: This file grants full admin access to the controller. Treat it like a
> root SSH key — restrict permissions to `0600` and never commit it to version control.

### Verify admin bundle access

```bash
cfg controller status --url=https://<CONTROLLER_IP>:9080
```

Replace `<CONTROLLER_IP>` with your controller's IP or hostname. The `--url` flag points
to the REST API (port 9080, HTTPS) — not the QUIC transport port.

Expected output:

```
✓ Controller Health Status: HEALTHY
Uptime: X minutes
Checked: 2026-05-19 00:00:00 UTC

=== Component Health ===
✓ Transport (healthy)
✓ Storage (healthy)
✓ Application (healthy)
```

If you see a certificate error, the bundle's CA cert does not match the controller's TLS
certificate. Verify the bundle was generated by `--init` on this controller. See
[Troubleshooting](#troubleshooting) for more.

---

## Phase 3 — Issue Registration Tokens

A registration token is a short-lived credential that allows a steward to auto-register
with the controller. The token embeds the controller's gRPC transport address so the
steward knows where to connect after registration.

> **Two-port architecture**: The `--controller-url` in `cfg token create` is the
> **gRPC/QUIC transport address** (port `4433/UDP`) — the address stewards use for
> ongoing communication. This is distinct from the REST API (port `9080/TCP`) used
> by the `cfg` operator CLI. Do not mix them up.

Create a token for the group. Tokens are perennial — they survive multiple registrations until explicitly rotated or revoked:

```bash
# Token for the production group (7-day expiry window)
cfg token create \
  --tenant-id=default \
  --controller-url=<CONTROLLER_IP>:4433 \
  --group=production \
  --expires=7d
```

To invalidate the current token and issue a fresh one (e.g., after a deployment completes or a credential rotation policy requires it):

```bash
cfg token rotate --tenant-id=default --group=production
```

Replace `<CONTROLLER_IP>` with the IP or hostname steward VMs use to reach the controller.

**Token create output** (example):

```
Registration Token: abcdefghijklmnopqrstuvwxyz123456

Token Details:
  Tenant ID:      default
  Controller URL: 192.0.2.10:4433
  Group:          production
  Expires:        2026-05-26T00:00:00Z

Deployment Examples:

Store the printed token in a file that root (on Windows: Administrators) owns and that
nobody else can access. Delete the file after install.
Give every install the controller CA certificate (ca.crt) and its SHA-256 fingerprint.

Windows MSI (built by build/windows/build-msi.ps1 with -ControllerURL):
  msiexec /i cfgms-steward-windows-amd64.msi /quiet REGTOKEN_FILE="<path-to-token-file>" CA_CERT_PATH="<path-to-ca.crt>" CA_FINGERPRINT="<sha256-hex>"

Linux/macOS (cfgms-steward-launcher in the same directory as cfgms-steward; on Linux the OS user cfgms exists):
  sudo ./cfgms-steward install --regtoken-file <token-file> --controller-url https://<controller>:9080 --controller-ca <ca.crt> --fingerprint <sha256-hex>

Direct execution (Linux/macOS, in the foreground, not installed as a service):
  sudo CFGMS_HTTP_CA_CERT_PATH=<ca.crt> ./cfgms-steward --regtoken-file <token-file> --controller-url https://<controller>:9080
```

Save the token string into a root/admin-only file (mode 0600 on Linux/macOS) — you'll use it in Phase 4.

List all active tokens at any time:

```bash
cfg token list --tenant-id=default
```

---

## Phase 4 — Upload Installer Artifacts and Register Remote Stewards

### 4a — Upload steward installer artifacts (`cfg installer upload`)

One build, the install bundle, gives the steward, the launcher and the modules for an
endpoint. The steward from it also goes to the controller, which serves it in the install
package (4b).

#### Build the install bundle

`scripts/release/build-reproducible.sh` builds one archive for each platform. Run it on the
build machine, in a clone without uncommitted or untracked files:

```bash
# Base64 of the 32-byte publisher seed. `openssl rand -base64 32` makes a new one.
# Keep it secret, and use the same seed for every build and every signature.
read -rsp "Publisher seed: " CFGMS_PUBLISHER_SEED && export CFGMS_PUBLISHER_SEED

scripts/release/build-reproducible.sh \
  --version v0.9.41 \
  --commit "$(git rev-parse HEAD)" \
  --source-date-epoch "$(git show -s --format=%ct HEAD)" \
  --publisher-key "$(go run ./scripts/sign-module-bundle pubkey)" \
  --platform linux/amd64 \
  --output ../cfgms-dist \
  --allow-untagged
# ../cfgms-dist/cfgms-linux-amd64.tar.gz
```

The other values of `--platform` are `linux/arm64`, `darwin/amd64`, `darwin/arm64` and
`windows/amd64`; the option can be given more than once. The script refuses to run without
a seed and with the development key.

For an install, these files of the archive matter (`.exe` on Windows):

| File | Use |
|---|---|
| `cfgms-steward` | The steward. It has no controller URL built in, so the install needs `--controller-url`. |
| `cfgms-steward-launcher` | The launcher. It stays in the same directory as `cfgms-steward`. |
| `modules/<name>/` | The signed stdlib module bundles. |
| `install.sh` | The Linux install script (Linux archives only). |

#### Upload the steward

The controller accepts an upload only when its own build holds the public key of your
publisher seed. `make build` puts a placeholder there, and such a controller refuses every
upload with `SIGNATURE_VERIFICATION_FAILED`. This builds a controller with your key, in the shell that has the seed set:

```bash
go build -ldflags "-X github.com/cfgis/cfgms/pkg/modules/trust.cfgmsPublisherPublicKey=$(go run ./scripts/sign-module-bundle pubkey)" \
  -o bin/controller ./cmd/controller
```

Put it in place of `/usr/local/bin/cfgms-controller` on the controller and restart the
`cfgms-controller` service.

Only the root tenant publishes installers, and an upload with `cfg` also needs proof that a
person with a passkey is present. So upload with the root-scope account of a person who has
a registered passkey. The bundle of Phase 2 belongs to no account, so it cannot give that
proof. Use an admin certificate that is bound to the root-scope account: `cfg` prints a URL
and waits until the account confirms there. An agent account cannot upload, so
`--authenticator` does not work here. The controller refuses an account of another tenant
that holds `installer:upload` with `403 INSTALLER_UPLOAD_ROOT_ONLY`.

Sign the steward of the bundle and upload it, in the same shell:

```bash
mkdir -p ../cfgms-upload
tar -xzf ../cfgms-dist/cfgms-linux-amd64.tar.gz -C ../cfgms-upload cfgms-steward

# Sign the binary with the publisher seed and the steward release version (prints the
# URL-safe base64 signature)
go run ./scripts/sign-steward-binary --installer ../cfgms-upload/cfgms-steward \
  v0.9.41 linux amd64 > ../cfgms-upload/cfgms-steward.sig

# Upload the binary, its signature and the same version to the controller
cfg installer upload ../cfgms-upload/cfgms-steward --platform linux --arch amd64 \
  --version v0.9.41 --signature ../cfgms-upload/cfgms-steward.sig \
  --url=https://<CONTROLLER_IP>:9080

unset CFGMS_PUBLISHER_SEED
```

On success the upload prints `Uploaded linux/amd64 installer (<size> bytes, sha256: <hash>)`,
and the **Installer** page of the web UI lists the artifact. Do the same for each other
platform whose package you want to serve; on Windows the file is `cfgms-steward.exe`.

The procedures in 4c to 4e also work without an upload, see 4b.

**Controller root CA fingerprint (optional build input).** The steward binary can carry the
controller root CA fingerprint, set only at build time and never overridable from the data
folder. The locked-mode operator-tools verifier that consumes it is delivered separately;
this build input only stamps and reports the value. Set `STEWARD_CONTROLLER_ROOT_FP` to a
comma-separated list (at most 4) of lowercase hex SHA-256 fingerprints of the root
certificate (the root, not an intermediate; a list lets a planned root rotation be staged
before cut-over). Get the value from the root certificate you already have:

```bash
openssl x509 -in root.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f
make build-steward STEWARD_CONTROLLER_URL=https://<IP>:9080 STEWARD_CONTROLLER_ROOT_FP=<fingerprint>
```

The same input is `-ControllerRootFingerprints` for `build/windows/build-msi.ps1`,
`CONTROLLER_ROOT_FPS` for `build/darwin/build-pkg.sh` and the
`STEWARD_CONTROLLER_ROOT_FP` build arg for the steward Dockerfiles. The Makefile and the
installer scripts refuse malformed entries; the Dockerfiles do not, and the binary treats
a malformed value as no baked root. Leaving it unset is valid: the steward still connects
and reports, but locked-mode operator tools stay unavailable. `cfgms-steward status`
prints the baked list on the `Root CA:` line (`none` when unset).

The controller verifies the signature against its trusted publisher key before storing
the installer; an unsigned or wrongly signed upload is refused with
`SIGNATURE_REQUIRED` or `SIGNATURE_VERIFICATION_FAILED`. The signature binds the
version, so it verifies for that version only.

The controller also refuses to move an installer backwards for a tenant, platform and
arch (`409 INSTALLER_VERSION_NOT_NEWER`):

- A version older than the newest accepted one is refused, including after the artifact
  is deleted. A pre-release (`v1.0.0-rc.1`) orders below its release (`v1.0.0`).
- The same version is accepted only for the identical installer (a retry); a different
  installer at that version is refused.
- There is no override. To undo a release, roll forward: re-sign the older code under a
  new, higher version and upload that.

An installer stored before version binding fails verification when served and must be
re-signed with a version and re-uploaded. The uploaded binary is stored
in the controller's blob store and served in the install package of the public download
endpoint (4b).

### 4b — Download the install package

The install package is where an endpoint gets the uploaded steward binary, the controller
CA certificate and the fingerprint of that certificate. It is a `.tar.gz` archive on every
platform:

```bash
curl --fail --cacert /path/to/controller-ca.crt \
  --output cfgms-steward-linux-amd64.tar.gz \
  https://<CONTROLLER_IP>:9080/api/v1/installer/download/linux/amd64
tar tzf cfgms-steward-linux-amd64.tar.gz
# installer/linux-amd64/cfgms-steward-amd64
# installer/ca.crt
# installer/ca.fingerprint
# installer/README.txt
```

The package is not a complete install bundle. It does not hold the launcher
(`cfgms-steward-launcher`, on Windows `cfgms-steward-launcher.exe`), and
`cfgms-steward install` stops when the launcher is not in the directory of the steward
binary. It holds no stdlib module bundles and no installer for the operating system either.
The launcher and the module bundles come from the install bundle (4a).

The by-hand procedures in 4c to 4e take `ca.crt` and `ca.fingerprint` from the package and
everything else from the bundle. These two files are the same in the package of every
platform, so one package is enough. To install the steward binary of the package instead,
put the launcher of the same platform beside it and follow the `README.txt` in the package.

Without a package, take both files from the controller. The certificate is `ca.crt` under
`certificate.ca_path`:

```bash
# On the controller
mkdir -p installer
sudo cat /var/lib/cfgms/certs/ca/ca.crt > installer/ca.crt

# Print the fingerprint and save it
sudo openssl x509 -in /var/lib/cfgms/certs/ca/ca.crt -noout -fingerprint -sha256 |
  cut -d= -f2 | tr -d : | tr A-F a-f | tee installer/ca.fingerprint

tar -czf cfgms-steward-linux-amd64.tar.gz installer
```

The install compares `ca.crt` with the fingerprint and stops when they differ. In the
package both come from the same download, so also compare `ca.fingerprint` with the value
that the `openssl` command prints on the controller.

Copy the bundle for its platform and the package to each endpoint.

### 4c — Install on Linux (`install.sh`)

The preferred installation for self-hosted controllers uses **install-pinned** trust: the
controller URL and CA cert are provided at install time, so the binary does not need to be
rebuilt per controller (ADR-013 §3, Issue #1517).

On each steward VM, extract the bundle and the CA files of the package into one directory:

```bash
mkdir -p ~/cfgms-install && chmod 700 ~/cfgms-install && cd ~/cfgms-install
tar -xzf /path/to/cfgms-linux-amd64.tar.gz
tar -xzf /path/to/cfgms-steward-linux-amd64.tar.gz installer/ca.crt installer/ca.fingerprint

# The launcher must be beside the steward binary
ls cfgms-steward cfgms-steward-launcher
```

Create the OS user `cfgms`. The install gives it the steward log directory, and stops when
the user does not exist:

```bash
id -u cfgms >/dev/null 2>&1 ||
  sudo useradd --system --no-create-home --shell /usr/sbin/nologin cfgms
```

Install:

```bash
# Root-only file holding the registration token (keeps it out of the process list)
sudo install -m 600 /dev/null /root/cfgms.token
printf '%s' '<REGISTRATION_TOKEN>' | sudo tee /root/cfgms.token >/dev/null

sudo bash install.sh \
  --regtoken-file /root/cfgms.token \
  --controller-url https://<CONTROLLER_IP>:9080 \
  --controller-ca installer/ca.crt \
  --fingerprint "$(cat installer/ca.fingerprint)"

sudo rm /root/cfgms.token
```

The script:
1. Verifies the CA cert fingerprint matches the supplied value (aborts on mismatch)
2. Copies the module bundles to `/usr/local/lib/cfgms/modules/`
3. Runs `cfgms-steward install`, which copies the launcher to `/usr/local/bin/cfgms-launcher`
   and the steward to `/opt/cfgms/versions/<version>/`, writes the CA cert to
   `/etc/cfgms/controller-ca.crt`, and registers and starts the systemd service with
   `--controller-url` in the unit file

> **CA fingerprint**: `install.sh` computes the fingerprint from the cert and compares it
> against the value you provide. 4b shows how to compute the value on the controller.

> **Non-interactive install** (CI, RMM scripts): pass `--fingerprint` to skip the
> interactive confirmation prompt.

> **Compile-baked URL** (alternative): if the binary was built with
> `make build-steward STEWARD_CONTROLLER_URL=https://<IP>:9080`, you can omit
> `--controller-url`. The URL is baked in and trusted as strongly as the signed binary
> itself. The build does not carry the controller CA certificate, so still pass
> `--controller-ca` and `--fingerprint`. You can omit them only when the host already has
> the controller CA certificate, at `/etc/cfgms/controller-ca.crt` or in its system trust
> store. Install-pinned is preferred when distributing the same binary to multiple
> controllers.

> **TOFU (lab only)**: omit `--controller-ca`, and keep no `ca.crt` beside `install.sh`
> (the script uses it), to use trust-on-first-use semantics. The CA
> from the first registration response is pinned and immutable thereafter. The steward
> verifies the controller's TLS certificate before it registers, so the controller CA
> certificate must already be in the host's system trust store. Without it, registration
> fails. Only use TOFU in lab environments where the initial registration is known to be
> untampered.

### 4d — Install on Windows

There are two ways: by hand from the install bundle, or with an MSI for silent deployment
through an RMM tool. In both, the registration token goes into a file, and the steward and
`msiexec` get only the path of that file. The steward accepts the file only when SYSTEM or
Administrators own it and its access list grants access to those two alone.

> No automated run covers either procedure end to end.

Both start with a directory for the install files and the token. It is under
`C:\Program Files`, where only administrators can create a directory, and only SYSTEM and
administrators can use it. Run everything in an elevated PowerShell:

```powershell
$dir = "C:\Program Files\cfgms-install"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
icacls $dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
icacls $dir /setowner "*S-1-5-32-544"
Set-Location $dir
```

#### By hand from the install bundle

Copy the bundle `cfgms-windows-amd64.tar.gz` and the package
`cfgms-steward-linux-amd64.tar.gz` (for the CA files) into that directory and extract them
there:

```powershell
tar -xzf cfgms-windows-amd64.tar.gz
tar -xzf cfgms-steward-linux-amd64.tar.gz installer/ca.crt installer/ca.fingerprint

# The launcher must be beside the steward binary
Get-Item .\cfgms-steward.exe, .\cfgms-steward-launcher.exe
```

`cfgms-steward install` does not copy the module bundles. Put them where the steward looks
for them. The steward loads no module bundle from a tree that anyone but administrators can
write, so set the access list and the owner too:

```powershell
$modules = "C:\Program Files\CFGMS\modules"
New-Item -ItemType Directory -Path $modules -Force | Out-Null
icacls $modules /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"
Copy-Item .\modules\* $modules -Recurse -Force
icacls $modules /setowner "*S-1-5-32-544" /T
```

Write the token, install, and remove the token. The token file inherits the access list of
the directory:

```powershell
$tokenFile = Join-Path $dir "registration-token.txt"
Set-Content -Path $tokenFile -Value "<registration-token>" -NoNewline
icacls $tokenFile /setowner "*S-1-5-32-544"

# An install with an empty fingerprint would not check the certificate
$fingerprint = Get-Content .\installer\ca.fingerprint
if ($fingerprint) {
  .\cfgms-steward.exe install `
    --regtoken-file $tokenFile `
    --controller-url https://<CONTROLLER_IP>:9080 `
    --controller-ca .\installer\ca.crt `
    --fingerprint "$fingerprint"
} else {
  Write-Error "Nothing was installed: installer\ca.fingerprint is missing or empty."
}
Remove-Item -Force $tokenFile
```

#### With the MSI

`build/windows/build-msi.ps1` builds the MSI on a Windows machine with PowerShell 7
(`pwsh`), Go and the .NET SDK. The MSI holds the steward, the launcher and the module
bundles. It has no property for the controller URL, so build it with `-ControllerURL`:

```powershell
# The same publisher seed as for the install bundle, and its public key
$env:CFGMS_PUBLISHER_SEED = Read-Host "Publisher seed" -MaskInput
.\build\windows\build-msi.ps1 `
  -ControllerURL https://<CONTROLLER_IP>:9080 `
  -Version v0.9.41 `
  -PublisherKey (go run ./scripts/sign-module-bundle pubkey)
Remove-Item Env:CFGMS_PUBLISHER_SEED
# bin\cfgms-steward-windows-amd64.msi
```

The MSI takes the path of the token file (`REGTOKEN_FILE`), never the token, so the token
does not appear on the `msiexec` command line or in the MSI log. The install fails closed
when `REGTOKEN_FILE` is not set. The install custom action runs as SYSTEM.

On the endpoint, make the directory as above. Copy the MSI, `ca.crt` and `ca.fingerprint`
into it. Then run the following as an administrator (or as SYSTEM from the RMM agent).
`Start-Process -Wait` matters: PowerShell does not wait for `msiexec` by itself, and the
token file must stay in place until the install has finished:

```powershell
$dir = "C:\Program Files\cfgms-install"
$tokenFile = Join-Path $dir "registration-token.txt"
Set-Content -Path $tokenFile -Value "<registration-token>" -NoNewline
icacls $tokenFile /setowner "*S-1-5-32-544"

# $fingerprint is empty when the file is missing or empty. An install with an empty
# CA_FINGERPRINT would not check the certificate.
$fingerprint = Get-Content "$dir\ca.fingerprint"
if ($fingerprint) {
  $msi = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/qn /i `"$dir\cfgms-steward-windows-amd64.msi`" REGTOKEN_FILE=`"$tokenFile`" CA_CERT_PATH=`"$dir\ca.crt`" CA_FINGERPRINT=`"$fingerprint`""
  $msi.ExitCode   # 0 on success
} else {
  Write-Error "Nothing was installed: $dir\ca.fingerprint is missing or empty."
}
Remove-Item -Force $tokenFile
```

### 4e — Install on macOS

Extract the bundle for the Mac's architecture (`cfgms-darwin-arm64.tar.gz` or
`cfgms-darwin-amd64.tar.gz`) and the CA files of a package (4b) into one directory:

```bash
mkdir -p ~/cfgms-install && chmod 700 ~/cfgms-install && cd ~/cfgms-install
tar -xzf /path/to/cfgms-darwin-arm64.tar.gz
tar -xzf /path/to/cfgms-steward-linux-amd64.tar.gz installer/ca.crt installer/ca.fingerprint

# The launcher must be beside the steward binary
ls cfgms-steward cfgms-steward-launcher
```

`cfgms-steward install` does not copy the module bundles. Put them where the steward looks
for them, owned by root. The steward loads no module bundle from a tree that another user
can write:

```bash
sudo rm -rf /usr/local/lib/cfgms/modules
sudo mkdir -p /usr/local/lib/cfgms/modules
sudo cp -R modules/. /usr/local/lib/cfgms/modules/
sudo chown -R root:wheel /usr/local/lib/cfgms/modules
sudo chmod -R go-w /usr/local/lib/cfgms/modules
```

Write the token, install, and remove the token:

```bash
sudo install -m 600 /dev/null /var/root/cfgms.token
printf '%s' '<REGISTRATION_TOKEN>' | sudo tee /var/root/cfgms.token >/dev/null

# grep fails when the file is missing or empty. An install with an empty fingerprint would
# not check the certificate.
FINGERPRINT="$(grep . installer/ca.fingerprint)" &&
  sudo ./cfgms-steward install \
    --regtoken-file /var/root/cfgms.token \
    --controller-url https://<CONTROLLER_IP>:9080 \
    --controller-ca installer/ca.crt \
    --fingerprint "$FINGERPRINT"

sudo rm /var/root/cfgms.token
```

> No automated run covers this procedure end to end.

### 4f — Verify steward registration

An install from the bundle does not put `cfgms-steward` on the `PATH`. Run it from the
directory of the bundle.

On Linux:

```bash
sudo ~/cfgms-install/cfgms-steward status
sudo systemctl status cfgms-steward
sudo sh -c 'tail -n 20 /var/log/cfgms/*.log'
```

On Windows, in an elevated PowerShell:

```powershell
& "C:\Program Files\cfgms-install\cfgms-steward.exe" status   # installed by hand
& "C:\Program Files\CFGMS\cfgms-steward.exe" status           # installed with the MSI
Get-Service CFGMSSteward
Get-Content C:\ProgramData\CFGMS\logs\*.log -Tail 20
```

On macOS:

```bash
sudo ~/cfgms-install/cfgms-steward status
sudo launchctl list com.cfgms.steward
sudo sh -c 'tail -n 20 /usr/local/var/log/cfgms/*.log'
```

`Status: running` says that the service runs, not that the steward has registered. The
`Controller:` line shows the `--controller-url` of the installed service, or else the URL built
into the binary that you run, and names which of the two it is. The `Controller CA:` line shows
the path and the SHA-256 fingerprint of the installed controller CA certificate, or `none`. A
value that needs root or Administrator says so when you run the command without those rights.

Each start of the steward opens a new log file. When you follow the files with `tail -F`,
start the command again after the steward restarts.

Look for these log messages on successful registration and connection:

```
Registration successful via HTTP   steward_id=<ID>  tenant_id=default  group=production
Connected to controller via gRPC transport
Configuration executor initialized  tenant_id=default
```

> **First steward quarantines under the `ip-trust` default.** With the default
> `registration.workflow: ip-trust`, the controller approves a registration only
> when the steward's source IP is already trusted for its tenant. The **first**
> steward from a new tenant always quarantines: the controller responds `202
> Accepted` with `status: pending` and issues **no certificate** until the IP is
> established. The steward holds in a restricted state and retries. To inspect or
> promote quarantined stewards, use `cfg registration pending` / `approve`. To
> approve every registration immediately in a lab or pre-production fleet, set
> `registration.workflow: auto-approve` in `controller.cfg` (a deprecated
> dev/test-only mode).
>
> **Behind a load balancer:** the IP-trust decision uses the TCP peer address.
> If the controller sits behind a reverse proxy or load balancer, the peer
> address is the proxy, not the steward. Set `registration.trusted_proxies` to
> the proxy's CIDR range so the controller honors the `X-Forwarded-For` header
> and evaluates the real steward IP:
>
> ```yaml
> registration:
>   workflow: ip-trust
>   trusted_proxies:
>     - "10.0.0.0/8"
> ```
>
> Configure every proxy hop in that list and configure the edge proxy to append
> the address it actually observed (or replace any client-supplied header). The
> controller evaluates the chain right-to-left and uses the first untrusted hop;
> malformed chains fall back to the TCP peer. The same source identity protects
> anonymous installer and steward-binary download budgets.
>
> When `trusted_proxies` is empty (the default), `X-Forwarded-For` is never
> trusted — this prevents an attacker from spoofing a trusted source IP.

---

## Phase 5 — Verify Fleet

### List registered stewards

```bash
cfg steward list
```

Expected output (two stewards registered, both `connected`):

```
ID              STATUS     VERSION  LAST SEEN             HOSTNAME
--              ------     -------  ---------             --------
steward-abc123  connected  1.0.0    2026-05-19 00:00:30   steward-1
steward-def456  connected  1.0.0    2026-05-19 00:00:31   steward-2
```

Note the `ID` values for each steward — you'll need them in Phase 6.

A steward joins in two steps: it registers over HTTPS (port 9080), then it opens its control
connection (port 4433/UDP). When the first step worked and the second did not, the list says so,
with the reason the steward reports over HTTPS, the time of the registration and how long the
steward has waited:

```
ID              STATUS                        REASONS               VERSION  LAST SEEN                                            HOSTNAME
--              ------                        -------               -------  ---------                                            --------
steward-abc123  registered (never connected)  connection.no_answer           never, registered 2026-05-19 00:00:30, waiting 2h5m  steward-1
```

`cfg steward status <STEWARD_ID>` and the device's page in the web console also show what the
reason means, the address the steward dialled and the time of its last attempt. The reason is
`connection.unknown` until the steward has reported one, which takes about 20 seconds for a port
that does not answer. State and reason go away by themselves when the steward connects. A new
steward can show the state for a few seconds while it opens its first connection.

### Inspect a specific steward

```bash
cfg steward status <STEWARD_ID>
```

Expected output:

```
ID:               steward-abc123
Status:           connected
Connection:       connected
Last Seen:        2026-05-19 00:00:30
Version:          1.0.0
Hostname:         steward-1
OS:               linux
Architecture:     amd64
Compliance:       compliant
```

When the steward's last run did not apply a resource, `Compliance:` is at least `warning` and the output names each such resource with its module and reason. When the controller has no names to show, it gives only the number, see [Last configuration run](../../api/rest-api.md).

Use `--json` to get the full machine-readable response:

```bash
cfg steward status <STEWARD_ID> --json
```

> **Alternative — REST API via curl**
> If you prefer direct API access or need to script around the controller, the REST
> endpoints are also available. First extract your admin bundle's certs:
>
> ```bash
> python3 - <<'EOF'
> import os, yaml
> b = yaml.safe_load(open(os.path.expanduser('~/.config/cfgms/admin.bundle.yaml')))
> open('/tmp/admin.crt','w').write(b['cert_pem'])
> open('/tmp/admin.key','w').write(b['key_pem'])
> open('/tmp/admin-ca.crt','w').write(b['ca_pem'])
> EOF
> chmod 600 /tmp/admin.key
> ```
>
> List all stewards:
> ```bash
> curl --cacert /tmp/admin-ca.crt --cert /tmp/admin.crt --key /tmp/admin.key \
>   https://<CONTROLLER_IP>:9080/api/v1/stewards
> ```
>
> Get a specific steward:
> ```bash
> curl --cacert /tmp/admin-ca.crt --cert /tmp/admin.crt --key /tmp/admin.key \
>   https://<CONTROLLER_IP>:9080/api/v1/stewards/<STEWARD_ID>
> ```

### Controller-side visibility

Product metrics are available only on the controller's private listener. Run
this on the controller host (or through an authenticated host-local tunnel):

```bash
curl --fail --cacert /var/lib/cfgms/certs/ca/ca.crt \
  -H "X-API-Key: ${CFGMS_MONITORING_API_KEY}" \
  https://localhost:9090/api/v1/monitoring/metrics
```

The same metrics path on `https://<CONTROLLER_IP>:9080` must return `404`.

---

## Phase 6 — Upload a Fleet Config

An example fleet config is in [`example-fleet-config.yaml`](example-fleet-config.yaml).
It demonstrates a simple file and directory deployment. Edit it to match your environment
before uploading.

Upload the config to each registered steward using the steward IDs from Phase 5:

```bash
# Upload to steward-1
cfg config upload example-fleet-config.yaml --steward <STEWARD_1_ID>

# Upload to steward-2
cfg config upload example-fleet-config.yaml --steward <STEWARD_2_ID>
```

Expected output:

```
Configuration stored for steward <STEWARD_1_ID> (status: stored)
```

> **Alternative (curl)**: If you prefer the REST API directly, you can upload using
> `PUT /api/v1/stewards/{id}/config` with `Content-Type: application/yaml`:
>
> ```bash
> curl \
>   --cacert /tmp/admin-ca.crt \
>   --cert /tmp/admin.crt \
>   --key /tmp/admin.key \
>   -X PUT \
>   -H "Content-Type: application/yaml" \
>   -d @example-fleet-config.yaml \
>   https://<CONTROLLER_IP>:9080/api/v1/stewards/<STEWARD_1_ID>/config
> ```

### Trigger distribution

After uploading, push the config to active stewards immediately:

```bash
curl \
  --cacert /tmp/admin-ca.crt \
  --cert /tmp/admin.crt \
  --key /tmp/admin.key \
  -X POST \
  -H "Content-Type: application/json" \
  -d '{"config_id": "fleet-config-v1", "version": "1", "tenant_id": "default"}' \
  https://<CONTROLLER_IP>:9080/api/v1/config/push
```

All three fields — `config_id`, `version`, and `tenant_id` — are required; the handler
returns `400 Bad Request` if any is absent. Use any descriptive string for `config_id`
and `version` (they appear in audit logs and push records).

Expected response (`202 Accepted`):

```json
{
  "push_id": "push-1716076800000000000",
  "status": "accepted",
  "queued_at": "2026-05-19T00:00:00Z"
}
```

> Saving a config to the controller triggers distribution automatically: a successful
> ConfigStore write in `ConfigurationServiceV2.SetConfiguration` invokes the fanout
> callback registered by the API server (Issue #1521). `POST /api/v1/config/push` remains
> available for an explicit re-push.

---

## Phase 7 — Verify Convergence

Steward convergence is heartbeat-driven. After receiving the config push, each steward
runs through its convergence loop: `Get → Compare → Set → Verify` for each resource.
The default `converge_interval` is `30m`; an explicit push triggers immediate convergence.

### On each steward VM

Watch the steward logs for convergence activity:

```bash
sudo sh -c 'tail -F /var/log/cfgms/*.log'
```

Look for:

```
Convergence loop starting   operation=convergence_loop
Module converged            module=directory  resource=app-config-dir  status=ok
Module converged            module=file       resource=app-main-config  status=ok
Convergence loop complete   resources_converged=3  resources_skipped=0  resources_failed=0
```

Verify resources were actually applied on the steward VM:

```bash
# Directories created with correct ownership
ls -la /etc/myapp /var/lib/myapp /var/log/myapp

# Config file written with correct content
cat /etc/myapp/config.yaml
```

### Controller-side confirmation

> `cfg config deployments <config-id>` shows applied / pending / failed / halted
> aggregate counts and per-steward deployment status; `--json` emits the raw response.
> The config-id is the `config_id` used in the push payload (`cfg config list` enumerates them).

Poll steward status to confirm `last_seen` advances with each heartbeat:

```bash
cfg steward status <STEWARD_1_ID>
```

A `last_seen` timestamp that advances every 30 minutes (the default convergence interval)
confirms the steward is connected and converging.

---

## Phase 8 — Drift Observation

Drift occurs when a resource on an endpoint moves out of the desired state — a file is
modified, a directory is removed, a package is uninstalled. CFGMS detects and corrects
this automatically on the next convergence cycle.

### Inducing drift

On `steward-1`, manually modify a resource that the fleet config manages:

```bash
# Modify the managed file out-of-band
sudo bash -c 'echo "# MANUAL EDIT — will be corrected by CFGMS" >> /etc/myapp/config.yaml'

# Or remove a managed directory
sudo rm -rf /etc/myapp
```

### Apply mode — automatic correction

All stewards run in `apply` mode by default. On the next convergence cycle (within
`converge_interval`, default `30m`) the steward detects the drift and corrects it:

```bash
sudo sh -c 'tail -F /var/log/cfgms/*.log'
```

Look for:

```
Drift detected   module=file  resource=app-main-config  expected_hash=abc  actual_hash=xyz
Applying correction  module=file  resource=app-main-config
Module converged  module=file  resource=app-main-config  status=corrected
```

Verify the file was restored:

```bash
cat /etc/myapp/config.yaml
# Should show the desired state from the fleet config, not the manual edit
```

> The `drift_mode` cfg field (`stewardtypes.DriftMode`) switches a steward between
> `apply` (converge changes) and `monitor` (report drift without correcting it). It is
> set from controller-delivered cfg, never from the local `steward.cfg`.
>
> All steward modules detect drift through the polling-based convergence loop
> (`Get → Compare → Set`).

---

## Day-2 Operations

### Token rotation

Rotate registration tokens periodically (or immediately if a token is compromised):

```bash
# Revoke the old token (preserves audit trail)
cfg token revoke <OLD_TOKEN>

# Issue a new token
cfg token create \
  --tenant-id=default \
  --controller-url=<CONTROLLER_IP>:4433 \
  --group=production \
  --expires=7d
```

Existing stewards that already registered are not affected by token revocation — they
hold mTLS certificates issued at registration time. Revocation prevents new registrations
with that token.

### Steward decommission

On the endpoint being decommissioned:

```bash
# Stop and remove the service; --purge also removes the binary, --all also the
# other folders and files of the agent, with the device's identity.
# Run it from the directory of the install bundle.
sudo ./cfgms-steward uninstall --purge --all
```

[Remove the agent from a device by hand](../../administration/steward-management.md#remove-the-agent-from-a-device-by-hand)
lists what each form removes and what stays.

The steward's registration record remains in the controller until it is decommissioned
with `cfg steward decommission <selector>`, which calls `DELETE /api/v1/stewards/{id}`
(`handleDecommissionSteward`, gated at strong assurance by the `steward:decommission` policy).

### Certificate renewal

Steward mTLS certificates are renewed automatically when they approach expiry — the
controller issues a new cert on the next heartbeat before the old one expires. No manual
intervention is needed for routine renewal.

Admin operator bundle certificates (in `admin.bundle.yaml`) are valid for 365 days and
cannot renew themselves — self-renewal is a user-presence-gated action, and a bootstrap
bundle has no account to obtain user presence through (ADR-021 Amendment 5). Renewal is
therefore always this manual re-issue-and-revoke procedure, run by an operator holding a
separate, already-valid credential:

```bash
# Issue a new bundle for the operator
sudo cfgms-controller bootstrap-admin \
  --config /etc/cfgms/controller.cfg \
  --name alice \
  --output /etc/cfgms/alice-new.bundle.yaml

# Revoke the old cert after confirming the new bundle works
OLD_SERIAL=$(grep cert_serial /etc/cfgms/alice-old.bundle.yaml | awk '{print $2}')
sudo cfgms-controller bootstrap-admin \
  --config /etc/cfgms/controller.cfg \
  --revoke "$OLD_SERIAL"
```

See [Adding Operators](../single-controller/walkthrough.md#adding-operators) in the
single-controller walkthrough for the full procedure.

### Controller restart

Stewards reconnect automatically after a controller restart. Each steward re-registers
via HTTP on every startup — there is no stored-session resume. Expect a reconnection
delay of up to one minute while the controller starts and the steward's reconnection
backoff triggers.

To restart the controller:

```bash
sudo systemctl restart cfgms-controller
```

Monitor steward reconnection:

```bash
# On a steward VM
sudo sh -c 'tail -F /var/log/cfgms/*.log'
# Look for: "Registration successful via HTTP" and "Connected to controller via gRPC transport"
```

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---------|-------------|-----|
| `cfg controller status` returns cert error | Bundle CA does not match controller CA | Re-copy `admin.bundle.yaml` from controller |
| Steward registration fails: `x509: certificate signed by unknown authority` | The steward does not have the controller CA certificate | Install again with `--controller-ca` and `--fingerprint` (4c to 4e). For a steward that runs in the foreground, set `CFGMS_HTTP_CA_CERT_PATH` to a copy of the certificate. |
| Steward registration fails: `token expired` or `token not found` | Token expired or already used | `cfg token create` to issue a new token |
| Steward registration fails: `controller URL not set` | Neither `--controller-url` nor compile-baked URL set | Pass `--controller-url` to the install (4c to 4e). The MSI has no property for the URL: build it with `-ControllerURL` (4d). |
| `cfg steward list` shows `registered (never connected)` | The steward registered over HTTPS and cannot open its control connection | Read the reason in `cfg steward status` ([codes](../../api/rest-api.md#never-connected)). For `connection.no_answer` check that 4433/UDP is open from the steward to the controller, also in the firewall of the device itself, and that `transport.external_address` in `controller.cfg` is an address the steward can reach |
| `Connected Stewards: 0` in controller metrics | Stewards registered but not connecting on 4433/UDP | Check firewall — port 4433 must be open for UDP |
| `curl` REST API call returns `401` | No valid auth credentials | Extract cert/key from admin bundle; see Phase 5 |
| Convergence not running | Managed identity, connection or convergence failed; explicit `--config` selects standalone mode | Inspect steward logs, stored-identity access and controller connectivity. A registered steward can start from its stored identity without a new token. |
| Config not applied after push | `converge_interval` delay | Wait up to 30m, or check push was accepted (202) |
| `cfgms-steward status` shows `not installed` | The install did not finish: not run as root or Administrator, no launcher beside the steward binary, no OS user `cfgms` (Linux), or a refused token file | Run the procedure for the platform again (4c to 4e) and read its error message |

### Diagnostic commands

```bash
# Controller health
cfg controller status --url=https://<CONTROLLER_IP>:9080

# Controller metrics (run on controller; private listener)
curl --fail --cacert /var/lib/cfgms/certs/ca/ca.crt \
  -H "X-API-Key: ${CFGMS_MONITORING_API_KEY}" \
  https://localhost:9090/api/v1/monitoring/metrics

# Controller logs
sudo journalctl -u cfgms-controller -n 50 --no-pager

# Steward logs (on steward VM)
sudo sh -c 'tail -n 50 /var/log/cfgms/*.log'

# Steward service state (on steward VM, from the directory of the install bundle)
sudo ./cfgms-steward status

# Active tokens
cfg token list --tenant-id=default
```

---

## Next Steps

- **Register a browser passkey**: `cfg webauthn register` cannot complete a browser
  ceremony from the CLI (a loopback-served ceremony can never satisfy a configured
  relying party — see [ADR-021 Amendment
  4](../../architecture/decisions/021-identity-assurance-levels.md#amendment-4-2026-08-28-relying-party-is-configuration-has-no-default-and-wiring-it-exposed-a-cli-relay-regression)).
  Instead, run `cfg account create --username <admin-username>` to mint a single-use
  enrollment magic link, then open that link in a browser to register the first passkey
  for browser-based controller login (ADR-021 Amendment 1 self-enrollment). The admin
  mTLS certificate (from `bootstrap-admin`) remains your CLI credential either way.
- **Role configs**: See [Role Config Recipes](../../examples/role-configs/README.md) for
  ready-to-use fleet configs for web servers, database servers, domain controllers, and more.
- **Docker fleet test**: Epic #1501 will validate this walkthrough against a docker-based
  fleet on every PR.
- **Controller cluster**: When you need high availability, see
  [Controller Cluster](../controller-cluster/walkthrough.md).
