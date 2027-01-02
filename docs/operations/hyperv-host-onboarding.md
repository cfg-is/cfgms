# Hyper-V Host Onboarding

This runbook documents how to register a Windows Server Hyper-V host with CFGMS
using the generic steward install. Hyper-V role management (convergence, VM
lifecycle) is delivered via cfg pushed by the controller after registration —
no role-specific flags are required at install time.

---

## 1. Prerequisites

| Requirement | Notes |
|-------------|-------|
| **Windows Server with Hyper-V role** | Hyper-V role installed and enabled. Server 2019 or 2022 recommended. |
| **Administrator shell** | Install must run in an elevated Administrator PowerShell session. |
| **Registration token** | From `cfg token create --tenant-id <tenant> --controller-url <host:port>`. Without `--expires` a token expires after 15 minutes; generate one just before installing. |
| **Launcher** | `cfgms-steward-launcher.exe`, from the Windows install bundle. The [fleet walkthrough](../deployment/fleet/walkthrough.md#build-the-install-bundle) shows how to build it. The install package (see §2) does not hold it. |
| **Controller CA certificate and fingerprint** | From the install package (see §2), as `installer/ca.crt` and `installer/ca.fingerprint`. Downloading the package needs the controller CA certificate, which the controller keeps as `ca.crt` under `certificate.ca_path`. |

---

## 2. Install

On an admin workstation that has the controller CA certificate, download the
install package from the controller and extract it. The controller serves it once
a Windows steward is uploaded
([fleet walkthrough, 4a](../deployment/fleet/walkthrough.md#upload-the-steward)). The download needs no
authentication: this endpoint is the distribution mechanism (Issue #1704).

```bash
curl --fail --cacert /path/to/controller-ca.crt \
  --output cfgms-steward-windows-amd64.tar.gz \
  https://<controller-host>:9080/api/v1/installer/download/windows/amd64
tar -xzf cfgms-steward-windows-amd64.tar.gz
# installer/windows-amd64/cfgms-steward-amd64.exe
# installer/ca.crt
# installer/ca.fingerprint
# installer/README.txt
```

Put the launcher beside the steward binary. The install stops without it:

```bash
tar -xzf cfgms-windows-amd64.tar.gz -C installer/windows-amd64 cfgms-steward-launcher.exe
```

Run the rest in an **elevated Administrator** PowerShell session on the Hyper-V
host. Make a directory that only SYSTEM and administrators can use. It is under
`C:\Program Files`, where only administrators can create a directory:

```powershell
$dir = 'C:\Program Files\cfgms-install'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
icacls $dir /setowner '*S-1-5-32-544'
Set-Location $dir
```

Copy the `installer` directory into it.

Write the token to a file in the same directory. The steward refuses a token file
unless SYSTEM or Administrators own it and only those two have access. The file
inherits the access list of the directory. Some administrator accounts own the
files they create, so set the owner too:

```powershell
$tokenFile = Join-Path $dir 'registration-token.txt'
Set-Content -LiteralPath $tokenFile -Value '<token>' -NoNewline
icacls $tokenFile /setowner '*S-1-5-32-544'
```

Install, then remove the token file:

```powershell
# An install with an empty fingerprint would not check the certificate
$fingerprint = Get-Content .\installer\ca.fingerprint
if ($fingerprint) {
    .\installer\windows-amd64\cfgms-steward-amd64.exe install `
        --regtoken-file $tokenFile `
        --controller-url https://<controller-host>:9080 `
        --controller-ca .\installer\ca.crt `
        --fingerprint "$fingerprint"
} else {
    Write-Error 'Nothing was installed: installer\ca.fingerprint is missing or empty.'
}
Remove-Item -LiteralPath $tokenFile -Force
```

The `--fingerprint` value is the SHA-256 fingerprint of the controller CA
certificate (lowercase hex, no colons) — the exact contents of
`installer/ca.fingerprint` in the package above. Certificate and fingerprint come
from the same download, so compare the value with the one that the controller
gives, as in the
[fleet walkthrough, 4b](../deployment/fleet/walkthrough.md#4b--download-the-install-package).

The install does not copy the stdlib module bundles. The fleet walkthrough shows
in 4d where they go.

---

## 3. Verify

The install does not put `cfgms-steward` on the `PATH`. From the directory that
holds `installer`:

```powershell
.\installer\windows-amd64\cfgms-steward-amd64.exe status
```

Expected output shows `Status: running`: the service runs. `cfg steward list`
shows the new host once it has registered.

---

## 4. Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| `registration pending operator approval` | Quarantine policy active | Run `cfg registration approve <pending_id>` on the controller |
| `fingerprint mismatch` | Wrong `--fingerprint` value | Do not install. Compute the fingerprint on the controller and compare it with the certificate you have. Download the package again (§2) only when the certificate is the one that is out of date |
| `install requires elevated privileges` | Not running as Administrator | Right-click PowerShell → Run as administrator |
| Service shows `stopped` after install | Startup failure (bad token, network) | Check the steward logs in `C:\ProgramData\CFGMS\logs` and the controller logs |
