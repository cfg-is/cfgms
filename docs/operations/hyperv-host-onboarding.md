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
| **Registration token** | From `cfg token create --tenant-id <tenant> --controller-url <host:port>`. Tokens expire after 1 hour; generate one just before installing. |
| **Controller CA certificate and fingerprint** | From the install package (see §2), as `installer/ca.crt` and `installer/ca.fingerprint`. Downloading the package needs the controller CA certificate, which the controller keeps as `ca.crt` under `certificate.ca_path`. |

---

## 2. Install

On an admin workstation that has the controller CA certificate, download the
install package from the controller and extract it. The download needs no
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

Copy the `installer` directory to the Hyper-V host. Run the rest in an
**elevated Administrator** PowerShell session on that host, from the directory
that holds `installer`.

Write the token to a file only SYSTEM and Administrators can read (the steward
rejects a token file that is readable by other users):

```powershell
$tokenFile = Join-Path $env:SystemRoot 'Temp\cfgms-regtoken'
Set-Content -LiteralPath $tokenFile -Value '<token>' -NoNewline
icacls $tokenFile /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)'
```

Install, then remove the token file:

```powershell
.\installer\windows-amd64\cfgms-steward-amd64.exe install `
    --regtoken-file $tokenFile `
    --controller-url https://<controller-host>:9080 `
    --controller-ca .\installer\ca.crt `
    --fingerprint (Get-Content .\installer\ca.fingerprint)
Remove-Item -LiteralPath $tokenFile -Force
```

The `--fingerprint` value is the SHA-256 fingerprint of the controller CA
certificate (lowercase hex, no colons) — the exact contents of
`installer/ca.fingerprint` in the package above.

---

## 3. Verify

```powershell
cfgms-steward status
```

Expected output shows `Status: running` and the controller URL. The controller
dashboard (`cfg steward list`) will show the new host within seconds.

---

## 4. Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| `registration pending operator approval` | Quarantine policy active | Run `cfg registration approve <pending_id>` on the controller |
| `fingerprint mismatch` | Wrong `--fingerprint` value | Re-download the installer bundle (§2) and use the exact contents of `installer/ca.fingerprint` — the CA may have been rotated since the value you have was captured |
| `install requires elevated privileges` | Not running as Administrator | Right-click PowerShell → Run as administrator |
| Service shows `stopped` after install | Startup failure (bad token, network) | Check `cfgms-steward status` and controller logs |
