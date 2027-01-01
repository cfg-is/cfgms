# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Jordan Ritz
#
# build-msi.ps1 — Build a Windows MSI installer for cfgms-steward using WiX 4.
#
# Prerequisites:
#   - Go toolchain (for building the binary when -BinaryPath is not supplied)
#   - .NET SDK (WiX is installed automatically via dotnet tool if absent)
#
# Code signing (required when CFGMS_RELEASE_BUILD=1):
#   Provide -SigningCertThumbprint to sign with signtool.exe from the Windows SDK.
#   Without it the MSI is produced unsigned and a warning is printed.
#   Windows SmartScreen may flag unsigned installers; sign production builds.
#
# Usage examples:
#   # Build and sign for amd64:
#   .\build\windows\build-msi.ps1 `
#       -ControllerURL https://ctrl.example.com `
#       -Version v1.0.0 `
#       -SigningCertThumbprint AABBCCDD...
#
#   # Use a pre-built binary (e.g., from CI artifact):
#   .\build\windows\build-msi.ps1 `
#       -ControllerURL https://ctrl.example.com `
#       -Version v1.0.0 `
#       -BinaryPath .\artifacts\cfgms-steward-windows-amd64.exe
#
#   # Build arm64 MSI:
#   .\build\windows\build-msi.ps1 `
#       -ControllerURL https://ctrl.example.com `
#       -Version v1.0.0 `
#       -Arch arm64

[CmdletBinding()]
param(
    # Controller URL baked into the steward binary at build time.
    # The binary only connects to the controller it was built for (trust assertion).
    # When omitted, the binary is built without a URL (same as the cross-platform release
    # binaries). The MSI has no property for the controller URL, so a steward from such an
    # MSI has no controller to register with: always pass it for an MSI that you deploy.
    # It has no effect on a binary that -BinaryPath supplies.
    [Parameter(Mandatory = $false)]
    [string]$ControllerURL = "",

    # Controller root CA fingerprint(s) baked into the binary: comma-separated lowercase
    # hex SHA-256 of the root certificate DER (64 characters each, at most 4). Optional.
    [Parameter(Mandatory = $false)]
    [string]$ControllerRootFingerprints = "",

    # Version string embedded in the binary and MSI product version (e.g. "v1.2.3").
    # Leading 'v' is stripped for the MSI product version field (requires N.N.N format).
    [Parameter(Mandatory = $false)]
    [string]$Version = "0.0.0",

    # Path to a pre-built cfgms-steward binary.
    # When empty, the script builds the binary from the repository source.
    [Parameter(Mandatory = $false)]
    [string]$BinaryPath = "",

    # Target architecture for the binary and MSI. Both amd64 and arm64 are supported.
    [Parameter(Mandatory = $false)]
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64",

    # SHA-1 thumbprint of a code signing certificate in the local certificate store.
    # When provided, signtool.exe signs the MSI using SHA-256 with a timestamp.
    # When omitted, the MSI is built unsigned with a warning.
    [Parameter(Mandatory = $false)]
    [string]$SigningCertThumbprint = "",

    # Base64-encoded Ed25519 public key for the CFGMS module publisher.
    # When non-empty, baked into the binary via ldflags so the steward verifies
    # module/upgrade bundles against this key. When omitted, the binary keeps the
    # compiled-in all-zero placeholder from pkg/modules/trust/identity.go — a
    # placeholder-key build cannot verify genuine signed upgrades (fail-closed dev
    # behavior). The real key is supplied by the code-signing pipeline (ADR-013 §5).
    [Parameter(Mandatory = $false)]
    [string]$PublisherKey = "",

    # Path to an already-built MSI. When set, the script only runs
    # Test-MsiRegistrationTokenHandling against it and exits; nothing is built.
    [Parameter(Mandatory = $false)]
    [string]$VerifyMsiPath = ""
)

$ErrorActionPreference = "Stop"

# Test-MsiRegistrationTokenHandling inspects a built MSI's Property and
# CustomAction tables and throws when the registration token could reach a
# Windows Installer property or a command line: a REGTOKEN property row, any
# CustomAction Target that references [REGTOKEN], or a RunInstallNoCert /
# RunInstallWithCert Target without --regtoken-file. It runs after `wix build`
# and before signing, so a failing MSI is never signed.
function Test-MsiRegistrationTokenHandling([string]$MsiPath) {
    if (-not (Test-Path -LiteralPath $MsiPath -PathType Leaf)) {
        throw "MSI not found: $MsiPath"
    }
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $null
    $failures = [System.Collections.Generic.List[string]]::new()
    try {
        # 0 = msiOpenDatabaseModeReadOnly
        $db = $installer.OpenDatabase((Resolve-Path -LiteralPath $MsiPath).Path, 0)

        $props = @{}
        $view = $db.OpenView('SELECT `Property`, `Value` FROM `Property`')
        try {
            $view.Execute()
            while ($null -ne ($rec = $view.Fetch())) { $props[$rec.StringData(1)] = $rec.StringData(2) }
        } finally {
            $view.Close()
        }
        if ($props.ContainsKey("REGTOKEN")) {
            $failures.Add("Property table has a REGTOKEN row; the token must not be an MSI property")
        }
        # A property declared without a value gets no Property row; a Secure one
        # is listed in SecureCustomProperties instead.
        $secure = @("$($props['SecureCustomProperties'])".Split(";"))
        if ($secure -contains "REGTOKEN") {
            $failures.Add("SecureCustomProperties lists REGTOKEN")
        }
        if ($secure -notcontains "REGTOKEN_FILE") {
            $failures.Add("SecureCustomProperties does not list REGTOKEN_FILE")
        }

        $conditions = @()
        $view = $db.OpenView('SELECT `Condition` FROM `LaunchCondition`')
        try {
            $view.Execute()
            while ($null -ne ($rec = $view.Fetch())) { $conditions += $rec.StringData(1) }
        } finally {
            $view.Close()
        }
        if (-not ($conditions | Where-Object { $_ -like "*REGTOKEN_FILE*" })) {
            $failures.Add("no LaunchCondition requires REGTOKEN_FILE; a new install would not fail closed")
        }

        $targets = @{}
        $view = $db.OpenView('SELECT `Action`, `Target` FROM `CustomAction`')
        try {
            $view.Execute()
            while ($null -ne ($rec = $view.Fetch())) {
                $action = $rec.StringData(1)
                $target = $rec.StringData(2)
                if ($target -like "*``[REGTOKEN``]*") {
                    $failures.Add("CustomAction $action Target references [REGTOKEN]")
                }
                $targets[$action] = $target
            }
        } finally {
            $view.Close()
        }
        foreach ($action in @("RunInstallNoCert", "RunInstallWithCert")) {
            if (-not $targets.ContainsKey($action)) {
                $failures.Add("CustomAction $action is missing")
            } elseif ($targets[$action] -notlike "*--regtoken-file*") {
                $failures.Add("CustomAction $action Target does not pass --regtoken-file")
            }
        }
    } finally {
        if ($null -ne $db) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($db) }
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($installer)
    }

    if ($failures.Count -gt 0) {
        throw ("MSI registration token check FAILED for ${MsiPath}:`n  - " + ($failures -join "`n  - "))
    }
    Write-Host "  MSI registration token check passed: no REGTOKEN property, no [REGTOKEN] reference, install actions pass --regtoken-file." -ForegroundColor Green
}

if ($VerifyMsiPath -ne "") {
    Test-MsiRegistrationTokenHandling $VerifyMsiPath
    exit 0
}

$ScriptDir = $PSScriptRoot
$RepoRoot  = Resolve-Path (Join-Path $ScriptDir ".." "..")
$ReleaseBuild = $env:CFGMS_RELEASE_BUILD -eq "1"

if ($ReleaseBuild) {
    if ($Version -notmatch '^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-([0-9A-Za-z-]+)(\.[0-9A-Za-z-]+)*)?$') {
        Write-Error "CFGMS_RELEASE_BUILD requires a canonical v-prefixed semantic version."
    }
    if ($Version.Contains("-")) {
        $PreRelease = $Version.Split("-", 2)[1]
        foreach ($Identifier in $PreRelease.Split(".")) {
            if ($Identifier -match '^0\d+$') {
                Write-Error "CFGMS_RELEASE_BUILD rejects numeric prerelease identifiers with leading zeroes."
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($PublisherKey)) {
        Write-Error "CFGMS_RELEASE_BUILD requires a non-placeholder publisher public key."
    }
    try {
        $PublisherKeyBytes = [Convert]::FromBase64String($PublisherKey)
    } catch {
        Write-Error "CFGMS_RELEASE_BUILD publisher public key is not valid base64."
    }
    if ($PublisherKeyBytes.Length -ne 32 -or
        ($PublisherKeyBytes | Where-Object { $_ -ne 0 }).Count -eq 0) {
        Write-Error "CFGMS_RELEASE_BUILD requires a non-zero 32-byte Ed25519 publisher public key."
    }
    if ([string]::IsNullOrWhiteSpace($SigningCertThumbprint)) {
        Write-Error "CFGMS_RELEASE_BUILD requires -SigningCertThumbprint."
    }
}

# Normalize version: strip the release-tag prefix and prerelease suffix for the
# numeric MSI ProductVersion field. Authenticode/Sigstore still bind the full
# tag to the release artifact.
$MsiVersion = (($Version -replace '^v', '') -split '-', 2)[0]
if ($MsiVersion -notmatch '^\d+\.\d+\.\d+$') {
    $MsiVersion = "0.0.0"
}

if ($ControllerRootFingerprints -ne "") {
    $RootFps = $ControllerRootFingerprints -split ','
    if ($RootFps.Count -gt 4) {
        throw "ControllerRootFingerprints allows at most 4 entries"
    }
    foreach ($fp in $RootFps) {
        if ($fp -cnotmatch '^[0-9a-f]{64}$') {
            throw "ControllerRootFingerprints entries must be 64 lowercase hex characters"
        }
    }
}

Write-Host "=== CFGMS Steward MSI Build ===" -ForegroundColor Cyan
Write-Host "Version:        $Version"
Write-Host "MSI Version:    $MsiVersion"
Write-Host "ControllerURL:  $(if ($ControllerURL -ne '') { $ControllerURL } else { '(not set — generic build)' })"
Write-Host "ControllerRoot: $(if ($ControllerRootFingerprints -ne '') { $ControllerRootFingerprints } else { '(not set)' })"
Write-Host "PublisherKey:   $(if ($PublisherKey -ne '') { '(set)' } else { '(not set — placeholder key)' })"
Write-Host "Arch:           $Arch"

# ── Step 1: Build the binary (when not pre-supplied) ─────────────────────────

if ($BinaryPath -eq "") {
    Write-Host ""
    Write-Host "Building cfgms-steward binary for windows/$Arch..." -ForegroundColor Yellow

    $BinaryName = "cfgms-steward-windows-$Arch.exe"
    $BinaryPath = Join-Path $RepoRoot "bin" $BinaryName

    $OutDir = Split-Path $BinaryPath
    if (-not (Test-Path $OutDir)) {
        New-Item -ItemType Directory -Path $OutDir | Out-Null
    }

    $env:GOOS        = "windows"
    $env:GOARCH      = $Arch
    $env:CGO_ENABLED = "0"

    $VersionFlag = "-X github.com/cfgis/cfgms/pkg/version.Version=$Version"
    $LdFlags = if ($ControllerURL -ne "") {
        "-s -w -X main.ControllerURL=$ControllerURL -X main.SecurityProfile=public-beta $VersionFlag"
    } else {
        "-s -w -X main.SecurityProfile=public-beta $VersionFlag"
    }
    if ($ControllerRootFingerprints -ne "") {
        $LdFlags += " -X main.ControllerRootFingerprints=$ControllerRootFingerprints"
    }
    if ($PublisherKey -ne "") {
        $LdFlags += " -X github.com/cfgis/cfgms/pkg/modules/trust.cfgmsPublisherPublicKey=$PublisherKey"
    }
    $BuildArgs = @(
        "build",
        "-trimpath",
        "-ldflags", $LdFlags,
        "-o", $BinaryPath,
        "./cmd/steward"
    )

    Push-Location $RepoRoot
    try {
        & go @BuildArgs
        if ($LASTEXITCODE -ne 0) {
            Write-Error "go build failed (exit $LASTEXITCODE)"
        }
    } finally {
        Pop-Location
        Remove-Item Env:GOOS        -ErrorAction SilentlyContinue
        Remove-Item Env:GOARCH      -ErrorAction SilentlyContinue
        Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    }

    Write-Host "  Binary: $BinaryPath" -ForegroundColor Green
} else {
    Write-Host "Using pre-built binary: $BinaryPath"
    if (-not (Test-Path $BinaryPath)) {
        Write-Error "Binary not found: $BinaryPath"
    }
}

# ── Step 1b: Build stdlib module binaries ────────────────────────────────────

Write-Host ""
Write-Host "Building stdlib module binaries for windows/$Arch..." -ForegroundColor Yellow

$StdlibModules = @(
    "cert_trust",
    "file",
    "firewall",
    "hostname",
    "package",
    "patch",
    "script",
    "service",
    "time",
    "user"
)
# Raw built binaries (Authenticode-signed in place below), and the assembled
# per-module bundle installation roots the MSI actually stages.
$ModuleBinDir = Join-Path $RepoRoot "bin" "modules-windows-$Arch-bin"
$ModulesDir = Join-Path $RepoRoot "bin" "modules-windows-$Arch"

if (-not (Test-Path $ModuleBinDir)) {
    New-Item -ItemType Directory -Path $ModuleBinDir | Out-Null
}

$env:GOOS        = "windows"
$env:GOARCH      = $Arch
$env:CGO_ENABLED = "0"

Push-Location $RepoRoot
try {
    foreach ($module in $StdlibModules) {
        $moduleBinPath = Join-Path $ModuleBinDir "cfgms-module-$module.exe"
        $moduleArgs = @(
            "build",
            "-trimpath",
            "-ldflags", "-s -w",
            "-o", $moduleBinPath,
            "./features/modules/stdlib/$module/cmd"
        )
        & go @moduleArgs
        if ($LASTEXITCODE -ne 0) {
            Write-Error "go build failed for module $module (exit $LASTEXITCODE)"
        }
        Write-Host "  Module: $moduleBinPath" -ForegroundColor Green
    }
} finally {
    Pop-Location
    Remove-Item Env:GOOS        -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH      -ErrorAction SilentlyContinue
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
}

# ── Step 1c: Build the steward launcher binary ──────────────────────────────
# The launcher is bundled in the MSI payload next to cfgms-steward.exe;
# windowsManager.Install() registers it as the service binary and requires it
# in the bundle (launcher-managed install — what makes the steward
# push-upgradeable). Never fetched post-install.

Write-Host ""
Write-Host "Building cfgms-steward-launcher binary for windows/$Arch..." -ForegroundColor Yellow

$LauncherPath = Join-Path $RepoRoot "bin" "cfgms-steward-launcher-windows-$Arch.exe"

$env:GOOS        = "windows"
$env:GOARCH      = $Arch
$env:CGO_ENABLED = "0"

Push-Location $RepoRoot
try {
    $LauncherArgs = @(
        "build",
        "-trimpath",
        "-ldflags", "-s -w -X github.com/cfgis/cfgms/pkg/version.Version=$Version",
        "-o", $LauncherPath,
        "./cmd/cfgms-steward-launcher"
    )
    & go @LauncherArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "go build failed for cfgms-steward-launcher (exit $LASTEXITCODE)"
    }
} finally {
    Pop-Location
    Remove-Item Env:GOOS        -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH      -ErrorAction SilentlyContinue
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
}

Write-Host "  Launcher: $LauncherPath" -ForegroundColor Green

# ── Step 1d: Authenticode-sign executable payloads ───────────────────────────

$SignTool = $null
if ($SigningCertThumbprint -ne "") {
    $SignTool = Get-ChildItem `
        -Path "C:\Program Files (x86)\Windows Kits\10\bin" `
        -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "x64" } |
        Sort-Object FullName -Descending |
        Select-Object -First 1 -ExpandProperty FullName

    if ($null -eq $SignTool) {
        Write-Error ("signtool.exe not found under C:\Program Files (x86)\Windows Kits\10\bin. " +
                     "Install the Windows SDK: https://developer.microsoft.com/windows/downloads/windows-sdk/")
    }

    function Sign-AndVerify([string]$Path, [string]$Description) {
        & $SignTool sign `
            /sha1 $SigningCertThumbprint `
            /fd sha256 `
            /tr http://timestamp.digicert.com `
            /td sha256 `
            /d $Description `
            $Path
        if ($LASTEXITCODE -ne 0) {
            Write-Error "signtool.exe signing failed for $Path (exit $LASTEXITCODE)"
        }
        & $SignTool verify /pa /all $Path
        if ($LASTEXITCODE -ne 0) {
            Write-Error "signtool.exe verification failed for $Path (exit $LASTEXITCODE)"
        }
    }

    Write-Host ""
    Write-Host "Signing executable payloads..." -ForegroundColor Yellow
    Sign-AndVerify $BinaryPath "CFGMS Steward"
    Sign-AndVerify $LauncherPath "CFGMS Steward Launcher"
    foreach ($module in $StdlibModules) {
        Sign-AndVerify (Join-Path $ModuleBinDir "cfgms-module-$module.exe") "CFGMS Module $module"
    }
} elseif ($ReleaseBuild) {
    Write-Error "Release executable payloads cannot be unsigned."
}

# ── Step 1d: Assemble signed bundle installation roots ───────────────────────
# One root per stdlib module: the publisher's module.yaml (byte-for-byte), the
# module binary, and the bundle.yaml sidecar carrying the content hash and the
# publisher signature (scripts/sign-module-bundle). This MUST run after the
# Authenticode signing above: the Authenticode signature is part of the binary's
# bytes, so signing after the content hash was computed would invalidate the
# bundle signature on Windows only.
# A release build must sign with the real CFGMS_PUBLISHER_SEED; without a seed the
# roots are signed with the zero-seed dev key (the tool prints the matching
# STEWARD_PUBLISHER_KEY build invocation).

Write-Host ""
Write-Host "Assembling stdlib bundle installation roots for windows/$Arch..." -ForegroundColor Yellow

if (Test-Path $ModulesDir) {
    Remove-Item -Recurse -Force $ModulesDir
}
New-Item -ItemType Directory -Path $ModulesDir | Out-Null

Push-Location $RepoRoot
try {
    foreach ($module in $StdlibModules) {
        $assembleArgs = @(
            "run", "./scripts/sign-module-bundle", "assemble",
            "--manifest", (Join-Path $RepoRoot "features" "modules" "stdlib" $module "module.yaml"),
            "--binary", (Join-Path $ModuleBinDir "cfgms-module-$module.exe"),
            "--os", "windows",
            "--arch", $Arch,
            "--out", (Join-Path $ModulesDir $module)
        )
        if ($ReleaseBuild) {
            $assembleArgs += "--release"
        }
        & go @assembleArgs
        if ($LASTEXITCODE -ne 0) {
            Write-Error "bundle assembly failed for module $module (exit $LASTEXITCODE)"
        }
        Write-Host "  Bundle root: $(Join-Path $ModulesDir $module)" -ForegroundColor Green
    }
} finally {
    Pop-Location
}

# ── Step 2: Ensure WiX 4 toolset is installed ────────────────────────────────

Write-Host ""
Write-Host "Checking WiX 4 toolset..." -ForegroundColor Yellow

$WixInstalled = $false
try {
    $toolList = & dotnet tool list --global 2>&1
    $WixInstalled = ($toolList | Select-String "wix") -ne $null
} catch {
    $WixInstalled = $false
}

if (-not $WixInstalled) {
    Write-Host "  Installing WiX 4 via dotnet tool install..."
    & dotnet tool install --global wix
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to install WiX 4 toolset (exit $LASTEXITCODE)"
    }
    Write-Host "  WiX 4 installed." -ForegroundColor Green
} else {
    Write-Host "  WiX 4 is already installed." -ForegroundColor Green
}

# ── Step 3: Build MSI with wix build ─────────────────────────────────────────

$WxsFile   = Join-Path $ScriptDir "cfgms-steward.wxs"
$OutputMsi = Join-Path $RepoRoot "bin" "cfgms-steward-windows-$Arch.msi"

$OutDir = Split-Path $OutputMsi
if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
}

Write-Host ""
Write-Host "Building MSI..." -ForegroundColor Yellow
Write-Host "  Source:  $WxsFile"
Write-Host "  Binary:  $BinaryPath"
Write-Host "  Output:  $OutputMsi"

$WixArgs = @(
    "build",
    $WxsFile,
    "-d", "ProductVersion=$MsiVersion",
    "-d", "BinaryPath=$BinaryPath",
    "-d", "LauncherPath=$LauncherPath",
    "-d", "ModulesDir=$ModulesDir",
    "-out", $OutputMsi
)

& wix @WixArgs
if ($LASTEXITCODE -ne 0) {
    Write-Error "wix build failed (exit $LASTEXITCODE)"
}

Write-Host "  MSI built: $OutputMsi" -ForegroundColor Green

# ── Step 3b: Verify registration token handling (before signing) ─────────────

Write-Host ""
Write-Host "Verifying MSI registration token handling..." -ForegroundColor Yellow
Test-MsiRegistrationTokenHandling $OutputMsi

# ── Step 4: Code signing (optional) ──────────────────────────────────────────

if ($SigningCertThumbprint -ne "") {
    Write-Host ""
    Write-Host "Signing MSI..." -ForegroundColor Yellow

    Write-Host "  signtool: $SignTool"
    Sign-AndVerify $OutputMsi "CFGMS Steward Installer"

    Write-Host "  MSI signed and verified." -ForegroundColor Green
} else {
    Write-Host ""
    Write-Warning "No -SigningCertThumbprint provided — MSI is unsigned."
    Write-Warning "Windows SmartScreen may show an 'unknown publisher' warning."
    Write-Warning "For production: obtain a code signing certificate and re-run with -SigningCertThumbprint <thumbprint>."
}

# ── Summary ───────────────────────────────────────────────────────────────────

Write-Host ""
Write-Host "=== Build Complete ===" -ForegroundColor Green
Write-Host "MSI: $OutputMsi"
$MsiLeaf = Split-Path $OutputMsi -Leaf
Write-Host ""
Write-Host "Write the registration token to a file that SYSTEM or Administrators own and only they can access,"
Write-Host "pass its path as REGTOKEN_FILE, and delete the file once the install has finished."
Write-Host ""
Write-Host "Deploy with RMM. Copy the controller CA certificate to the endpoint first and give its path:"
Write-Host "  msiexec /qn /i `"$MsiLeaf`" REGTOKEN_FILE=`"C:\path\token.txt`" CA_FINGERPRINT=`"<hex>`" CA_CERT_PATH=`"C:\path\to\ca.crt`""
if ($ControllerURL -eq "") {
    Write-Host ""
    Write-Host "-ControllerURL was not given. The MSI has no property for the controller URL, so a"
    Write-Host "steward binary without a built-in URL has no controller to register with."
}
