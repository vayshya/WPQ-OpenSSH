[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$lockPath = Join-Path $PSScriptRoot 'cygwin.lock.json'
$lock = Get-Content -LiteralPath $lockPath -Raw | ConvertFrom-Json
if ($lock.schemaVersion -ne 1 -or $lock.architecture -ne 'x86_64') {
    throw "Unsupported Cygwin lock file: $lockPath"
}
if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    throw 'LOCALAPPDATA is not set; cannot create the per-user Cygwin environment.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from a non-elevated PowerShell session so Cygwin is installed per-user.'
}

$lockHash = (Get-FileHash -LiteralPath $lockPath -Algorithm SHA256).Hash.ToLowerInvariant()
$environmentPath = Join-Path $env:LOCALAPPDATA "WPQ-OpenSSH\cygwin\$lockHash"
$rootPath = Join-Path $environmentPath 'root'
$archivePath = Join-Path $environmentPath $lock.releaseAsset
$repositoryPath = Join-Path $environmentPath 'package-repository'
$installerPath = Join-Path $repositoryPath 'setup-x86_64.exe'

function Get-InstalledCygwinPackages {
    param([Parameter(Mandatory = $true)][string]$DatabasePath)

    $installed = @{}
    foreach ($line in (Get-Content -LiteralPath $DatabasePath | Select-Object -Skip 1)) {
        $parts = $line -split '\s+'
        if ($parts.Count -lt 2) {
            continue
        }

        $name = $parts[0]
        if ($parts[1] -match ('^' + [regex]::Escape($name) + '-(.+?)\.tar\.')) {
            $installed[$name] = $Matches[1]
        } else {
            throw "Cannot parse installed Cygwin package record: $line"
        }
    }
    return $installed
}

function Assert-LockedCygwinPackages {
    param([Parameter(Mandatory = $true)][string]$DatabasePath)

    $installed = Get-InstalledCygwinPackages -DatabasePath $DatabasePath
    foreach ($package in $lock.packages.PSObject.Properties) {
        if (-not $installed.ContainsKey($package.Name)) {
            throw "Pinned Cygwin package is missing: $($package.Name)"
        }
        if ($installed[$package.Name] -ne $package.Value) {
            throw "Pinned Cygwin package version mismatch for $($package.Name): expected $($package.Value), found $($installed[$package.Name])"
        }
    }
}

function Assert-LockedCygwinEnvironment {
    param([Parameter(Mandatory = $true)][string]$RootPath)

    $databasePath = Join-Path $RootPath 'etc\setup\installed.db'
    if (-not (Test-Path -LiteralPath $databasePath -PathType Leaf)) {
        throw "Cygwin package database is missing: $databasePath"
    }
    Assert-LockedCygwinPackages -DatabasePath $databasePath

    $binPath = Join-Path $RootPath 'bin'
    foreach ($tool in @('sh.exe', 'gawk.exe', 'cygpath.exe', 'cygcheck.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $binPath $tool) -PathType Leaf)) {
            throw "Pinned Cygwin executable is missing: $(Join-Path $binPath $tool)"
        }
    }

    $originalPath = $env:Path
    try {
        $env:Path = "$binPath;$originalPath"
        & (Join-Path $binPath 'cygcheck.exe') -c bash cygwin
        if ($LASTEXITCODE -ne 0) {
            throw 'The installed Cygwin package check failed.'
        }
        & (Join-Path $binPath 'sh.exe') -c 'command -v gawk >/dev/null && command -v cygpath >/dev/null'
        if ($LASTEXITCODE -ne 0) {
            throw 'The installed Cygwin shell cannot resolve gawk and cygpath.'
        }
    }
    finally {
        $env:Path = $originalPath
    }
}

if (Test-Path -LiteralPath $rootPath) {
    if (-not (Test-Path -LiteralPath (Join-Path $rootPath 'etc\setup\installed.db') -PathType Leaf)) {
        throw "An incomplete Cygwin directory already exists at $rootPath; remove it before retrying."
    }
    Assert-LockedCygwinEnvironment -RootPath $rootPath
    Write-Output "Pinned Cygwin environment is already installed at $rootPath"
    return
}

New-Item -ItemType Directory -Path $environmentPath -Force | Out-Null
if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) {
    $downloadPath = Join-Path $environmentPath ([guid]::NewGuid().ToString() + '.download')
    try {
        $assetUrl = "https://github.com/vayshya/WPQ-OpenSSH/releases/download/$($lock.releaseTag)/$($lock.releaseAsset)"
        Invoke-WebRequest -Uri $assetUrl -OutFile $downloadPath -ErrorAction Stop
        $downloadHash = (Get-FileHash -LiteralPath $downloadPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($downloadHash -ne $lock.releaseAssetSha256) {
            throw "Cygwin package archive SHA-256 mismatch: expected $($lock.releaseAssetSha256), got $downloadHash"
        }
        Move-Item -LiteralPath $downloadPath -Destination $archivePath -ErrorAction Stop
    }
    finally {
        if (Test-Path -LiteralPath $downloadPath) {
            Remove-Item -LiteralPath $downloadPath -Force
        }
    }
}

$archiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($archiveHash -ne $lock.releaseAssetSha256) {
    throw "Cached Cygwin package archive SHA-256 mismatch: expected $($lock.releaseAssetSha256), got $archiveHash"
}
if (Test-Path -LiteralPath $repositoryPath) {
    throw "An incomplete Cygwin package repository already exists at $repositoryPath; remove it before retrying."
}

Expand-Archive -LiteralPath $archivePath -DestinationPath $repositoryPath

$setupIniPath = Join-Path $repositoryPath 'x86_64\setup.ini'
$setupSignaturePath = Join-Path $repositoryPath 'x86_64\setup.ini.sig'
if ((Get-FileHash -LiteralPath $setupIniPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $lock.snapshotSetupIniSha256) {
    throw 'Cygwin setup.ini does not match the pinned snapshot.'
}
if ((Get-FileHash -LiteralPath $setupSignaturePath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $lock.snapshotSetupSignatureSha256) {
    throw 'Cygwin setup.ini signature does not match the lock file.'
}
if ((Get-FileHash -LiteralPath $installerPath -Algorithm SHA512).Hash.ToLowerInvariant() -ne $lock.setupExecutableSha512) {
    throw 'Cygwin setup executable does not match the pinned SHA-512.'
}

$setupIni = Get-Content -LiteralPath $setupIniPath -Raw
$packageNames = @($lock.packages.PSObject.Properties | ForEach-Object { $_.Name })
foreach ($package in $lock.packages.PSObject.Properties) {
    $pattern = '(?ms)^@ ' + [regex]::Escape($package.Name) + '\r?\n(.*?)(?=^@ |\z)'
    $packageBlock = [regex]::Match($setupIni, $pattern)
    if (-not $packageBlock.Success) {
        throw "Pinned package is missing from Cygwin setup.ini: $($package.Name)"
    }
    $version = [regex]::Match($packageBlock.Groups[1].Value, '(?m)^version: (\S+)').Groups[1].Value
    if ($version -ne $package.Value) {
        throw "Cygwin setup.ini version mismatch for $($package.Name): expected $($package.Value), found $version"
    }
}

$setupArguments = @(
    '--root', $rootPath,
    '--local-package-dir', $repositoryPath,
    '--local-install',
    '--quiet-mode',
    '--no-admin',
    '--force-current',
    '--no-shortcuts',
    '--packages', ($packageNames -join ',')
)
$setupProcessInfo = [System.Diagnostics.ProcessStartInfo]::new()
$setupProcessInfo.FileName = $installerPath
$setupProcessInfo.UseShellExecute = $false
foreach ($argument in $setupArguments) {
    $setupProcessInfo.ArgumentList.Add($argument)
}
$setupProcess = [System.Diagnostics.Process]::Start($setupProcessInfo)
if ($null -eq $setupProcess) {
    throw 'Failed to start Cygwin setup.'
}
try {
    $setupProcess.WaitForExit()
    $setupExitCode = $setupProcess.ExitCode
}
finally {
    $setupProcess.Dispose()
}
if ($setupExitCode -ne 0) {
    throw "Cygwin setup failed with exit code $setupExitCode."
}

$databasePath = Join-Path $rootPath 'etc\setup\installed.db'
if (-not (Test-Path -LiteralPath $databasePath -PathType Leaf)) {
    throw "Cygwin setup did not create its package database at $databasePath"
}
Assert-LockedCygwinEnvironment -RootPath $rootPath

Remove-Item -LiteralPath $repositoryPath -Recurse -Force
Write-Output "Installed pinned Cygwin environment at $rootPath"
