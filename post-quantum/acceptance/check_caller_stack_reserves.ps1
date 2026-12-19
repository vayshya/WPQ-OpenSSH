param(
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path,
    [string]$Output
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$expectedReserve = 8388608
$bin = Join-Path $RepoRoot 'bin\x64\Release'
$names = @(
    'ssh-keygen.exe',
    'ssh.exe',
    'ssh-agent.exe',
    'sshd.exe',
    'sshd-auth.exe',
    'sshd-session.exe'
)
$rows = foreach ($name in $names) {
    $path = Join-Path $bin $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Missing Release executable: $path"
    }
    $bytes = [IO.File]::ReadAllBytes($path)
    if ($bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Invalid DOS/PE image: $path"
    }
    $pe = [BitConverter]::ToInt32($bytes, 0x3c)
    if ([Text.Encoding]::ASCII.GetString($bytes, $pe, 4) -ne ("PE" + [char]0 + [char]0)) {
        throw "Missing PE signature: $path"
    }
    $machine = [BitConverter]::ToUInt16($bytes, $pe + 4)
    $optional = $pe + 24
    $magic = [BitConverter]::ToUInt16($bytes, $optional)
    $reserve = [BitConverter]::ToUInt64($bytes, $optional + 72)
    if ($machine -ne 0x8664 -or $magic -ne 0x20b) {
        throw "$name is not x64 PE32+ (machine=$machine, magic=$magic)"
    }
    if ($reserve -ne $expectedReserve) {
        throw "$name has SizeOfStackReserve=$reserve; expected $expectedReserve"
    }
    [pscustomobject]@{
        executable = $name
        size_of_stack_reserve = $reserve
        sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        status = 'PASS'
    }
}
$result = [pscustomobject]@{
    test_id = 'T-OQS-DLL-CALLER-STACK-001'
    configuration = 'Release|x64'
    default_stack_reserve_bytes = $expectedReserve
    source = 'contrib/win32/openssh/paths.targets'
    executables = @($rows)
    status = 'PASS'
}
$json = $result | ConvertTo-Json -Depth 5
if ($Output) {
    $destination = Join-Path $RepoRoot $Output
    $parent = Split-Path $destination -Parent
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    Set-Content -LiteralPath $destination -Value $json -Encoding utf8
    Write-Output "RESULTS_JSON=$destination"
}
Write-Output $json
