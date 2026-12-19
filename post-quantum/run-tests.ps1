[CmdletBinding()]
param(
    [string] $OutputDirectory,
    [string] $LiboqsSource,
    [ValidateRange(1, 3600)]
    [int] $TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
$startedLocal = (Get-Date).ToString('o')
$featureRoot = $PSScriptRoot
$repoRoot = (Resolve-Path (Join-Path $featureRoot '..')).Path
$sourceRoot = Join-Path $featureRoot 'source-tests'
$acceptanceRoot = Join-Path $featureRoot 'acceptance'
$resultsRoot = Join-Path $featureRoot 'results'
$portFile = Join-Path $repoRoot 'contrib\win32\openssh\vcpkg_overlay_ports\liboqs\portfile.cmake'

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $runId = Get-Date -Format 'run-yyyyMMdd-HHmmss'
    $OutputDirectory = Join-Path $resultsRoot $runId
}
if (-not [System.IO.Path]::IsPathRooted($OutputDirectory)) {
    $OutputDirectory = Join-Path (Get-Location).Path $OutputDirectory
}
$outputRoot = [System.IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $outputRoot) {
    throw "Output directory already exists; refusing to overwrite test evidence: $outputRoot"
}
New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null

$pythonLauncher = Get-Command 'py.exe' -ErrorAction SilentlyContinue
$results = [System.Collections.Generic.List[object]]::new()

function Add-LevelResult {
    param(
        [string] $Level,
        [string] $TestId,
        [string] $Status,
        [Nullable[int]] $ExitCode = $null,
        [string] $ResultsFile = '',
        [string] $Note = ''
    )
    $results.Add([pscustomobject]@{
        level = $Level
        test_id = $TestId
        status = $Status
        exit_code = $ExitCode
        results_file = $ResultsFile
        note = $Note
    })
}

Write-Host 'Post-quantum layered test run'
Write-Host "Repository: $repoRoot"
Write-Host "Output:     $outputRoot"
Write-Host ''

# Resolve the exact pinned liboqs source tree from the vcpkg port revision.
if ([string]::IsNullOrWhiteSpace($LiboqsSource)) {
    if (-not (Test-Path -LiteralPath $portFile -PathType Leaf)) {
        $liboqsResolutionError = "Pinned liboqs port file not found: $portFile"
    } else {
        $portText = Get-Content -LiteralPath $portFile -Raw
        $refMatch = [regex]::Match($portText, '(?m)^\s*REF\s+([0-9a-f]{40})\b')
        if (-not $refMatch.Success) {
            $liboqsResolutionError = "Could not read the pinned liboqs REF from $portFile"
        } else {
            $expectedCommit = $refMatch.Groups[1].Value.ToLowerInvariant()
            $vcpkgRoot = if (-not [string]::IsNullOrWhiteSpace($env:VCPKG_ROOT)) {
                $env:VCPKG_ROOT
            } else {
                Join-Path (Split-Path $repoRoot -Parent) 'vcpkg'
            }
            $sourceParent = Join-Path $vcpkgRoot 'buildtrees\liboqs\src'
            $sourceSuffix = $expectedCommit.Substring($expectedCommit.Length - 10)
            $candidates = @(Get-ChildItem -LiteralPath $sourceParent -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name.StartsWith($sourceSuffix, [System.StringComparison]::OrdinalIgnoreCase) })
            if ($candidates.Count -eq 1) {
                $LiboqsSource = $candidates[0].FullName
            } elseif ($candidates.Count -eq 0) {
                $liboqsResolutionError = "No vcpkg liboqs source directory matching pinned commit $expectedCommit under $sourceParent"
            } else {
                $liboqsResolutionError = "More than one liboqs source directory matches pinned commit $expectedCommit under $sourceParent"
            }
        }
    }
}

# L1: direct algorithm-source unit/component tests.
$l1Results = Join-Path $outputRoot 'L1-source-tests'
$l1Log = Join-Path $outputRoot 'L1-runner.log'
$l1Script = Join-Path $sourceRoot 'run.py'
Write-Host '=== L1: algorithm-source unit tests ==='
if (-not $pythonLauncher) {
    Add-LevelResult -Level 'L1' -TestId 'T-OQS-SOURCE-UNIT-001' -Status 'BUILD_FAILED' -Note 'Python launcher py.exe was not found.'
} elseif ($liboqsResolutionError) {
    Add-LevelResult -Level 'L1' -TestId 'T-OQS-SOURCE-UNIT-001' -Status 'BUILD_FAILED' -Note $liboqsResolutionError
} elseif (-not (Test-Path -LiteralPath $l1Script -PathType Leaf)) {
    Add-LevelResult -Level 'L1' -TestId 'T-OQS-SOURCE-UNIT-001' -Status 'BUILD_FAILED' -Note "L1 runner not found: $l1Script"
} else {
    & $pythonLauncher.Source -3 $l1Script --liboqs-source $LiboqsSource --results-dir $l1Results --timeout $TimeoutSeconds 2>&1 |
        Tee-Object -FilePath $l1Log
    $l1Exit = $LASTEXITCODE
    $l1Json = Join-Path $l1Results 'results.json'
    if (Test-Path -LiteralPath $l1Json -PathType Leaf) {
        $l1Report = Get-Content -LiteralPath $l1Json -Raw | ConvertFrom-Json
        Add-LevelResult -Level 'L1' -TestId 'T-OQS-SOURCE-UNIT-001' -Status $l1Report.overall_status -ExitCode $l1Exit -ResultsFile $l1Json
    } else {
        Add-LevelResult -Level 'L1' -TestId 'T-OQS-SOURCE-UNIT-001' -Status 'BUILD_FAILED' -ExitCode $l1Exit -Note 'L1 runner did not produce results.json; inspect L1-runner.log.'
    }
}
Write-Host ''

# L2 and L3 are deliberately visible as incomplete. They are never reported as passing
# until dedicated test harnesses and executable drivers exist.
Add-LevelResult -Level 'L2' -TestId 'T-OQS-API-001' -Status 'NOT_IMPLEMENTED' -Note 'Public OQS_SIG/OQS_KEM API harness and executable driver do not exist yet.'
Write-Host '=== L2: public liboqs API tests ==='
Write-Host 'NOT_IMPLEMENTED - no executable harness; see api-tests/README.adoc'
Write-Host ''

Add-LevelResult -Level 'L3' -TestId 'T-OQS-ADAPTER-001' -Status 'NOT_IMPLEMENTED' -Note 'OpenSSH-to-liboqs adapter harness and executable driver do not exist yet.'
Write-Host '=== L3: OpenSSH OQS adapter integration tests ==='
Write-Host 'NOT_IMPLEMENTED - no executable harness; see integration-tests/README.adoc'
Write-Host ''

# L4: normative MAYO5 stack-boundary acceptance using real linker outputs.
$boundaryScript = Join-Path $acceptanceRoot 'mayo5_stack_boundary_acceptance.py'
$boundaryResults = Join-Path $outputRoot 'L4-stack-boundary-acceptance'
$boundaryLog = Join-Path $outputRoot 'L4-stack-boundary-runner.log'
Write-Host '=== L4: MAYO5 stack-boundary acceptance ==='
if (-not $pythonLauncher) {
    Add-LevelResult -Level 'L4' -TestId 'T-OQS-DLL-STACK-001' -Status 'NOT_RUN' -Note 'Python launcher py.exe was not found.'
} elseif (-not (Test-Path -LiteralPath $boundaryScript -PathType Leaf)) {
    Add-LevelResult -Level 'L4' -TestId 'T-OQS-DLL-STACK-001' -Status 'NOT_RUN' -Note "Boundary acceptance scenario not found: $boundaryScript"
} else {
    & $pythonLauncher.Source -3 $boundaryScript --repo $repoRoot --output $boundaryResults --timeout $TimeoutSeconds 2>&1 |
        Tee-Object -FilePath $boundaryLog
    $boundaryExit = $LASTEXITCODE
    $boundaryJson = Join-Path $boundaryResults 'results.json'
    if (Test-Path -LiteralPath $boundaryJson -PathType Leaf) {
        $boundaryReport = Get-Content -LiteralPath $boundaryJson -Raw | ConvertFrom-Json
        Add-LevelResult -Level 'L4' -TestId 'T-OQS-DLL-STACK-001' -Status $boundaryReport.acceptance_status -ExitCode $boundaryExit -ResultsFile $boundaryJson
    } else {
        Add-LevelResult -Level 'L4' -TestId 'T-OQS-DLL-STACK-001' -Status 'FAIL' -ExitCode $boundaryExit -Note 'Boundary acceptance did not produce results.json; inspect L4-stack-boundary-runner.log.'
    }
}
Write-Host ''

# These L4 procedures are specified but do not yet have executable scenarios.
Add-LevelResult -Level 'L4' -TestId 'T-OQS-DLL-ALLOC-001' -Status 'NOT_IMPLEMENTED' -Note 'Allocation-failure injection scenario is specified but has no executable driver.'
Add-LevelResult -Level 'L4' -TestId 'T-OQS-DLL-MATRIX-001' -Status 'NOT_IMPLEMENTED' -Note 'Full enabled-algorithm product matrix scenario is specified but has no executable driver.'
Write-Host ''

$statuses = @($results | ForEach-Object { $_.status })
if ($statuses | Where-Object { $_ -in @('FAIL', 'TIMEOUT', 'BUILD_FAILED') }) {
    $overall = 'FAIL'
    $exitCode = 1
} elseif ($statuses -contains 'UNEXPECTED_PASS' -or $statuses -contains 'REVIEW_REQUIRED') {
    $overall = 'REVIEW_REQUIRED'
    $exitCode = 1
} elseif ($statuses | Where-Object { $_ -in @('NOT_IMPLEMENTED', 'NOT_RUN') }) {
    $overall = 'INCOMPLETE'
    $exitCode = 2
} elseif ($statuses -contains 'EXPECTED_FAIL' -or $statuses -contains 'PASS_WITH_EXPECTED_FAILURES') {
    $overall = 'PASS_WITH_EXPECTED_FAILURES'
    $exitCode = 0
} else {
    $overall = 'PASS'
    $exitCode = 0
}

$report = [ordered]@{
    schema_version = 1
    test_run = 'WPQ-OpenSSH post-quantum layered tests'
    started_local = $startedLocal
    repository = $repoRoot
    branch = (git -C $repoRoot branch --show-current).Trim()
    head = (git -C $repoRoot rev-parse HEAD).Trim()
    liboqs_source = $LiboqsSource
    output_directory = $outputRoot
    level_order = @('L1', 'L2', 'L3', 'L4')
    levels = @($results)
    overall_status = $overall
    exit_code = $exitCode
}
$reportPath = Join-Path $outputRoot 'results.json'
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportPath -Encoding utf8

Write-Host "=== OVERALL: $overall ==="
$results | Format-Table level, test_id, status, exit_code -AutoSize
Write-Host "Aggregate report: $reportPath"
exit $exitCode
