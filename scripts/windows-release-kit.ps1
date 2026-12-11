[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InstallerDir,
    [Parameter(Mandatory)][string]$MvpDir,
    [Parameter(Mandatory)][string]$QualificationDir,
    [Parameter(Mandatory)][string]$OutputDir
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-mvp-common.ps1')
$repo = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '..')).FullName
$context = Get-MvpCiContext $repo
$out = (New-Item -ItemType Directory -Path $OutputDir).FullName
Copy-Item -LiteralPath (Get-MvpBundleDirectory $InstallerDir).FullName -Destination (Join-Path $out 'installers') -Recurse
Copy-Item -LiteralPath (Get-MvpBundleDirectory $QualificationDir).FullName -Destination (Join-Path $out 'qualification') -Recurse
$mvp = (New-Item -ItemType Directory -Path (Join-Path $out 'mvp')).FullName
foreach ($name in @('classmesh-windows-mvp-x64.zip','classmesh-windows-mvp-x64.zip.sha256','release-candidate.json')) {
    Copy-Item -LiteralPath (Join-Path $MvpDir $name) -Destination $mvp
}

$update = (New-Item -ItemType Directory -Path (Join-Path $out 'update')).FullName
foreach ($name in @('windows-release-manifest.ps1','phase13-release-manifest.ps1',
        'release-cms-signing.ps1','windows-mvp-common.ps1','windows-release-profile.ps1',
        'windows-release-authenticode.ps1')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $update
}

# Release tool only. Use the pinned upstream executable archive rather than a remote install script.
$toolVersion = '0.5.10'
$asset = 'cargo-cyclonedx-x86_64-pc-windows-msvc.zip'
$digest = 'b0cdf58875a4b3c83e13fbea19eb6a85d63498aeab90f50456179173c370b3ce'
$scratch = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP 'classmesh-cyclonedx')).FullName
$archive = Join-Path $scratch $asset
Invoke-WebRequest -Uri "https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/download/cargo-cyclonedx-$toolVersion/$asset" -OutFile $archive -TimeoutSec 45
if ((Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant() -cne $digest) { throw 'Unexpected CycloneDX tool archive hash' }
Expand-Archive -LiteralPath $archive -DestinationPath (Join-Path $scratch 'tool')
$tools = @(Get-ChildItem -LiteralPath (Join-Path $scratch 'tool') -Recurse -File -Filter 'cargo-cyclonedx.exe')
if ($tools.Count -ne 1) { throw 'Expected one pinned cargo-cyclonedx executable' }
$generator = $tools[0].FullName
$prefix = 'classmesh-release-sbom'
$sbom = (New-Item -ItemType Directory -Path (Join-Path $out 'sbom')).FullName
$releaseFeatures = 'classmesh-service/experimental-trusted-policy,classmesh-win32/experimental-trusted-policy'
$features = @('--features', $releaseFeatures)
$options = @('--spec-version','1.6','--format','json','--override-filename',$prefix)
& $generator cyclonedx --manifest-path (Join-Path $repo 'Cargo.toml') --target x86_64-pc-windows-msvc @features @options
if ($LASTEXITCODE -ne 0) { throw 'Windows SBOM generation failed' }
& $generator cyclonedx --manifest-path (Join-Path $repo 'fuzz/Cargo.toml') --target x86_64-unknown-linux-gnu @options
if ($LASTEXITCODE -ne 0) { throw 'Fuzz SBOM generation failed' }
$roots = [ordered]@{
    'classmesh-teacher'='apps/classmesh-teacher'; 'classmesh-service'='apps/classmesh-service'
    'classmesh-worker'='apps/classmesh-worker'; 'classmesh-lab'='tools/classmesh-lab'
    'classmesh-win32'='crates/classmesh-win32'; 'classmesh-fuzz'='fuzz'
}
foreach ($project in $roots.Keys) {
    $source = Join-Path $repo "$($roots[$project])/$prefix.json"
    Copy-Item -LiteralPath $source -Destination (Join-Path $sbom "$project.cdx.json")
}
Write-MvpNewJson ([ordered]@{
    generator = "cargo-cyclonedx $toolVersion"; tool_archive_sha256 = $digest; spec_version = '1.6'
    windows_target = 'x86_64-pc-windows-msvc'; windows_features = $releaseFeatures
    fuzz_target = 'x86_64-unknown-linux-gnu'
}) (Join-Path $sbom 'inventory-build.json')
$null = Get-MvpCiContext $repo

$check = Join-Path $PSScriptRoot 'windows_release_kit.py'
$inputs = @('--directory', $out, '--source-revision', $context.source_revision,
    '--ci-run-id', $context.ci_run_id, '--ci-run-attempt', $context.ci_run_attempt)
python -B $check stage @inputs --operator-source $repo
if ($LASTEXITCODE -ne 0) { throw 'Consolidated package provenance failed' }
$receiptSha256 = (Get-FileHash -LiteralPath (Join-Path $out 'kit-receipt.json')).Hash.ToLowerInvariant()
python -B $check verify @inputs --expected-receipt-sha256 $receiptSha256
if ($LASTEXITCODE -ne 0) { throw 'Consolidated package verification failed' }
