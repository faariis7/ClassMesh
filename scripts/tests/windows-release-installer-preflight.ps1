[CmdletBinding()]
param([Parameter(Mandatory)][string]$Wix)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'Installer preflight is only for a disposable GitHub-hosted Windows runner'
}
$scripts = Join-Path $PSScriptRoot '..'
. (Join-Path $scripts 'windows-mvp-common.ps1')
. (Join-Path $scripts 'phase13-vc-runtime.ps1')
. (Join-Path $scripts 'windows-release-profile.ps1')
. (Join-Path $scripts 'windows-release-installer-build.ps1')

$root = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP 'classmesh-msi-preflight')).FullName
$firstFixture = Join-Path $env:windir 'System32/where.exe'
$secondFixture = Join-Path $root 'updated-fixture.exe'
Copy-Item -LiteralPath $firstFixture -Destination $secondFixture
# A byte difference outside the PE resources, preserving the embedded FileVersion.
# The inert test payload is never launched or distributed.
[IO.File]::AppendAllText($secondFixture, 'ClassMesh Windows Installer fixture')
if ([Diagnostics.FileVersionInfo]::GetVersionInfo($firstFixture).FileVersion -cne
    [Diagnostics.FileVersionInfo]::GetVersionInfo($secondFixture).FileVersion) {
    throw 'The native upgrade fixture must preserve embedded PE FileVersion'
}
$names = @{TeacherExe='classmesh-teacher-ui.exe'; ServiceExe='classmesh-service.exe'
    WorkerExe='classmesh-worker.exe'; ProvisionerExe='classmesh-trusted-provision.exe'}
$source = (Get-Item -LiteralPath (Join-Path $scripts '../packaging/windows/ClassMesh.wxs')).FullName
$minimum = Get-BuildToolsetVersion
$directories = foreach ($version in @('0.0.1','0.0.2','0.0.3','0.0.4')) {
    $fixture = if ($version -ceq '0.0.1') { $firstFixture } else { $secondFixture }
    $payloads = [ordered]@{ TeacherExe = $fixture; ServiceExe = $fixture; WorkerExe = $fixture; ProvisionerExe = $fixture }
    $evidence = [ordered]@{}
    foreach ($key in $payloads.Keys) { $evidence[$key] = Get-MvpFileEvidence $fixture $names[$key] }
    $out = (New-Item -ItemType Directory -Path (Join-Path $root $version)).FullName
    # Require an unavailable runtime through the real MSI search. Leave the
    # runner's installed Visual C++ DLLs untouched.
    $required = if ($version -ceq '0.0.3') { [version]'999.0.0.0' } else { $minimum }
    $channel = if ($version -ceq '0.0.4') { 'stable' } else { 'preview' }
    $codes = New-WindowsRoleMsis $Wix $source $out $channel $version $required $payloads
    Write-MvpNewJson ([ordered]@{
        channel=$channel; version=$version; source_revision=$env:GITHUB_SHA
        product_codes=$codes; payloads=$evidence
    }) (Join-Path $out 'release-installers.json')
    foreach ($package in Get-ChildItem -LiteralPath $out -Filter '*.msi') {
        & $Wix msi validate $package.FullName | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Fixture MSI database validation failed: $($package.Name)" }
    }
    $out
}
# These packages use an inert-for-this-test Windows PE as file payload. This measures
# installer behavior only. The exact ClassMesh packages are exercised separately.
& (Join-Path $PSScriptRoot 'windows-release-installer-native.ps1') -PackageDir $directories[0] -UpgradeDir $directories[1] -UnsupportedRuntimeDir $directories[2] -StableFixtureDir $directories[3] -LogDir (Join-Path $root 'logs')
