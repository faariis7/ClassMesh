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
$fixture = Join-Path $env:windir 'System32/where.exe'
$payloads = [ordered]@{ TeacherExe = $fixture; ServiceExe = $fixture; WorkerExe = $fixture; ProvisionerExe = $fixture }
$names = @{TeacherExe='classmesh-teacher-ui.exe'; ServiceExe='classmesh-service.exe'
    WorkerExe='classmesh-worker.exe'; ProvisionerExe='classmesh-trusted-provision.exe'}
$evidence = [ordered]@{}
foreach ($key in $payloads.Keys) { $evidence[$key] = Get-MvpFileEvidence $fixture $names[$key] }
$source = (Get-Item -LiteralPath (Join-Path $scripts '../packaging/windows/ClassMesh.wxs')).FullName
$minimum = Get-BuildToolsetVersion
$directories = foreach ($version in @('0.0.1','0.0.2')) {
    $out = (New-Item -ItemType Directory -Path (Join-Path $root $version)).FullName
    $codes = New-WindowsRoleMsis $Wix $source $out preview $version $minimum $payloads
    Write-MvpNewJson ([ordered]@{
        channel='preview'; version=$version; source_revision=$env:GITHUB_SHA
        product_codes=$codes; payloads=$evidence
    }) (Join-Path $out 'release-installers.json')
    foreach ($package in Get-ChildItem -LiteralPath $out -Filter '*.msi') {
        & $Wix msi validate $package.FullName
        if ($LASTEXITCODE -ne 0) { throw "Fixture MSI database validation failed: $($package.Name)" }
    }
    $out
}
# These packages use an inert-for-this-test Windows PE as file payload. This measures
# installer behavior only. The exact ClassMesh packages are exercised separately.
& (Join-Path $PSScriptRoot 'windows-release-installer-native.ps1') -PackageDir $directories[0] -UpgradeDir $directories[1] -LogDir (Join-Path $root 'logs')
