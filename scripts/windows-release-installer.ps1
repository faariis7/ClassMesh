[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BundleDir,
    [Parameter(Mandatory)][string]$BundleIndexSha256,
    [Parameter(Mandatory)][string]$ProtectedDir,
    [Parameter(Mandatory)][string]$ProtectedReceipt,
    [Parameter(Mandatory)][string]$OutputDir,
    [Parameter(Mandatory)][ValidateSet('preview','stable')][string]$Channel,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][long]$ReleaseSequence,
    [Parameter(Mandatory)][string]$Wix
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-mvp-common.ps1')
. (Join-Path $PSScriptRoot 'phase13-service-worker-bundle.ps1') -Mode Help -BundleDir $BundleDir 6>$null | Out-Null
. (Join-Path $PSScriptRoot 'windows-release-profile.ps1')
$Channel = $Channel.ToLowerInvariant()

$repo = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '..')).FullName
$context = Get-MvpCiContext $repo
if ($ReleaseSequence -lt 1) { throw 'A positive release sequence is required' }
Assert-InstallerVersion $Version
if (Test-Path -LiteralPath $OutputDir) { throw 'Installer output must be a new directory' }
$wixVersion = (& $Wix --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $wixVersion -cnotmatch '^5\.0\.2(?:\+[-.a-zA-Z0-9]+)?$') {
    throw "Expected WiX CLI 5.0.2, got: $wixVersion"
}

$bundle = (Get-MvpBundleDirectory $BundleDir).FullName
$protected = (Get-MvpBundleDirectory $ProtectedDir).FullName
$receipt = Read-MvpJson $ProtectedReceipt
Assert-MvpBuildContext $receipt $context
if ($receipt.profile -cne 'experimental-trusted-policy' -or @($receipt.files).Count -ne 2) {
    throw 'Student requires the same-run protected Service and provisioner build'
}
$payloads = [ordered]@{
    TeacherExe = Join-Path $bundle 'classmesh-teacher-ui.exe'
    ServiceExe = Join-Path $protected 'classmesh-service.exe'
    WorkerExe = Join-Path $bundle 'classmesh-worker.exe'
    ProvisionerExe = Join-Path $protected 'classmesh-trusted-provision.exe'
}

$leases = @(Open-MvpBundleLease $bundle)
try {
    $null = Test-MvpBundle $bundle $context $BundleIndexSha256
    foreach ($key in @('ServiceExe','ProvisionerExe')) {
        $leases += [IO.File]::Open($payloads[$key], [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    }
    $payloadEvidence = [ordered]@{}
    foreach ($key in $payloads.Keys) {
        $path = $payloads[$key]
        Assert-X64Pe $path
        $name = [IO.Path]::GetFileName($path)
        $evidence = Get-MvpFileEvidence $path $name
        if ($key -cin @('ServiceExe','ProvisionerExe')) {
            $matchingFiles = @($receipt.files | Where-Object { $_.path -ceq $name })
            if ($matchingFiles.Count -ne 1 -or $matchingFiles[0].sha256 -cne $evidence.sha256 -or
                $matchingFiles[0].bytes -ne $evidence.bytes) {
                throw "Protected build receipt mismatch: $name"
            }
        }
        $payloadEvidence[$key] = $evidence
    }

    $minimum = Get-BuildToolsetVersion
    $out = (New-Item -ItemType Directory -Path $OutputDir).FullName
    $source = Join-Path $repo 'packaging/windows/ClassMesh.wxs'
    $productCodes = [ordered]@{}
    foreach ($role in @('Teacher','Student')) {
        $profile = Get-InstallerRoleProfile $Channel $role
        $productCode = Get-InstallerProductCode $profile.UpgradeCode $Version
        $productCodes[$role] = $productCode
        $buildArgs = @('build', '-arch', 'x64', '-d', "Role=$role",
            '-d', "Label=$($profile.Label)", '-d', "InstallRoot=$($profile.InstallRoot)",
            '-d', "Version=$Version", '-d', "UpgradeCode=$($profile.UpgradeCode)",
            '-d', "ProductCode=$productCode", '-d', "MinimumVcRuntime=$minimum")
        foreach ($key in $payloads.Keys) { $buildArgs += @('-d', "$key=$($payloads[$key])") }
        $package = Join-Path $out "ClassMesh$role-x64.msi"
        & $Wix @args -out $package $source
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $package -PathType Leaf)) {
            throw "WiX failed to build the $role MSI"
        }
        Remove-Item -LiteralPath ([IO.Path]::ChangeExtension($package, '.wixpdb')) -ErrorAction SilentlyContinue
    }
    Copy-Item -LiteralPath (Join-Path $repo 'Cargo.lock') -Destination (Join-Path $out 'Cargo.lock')
    Copy-Item -LiteralPath (Join-Path $repo 'fuzz/Cargo.lock') -Destination (Join-Path $out 'fuzz-Cargo.lock')
    $build = [ordered]@{
        schema_version = 1; target = 'windows-x64'; channel = $Channel
        version = $Version; release_sequence = $ReleaseSequence
        source_revision = $context.source_revision; ci_run_id = $context.ci_run_id
        ci_run_attempt = $context.ci_run_attempt; wix_version = $wixVersion
        mvp_index_sha256 = $BundleIndexSha256.ToLowerInvariant()
        minimum_vc_runtime_version = $minimum.ToString()
        student_service_profile = $receipt.profile
        payloads = $payloadEvidence; product_codes = $productCodes
    }
    Write-MvpNewJson $build (Join-Path $out 'release-installers.json')
    $notes = @"
# ClassMesh Windows x64 $Version

- Channel: $Channel
- Release sequence: $ReleaseSequence
- Source commit: $($context.source_revision)
- Windows CI run: $($context.ci_run_id), attempt $($context.ci_run_attempt)
- Minimum x64 Visual C++ runtime: $minimum

Teacher installs the native console and all-users shortcuts. Student stages the
matching Worker, protected Service and provisioner. Protected activation uses
the separately approved ClassMesh procedure. See the Windows M5 administrator
guide at this source commit for prerequisites, repair and rollback.

The build stage emits unsigned MSI files. Check the release manifest, approval
and signing status for any subsequent distribution of these bytes.
"@
    [IO.File]::WriteAllText((Join-Path $out 'RELEASE_NOTES.md'), $notes, [Text.UTF8Encoding]::new($false))

    $checksums = foreach ($name in $InstallerReleaseFiles) {
        $evidence = Get-MvpFileEvidence (Join-Path $out $name) $name
        "$($evidence.sha256)  $name"
    }
    [IO.File]::WriteAllLines((Join-Path $out 'SHA256SUMS'), [string[]]$checksums, [Text.UTF8Encoding]::new($false))
    Write-Host "installer_source_revision=$($context.source_revision)"
    Write-Host "installer_channel=$Channel version=$Version release_sequence=$ReleaseSequence"
    $checksums | Write-Host
} finally {
    foreach ($lease in $leases) { $lease.Dispose() }
}
