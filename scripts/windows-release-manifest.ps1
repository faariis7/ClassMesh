# Requires PowerShell 7. Discovery stages a release and Install is explicit.
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Sign','Verify','Discover','Install')][string]$Mode,
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][ValidateSet('preview','stable')][string]$Channel,
    [long]$MinimumSequence,
    [string]$TrustedSignerSha256,
    [string]$PackageSignerSha256,
    [string]$ExpectedChecksumsSha256,
    [Security.Cryptography.X509Certificates.X509Certificate2]$SigningCertificate,
    [uri]$BaseUri,
    [ValidateSet('Teacher','Student')][string]$InstalledRole,
    [ValidateSet('Teacher','Student')][string]$InstallRole,
    [string]$TimestampSignerSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$operation = $Mode.ToLowerInvariant()
$Channel = $Channel.ToLowerInvariant()
. (Join-Path $PSScriptRoot 'phase13-release-manifest.ps1') -Mode Help -TrustedSignerSha256 $TrustedSignerSha256 6>$null | Out-Null
. (Join-Path $PSScriptRoot 'release-cms-signing.ps1')
. (Join-Path $PSScriptRoot 'windows-mvp-common.ps1')
. (Join-Path $PSScriptRoot 'windows-release-profile.ps1')
. (Join-Path $PSScriptRoot 'windows-release-authenticode.ps1')
$manifestName = 'installer-release.json'
$signatureName = 'installer-release.p7s'

function Assert-InstallerReleaseIdentity {
    param($Record)
    if (($Record.schema_version -isnot [int] -and $Record.schema_version -isnot [long]) -or $Record.schema_version -ne 1 -or
        $Record.target -isnot [string] -or $Record.target -cne 'windows-x64' -or $Record.channel -isnot [string] -or $Record.channel -cne $Channel -or
        ($Record.release_sequence -isnot [long] -and $Record.release_sequence -isnot [int]) -or
        $Record.release_sequence -lt 1 -or $Record.version -isnot [string] -or
        $Record.source_revision -isnot [string] -or $Record.source_revision -cnotmatch '^[0-9a-f]{40}$') {
        throw 'Invalid installer release schema, target, channel, sequence or source revision'
    }
    Assert-InstallerVersion $Record.version
}

function Assert-StablePackageSignature {
    param([string]$Path)
    if ($Channel -cne 'stable') { return }
    Assert-StableAuthenticodeFile $Path $PackageSignerSha256 $TimestampSignerSha256
}

function Get-ReleaseFileEvidence {
    param([string]$Path, [string]$Name)
    $imageVerification = if ($Channel -ceq 'stable' -and $Name.EndsWith('.msi')) {
        { param($PackagePath) Assert-StablePackageSignature $PackagePath }
    }
    Get-InstallerPackageEvidence $Path $Name $imageVerification
}

function Read-InstallerSignedManifest {
    param([string]$Root)
    $manifest = Read-BoundedExclusiveFile (Join-Path $Root $manifestName) $MaxManifestBytes
    $signature = Read-BoundedExclusiveFile (Join-Path $Root $signatureName) $MaxSignatureBytes
    Assert-SignedManifest -Manifest $manifest -Signature $signature -Pin $TrustedSignerSha256
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    $parsed = $utf8.GetString($manifest) | ConvertFrom-Json
    Assert-InstallerReleaseIdentity $parsed
    if ($parsed.release_sequence -lt $MinimumSequence) { throw 'Installer release rollback rejected' }
    if (@($parsed.files).Count -ne $InstallerReleaseFiles.Count) { throw 'Installer release file count mismatch' }
    foreach ($name in $InstallerReleaseFiles) {
        $records = @($parsed.files | Where-Object { $_.path -is [string] -and $_.path -ceq $name })
        if ($records.Count -ne 1 -or
            ($records[0].bytes -isnot [int] -and $records[0].bytes -isnot [long]) -or
            $records[0].bytes -le 0 -or $records[0].bytes -gt $MaxPayloadBytes -or
            $records[0].sha256 -isnot [string] -or $records[0].sha256 -cnotmatch '^[0-9a-f]{64}$') {
            throw "Invalid installer release file record: $name"
        }
    }
    $parsed
}

function Test-InstallerReleaseFiles {
    param([string]$Root, $Record)
    $receipt = $null
    foreach ($file in $Record.files) {
        $path = Join-Path $Root $file.path
        if ($file.path -ceq 'release-installers.json') {
            $receipt = Read-MvpJson $path -ExpectedSha256 $file.sha256 -ExpectedBytes $file.bytes
            continue
        }
        $actual = Get-ReleaseFileEvidence $path $file.path
        if ($actual.bytes -ne $file.bytes -or $actual.sha256 -cne $file.sha256) {
            throw "Installer release file changed: $($file.path)"
        }
    }
    Assert-InstallerReleaseIdentity $receipt
    foreach ($field in @('source_revision','version','release_sequence')) {
        if ($receipt.$field -cne $Record.$field) { throw "Installer build receipt mismatch: $field" }
    }
    $receipt
}

function Get-ReleaseDownload {
    param([Net.Http.HttpClient]$Client, [uri]$Uri, [string]$Path, [long]$Limit)
    $Client.MaxResponseContentBufferSize = $Limit
    # HttpClient locks its settings after the first request. Each caller uses a fresh client.
    $bytes = $Client.GetByteArrayAsync($Uri).GetAwaiter().GetResult()
    if ($bytes.Length -eq 0) { throw 'Empty installer release download' }
    Write-CreateOnly $Path $bytes
}

if ($operation -ceq 'install') {
    if (-not $IsWindows -or -not [Environment]::Is64BitProcess -or
        [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
        throw 'Installation requires 64-bit PowerShell 7 on 64-bit x64 Windows.'
    }
    if (-not $InstallRole) { throw 'Specify -InstallRole Teacher or Student.' }
} elseif ($InstallRole) {
    throw '-InstallRole requires Install mode.'
}
if ($InstalledRole -and ($operation -cne 'verify' -or -not $IsWindows -or -not [Environment]::Is64BitProcess)) {
    throw 'Installed identity verification requires Verify mode and 64-bit Windows PowerShell 7'
}
if ($operation -ceq 'sign') {
    $root = (Get-MvpBundleDirectory $Directory).FullName
    if ((Test-Path -LiteralPath (Join-Path $root $manifestName)) -or
        (Test-Path -LiteralPath (Join-Path $root $signatureName))) { throw 'Installer manifest or signature already exists' }
    Assert-ReleaseSigningCertificate $SigningCertificate
    $checksums = Read-BoundedExclusiveFile (Join-Path $root 'SHA256SUMS') $MaxManifestBytes
    if ($ExpectedChecksumsSha256 -notmatch '^[0-9a-f]{64}$' -or
        (Get-Sha256Hex $checksums) -cne $ExpectedChecksumsSha256.ToLowerInvariant()) {
        throw 'An independently reviewed SHA256SUMS pin is required'
    }
    $lines = [Text.UTF8Encoding]::new($false, $true).GetString($checksums).TrimEnd("`r", "`n") -split '\r?\n'
    if ($lines.Count -ne $InstallerReleaseFiles.Count) { throw 'Invalid installer checksum list' }
    $files = foreach ($name in $InstallerReleaseFiles) {
        $path = Join-Path $root $name
        $evidence = Get-ReleaseFileEvidence $path $name
        if (@($lines -ceq "$($evidence.sha256)  $name").Count -ne 1) {
            throw "Installer build checksum mismatch: $name"
        }
        $evidence
    }
    $receiptEvidence = $files | Where-Object path -ceq 'release-installers.json'
    $receipt = Read-MvpJson (Join-Path $root $receiptEvidence.path) -ExpectedSha256 $receiptEvidence.sha256 -ExpectedBytes $receiptEvidence.bytes
    Assert-InstallerReleaseIdentity $receipt
    $document = [ordered]@{
        schema_version = 1; target = 'windows-x64'; channel = $Channel
        release_sequence = $receipt.release_sequence; version = $receipt.version
        source_revision = $receipt.source_revision; files = @($files)
    } | ConvertTo-Json -Depth 4
    $manifest = [Text.UTF8Encoding]::new($false).GetBytes($document)
    $signature = New-DetachedReleaseSignature $manifest $SigningCertificate $MaxSignatureBytes
    Write-CreateOnly (Join-Path $root $signatureName) $signature
    Write-CreateOnly (Join-Path $root $manifestName) $manifest
    Write-Host 'installer_release_signed=true'
    return
}

if ($MinimumSequence -lt 1 -or $TrustedSignerSha256 -notmatch '^[0-9a-f]{64}$') {
    throw 'A protected minimum sequence and independently trusted signer pin are required'
}
if ($operation -ceq 'install') {
    $root = (Get-MvpBundleDirectory $Directory).FullName
    $role = if ($InstallRole -eq 'Teacher') { 'Teacher' } else { 'Student' }
    $package = Join-Path $root "ClassMesh$role-x64.msi"
    # Keep write/delete sharing denied through signature and digest verification
    # and until Windows Installer returns from opening the same local package.
    $lease = [IO.File]::Open($package, 'Open', 'Read', 'Read')
    try {
        $release = Read-InstallerSignedManifest $root
        $receipt = Test-InstallerReleaseFiles $root $release
        if (-not $PSCmdlet.ShouldProcess("ClassMesh $role $Channel $($release.version)", 'Install verified MSI')) { return }
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Run the verified installation from an elevated PowerShell session.'
        }
        $log = Join-Path $root ("ClassMesh-$role-" + [Guid]::NewGuid().ToString('N') + '.log')
        Write-Host "Windows Installer log: $log"
        $installer = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
        $process = Start-Process -FilePath $installer -ArgumentList "/i `"$package`" /passive /norestart /L*v `"$log`"" -Wait -PassThru
        switch ($process.ExitCode) {
            0 {
                $verifyImage = if ($Channel -ceq 'stable') {
                    { param($InstalledPath) Assert-StablePackageSignature $InstalledPath }
                }
                Test-InstalledRolePayload $receipt $role $verifyImage
            }
            3010 {
                Write-Host 'Windows Installer completed. Restart Windows and run Verify -InstalledRole before starting ClassMesh.'
                exit 3010
            }
            1618 { throw 'Another Windows Installer operation is running. Wait for it to finish, then retry.' }
            default { throw "Windows Installer exited with code $($process.ExitCode). Inspect $log before retrying." }
        }
    } finally {
        $lease.Dispose()
    }
} elseif ($operation -ceq 'verify') {
    $root = (Get-MvpBundleDirectory $Directory).FullName
    $release = Read-InstallerSignedManifest $root
    $receipt = Test-InstallerReleaseFiles $root $release
    if ($InstalledRole) {
        $verifyImage = if ($Channel -ceq 'stable') {
            { param($InstalledPath) Assert-StablePackageSignature $InstalledPath }
        }
        Test-InstalledRolePayload $receipt $InstalledRole $verifyImage
    }
} else {
    if ($Channel -ceq 'stable') {
        if (-not $IsWindows) { throw 'Stable release requires native Windows Authenticode validation' }
        Assert-StableAuthenticodePins $PackageSignerSha256 $TimestampSignerSha256
    }
    if ($null -eq $BaseUri -or -not $BaseUri.IsAbsoluteUri -or $BaseUri.Scheme -cne 'https' -or
        -not $BaseUri.Host -or $BaseUri.UserInfo -or $BaseUri.Query -or $BaseUri.Fragment -or
        -not $BaseUri.AbsolutePath.EndsWith('/')) {
        throw 'Provide the administrator-configured HTTPS base directory URL without credentials, queries or fragments'
    }
    $destination = [IO.Path]::GetFullPath($Directory)
    if (Test-Path -LiteralPath $destination) { throw 'Discovery output directory already exists' }
    $parent = (Get-MvpBundleDirectory ([IO.Path]::GetDirectoryName($destination))).FullName
    $scratch = (New-Item -ItemType Directory -Path (Join-Path $parent ('.classmesh-download-' + [guid]::NewGuid()))).FullName
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    try {
        foreach ($item in @(@{name=$manifestName; limit=$MaxManifestBytes}, @{name=$signatureName; limit=$MaxSignatureBytes})) {
            $client = [Net.Http.HttpClient]::new($handler, $false)
            $client.Timeout = [TimeSpan]::FromSeconds(30)
            try { Get-ReleaseDownload $client ([uri]::new($BaseUri, "$Channel/$($item.name)")) (Join-Path $scratch $item.name) $item.limit }
            finally { $client.Dispose() }
        }
        $release = Read-InstallerSignedManifest $scratch
        foreach ($file in $release.files) {
            $client = [Net.Http.HttpClient]::new($handler, $false)
            $client.Timeout = [TimeSpan]::FromSeconds(30)
            try {
                $uri = [uri]::new($BaseUri, "$Channel/releases/$($release.release_sequence)/$($file.path)")
                Get-ReleaseDownload $client $uri (Join-Path $scratch $file.path) $file.bytes
            } finally { $client.Dispose() }
        }
        $null = Test-InstallerReleaseFiles $scratch $release
        [IO.Directory]::Move($scratch, $destination)
    } finally {
        $handler.Dispose()
        if ([IO.Directory]::Exists($scratch)) { [IO.Directory]::Delete($scratch, $true) }
    }
}
Write-Host "installer_release_verified=true channel=$Channel sequence=$($release.release_sequence) source=$($release.source_revision)"
