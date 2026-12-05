[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BundleDir,
    [Parameter(Mandatory = $true)][long]$ReleaseSequence,
    [Parameter(Mandatory = $true)][string]$SignerThumbprint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'phase13-release-manifest.ps1') -Mode Help -BundleDir $BundleDir 6>$null | Out-Null

if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) { throw 'Windows required' }
if ($ReleaseSequence -le 0 -or $SignerThumbprint -cnotmatch '^[0-9a-fA-F]{40}$') {
    throw 'A positive release sequence and certificate thumbprint are required'
}
$cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$SignerThumbprint" -ErrorAction Stop
. (Join-Path $PSScriptRoot 'release-cms-signing.ps1')
Assert-ReleaseSigningCertificate $cert

$manifestPath = Join-Path $BundleDir 'release-manifest.json'
$signaturePath = Join-Path $BundleDir 'release-manifest.p7s'
if ((Test-Path -LiteralPath $manifestPath) -or (Test-Path -LiteralPath $signaturePath)) {
    throw 'Release manifest or signature already exists; refusing replacement'
}
& (Join-Path $PSScriptRoot 'phase13-service-worker-bundle.ps1') -Mode ValidateBundle -BundleDir $BundleDir 6>$null | Out-Null
$files = @()
foreach ($name in $RequiredFiles) {
    $bytes = Read-BoundedExclusiveFile -Path (Join-Path $BundleDir $name) -Maximum $MaxPayloadBytes
    $files += [ordered]@{ path = $name; bytes = [int64]$bytes.Length; sha256 = Get-Sha256Hex -Bytes $bytes }
}
$json = [ordered]@{
    schema_version = 1
    target = 'windows-x64'
    release_sequence = $ReleaseSequence
    files = $files
} | ConvertTo-Json -Depth 5
$manifest = [System.Text.UTF8Encoding]::new($false).GetBytes($json)
if ($manifest.Length -gt $MaxManifestBytes) { throw 'Release manifest exceeds size limit' }
$signature = New-DetachedReleaseSignature $manifest $cert $MaxSignatureBytes

# A crash between these creates leaves an orphan that verification rejects.
# The manifest appears last, after its detached signature was flushed.
Write-CreateOnly -Path $signaturePath -Bytes $signature
Write-CreateOnly -Path $manifestPath -Bytes $manifest
Write-Host "release_manifest_signed=true"
Write-Host "release_sequence=$ReleaseSequence"
Write-Host "signer_certificate_sha256=$(Get-Sha256Hex -Bytes $cert.RawData)"
