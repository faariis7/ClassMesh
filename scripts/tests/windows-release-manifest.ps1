Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$scripts = Join-Path $PSScriptRoot '..'
$release = Join-Path $scripts 'windows-release-manifest.ps1'
. (Join-Path $scripts 'phase13-release-manifest.ps1') -Mode Help 6>$null | Out-Null
. (Join-Path $scripts 'windows-release-profile.ps1')
. (Join-Path $scripts 'windows-mvp-common.ps1')

function Assert-Rejected {
    param([scriptblock]$Action, [string]$Match)
    try { & $Action } catch {
        if ($_.Exception.Message -notmatch $Match) { throw }
        return
    }
    throw "Expected rejection: $Match"
}

$tempRoot = [IO.Path]::GetTempPath()
if ($IsMacOS -and $tempRoot.StartsWith('/var/')) { $tempRoot = '/private' + $tempRoot }
$temp = Join-Path $tempRoot ('ClassMesh-Release-Test-' + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $temp
$rsa = [Security.Cryptography.RSA]::Create(2048)
$hash = [Security.Cryptography.HashAlgorithmName]::SHA256
$request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
    'CN=Disposable ClassMesh installer manifest fixture', $rsa, $hash,
    [Security.Cryptography.RSASignaturePadding]::Pkcs1)
$ekus = [Security.Cryptography.OidCollection]::new()
$null = $ekus.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
$request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($ekus, $false))
$now = [DateTimeOffset]::UtcNow
$certificate = $request.CreateSelfSigned($now.AddMinutes(-1), $now.AddHours(1))
try {
    foreach ($name in $InstallerReleaseFiles) {
        [IO.File]::WriteAllText((Join-Path $temp $name), "Fixture $name")
    }
    $build = @{
        schema_version = 1; target = 'windows-x64'; channel = 'preview'
        version = '0.0.2'; release_sequence = 2; source_revision = ('b' * 40)
    }
    $build | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $temp 'release-installers.json')
    $receiptPath = Join-Path $temp 'release-installers.json'
    $receiptBytes = [IO.File]::ReadAllBytes($receiptPath)
    $receiptPin = Get-Sha256Hex $receiptBytes
    $parsedReceipt = Read-MvpJson $receiptPath -ExpectedSha256 $receiptPin -ExpectedBytes $receiptBytes.Length
    if ($parsedReceipt.version -cne $build.version) { throw 'Pinned installer receipt parse failed' }
    Assert-Rejected { Read-MvpJson $receiptPath -ExpectedSha256 $receiptPin -ExpectedBytes ($receiptBytes.Length + 1) } 'MVP JSON file size mismatch'
    $checksums = $InstallerReleaseFiles | ForEach-Object {
        $hash = (Get-FileHash -LiteralPath (Join-Path $temp $_)).Hash.ToLowerInvariant()
        "$hash  $_"
    }
    $checksumsPath = Join-Path $temp 'SHA256SUMS'
    [IO.File]::WriteAllLines($checksumsPath, [string[]]$checksums)
    $checksumPin = (Get-FileHash -LiteralPath $checksumsPath).Hash
    Assert-Rejected { & $release -Mode Sign -Directory $temp -Channel preview -SigningCertificate $certificate -ExpectedChecksumsSha256 ('1' * 64) } 'reviewed SHA256SUMS'
    & $release -Mode Sign -Directory $temp -Channel preview -SigningCertificate $certificate -ExpectedChecksumsSha256 $checksumPin
    $pin = Get-Sha256Hex -Bytes $certificate.RawData
    & $release -Mode Verify -Directory $temp -Channel preview -TrustedSignerSha256 $pin -MinimumSequence 2
    $install = @{
        Mode = 'Install'; Directory = $temp; Channel = 'preview'
        TrustedSignerSha256 = $pin; MinimumSequence = 2; InstallRole = 'Teacher'
    }
    if ($IsWindows -and [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'X64') {
        & $release @install -WhatIf
        Assert-Rejected { & $release @install -TrustedSignerSha256 ('1' * 64) -WhatIf } 'trusted pin'
        Assert-Rejected { & $release @install -MinimumSequence 3 -WhatIf } 'rollback'
    } else {
        Assert-Rejected { & $release @install -WhatIf } '64-bit x64 Windows'
    }
    Assert-Rejected { & $release -Mode Verify -Directory $temp -Channel preview -TrustedSignerSha256 ('1' * 64) -MinimumSequence 2 } 'trusted pin'
    & $release -Mode verify -Directory $temp -Channel pReViEw -TrustedSignerSha256 $pin -MinimumSequence 2
    Assert-Rejected { & $release -Mode Verify -Directory $temp -Channel stable -TrustedSignerSha256 $pin -MinimumSequence 2 } 'channel'
    Assert-Rejected { & $release -Mode Verify -Directory $temp -Channel preview -TrustedSignerSha256 $pin -MinimumSequence 3 } 'rollback'
    Assert-Rejected { & $release -Mode Sign -Directory $temp -Channel preview -SigningCertificate $certificate } 'already exists'
    $msi = Join-Path $temp 'ClassMeshStudent-x64.msi'
    $packageEvidence = Get-InstallerPackageEvidence $msi 'ClassMeshStudent-x64.msi' {
        param($InspectedPath)
        if ($InspectedPath -cne $msi) { throw 'Unexpected package inspection path' }
        if ($IsWindows) {
            try {
                [IO.File]::Open($InspectedPath, 'Open', 'Write', 'ReadWrite').Dispose()
            } catch {
                if ($_.Exception.GetBaseException().HResult -ne -2147024864) { throw }
                return
            }
            throw 'Package inspection allowed a competing writer'
        }
    }
    if ($packageEvidence.sha256 -cne (Get-FileHash -LiteralPath $msi).Hash.ToLowerInvariant()) {
        throw 'Package verification lost the pinned file evidence'
    }
    [IO.File]::AppendAllText($msi, 'changed')
    Assert-Rejected { & $release -Mode Verify -Directory $temp -Channel preview -TrustedSignerSha256 $pin -MinimumSequence 2 } 'changed'
    $downloadArgs = @{Channel='preview'; TrustedSignerSha256=$pin; MinimumSequence=2}
    Assert-Rejected { & $release -Mode Discover -Directory (Join-Path $temp 'http') @downloadArgs -BaseUri 'http://example.invalid/' } 'HTTPS'
    Assert-Rejected { & $release -Mode Discover -Directory (Join-Path $temp 'query') @downloadArgs -BaseUri 'https://example.invalid/?channel=stable' } 'HTTPS'
    Assert-Rejected { Assert-InstallerVersion '0.0.2.1' } 'three'
    Assert-Rejected { Assert-InstallerVersion '0.0.65536' } 'bounds'
    $first = (Get-InstallerRoleProfile preview Teacher).UpgradeCode
    $second = (Get-InstallerRoleProfile stable Teacher).UpgradeCode
    if ((Get-InstallerProductCode $first '0.0.1') -ceq (Get-InstallerProductCode $second '0.0.1') -or
        (Get-InstallerProductCode $first '0.0.1') -ceq (Get-InstallerProductCode $first '0.0.2')) {
        throw 'Broken ProductCode separation'
    }
    Write-Host 'installer_release_manifest_regressions_passed=true'
} finally {
    $certificate.Dispose()
    $rsa.Dispose()
    Remove-Item -LiteralPath $temp -Recurse -Force
}
