Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../phase13-release-manifest.ps1') -Mode Help 6>$null | Out-Null
. (Join-Path $PSScriptRoot '../windows-release-authenticode.ps1')

function Assert-Rejected {
    param([scriptblock]$Operation, [string]$Reason)
    try { & $Operation }
    catch {
        if ($_.Exception.Message.Contains($Reason, [StringComparison]::Ordinal)) { return }
        throw
    }
    throw "Unexpected acceptance: $Reason"
}

function New-FixtureCertificate {
    param([string]$Name, [string]$Usage, [bool]$Critical = $true)
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
        "CN=$Name", $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $ekus = [Security.Cryptography.OidCollection]::new()
    foreach ($oid in $Usage.Split(',')) { $null = $ekus.Add([Security.Cryptography.Oid]::new($oid)) }
    $request.CertificateExtensions.Add(
        [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($ekus, $Critical))
    $request.CreateSelfSigned($now.AddMinutes(-1), $now.AddHours(1))
}

$rsa = [Security.Cryptography.RSA]::Create(2048)
$now = [DateTimeOffset]::UtcNow
$timeStamping = '1.3.6.1.5.5.7.3.8'
$codeSigning = '1.3.6.1.5.5.7.3.3'
$certificates = @()
try {
    $publisher = New-FixtureCertificate 'Fixture publisher' $codeSigning
    $certificates += $publisher
    $tsa = New-FixtureCertificate 'Fixture timestamp signer' $timeStamping
    $certificates += $tsa
    $otherTsa = New-FixtureCertificate 'Other timestamp signer' $timeStamping
    $certificates += $otherTsa
    $noncritical = New-FixtureCertificate 'Noncritical timestamp signer' $timeStamping $false
    $certificates += $noncritical
    $mixed = New-FixtureCertificate 'Mixed usages' "$timeStamping,$codeSigning"
    $certificates += $mixed
    $publisherPin = Get-Sha256Hex $publisher.RawData
    $tsaPin = Get-Sha256Hex $tsa.RawData

    $evidence = @{
        Status = 'Valid'; SignatureType = 'Authenticode'
        SignerCertificate = $publisher; TimeStamperCertificate = $tsa
    }
    Assert-StableAuthenticodeEvidence ([pscustomobject]$evidence) $publisherPin $tsaPin 'fixture.msi'
    Assert-Rejected {
        Assert-StableAuthenticodeEvidence ([pscustomobject]$evidence) $publisherPin '' 'fixture.msi'
    } 'timestamp signer pin'
    $evidence.TimeStamperCertificate = $null
    Assert-Rejected {
        Assert-StableAuthenticodeEvidence ([pscustomobject]$evidence) $publisherPin $tsaPin 'fixture.msi'
    } 'verified timestamp missing'
    $evidence.TimeStamperCertificate = $otherTsa
    Assert-Rejected {
        Assert-StableAuthenticodeEvidence ([pscustomobject]$evidence) $publisherPin $tsaPin 'fixture.msi'
    } 'timestamp signer rejected'
    foreach ($unapproved in $publisher, $noncritical, $mixed) {
        $evidence.TimeStamperCertificate = $unapproved
        Assert-Rejected {
            Assert-StableAuthenticodeEvidence ([pscustomobject]$evidence) $publisherPin (Get-Sha256Hex $unapproved.RawData) 'fixture.msi'
        } 'timestamp certificate policy rejected'
    }
    $evidence.TimeStamperCertificate = $tsa
    Assert-Rejected {
        Assert-StableAuthenticodeEvidence ([pscustomobject]$evidence) ('0' * 64) $tsaPin 'fixture.msi'
    } 'publisher rejected'
    $evidence.SignatureType = 'Catalog'
    Assert-Rejected {
        Assert-StableAuthenticodeEvidence ([pscustomobject]$evidence) $publisherPin $tsaPin 'fixture.msi'
    } 'embedded Authenticode signature rejected'
    $evidence.SignatureType = 'Authenticode'
    $evidence.Status = 'HashMismatch'
    Assert-Rejected {
        Assert-StableAuthenticodeEvidence ([pscustomobject]$evidence) $publisherPin $tsaPin 'fixture.msi'
    } 'embedded Authenticode signature rejected'
    Write-Host 'stable_authenticode_policy_regressions_passed=true cases=10'
} finally {
    foreach ($certificate in $certificates) { $certificate.Dispose() }
    $rsa.Dispose()
}
