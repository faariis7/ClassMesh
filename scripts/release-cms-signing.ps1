function Assert-ReleaseSigningCertificate {
    param([Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
    try {
        if (-not $Certificate.HasPrivateKey -or $null -eq $rsa -or $rsa.KeySize -lt 2048 -or
            $Certificate.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or
            $Certificate.NotAfter.ToUniversalTime() -lt [DateTime]::UtcNow) {
            throw 'Release signer requires a current RSA-2048+ certificate with an accessible private key'
        }
    } finally { if ($null -ne $rsa) { $rsa.Dispose() } }
    $codeSigning = $false
    foreach ($extension in $Certificate.Extensions) {
        if ($extension -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
            foreach ($usage in $extension.EnhancedKeyUsages) {
                if ($usage.Value -ceq '1.3.6.1.5.5.7.3.3') { $codeSigning = $true }
            }
        }
    }
    if (-not $codeSigning) { throw 'Release signer requires code-signing certificate purpose' }
}

function New-DetachedReleaseSignature {
    param([byte[]]$Manifest, [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate, [int]$Maximum)
    try { Add-Type -AssemblyName System.Security.Cryptography.Pkcs -ErrorAction Stop }
    catch { Add-Type -AssemblyName System.Security -ErrorAction Stop }
    $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new(
        [System.Security.Cryptography.Pkcs.ContentInfo]::new($Manifest), $true)
    $signer = [System.Security.Cryptography.Pkcs.CmsSigner]::new($Certificate)
    $signer.DigestAlgorithm = [System.Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
    $cms.ComputeSignature($signer)
    $signature = $cms.Encode()
    if ($signature.Length -gt $Maximum) { throw 'Release signature exceeds size limit' }
    return ,$signature
}

function Write-CreateOnly {
    param([string]$Path, [byte[]]$Bytes)
    $stream = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $stream.Write($Bytes, 0, $Bytes.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
}
