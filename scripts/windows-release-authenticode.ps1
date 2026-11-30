function Assert-StableAuthenticodePins {
    param([string]$PublisherPin, [string]$TimestampPin)
    if ($PublisherPin -notmatch '\A[0-9a-f]{64}\z') {
        throw 'Stable release requires an independently approved Authenticode publisher pin'
    }
    if ($TimestampPin -notmatch '\A[0-9a-f]{64}\z') {
        throw 'Stable release requires an independently approved Authenticode timestamp signer pin'
    }
}

function Assert-StableAuthenticodeEvidence {
    param($Signature, [string]$PublisherPin, [string]$TimestampPin, [string]$Name)
    Assert-StableAuthenticodePins $PublisherPin $TimestampPin
    if ($null -eq $Signature -or $Signature.Status -ne 'Valid' -or $Signature.SignatureType -ne 'Authenticode') {
        throw "Stable package embedded Authenticode signature rejected: $Name"
    }
    if ($null -eq $Signature.SignerCertificate -or
        $Signature.SignerCertificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant() -cne $PublisherPin.ToLowerInvariant()) {
        throw "Stable package Authenticode publisher rejected: $Name"
    }

    # Use the timestamp signer associated with Windows' verified signature.
    $timestamp = $Signature.TimeStamperCertificate
    if ($null -eq $timestamp) { throw "Stable package verified timestamp missing: $Name" }
    if ($timestamp.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant() -cne $TimestampPin.ToLowerInvariant()) {
        throw "Stable package Authenticode timestamp signer rejected: $Name"
    }
    $eku = @($timestamp.Extensions | Where-Object { $_.Oid.Value -ceq '2.5.29.37' })
    if ($eku.Count -ne 1 -or -not $eku[0].Critical -or
        $eku[0].EnhancedKeyUsages.Count -ne 1 -or
        $eku[0].EnhancedKeyUsages[0].Value -cne '1.3.6.1.5.5.7.3.8') {
        throw "Stable package timestamp certificate policy rejected: $Name"
    }
}

function Assert-StableAuthenticodeFile {
    param([string]$Path, [string]$PublisherPin, [string]$TimestampPin)
    if (-not $IsWindows) { throw 'Stable release requires native Windows Authenticode validation' }
    Assert-StableAuthenticodePins $PublisherPin $TimestampPin
    $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    Assert-StableAuthenticodeEvidence $signature $PublisherPin $TimestampPin ([IO.Path]::GetFileName($Path))
}
