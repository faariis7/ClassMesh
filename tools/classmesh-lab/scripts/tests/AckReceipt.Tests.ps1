$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../Assert-AckReceipt.ps1')
$tempBase = [IO.Path]::GetTempPath()
if ($IsMacOS) { $tempBase = '/private/tmp' }
$root = Join-Path $tempBase ('classmesh-ack-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$receipt = Join-Path $root 'ack.txt'
function MustReject([string]$value) {
    [IO.File]::WriteAllText($receipt, $value)
    $failed = $false
    try { Assert-AckReceipt $receipt } catch { $failed = $true }
    if (-not $failed) { throw 'Invalid ACK evidence accepted' }
}
try {
    $valid = "classmesh_teacher_message_ack_v1`ncontrol_session_id=12`nrequest_id=9`nworker_state=Completed`n"
    [IO.File]::WriteAllText($receipt, $valid)
    Assert-AckReceipt $receipt
    # A redirected parent introduced after launch must not be accepted as evidence.
    $redirect = Join-Path $root 'redirect'
    New-Item -ItemType SymbolicLink -Path $redirect -Target $root | Out-Null
    $redirectRejected = $false
    try { Assert-AckReceipt (Join-Path $redirect 'ack.txt') } catch { $redirectRejected = $true }
    if (-not $redirectRejected) { throw 'ACK through redirected parent accepted' }
    $start = [datetime]::UtcNow
    $item = Get-Item -LiteralPath $receipt
    $item.LastWriteTimeUtc = $start.AddSeconds(-10)
    $rejected = $false
    try { Assert-AckReceipt $receipt $start } catch { $rejected = $true }
    if (-not $rejected) { throw 'Stale ACK receipt accepted' }
    [IO.File]::WriteAllText($receipt, $valid)
    Assert-AckReceipt $receipt ([datetime]::UtcNow.AddSeconds(-2))
    [IO.File]::WriteAllBytes($receipt, [byte[]](0xC3,0x28))
    $badUtf8Rejected = $false
    try { Assert-AckReceipt $receipt } catch { $badUtf8Rejected = $true }
    if (-not $badUtf8Rejected) { throw 'Malformed UTF-8 receipt accepted' }
    MustReject ($valid + [char]0)
    MustReject ($valid.Replace("worker_state", "worker_state" + [char]13))
    MustReject ($valid + ('X' * 300))
    # Model an old directory-entry length after the exact receipt file grew.
    # The complete file must still be rejected by the read, before decoding.
    [IO.File]::WriteAllText($receipt, $valid + ('X' * 300))
    function Get-Item {
        [CmdletBinding()]
        param([string]$LiteralPath, [switch]$Force)
        $entry = Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath -Force:$Force
        if ($entry.FullName -ceq $receipt) {
            return [pscustomobject]@{
                FullName = $entry.FullName
                PSIsContainer = $entry.PSIsContainer
                Attributes = $entry.Attributes
                CreationTimeUtc = $entry.CreationTimeUtc
                LastWriteTimeUtc = $entry.LastWriteTimeUtc
                Length = $valid.Length
            }
        }
        return $entry
    }
    try {
        $readError = $null
        try { Assert-AckReceipt $receipt } catch { $readError = $_.Exception.Message }
        if ($readError -cne 'Receipt size outside bounded ACK evidence') {
            throw ('ACK read did not enforce its own size bound. Actual error: ' + $readError)
        }
    } finally { Remove-Item Function:\Get-Item }
    MustReject ($valid -replace 'Completed','Accepted')
    MustReject ($valid -replace 'request_id=9','request_id=0')
    MustReject ($valid -replace 'request_id=9','request_id=18446744073709551616')
    MustReject ($valid -replace 'control_session_id=12','control_session_id=18446744073709551616')
    MustReject ($valid -replace 'request_id=9','request_id=9`nrequest_id=10')
    'PASS: real receipt verifier accepts Completed and rejects stale, oversized, Accepted, zero ID, duplicate'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
