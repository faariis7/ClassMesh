#Requires -Version 5.1
# Validate bounded evidence emitted by the real enrolled Teacher CLI.
function Assert-AckReceipt([string]$Path, [datetime]$NotBeforeUtc = [datetime]::MinValue) {
    # The parent may have been swapped for a junction after the launcher
    # validated its output directory. Check again at evidence consumption.
    $parent = Split-Path -Parent ([IO.Path]::GetFullPath($Path))
    $cursor = Get-Item -LiteralPath $parent -Force -ErrorAction Stop
    while ($null -ne $cursor) {
        if (($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'ACK receipt parent is a reparse point'
        }
        $cursor = $cursor.Parent
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Receipt is not a regular file'
    }
    # An ACK file predating this Teacher invocation is not fresh evidence.
    # Check both timestamps: a copied old receipt may retain its last-write time.
    if ($NotBeforeUtc -ne [datetime]::MinValue -and
        ($item.CreationTimeUtc -lt $NotBeforeUtc -or $item.LastWriteTimeUtc -lt $NotBeforeUtc)) {
        throw 'ACK receipt predates Teacher invocation'
    }
    # A compromised or malfunctioning producer must not force unbounded reads.
    if ($item.Length -gt 256 -or $item.Length -le 0) {
        throw 'Receipt size outside bounded ACK evidence'
    }
    # Recheck the bound while reading the opened file. One extra byte detects
    # growth after the directory metadata was read.
    $bytes = [byte[]]::new(257)
    $length = 0
    $stream = [IO.File]::Open($item.FullName, 'Open', 'Read', 'Read')
    try {
        while ($length -lt $bytes.Length) {
            $count = $stream.Read($bytes, $length, $bytes.Length - $length)
            if ($count -eq 0) { break }
            $length += $count
        }
    } finally { $stream.Dispose() }
    if ($length -eq 0 -or $length -eq $bytes.Length) {
        throw 'Receipt size outside bounded ACK evidence'
    }
    # Decode strictly: Windows PowerShell 5.1 Get-Content may silently replace
    # malformed UTF-8, making different bytes appear to be the same evidence.
    $decoder = New-Object System.Text.UTF8Encoding($false, $true)
    $decoded = $decoder.GetString($bytes, 0, $length)
    if ($decoded.IndexOf([char]0) -ge 0 -or $decoded.Contains([char]13)) {
        throw 'ACK evidence contains NUL or CR'
    }
    $lines = @($decoded.Split([char]10))
    if ($lines.Count -eq 5 -and $lines[4] -ceq '') {
        $lines = @($lines[0..3])
    }
    if ($lines.Count -ne 4 -or $lines[0] -cne 'classmesh_teacher_message_ack_v1' -or
        $lines[1] -cnotmatch '^control_session_id=[1-9][0-9]*$' -or
        $lines[2] -cnotmatch '^request_id=[1-9][0-9]*$' -or
        $lines[3] -cne 'worker_state=Completed') {
        throw 'Invalid completion receipt format'
    }
    # Rust emits u64 IDs. Reject numeric strings outside that domain instead
    # of treating arbitrary-length decimal text as correlated evidence.
    $parsed = [uint64]0
    foreach ($line in @($lines[1], $lines[2])) {
        $decimal = $line.Substring($line.IndexOf('=') + 1)
        if (-not [uint64]::TryParse($decimal, [ref]$parsed) -or $parsed -eq 0) {
            throw 'ACK identifier is outside the valid u64 domain'
        }
    }
}
