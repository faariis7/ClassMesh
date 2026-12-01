# Disposable CurrentUser DPAPI files for the native Registry checkpoint lab.
param(
    [Parameter(Mandatory)][ValidateSet('FilesAbsent','Stage','RecoverInitial','RecoverCommitted','RemoveStaged',
        'RecoverMissing','RemoveFiles')][string]$Mode,
    [Parameter(Mandatory)][ValidatePattern('\AClassMesh-commercial-reference-lab-[0-9a-f]{32}\z')][string]$Scope,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$Digests
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Checkpoint file operations require the filtered guest token'
}
if (($Mode -in @('RecoverInitial','RecoverCommitted','RecoverMissing')) -ne [bool]$Digests) {
    throw 'Only recovery takes an independently read digest'
}
Add-Type -AssemblyName System.Security
$protection = [Security.Cryptography.DataProtectionScope]::CurrentUser
$entropy = [Text.Encoding]::UTF8.GetBytes('ClassMesh:commercial:checkpoint-lab:v1:' + $Scope)
$primary = Join-Path ([IO.Path]::GetTempPath()) ($Scope + '-g1.bin')
$staged = Join-Path ([IO.Path]::GetTempPath()) ($Scope + '-g2.bin')

function Read-Ciphertext([IO.FileStream]$Stream) {
    if ($Stream.Length -le 0 -or $Stream.Length -gt 98304) { throw 'Invalid ciphertext length' }
    $count = [int]$Stream.Length
    $bytes = [byte[]]::new($count)
    $offset = 0
    while ($offset -lt $count) {
        $read = $Stream.Read($bytes, $offset, $count - $offset)
        if ($read -eq 0) { throw 'Truncated ciphertext' }
        $offset += $read
    }
    return ,$bytes
}

function Read-File([string]$Path) {
    try { $stream = [IO.FileStream]::new($Path, 'Open', 'Read', 'Read') }
    catch [IO.FileNotFoundException] { return $null }
    try { return ,(Read-Ciphertext $stream) } finally { $stream.Dispose() }
}

function Get-Digest([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Write-Ciphertext([string]$Path, [int]$Generation) {
    $plain = [Text.Encoding]::UTF8.GetBytes("synthetic-checkpoint-generation-${Generation}")
    $bytes = [Security.Cryptography.ProtectedData]::Protect($plain, $entropy, $protection)
    $stream = [IO.FileStream]::new($Path, 'CreateNew', 'ReadWrite', 'None')
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
        $stream.Position = 0
        $readback = Read-Ciphertext $stream
        if ([Convert]::ToBase64String($readback) -cne [Convert]::ToBase64String($bytes)) {
            throw 'Ciphertext staging readback differs'
        }
        return Get-Digest $readback
    } finally {
        $stream.Dispose()
        [Array]::Clear($plain, 0, $plain.Length)
    }
}

function Select-Ciphertext([string[]]$Paths) {
    foreach ($path in $Paths) {
        $bytes = Read-File $path
        if ($null -ne $bytes -and (Get-Digest $bytes) -ceq $Digests) { return ,$bytes }
    }
    return $null
}

function Assert-Generation([byte[]]$Bytes, [int]$Generation) {
    if ($null -eq $Bytes) { throw 'Missing exact committed ciphertext' }
    $plain = [Security.Cryptography.ProtectedData]::Unprotect($Bytes, $entropy, $protection)
    try {
        if ([Text.Encoding]::UTF8.GetString($plain) -cne "synthetic-checkpoint-generation-${Generation}") {
            throw 'Unexpected checkpoint generation'
        }
    } finally { [Array]::Clear($plain, 0, $plain.Length) }
}

switch ($Mode) {
    'FilesAbsent' {
        if ((Test-Path -LiteralPath $primary) -or (Test-Path -LiteralPath $staged)) {
            throw 'Checkpoint path already exists'
        }
        'CHECKPOINT_FILES_ABSENT'
    }
    'Stage' {
        $oldDigest = Write-Ciphertext $primary 1
        $newDigest = Write-Ciphertext $staged 2
        'STAGED_CIPHERTEXT_FLUSHED'
        "PRIMARY_DIGEST=$oldDigest"
        "STAGED_DIGEST=$newDigest"
    }
    'RecoverInitial' {
        Assert-Generation (Select-Ciphertext @($staged, $primary)) 1
        'UNCOMMITTED_STAGE_IGNORED'
    }
    'RecoverCommitted' {
        Assert-Generation (Select-Ciphertext @($primary, $staged)) 2
        Assert-Generation (Read-File $primary) 1
        if ($null -ne (Select-Ciphertext @($primary))) { throw 'Authentic old checkpoint accepted' }
        'EXACT_STAGED_CHECKPOINT_RECOVERED'
    }
    'RemoveStaged' {
        [IO.File]::Delete($staged)
        if (Test-Path -LiteralPath $staged) { throw 'Staged file removal failed' }
        'STAGED_CIPHERTEXT_REMOVED'
    }
    'RecoverMissing' {
        if ($null -ne (Select-Ciphertext @($primary, $staged))) { throw 'Unexpected committed ciphertext' }
        Assert-Generation (Read-File $primary) 1
        'MISSING_COMMITTED_CHECKPOINT_REJECTED'
    }
    'RemoveFiles' {
        [IO.File]::Delete($primary)
        [IO.File]::Delete($staged)
        'CHECKPOINT_FILES_REMOVED'
    }
}
