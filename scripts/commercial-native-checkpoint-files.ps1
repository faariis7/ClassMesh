# Disposable CurrentUser DPAPI files for the native Registry checkpoint lab.
param(
    [Parameter(Mandatory)][ValidateSet('FilesAbsent','Stage','RecoverInitial','RecoverCommitted','RemoveStaged',
        'RemoveFiles')][string]$Mode,
    [Parameter(Mandatory)][ValidatePattern('\AClassMesh-commercial-reference-lab-[0-9a-f]{32}\z')][string]$Scope,
    [ValidatePattern('\A[0-9a-f]{64}(?::[0-9a-f]{64})?\z')][string]$Digests
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Checkpoint file operations require the filtered guest token'
}
$witnessCount = if ($Mode -eq 'RemoveFiles') { 2 }
    elseif ($Mode -in @('RecoverInitial','RecoverCommitted','RemoveStaged')) { 1 } else { 0 }
$actualCount = if ($Digests) { ($Digests -split ':').Count } else { 0 }
if ($actualCount -ne $witnessCount) { throw 'Wrong witness count for checkpoint file operation' }
Add-Type -AssemblyName System.Security
Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class CommercialCheckpointHandle {
    [StructLayout(LayoutKind.Sequential)]
    struct FileInformation {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool SetFileInformationByHandle(SafeFileHandle handle, int informationClass,
        ref byte deleteFile, uint size);

    public static string Identity(SafeFileHandle handle) {
        FileInformation info;
        if (!GetFileInformationByHandle(handle, out info))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        const uint directory = 0x10, reparsePoint = 0x400;
        if ((info.Attributes & (directory | reparsePoint)) != 0 || info.Links != 1)
            throw new IOException("Checkpoint fixture must be a nonreparse file with one link");
        return info.Volume.ToString("x8") + info.IndexHigh.ToString("x8") + info.IndexLow.ToString("x8")
            + info.Created.dwHighDateTime.ToString("x8") + info.Created.dwLowDateTime.ToString("x8");
    }

    public static FileStream OpenForRemoval(string path) {
        const uint readAndDelete = 0x80010000, openExisting = 3, openReparsePoint = 0x00200000;
        SafeFileHandle handle = CreateFileW(path, readAndDelete, 0, IntPtr.Zero,
            openExisting, openReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid) {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            if (error == 2) return null;
            throw new Win32Exception(error);
        }
        try { return new FileStream(handle, FileAccess.Read); }
        catch { handle.Dispose(); throw; }
    }

    public static void DeleteOnClose(SafeFileHandle handle) {
        const int fileDispositionInfo = 4;
        byte deleteFile = 1;
        if (!SetFileInformationByHandle(handle, fileDispositionInfo, ref deleteFile, 1))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }
}
'@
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

function Get-FileToken([string]$Identity, [string]$Digest) {
    return Get-Digest ([Text.Encoding]::UTF8.GetBytes($Identity + ':' + $Digest))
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
        $digest = Get-Digest $readback
        $identity = [CommercialCheckpointHandle]::Identity($stream.SafeFileHandle)
        return [pscustomobject]@{ Digest = $digest; Token = (Get-FileToken $identity $digest) }
    } finally {
        $stream.Dispose()
        [Array]::Clear($plain, 0, $plain.Length)
    }
}

function Remove-OwnedFile([string]$Path, [string]$Token) {
    $stream = [CommercialCheckpointHandle]::OpenForRemoval($Path)
    if ($null -eq $stream) { return }
    try {
        $identity = [CommercialCheckpointHandle]::Identity($stream.SafeFileHandle)
        $digest = Get-Digest (Read-Ciphertext $stream)
        if ((Get-FileToken $identity $digest) -cne $Token) {
            throw 'Unexpected checkpoint identity or ciphertext; preserving this file'
        }
        [CommercialCheckpointHandle]::DeleteOnClose($stream.SafeFileHandle)
    } finally { $stream.Dispose() }
}

function Assert-FileAbsent([string]$Path) {
    $stream = [CommercialCheckpointHandle]::OpenForRemoval($Path)
    if ($null -ne $stream) {
        $stream.Dispose()
        throw 'Checkpoint file is still present'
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
        Assert-FileAbsent $primary
        Assert-FileAbsent $staged
        'CHECKPOINT_FILES_ABSENT'
    }
    'Stage' {
        $old = Write-Ciphertext $primary 1
        $new = Write-Ciphertext $staged 2
        'STAGED_CIPHERTEXT_FLUSHED'
        "PRIMARY_DIGEST=$($old.Digest)"
        "STAGED_DIGEST=$($new.Digest)"
        "PRIMARY_TOKEN=$($old.Token)"
        "STAGED_TOKEN=$($new.Token)"
    }
    'RecoverInitial' {
        Assert-Generation (Select-Ciphertext @($staged, $primary)) 1
        'UNCOMMITTED_STAGE_IGNORED'
    }
    'RecoverCommitted' {
        Assert-Generation (Read-File $primary) 1
        $matching = Select-Ciphertext @($primary, $staged)
        if ($null -eq $matching) {
            [Console]::WriteLine('MISSING_COMMITTED_CHECKPOINT_REJECTED')
            [Console]::Out.Flush()
            [Environment]::Exit(98)
        }
        Assert-Generation $matching 2
        if ($null -ne (Select-Ciphertext @($primary))) { throw 'Authentic old checkpoint accepted' }
        'EXACT_STAGED_CHECKPOINT_RECOVERED'
    }
    'RemoveStaged' {
        Remove-OwnedFile $staged $Digests
        Assert-FileAbsent $staged
        'STAGED_CIPHERTEXT_REMOVED'
    }
    'RemoveFiles' {
        $tokens = $Digests -split ':'
        Remove-OwnedFile $primary $tokens[0]
        Remove-OwnedFile $staged $tokens[1]
        'CHECKPOINT_FILES_REMOVED'
    }
}
