# Disposable VM lab only: no production policy key, Service, or device identity.
param(
    [Parameter(Mandatory)][ValidateSet('Absent','Create','Read','ProbeDenied','ExpectMissing','CorruptDigest','CorruptLength','CorruptType','RejectCorrupt','RestoreFixture','CorruptAcl','RejectAcl','RestoreAcl','Remove')][string]$Mode,
    [Parameter(Mandatory)][ValidatePattern('\AClassMesh-commercial-reference-lab-[0-9a-f]{32}\z')][string]$Scope
)
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (($Mode -eq 'ProbeDenied' -and $elevated) -or ($Mode -ne 'ProbeDenied' -and -not $elevated)) {
    throw 'Wrong elevation for lab operation'
}
$adminSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
$systemSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
$valueName = 'SyntheticReference'
# Independent golden test bytes, matching #794 layout; never use real credentials.
$record = New-Object byte[] 113
[Array]::Copy([Text.Encoding]::ASCII.GetBytes('CMREF001'), $record, 8)
$record[8] = 1
$record[9] = 97
$record[80] = 1
for ($i = 81; $i -lt 113; $i++) { $record[$i] = 90 }
function Assert-ExactRecord($key) {
    if ($key.GetValueKind($valueName) -ne [Microsoft.Win32.RegistryValueKind]::Binary) { throw 'Wrong value type' }
    $actual = $key.GetValue($valueName, $null)
    if ($actual -isnot [byte[]] -or [Convert]::ToBase64String($actual) -cne [Convert]::ToBase64String($record)) {
        throw 'Reference bytes differ'
    }
}
function Assert-RestrictedAcl($key) {
    $acl = $key.GetAccessControl()
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -cne $adminSid.Value -and $owner -cne $systemSid.Value) { throw 'Unexpected lab owner' }
    if (-not $acl.AreAccessRulesProtected) { throw 'Inherited ACL is not protected' }
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($rules.Count -ne 2) { throw 'Unexpected ACE count' }
    $seen = @{}
    foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Value
        if ($sid -cne $adminSid.Value -and $sid -cne $systemSid.Value) { throw 'Unexpected ACE trustee' }
        if ($rule.IsInherited -or $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
            $rule.RegistryRights -ne [Security.AccessControl.RegistryRights]::FullControl -or
            $rule.InheritanceFlags -ne [Security.AccessControl.InheritanceFlags]::None -or
            $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None -or $seen.ContainsKey($sid)) {
            throw 'Unexpected ACE flags or rights'
        }
        $seen[$sid] = $true
    }
}
function Read-ExactLabReference($parent) {
    $opened = $parent.OpenSubKey($Scope, $false)
    if ($null -eq $opened) { throw 'Missing reference; no fallback' }
    try {
        Assert-RestrictedAcl $opened
        Assert-ExactRecord $opened
    } finally {
        $opened.Dispose()
    }
}
if ($Mode -eq 'Create') {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

public static class CommercialReferenceFixture {
    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes {
        public int Length;
        public IntPtr Descriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool Inherit;
    }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int RegCreateKeyExW(SafeRegistryHandle parent, string name, uint reserved,
        string keyClass, uint options, int access, ref SecurityAttributes security,
        out SafeRegistryHandle key, out uint disposition);

    public static RegistryKey Create(RegistryKey parent, string scope, byte[] descriptor) {
        var pinned = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
        try {
            var security = new SecurityAttributes {
                Length = Marshal.SizeOf(typeof(SecurityAttributes)),
                Descriptor = pinned.AddrOfPinnedObject()
            };
            const int allAccess64 = (int)System.Security.AccessControl.RegistryRights.FullControl | 0x100;
            const uint createdNew = 1;
            SafeRegistryHandle handle;
            uint disposition;
            int status = RegCreateKeyExW(parent.Handle, scope, 0, null, 0, allAccess64,
                ref security, out handle, out disposition);
            if (status == 0 && disposition == createdNew && handle != null && !handle.IsInvalid)
                return RegistryKey.FromHandle(handle, RegistryView.Registry64);
            if (handle != null) handle.Dispose();
            if (status != 0) throw new Win32Exception(status, "Fixture create failed: " + status);
            throw new InvalidOperationException("Refusing existing scope");
        } finally {
            pinned.Free();
        }
    }
}
'@
}
$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$parent = $null
$key = $null
try {
    # Only fixed SOFTWARE parent and generated single-component scope.
    $parent = $base.OpenSubKey('SOFTWARE', ($Mode -in @('Create','Remove','CorruptDigest','CorruptLength','CorruptType','RestoreFixture')))
    if ($null -eq $parent) { throw 'Missing SOFTWARE parent' }
    switch ($Mode) {
        'Absent' {
            $key = $parent.OpenSubKey($Scope, $false)
            if ($null -ne $key) { throw 'Lab scope already exists' }
            'ABSENT'
        }
        'Create' {
            $acl = New-Object Security.AccessControl.RegistrySecurity
            $acl.SetOwner($adminSid)
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($sid in @($adminSid, $systemSid)) {
                $rule = New-Object Security.AccessControl.RegistryAccessRule($sid, [Security.AccessControl.RegistryRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)
                $acl.AddAccessRule($rule)
            }
            $key = [CommercialReferenceFixture]::Create($parent, $Scope, $acl.GetSecurityDescriptorBinaryForm())
            Assert-RestrictedAcl $key
            $key.SetValue($valueName, $record, [Microsoft.Win32.RegistryValueKind]::Binary)
            $key.Flush()
            Assert-ExactRecord $key
            'CREATED'
        }
        'Read' {
            Read-ExactLabReference $parent
            'EXACT_RECORD_REOPEN'
        }
        'ExpectMissing' {
            $rejected = $false
            try { Read-ExactLabReference $parent } catch {
                if ($_.Exception.Message -cne 'Missing reference; no fallback') { throw }
                $rejected = $true
            }
            if (-not $rejected) { throw 'Missing reference was accepted' }
            'MISSING_REFERENCE_REJECTED'
        }
        { $_ -in @('CorruptDigest','CorruptLength','CorruptType','RestoreFixture') } {
            $key = $parent.OpenSubKey($Scope, $true)
            if ($null -eq $key) { throw 'Missing fixture; no recreation' }
            Assert-RestrictedAcl $key
            switch ($Mode) {
                'CorruptDigest' {
                    Assert-ExactRecord $key
                    $bad = [byte[]]$record.Clone()
                    $bad[112] = 91
                    $key.SetValue($valueName, $bad, [Microsoft.Win32.RegistryValueKind]::Binary)
                }
                'CorruptLength' {
                    Assert-ExactRecord $key
                    $key.SetValue($valueName, [byte[]]$record[0..111], [Microsoft.Win32.RegistryValueKind]::Binary)
                }
                'CorruptType' {
                    Assert-ExactRecord $key
                    $key.SetValue($valueName, 'synthetic-wrong-type', [Microsoft.Win32.RegistryValueKind]::String)
                }
                'RestoreFixture' {
                    $key.SetValue($valueName, $record, [Microsoft.Win32.RegistryValueKind]::Binary)
                }
            }
            $key.Flush()
            if ($Mode -eq 'RestoreFixture') {
                Assert-ExactRecord $key
                'FIXTURE_RESTORED'
            } else {
                'CORRUPT_FIXTURE_WRITTEN'
            }
        }
        'RejectCorrupt' {
            $rejected = $false
            try { Read-ExactLabReference $parent } catch {
                if ($_.Exception.Message -cnotin @('Wrong value type','Reference bytes differ')) { throw }
                $rejected = $true
            }
            if (-not $rejected) { throw 'Corrupt reference was accepted' }
            'CORRUPT_REFERENCE_REJECTED'
        }
        { $_ -in @('CorruptAcl','RestoreAcl') } {
            $rights = [Security.AccessControl.RegistryRights]::ReadKey -bor [Security.AccessControl.RegistryRights]::ChangePermissions
            $key = $parent.OpenSubKey($Scope, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
            if ($null -eq $key) { throw 'Missing ACL fixture' }
            Assert-ExactRecord $key
            $usersSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')
            $rule = New-Object Security.AccessControl.RegistryAccessRule($usersSid, [Security.AccessControl.RegistryRights]::ReadKey, [Security.AccessControl.AccessControlType]::Allow)
            $acl = $key.GetAccessControl()
            if ($Mode -eq 'CorruptAcl') {
                Assert-RestrictedAcl $key
                $acl.AddAccessRule($rule)
                $key.SetAccessControl($acl)
                'UNEXPECTED_READ_ACE_ADDED'
            } else {
                $acl.RemoveAccessRuleAll($rule)
                $key.SetAccessControl($acl)
                Assert-RestrictedAcl $key
                'ACL_RESTORED'
            }
        }
        'RejectAcl' {
            $rejected = $false
            try { Read-ExactLabReference $parent } catch {
                if ($_.Exception.Message -cne 'Unexpected ACE count') { throw }
                $rejected = $true
            }
            if (-not $rejected) { throw 'Unexpected ACL was accepted' }
            'ACL_REFERENCE_REJECTED'
        }
        'ProbeDenied' {
            foreach ($right in @([Security.AccessControl.RegistryRights]::QueryValues,
                [Security.AccessControl.RegistryRights]::SetValue)) {
                $denied = $false
                try {
                    $key = $parent.OpenSubKey($Scope, [Microsoft.Win32.RegistryKeyPermissionCheck]::Default, $right)
                } catch [Security.SecurityException] {
                    $denied = $true
                } catch [UnauthorizedAccessException] {
                    $denied = $true
                }
                if (-not $denied) { throw 'Unelevated open was not explicitly denied' }
                if ($null -ne $key) { throw 'Unexpected handle' }
            }
            'UNELEVATED_READ_WRITE_DENIED'
        }
        'Remove' {
            # Nonrecursive deletion of only the exact unique synthetic lab key.
            $parent.DeleteSubKey($Scope, $false)
            $parent.Flush()
            'REMOVED'
        }
    }
} finally {
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $parent) { $parent.Dispose() }
    $base.Dispose()
}
