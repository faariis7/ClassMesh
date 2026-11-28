[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDir,
    [Parameter(Mandatory)][string]$UpgradeDir,
    [Parameter(Mandatory)][string]$LogDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'These state-changing fixtures run only on a disposable GitHub-hosted Windows runner'
}
$scripts = Join-Path $PSScriptRoot '..'
. (Join-Path $scripts 'windows-mvp-common.ps1')
. (Join-Path $scripts 'windows-release-profile.ps1')
$LogDir = (New-Item -ItemType Directory -Path $LogDir).FullName
$first = Read-MvpJson (Join-Path $PackageDir 'release-installers.json')
$second = Read-MvpJson (Join-Path $UpgradeDir 'release-installers.json')
if ($first.channel -cne 'preview' -or $second.channel -cne 'preview' -or
    [version]$second.version -le [version]$first.version -or
    $first.source_revision -cne $second.source_revision) {
    throw 'Native fixture requires two same-source preview versions'
}
$root = Join-Path $env:ProgramFiles 'ClassMesh Preview'
if ((Test-Path -LiteralPath $root) -or (Get-Service ClassMeshService -ErrorAction SilentlyContinue)) {
    throw 'Expected a clean disposable runner'
}
$arpRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$shortcutName = 'ClassMesh Teacher (Preview).lnk'
$shortcuts = @('CommonDesktopDirectory','CommonPrograms') | ForEach-Object {
    Join-Path ([Environment]::GetFolderPath($_)) $shortcutName
}
foreach ($shortcut in $shortcuts) {
    if (Test-Path -LiteralPath $shortcut) { throw 'Existing ClassMesh shortcut found' }
}

function Invoke-InstallerFixture {
    param([string]$Action, [string]$Target, [string]$Name, [int]$Expected = 0, [string]$Extra = '')
    $log = Join-Path $LogDir "$Name.log"
    $command = "$Action `"$Target`" /qn /norestart /L*v `"$log`" $Extra"
    $process = Start-Process -FilePath "$env:windir\System32\msiexec.exe" -ArgumentList $command -PassThru
    try {
        if (-not $process.WaitForExit(120000)) { throw "Windows Installer did not exit: $Name" }
        if ($process.ExitCode -ne $Expected) {
            if (Test-Path -LiteralPath $log) {
                Select-String -LiteralPath $log -Pattern 'Return value 3','Error','already','Redistributable' -Context 2 |
                    Select-Object -Last 12 | Out-Host
            }
            throw "$Name exited $($process.ExitCode), expected $Expected"
        }
        Write-Host "msi_fixture=$Name exit=$Expected"
    } finally { $process.Dispose() }
}

function Assert-InstalledProduct {
    param($Receipt, [string]$Role)
    $product = '{' + $Receipt.product_codes.$Role + '}'
    $values = Get-ItemProperty -LiteralPath (Join-Path $arpRoot $product)
    if ($values.DisplayVersion -cne $Receipt.version -or $values.WindowsInstaller -ne 1) {
        throw "Unexpected Installed Apps entry for $Role"
    }
    Test-InstalledRolePayload $Receipt $Role
}

function New-RollbackFixture {
    param([string]$Source, [string]$Destination)
    Copy-Item -LiteralPath $Source -Destination $Destination
    $msi = New-Object -ComObject WindowsInstaller.Installer
    try {
        $db = $msi.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $msi, @($Destination, 1))
        try {
            # Standard MSI Type 19 error action, in a non-distributed fixture only.
            # At this point RemoveExistingProducts has already run inside the transaction.
            # The MSI already has a CustomAction table for the declarative SetProperty action.
            $tick = [char]96
            $statements = @(
                "INSERT INTO ${tick}CustomAction${tick} (${tick}Action${tick}, ${tick}Type${tick}, ${tick}Target${tick}) VALUES ('FixtureRollback', 19, 'ClassMesh rollback fixture')",
                "INSERT INTO ${tick}InstallExecuteSequence${tick} (${tick}Action${tick}, ${tick}Sequence${tick}) VALUES ('FixtureRollback', 6500)"
            )
            foreach ($statement in $statements) {
                $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @($statement))
                try { $null = $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) }
                finally { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($view) }
            }
            $null = $db.GetType().InvokeMember('Commit', 'InvokeMethod', $null, $db, $null)
        } finally { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($db) }
    } finally { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($msi) }
}

$teacher = (Get-Item -LiteralPath (Join-Path $PackageDir 'ClassMeshTeacher-x64.msi')).FullName
$student = (Get-Item -LiteralPath (Join-Path $PackageDir 'ClassMeshStudent-x64.msi')).FullName
$upgrade = (Get-Item -LiteralPath (Join-Path $UpgradeDir 'ClassMeshTeacher-x64.msi')).FullName
$broken = Join-Path ([IO.Path]::GetTempPath()) ("ClassMesh-failed-upgrade-$([guid]::NewGuid()).msi")
$teacherProduct = '{' + $first.product_codes.Teacher + '}'
$studentProduct = '{' + $first.product_codes.Student + '}'
$nextProduct = '{' + $second.product_codes.Teacher + '}'
$sharedCanary = Join-Path $root 'outside-role-ownership.txt'
try {
    # An unowned role path must never be adopted or removed.
    $orphan = Join-Path $root 'Teacher'
    $null = New-Item -ItemType Directory -Path $orphan -Force
    $canary = Join-Path $orphan 'unowned.txt'
    [IO.File]::WriteAllText($canary, 'fixture')
    Invoke-InstallerFixture /i $teacher unowned-role 1603
    if ([IO.File]::ReadAllText($canary) -cne 'fixture') { throw 'Unowned path was changed' }
    Remove-Item -LiteralPath $canary
    Remove-Item -LiteralPath $orphan
    [IO.File]::WriteAllText($sharedCanary, 'shared parent fixture')

    Invoke-InstallerFixture /i $teacher teacher-fresh
    Assert-InstalledProduct $first Teacher
    foreach ($shortcut in $shortcuts) {
        if (-not (Test-Path -LiteralPath $shortcut -PathType Leaf)) { throw "Missing shortcut: $shortcut" }
    }

    Remove-Item -LiteralPath (Join-Path $root 'Teacher/classmesh-teacher-ui.exe')
    Invoke-InstallerFixture /famus $teacherProduct teacher-repair
    Assert-InstalledProduct $first Teacher

    New-RollbackFixture $upgrade $broken
    Invoke-InstallerFixture /i $broken teacher-failed-upgrade 1603
    $failedLog = Get-Content -LiteralPath (Join-Path $LogDir 'teacher-failed-upgrade.log') -Raw
    if ($failedLog -notmatch 'RemoveExistingProducts' -or $failedLog -notmatch 'ClassMesh rollback fixture') {
        throw 'Upgrade fixture did not reach the intentional rollback trigger'
    }
    Assert-InstalledProduct $first Teacher
    if (Test-Path -LiteralPath (Join-Path $arpRoot $nextProduct)) { throw 'Failed version survived rollback' }
    Invoke-InstallerFixture /i $upgrade teacher-upgrade
    Assert-InstalledProduct $second Teacher
    if (Test-Path -LiteralPath (Join-Path $arpRoot $teacherProduct)) { throw 'Earlier version survived upgrade' }
    Invoke-InstallerFixture /i $teacher teacher-downgrade 1603
    Assert-InstalledProduct $second Teacher

    Invoke-InstallerFixture /i $student student-fresh
    Assert-InstalledProduct $first Student
    if (Get-Service ClassMeshService -ErrorAction SilentlyContinue) { throw 'MSI unexpectedly registered an SCM service' }
    Invoke-InstallerFixture /x $studentProduct student-uninstall
    Invoke-InstallerFixture /x $nextProduct teacher-uninstall

    $removed = @(
        Join-Path $root 'Teacher'
        Join-Path $root 'Student'
        Join-Path $arpRoot $studentProduct
        Join-Path $arpRoot $nextProduct
    )
    foreach ($path in $removed + $shortcuts) {
        if (Test-Path -LiteralPath $path) { throw "Installer-owned path survived uninstall: $path" }
    }
    $remaining = @(Get-ChildItem -LiteralPath $root -Force)
    if ($remaining.Count -ne 1 -or $remaining[0].FullName -cne $sharedCanary -or
        [IO.File]::ReadAllText($sharedCanary) -cne 'shared parent fixture') {
        throw 'Uninstall changed the pre-existing shared directory or left unexpected files'
    }
    Remove-Item -LiteralPath $sharedCanary
    [IO.Directory]::Delete($root, $false)
    Write-Host 'native_windows_installer_lifecycle_passed=true'
} finally {
    foreach ($product in @($teacherProduct,$nextProduct,$studentProduct)) {
        if (Test-Path -LiteralPath (Join-Path $arpRoot $product)) {
            Invoke-InstallerFixture /x $product "cleanup-$product"
        }
    }
    if (Test-Path -LiteralPath $broken) { Remove-Item -LiteralPath $broken }
}
