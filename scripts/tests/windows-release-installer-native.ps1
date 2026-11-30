[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDir,
    [Parameter(Mandatory)][string]$UpgradeDir,
    [Parameter(Mandatory)][string]$LogDir,
    [switch]$CheckTeacherStartup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
    throw 'These state-changing fixtures run only on a disposable GitHub-hosted Windows runner'
}
$scripts = Join-Path $PSScriptRoot '..'
. (Join-Path $scripts 'windows-mvp-common.ps1')
. (Join-Path $scripts 'windows-release-profile.ps1')
. (Join-Path $scripts 'windows-release-authenticode.ps1')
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

function Get-RegistryFixtureEvidence {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $key = Get-Item -LiteralPath $Path
    try {
        $values = [ordered]@{}
        foreach ($name in $key.GetValueNames() | Sort-Object -CaseSensitive) {
            $values[$name] = [ordered]@{
                kind = [string]$key.GetValueKind($name)
                data = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            }
        }
        $values
    } finally { $key.Dispose() }
}

function Get-OwnedStoppedService {
    param([string]$Marker, [string]$Image)
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='ClassMeshService'"
    if ($null -eq $service -or $service.DisplayName -cne $Marker -or $service.Description -cne $Marker -or
        $service.PathName -cne $Image -or $service.StartMode -ne 'Disabled' -or
        $service.State -ne 'Stopped' -or $service.ProcessId -ne 0 -or $service.StartName -ne 'LocalSystem') {
        throw 'Expected the run-owned stopped/disabled ClassMeshService fixture'
    }
    $service
}

function Test-StudentServiceRefusal {
    param([array]$Cases, [string[]]$ProductCodes, [string[]]$Packages)
    $name = 'ClassMeshService'
    $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $serviceKey)) {
        throw 'Refusing to modify a pre-existing ClassMeshService'
    }
    $marker = "ClassMesh hosted installer fixture $([guid]::NewGuid())"
    $image = '"' + (Join-Path $env:windir 'System32\where.exe') + '" /?'
    $created = New-Service -Name $name -DisplayName $marker -Description $marker -BinaryPathName $image -StartupType Disabled
    try {
        $snapshot = {
            $service = Get-OwnedStoppedService $marker $image
            [ordered]@{
                files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | Sort-Object FullName |
                    ForEach-Object { Get-MvpFileEvidence $_.FullName $_.FullName })
                packages = @($Packages | ForEach-Object { Get-MvpFileEvidence $_ $_ })
                products = @($ProductCodes | ForEach-Object {
                    [ordered]@{ id = $_; registry = Get-RegistryFixtureEvidence (Join-Path $arpRoot $_) }
                })
                service = $service | Select-Object Name,DisplayName,Description,PathName,StartMode,StartName,State,ProcessId
                service_registry = Get-RegistryFixtureEvidence $serviceKey
            }
        }
        foreach ($case in $Cases) {
            $before = & $snapshot
            Invoke-InstallerFixture $case.action $case.target $case.log 1603
            $reason = 'ClassMeshService is already registered. Use the approved Service retirement procedure before any Student MSI change.'
            $diagnostic = Get-Content -LiteralPath (Join-Path $LogDir "$($case.log).log") -Raw
            if (-not $diagnostic.Contains($reason, [StringComparison]::Ordinal)) {
                throw "$($case.log) did not report the registered-Service refusal"
            }
            if ($diagnostic -match '(?im)^Action start .*: InstallInitialize\.') {
                throw "$($case.log) entered the installation transaction"
            }
            $after = & $snapshot
            if (($before | ConvertTo-Json -Depth 9 -Compress) -cne ($after | ConvertTo-Json -Depth 9 -Compress)) {
                throw "$($case.log) changed install files, MSI packages, product registrations or Service metadata"
            }
            Write-MvpNewJson ([ordered]@{
                operation = $case.log; exit_code = 1603; reason = $reason; before = $before; after = $after
            }) (Join-Path $LogDir "$($case.log).json")
            Write-Host "student_service_guard=$($case.log) exit=1603 files_unchanged=true products_unchanged=true service_unchanged=true"
        }
    } finally {
        $created.Dispose()
        $null = Get-OwnedStoppedService $marker $image
        Remove-Service -Name $name
        if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $serviceKey)) {
            throw 'Owned Student MSI Service fixture survived cleanup'
        }
        Write-Host 'student_service_guard_cleanup=verified'
    }
}

function Test-InstalledTeacherStartup {
    param([string]$Executable)
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $admin = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    } finally { $identity.Dispose() }

    $session = (Get-Process -Id $PID).SessionId
    foreach ($mode in 'default','check-live') {
        $stdout = Join-Path $LogDir "teacher-$mode.stdout.log"
        $stderr = Join-Path $LogDir "teacher-$mode.stderr.log"
        $options = @{FilePath=$Executable; PassThru=$true; RedirectStandardOutput=$stdout; RedirectStandardError=$stderr}
        if ($mode -ceq 'check-live') { $options.ArgumentList = '--check-live' }
        # Read this owned process's exit status without carrying the intentional
        # failure into the outer Actions shell.
        $diagnosticProcess = Start-Process @options
        try {
            if (-not $diagnosticProcess.WaitForExit(10000)) { throw "Installed Teacher $mode did not exit" }
            $output = @(Get-Content -LiteralPath $stdout -Raw; Get-Content -LiteralPath $stderr -Raw)
            if ($diagnosticProcess.ExitCode -ne 3 -or ($output -join ' ') -notmatch 'installed Teacher policy unavailable') {
                throw "Installed Teacher $mode gave an unexpected result: $($diagnosticProcess.ExitCode) $output"
            }
            Write-Host "installed_teacher_mode=$mode exit=3 session=$session administrator_token=$admin"
        } finally {
            if (-not $diagnosticProcess.HasExited) {
                $diagnosticProcess.Kill()
                if (-not $diagnosticProcess.WaitForExit(5000)) { throw 'Owned Teacher diagnostic process did not exit' }
            }
            $diagnosticProcess.Dispose()
        }
    }

    if ($session -eq 0 -or -not [Environment]::UserInteractive) {
        Write-Host "installed_teacher_offline_gui=not_measured session=$session reason=no_interactive_desktop"
        return
    }
    foreach ($cycle in 1..2) {
        $stdout = Join-Path $LogDir "teacher-offline-$cycle.stdout.log"
        $stderr = Join-Path $LogDir "teacher-offline-$cycle.stderr.log"
        $process = Start-Process -FilePath $Executable -ArgumentList '--offline' -PassThru `
            -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        try {
            $deadline = [Diagnostics.Stopwatch]::StartNew()
            $responsiveSince = $null
            $observed = $false
            do {
                $process.Refresh()
                if ($process.HasExited) {
                    $diagnostic = Get-Content -LiteralPath $stderr -Raw
                    $unsupportedRenderer = 'Error: OpenGL(PainterError("egui_glow requires opengl 2.0+. "))'
                    if ($process.ExitCode -eq 1 -and $null -ne $diagnostic -and
                        $diagnostic.Trim() -ceq $unsupportedRenderer) {
                        # Preserve the observed early exit and stderr in the fixture logs.
                        # This guest has no qualified desktop renderer. All other exits
                        # and window failures still fail the installer qualification.
                        Write-Host "installed_teacher_offline_gui=blocked exit=1 reason=requires_opengl_2 session=$session administrator_token=$admin"
                        Write-Host $diagnostic.Trim()
                        return
                    }
                    throw "Installed Teacher offline exited during startup: $($process.ExitCode) $diagnostic"
                }
                try {
                    $responsive = $process.SessionId -eq $session -and
                        $process.MainWindowHandle -ne [IntPtr]::Zero -and
                        $process.MainWindowTitle -ceq 'ClassMesh Teacher' -and $process.Responding
                } catch {
                    if (-not $process.HasExited) { throw }
                    # Let the next iteration report the real process exit and stderr.
                    continue
                }
                if ($responsive) {
                    $elapsed = $deadline.ElapsedMilliseconds
                    if ($null -eq $responsiveSince) { $responsiveSince = $elapsed }
                    # winit can create a window before eframe finishes setting up its painter.
                    if ($elapsed - $responsiveSince -ge 1000) {
                        $observed = $true
                        break
                    }
                } else { $responsiveSince = $null }
                Start-Sleep -Milliseconds 100
            } while ($deadline.ElapsedMilliseconds -lt 10000)
            if (-not $observed) {
                throw 'Installed Teacher offline window did not respond in the runner session'
            }
            if (-not $process.CloseMainWindow() -or -not $process.WaitForExit(10000) -or $process.ExitCode -ne 0) {
                throw 'Installed Teacher offline window did not shut down cleanly'
            }
            Write-Host "installed_teacher_offline_gui=responsive_and_closed cycle=$cycle session=$session administrator_token=$admin"
        } finally {
            if (-not $process.HasExited) {
                $process.Kill()
                if (-not $process.WaitForExit(5000)) { throw 'Owned Teacher process did not exit' }
            }
            $process.Dispose()
        }
    }
}

function Test-OrdinaryTeacherStartup {
    param([string]$Executable)
    $name = 'cm_' + [guid]::NewGuid().ToString('N').Substring(0, 16)
    $password = ConvertTo-SecureString ('Aa1!' + [Convert]::ToBase64String(
        [Security.Cryptography.RandomNumberGenerator]::GetBytes(32))) -AsPlainText -Force
    $user = $null
    $task = $null
    $scratch = $null
    try {
        $user = New-LocalUser -Name $name -Password $password -Description 'ClassMesh hosted Teacher startup fixture'
        $scratch = (New-Item -ItemType Directory -Path (Join-Path $env:ProgramData "$name-teacher-probe")).FullName
        $report = Join-Path $scratch 'probe.log'
        $acl = Get-Acl -LiteralPath $scratch
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $user.SID, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        Set-Acl -LiteralPath $scratch -AclObject $acl
        $probe = @'
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $admin = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($admin -or $identity.User.Value -cne '__SID__') { throw 'Expected the ordinary fixture account' }
} finally { $identity.Dispose() }
$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
$image = '__EXE__'
Write-Output "ordinary_teacher_token_verified=true session=$session administrator_token=false"
if (-not $image) { return }
foreach ($mode in 'default', 'check-live') {
    $info = [Diagnostics.ProcessStartInfo]::new($image)
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    if ($mode -ceq 'check-live') { $info.Arguments = '--check-live' }
    $app = [Diagnostics.Process]::Start($info)
    try {
        $stdout = $app.StandardOutput.ReadToEndAsync()
        $stderr = $app.StandardError.ReadToEndAsync()
        if (-not $app.WaitForExit(10000)) { throw "Ordinary Teacher $mode did not exit" }
        $diagnostic = $stdout.GetAwaiter().GetResult() + $stderr.GetAwaiter().GetResult()
        if ($app.ExitCode -ne 3 -or $diagnostic -notmatch 'installed Teacher policy unavailable') {
            throw "Unexpected ordinary Teacher $mode result. Exit $($app.ExitCode). $diagnostic"
        }
        Write-Output "ordinary_teacher_mode=$mode exit=3 session=$session administrator_token=false"
        Write-Output $diagnostic.Trim()
    } finally {
        if (-not $app.HasExited) { $app.Kill(); $null = $app.WaitForExit(5000) }
        $app.Dispose()
    }
}
'@
        $probe = $probe.Replace('__SID__', $user.SID.Value).Replace('__EXE__', $Executable.Replace("'", "''"))
        $probe = "& { $probe$([Environment]::NewLine)} *> '$($report.Replace("'", "''"))'"
        $command = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
        $shell = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $action = New-ScheduledTaskAction -Execute $shell -Argument "-NoProfile -NonInteractive -EncodedCommand $command" -WorkingDirectory $scratch
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::FromMinutes(1)) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        $trigger = New-ScheduledTaskTrigger -Once -At ([DateTime]::Now.AddSeconds(8))
        $credential = [pscredential]::new("$env:COMPUTERNAME\$name", $password)
        # The hosted job's session rejects alternate credentials through
        # CreateProcessWithLogonW. Use Task Scheduler's batch logon.
        $registration = @{
            TaskName = "$name-teacher-probe"; Action = $action; Settings = $settings; RunLevel = 'Limited'; Trigger = $trigger
            User = $credential.UserName; Password = $credential.GetNetworkCredential().Password
        }
        try { $task = Register-ScheduledTask @registration }
        finally { $registration.Remove('Password') }
        $baseline = Get-ScheduledTaskInfo -InputObject $task
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        do {
            Start-Sleep -Milliseconds 250
            $result = Get-ScheduledTaskInfo -InputObject $task
            $state = (Get-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath).State
            if ($result.LastRunTime -ne $baseline.LastRunTime -and $state -eq 'Ready') { break }
        } while ($deadline.Elapsed.TotalSeconds -lt 45)
        $output = if ([IO.File]::Exists($report)) { [IO.File]::ReadAllText($report) } else { '' }
        if ($result.LastRunTime -eq $baseline.LastRunTime -or $state -ne 'Ready' -or
            $result.LastTaskResult -ne 0 -or $output -notmatch 'ordinary_teacher_token_verified=true') {
            $taskName = $task.TaskPath + $task.TaskName
            Get-WinEvent -FilterHashtable @{
                LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Data = $taskName
            } -ErrorAction SilentlyContinue | Select-Object -First 10 Id, Message | Out-Host
            throw "Ordinary Teacher task failed. State $state result $($result.LastTaskResult). $output"
        }
        if ($Executable -and ($output -notmatch 'ordinary_teacher_mode=default exit=3' -or
            $output -notmatch 'ordinary_teacher_mode=check-live exit=3')) {
            throw 'Ordinary Teacher startup diagnostics were incomplete'
        }
        Write-Host $output.Trim()
    } finally {
        if ($null -ne $task) {
            Stop-ScheduledTask -InputObject $task
            Unregister-ScheduledTask -InputObject $task -Confirm:$false
            if (Get-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue) {
                throw 'Owned Teacher task survived cleanup'
            }
        }
        if ($null -ne $scratch) {
            if ([IO.File]::Exists($report)) {
                Copy-Item -LiteralPath $report -Destination (Join-Path $LogDir 'teacher-ordinary.log')
                [IO.File]::Delete($report)
            }
            [IO.Directory]::Delete($scratch, $false)
        }
        $password.Dispose()
        if ($null -ne $user) {
            $profile = Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$($user.SID.Value)'"
            if ($null -ne $profile) { Remove-CimInstance -InputObject $profile }
            Remove-LocalUser -SID $user.SID
            if ((Get-LocalUser -SID $user.SID -ErrorAction SilentlyContinue) -or
                (Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$($user.SID.Value)'")) {
                throw 'Owned Teacher account or profile survived cleanup'
            }
            Write-Host 'ordinary_teacher_account_and_task_cleanup=verified'
        }
    }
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

$products = @()
$brokenPackages = @()
$sharedCanary = Join-Path $root 'outside-role-ownership.txt'
try {
    $null = New-Item -ItemType Directory -Path $root
    [IO.File]::WriteAllText($sharedCanary, 'shared parent fixture')
    foreach ($role in 'Teacher','Student') {
        $label = $role.ToLowerInvariant()
        $packageName = "ClassMesh$role-x64.msi"
        $package = (Get-Item -LiteralPath (Join-Path $PackageDir $packageName)).FullName
        $upgrade = (Get-Item -LiteralPath (Join-Path $UpgradeDir $packageName)).FullName
        $broken = Join-Path ([IO.Path]::GetTempPath()) ("ClassMesh-failed-upgrade-$([guid]::NewGuid()).msi")
        $brokenPackages += $broken
        $oldProduct = '{' + $first.product_codes.$role + '}'
        $nextProduct = '{' + $second.product_codes.$role + '}'
        $products += @($oldProduct, $nextProduct)
        $roleDir = Join-Path $root $role

        $null = New-Item -ItemType Directory -Path $roleDir
        $canary = Join-Path $roleDir 'unowned.txt'
        [IO.File]::WriteAllText($canary, 'fixture')
        try {
            Invoke-InstallerFixture /i $package "$label-unowned-role" 1603
            if ([IO.File]::ReadAllText($canary) -cne 'fixture') { throw 'Unowned path was changed' }
        } finally {
            Remove-Item -LiteralPath $canary
            [IO.Directory]::Delete($roleDir, $false)
        }

        if ($role -ceq 'Student') {
            # The clean hosted Preview MSI must fail through the real native API.
            $unsignedRejected = $false
            try {
                Assert-StableAuthenticodeEvidence (Get-AuthenticodeSignature -LiteralPath $package) ('a' * 64) ('b' * 64) $packageName
            } catch {
                if ($_.Exception.Message -notlike 'Stable package embedded Authenticode signature rejected:*') { throw }
                $unsignedRejected = $true
            }
            if (-not $unsignedRejected) { throw 'Stable Authenticode unexpectedly accepted unsigned Preview MSI' }
            Write-Host 'stable_authenticode_native_unsigned_msi_rejected=true'
            $freshRefusal = @{action='/i'; target=$package; log='student-service-fresh'}
            Test-StudentServiceRefusal @($freshRefusal) $products @($package, $upgrade)
        }
        Invoke-InstallerFixture /i $package "$label-fresh"
        Assert-InstalledProduct $first $role
        if ($role -ceq 'Student') {
            Test-StudentServiceRefusal @(
                @{action='/famus'; target=$oldProduct; log='student-service-repair'}
                @{action='/i'; target=$upgrade; log='student-service-upgrade'}
                @{action='/x'; target=$oldProduct; log='student-service-uninstall'}
            ) $products @($package, $upgrade)
        }
        if ($role -ceq 'Teacher') {
            foreach ($shortcut in $shortcuts) {
                if (-not (Test-Path -LiteralPath $shortcut -PathType Leaf)) { throw "Missing shortcut: $shortcut" }
            }
        }
        # Remove every owned binary so repair proves each payload is restored.
        foreach ($file in Get-ChildItem -LiteralPath $roleDir -Filter '*.exe' -File) {
            Remove-Item -LiteralPath $file.FullName
        }
        Invoke-InstallerFixture /famus $oldProduct "$label-repair"
        Assert-InstalledProduct $first $role

        New-RollbackFixture $upgrade $broken
        Invoke-InstallerFixture /i $broken "$label-failed-upgrade" 1603
        $failedLog = Get-Content -LiteralPath (Join-Path $LogDir "$label-failed-upgrade.log") -Raw
        if ($failedLog -notmatch 'RemoveExistingProducts' -or $failedLog -notmatch 'ClassMesh rollback fixture') {
            throw "$role upgrade did not reach the intentional rollback trigger"
        }
        Assert-InstalledProduct $first $role
        if (Test-Path -LiteralPath (Join-Path $arpRoot $nextProduct)) { throw 'Failed version survived rollback' }

        Invoke-InstallerFixture /i $upgrade "$label-upgrade"
        Assert-InstalledProduct $second $role
        if (Test-Path -LiteralPath (Join-Path $arpRoot $oldProduct)) { throw 'Earlier version survived upgrade' }
        Invoke-InstallerFixture /i $package "$label-downgrade" 1603
        Assert-InstalledProduct $second $role

        if (Get-Service ClassMeshService -ErrorAction SilentlyContinue) { throw 'MSI unexpectedly registered an SCM service' }
    }
    if ($CheckTeacherStartup) {
        # Run after both role lifecycles have independently exercised repair, rollback
        # and upgrade. Use the verified installed Teacher binary from the upgrade.
        Assert-InstalledProduct $second 'Teacher'
        $teacher = Join-Path $root 'Teacher/classmesh-teacher-ui.exe'
        Write-Host "installed_teacher_executable_sha256=$((Get-FileHash -LiteralPath $teacher -Algorithm SHA256).Hash.ToLowerInvariant())"
        Test-OrdinaryTeacherStartup $teacher
        Test-InstalledTeacherStartup $teacher
    } else {
        # The early PE fixture has no Teacher application. Prove that the
        # same native account launcher and cleanup work before building it.
        Test-OrdinaryTeacherStartup
    }
    Invoke-InstallerFixture /x ('{' + $second.product_codes.Student + '}') student-uninstall
    Invoke-InstallerFixture /x ('{' + $second.product_codes.Teacher + '}') teacher-uninstall

    $removed = @(Join-Path $root 'Teacher'; Join-Path $root 'Student')
    $removed += @($products | ForEach-Object { Join-Path $arpRoot $_ })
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
    foreach ($product in $products) {
        if (Test-Path -LiteralPath (Join-Path $arpRoot $product)) {
            Invoke-InstallerFixture /x $product "cleanup-$product"
        }
    }
    foreach ($broken in $brokenPackages) {
        if (Test-Path -LiteralPath $broken) { Remove-Item -LiteralPath $broken }
    }
}
