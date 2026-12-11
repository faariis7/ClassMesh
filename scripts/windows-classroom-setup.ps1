[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Teacher','Student')][string]$Role,
    [ValidateSet('Request','Prepare','PlanTeacherPolicy','QualifyService','Check')][string]$Step = 'Check',
    [ValidateSet('Preview','Stable')][string]$Channel = 'Preview',
    [string]$DisplayName = $env:COMPUTERNAME,
    [string]$Request, [string]$ApprovedResult, [string[]]$TrustRoot,
    [string]$ApprovedTeacherRequest, [string]$ApprovedTeacherResult,
    [string[]]$ApprovedTeacherTrustRoot, [switch]$AllowTeacherMessage,
    [uint64]$Epoch, [string]$TeacherPolicy, [string]$ApprovedStudentRuntime,
    [string]$ExpectedServiceSha256, [string]$ExpectedProvisionSha256, [string]$ExpectedWorkerSha256,
    [string]$TrustedSignerThumbprint, [switch]$SecurityReviewApproved, [switch]$DisposableVmApproved,
    [ValidateRange(0,120)][int]$QualificationWindowSeconds = 0
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess) {
    throw 'Run setup from a 64-bit PowerShell session on Windows.'
}

function Get-SetupFile([string]$Path, [string]$Label) {
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label is missing. Provide the exact approved file for this device."
    }
    (Get-Item -LiteralPath $Path).FullName
}

function Get-RootArguments([string[]]$Paths) {
    if ($Paths.Count -lt 1 -or $Paths.Count -gt 16) {
        throw 'Provide 1 to 16 independently approved enrollment CA files.'
    }
    foreach ($path in $Paths) {
        '--trust-root'
        Get-SetupFile $path 'Enrollment CA'
    }
}

function Invoke-SetupTool([string]$Path, [string[]]$Arguments, [string]$Recovery) {
    $tool = Get-SetupFile $Path 'ClassMesh setup tool'
    & $tool @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$([IO.Path]::GetFileName($tool)) exited with code ${LASTEXITCODE}. $Recovery"
    }
}

$folder = if ($Channel -eq 'Preview') { 'ClassMesh Preview' } else { 'ClassMesh' }
$programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$installed = Join-Path $programFiles "$folder\$Role"
$identityRole = if ($Role -eq 'Teacher') { 'teacher' } else { 'student-device' }

if ($Step -eq 'Request') {
    if ([string]::IsNullOrWhiteSpace($Request) -or (Test-Path -LiteralPath $Request)) {
        throw 'Choose a new local .pb path for -Request. Send the resulting request to the enrollment authority.'
    }
    Invoke-SetupTool (Join-Path $PSScriptRoot 'classmesh-enrollment-request.exe') @(
        '--role', $identityRole, '--display-name', $DisplayName, '--output', $Request
    ) 'Check the display name, output directory and machine-key permissions.'
    Write-Host 'Send the request file to your enrollment authority and keep it for Prepare.'
    return
}

if ($Step -eq 'Check') {
    if ($Role -eq 'Teacher') {
        Invoke-SetupTool (Join-Path $installed 'classmesh-teacher-ui.exe') @('--check-live') (
            'Run this in the designated Teacher Windows account. Check the approved roster, Student address, Service and interactive Student sign-in.'
        )
        return
    }
    $service = Get-Service -Name 'ClassMeshService' -ErrorAction SilentlyContinue
    if ($null -ne $service -and $service.Status -eq 'Running') {
        Write-Host 'Student Service reports Running. Sign in on Student and run Teacher Check for authenticated QUIC and command capability.'
        return
    }
    if ($null -ne $service -and $service.Status -ne 'Stopped') {
        throw "Student Service reports $($service.Status). Wait for it to finish transitioning, then rerun Check."
    }
    Invoke-SetupTool (Join-Path $installed 'classmesh-trusted-provision.exe') @('--verify-startup') (
        'Use the approved procedure to publish the exact Student enrollment and runtime configuration.'
    )
    throw 'Student startup configuration verified offline. Use the approved SCM procedure to register and start the Student Service.'
}

if ($Step -eq 'QualifyService') {
    if ($Role -ne 'Student') { throw 'QualifyService applies only to the Student role.' }
    $approval = @{
        Mode = 'Run'
        ServiceExe = Join-Path $installed 'classmesh-service.exe'
        TrustedProvisionExe = Join-Path $installed 'classmesh-trusted-provision.exe'
        ExpectedServiceSha256 = $ExpectedServiceSha256
        ExpectedProvisionSha256 = $ExpectedProvisionSha256
        ExpectedWorkerSha256 = $ExpectedWorkerSha256
        TrustedSignerThumbprint = $TrustedSignerThumbprint
        SecurityReviewApproved = $SecurityReviewApproved
        DisposableVmApproved = $DisposableVmApproved
        QualificationWindowSeconds = $QualificationWindowSeconds
    }
    & (Join-Path $PSScriptRoot 'mvp-service-scm-guarded.ps1') @approval
    return
}

if ($Step -eq 'PlanTeacherPolicy') {
    if ($Role -ne 'Teacher') { throw 'PlanTeacherPolicy applies only to the Teacher role.' }
    if ($Epoch -eq 0) { throw 'Provide the approved positive policy epoch with -Epoch.' }
    $policy = Get-SetupFile $TeacherPolicy 'Approved Teacher policy JSON'
    Invoke-SetupTool (Join-Path $PSScriptRoot 'classmesh-teacher-policy.exe') @(
        'plan', "$Epoch", $policy
    ) 'Check the roster signature and freshness, Teacher CNG key, and Student endpoint.'
    Write-Host 'Teacher policy candidate validated. Publish it through the approved Teacher policy procedure, then run Check as the designated Teacher account.'
    return
}

$requestFile = Get-SetupFile $Request 'Original enrollment request'
$resultFile = Get-SetupFile $ApprovedResult 'Signed enrollment result'
$rootArguments = @(Get-RootArguments @($TrustRoot))
$enrollment = @('--request', $requestFile, '--result', $resultFile) + $rootArguments

if ($Role -eq 'Student') {
    if ($Epoch -eq 0) { throw 'Provide the approved positive policy epoch with -Epoch.' }
    $teacherRequest = Get-SetupFile $ApprovedTeacherRequest 'Approved Teacher enrollment request'
    $teacherResult = Get-SetupFile $ApprovedTeacherResult 'Approved Teacher enrollment result'
    $teacherRoots = @(Get-RootArguments @($ApprovedTeacherTrustRoot))
    $runtime = Get-SetupFile $ApprovedStudentRuntime 'Approved Student control configuration JSON'
    $stage = Join-Path $env:TEMP ('ClassMesh-Student-Stage-' + [Guid]::NewGuid().ToString('N'))
}

$identityDir = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('ClassMesh-Identity-' + [Guid]::NewGuid().ToString('N')))
$identity = Join-Path $identityDir.FullName 'machine-identity.json'
Invoke-SetupTool (Join-Path $PSScriptRoot 'classmesh-enrollment-install.exe') (
    @('--role', $identityRole, '--identity-output', $identity) + $enrollment
) 'Use the original device request, matching signed result and independently approved CA.'

if ($Role -eq 'Teacher') {
    Write-Host "Verified Teacher identity export: $identity"
    Write-Host 'Use the identity export to prepare the approved Teacher policy, then run PlanTeacherPolicy.'
    return
}

Invoke-SetupTool (Join-Path $PSScriptRoot 'classmesh-student-authorization-init.exe') (
    @('--output-dir', $stage) + $enrollment
) 'Check the signed Student role and explicit enrollment CA.'
$authorization = Join-Path $stage 'state\authorization.json'
$teacherGrant = @('--request', $teacherRequest, '--result', $teacherResult, '--authorization', $authorization) + $teacherRoots
if ($AllowTeacherMessage) { $teacherGrant += '--allow-teacher-message' }
Invoke-SetupTool (Join-Path $PSScriptRoot 'classmesh-student-authorize-teacher.exe') $teacherGrant (
    'Use the approved Teacher enrollment, role and issuer for this classroom.'
)
Invoke-SetupTool (Join-Path $installed 'classmesh-trusted-provision.exe') @(
    '--preflight', "$Epoch", $authorization, $identity, $runtime
) 'Check the approved Student runtime configuration and local CNG machine key.'
Write-Host "Validated student inputs for protected provisioning: $authorization | $identity | $runtime"
Write-Host 'Publish the reviewed inputs and use the approved SCM procedure. Sign in on Student, then run Check.'
