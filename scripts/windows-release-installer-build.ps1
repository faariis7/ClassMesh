function New-WindowsRoleMsis {
    param([string]$Wix, [string]$Source, [string]$Out, [string]$Channel,
        [string]$Version, [version]$Minimum, $Payloads)
    $productCodes = [ordered]@{}
    foreach ($role in @('Teacher','Student')) {
        $profile = Get-InstallerRoleProfile $Channel $role
        $productCode = Get-InstallerProductCode $profile.UpgradeCode $Version
        $productCodes[$role] = $productCode
        $buildArgs = @('build', '-arch', 'x64', '-d', "Role=$role",
            '-d', "Label=$($profile.Label)", '-d', "InstallRoot=$($profile.InstallRoot)",
            '-d', "Version=$Version", '-d', "UpgradeCode=$($profile.UpgradeCode)",
            '-d', "ProductCode=$productCode", '-d', "MinimumVcRuntime=$minimum")
        foreach ($key in $payloads.Keys) { $buildArgs += @('-d', "$key=$($payloads[$key])") }
        $package = Join-Path $out "ClassMesh$role-x64.msi"
        & $Wix @buildArgs $Source -out $package | Out-Host
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $package -PathType Leaf)) {
            throw "WiX failed to build the $role MSI"
        }
        Remove-Item -LiteralPath ([IO.Path]::ChangeExtension($package, '.wixpdb')) -ErrorAction SilentlyContinue
    }
    $productCodes
}
