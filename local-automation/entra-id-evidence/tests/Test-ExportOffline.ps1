<#
.SYNOPSIS
    Offline smoke test for Export-EntraIdEvidence.ps1. Synthetic data only, no Graph calls.

.DESCRIPTION
    Replaces every Microsoft Graph cmdlet the export uses with a local stub that returns
    synthetic *.example data, then runs the export twice:
      1. as a tenant with Entra ID P1 or P2 (all steps succeed)
      2. as an Entra ID Free tenant (sign-in activity, MFA report and Conditional Access fail)
    and checks the files, columns, skipped steps and SHA-256 manifest.

    Needs PowerShell 7. The Graph modules are not needed: a throwaway module folder with
    empty manifests satisfies the module check.

.EXAMPLE
    pwsh ./tests/Test-ExportOffline.ps1
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script = Join-Path (Split-Path $PSScriptRoot -Parent) 'Export-EntraIdEvidence.ps1'
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("entra-evidence-test-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null

# Empty module manifests so the "module installed" check passes without the real modules.
$modRoot = Join-Path $work 'modules'
foreach ($m in 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Users', 'Microsoft.Graph.Groups',
               'Microsoft.Graph.Identity.SignIns', 'Microsoft.Graph.Identity.DirectoryManagement',
               'Microsoft.Graph.Reports') {
    $d = Join-Path $modRoot "$m/0.0.1"
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    New-ModuleManifest -Path (Join-Path $d "$m.psd1") -ModuleVersion '0.0.1'
}
$env:PSModulePath = $modRoot + [System.IO.Path]::PathSeparator + $env:PSModulePath

$global:PremiumTenant = $true
$global:GraphCalls = [System.Collections.Generic.List[string]]::new()

function global:Connect-MgGraph { param($Scopes, $TenantId, [switch]$NoWelcome) $global:GraphCalls.Add('Connect-MgGraph') }
function global:Disconnect-MgGraph { $global:GraphCalls.Add('Disconnect-MgGraph') }
function global:Get-MgContext { [pscustomobject]@{ TenantId = '00000000-0000-4000-8000-00000000000t'; Account = 'tester@lab.example'; Scopes = @('User.Read.All', 'Directory.Read.All') } }
# Real Graph cmdlets report a 403 as a NON-terminating error and ignore the script's
# $ErrorActionPreference (seen on a real Entra ID Free tenant, Dec 28, 2026). They stop
# only when the call itself says -ErrorAction Stop. These stubs behave the same way.
function global:Write-GraphError([string]$Message, $Bound) {
    if ($Bound.ContainsKey('ErrorAction') -and "$($Bound['ErrorAction'])" -eq 'Stop') { throw $Message }
    Write-Error $Message -ErrorAction Continue
}
function global:Get-MgUser {
    [CmdletBinding()] param([switch]$All, $Property)
    $global:GraphCalls.Add('Get-MgUser')
    if ($Property -contains 'signInActivity' -and -not $global:PremiumTenant) { Write-GraphError 'Tenant is not a B2C tenant and does not have premium license (403)' $PSBoundParameters; return }
    $sia = if ($global:PremiumTenant) { [pscustomobject]@{ LastSignInDateTime = '2026-11-28T09:00:00Z'; LastNonInteractiveSignInDateTime = $null } } else { $null }
    [pscustomobject]@{ id = 'u1'; displayName = 'GA One'; userPrincipalName = 'ga.one@lab.example'; userType = 'Member'; accountEnabled = $true
        createdDateTime = '2026-01-05'; employeeId = $null; employeeType = $null; jobTitle = $null; department = $null; companyName = $null
        onPremisesSyncEnabled = $null; SignInActivity = $sia }
}
function global:Get-MgReportAuthenticationMethodUserRegistrationDetail {
    [CmdletBinding()] param([switch]$All)
    if (-not $global:PremiumTenant) { Write-GraphError 'Tenant is not a B2C tenant and does not have premium license (403)' $PSBoundParameters; return }
    [pscustomobject]@{ Id = 'u1'; UserPrincipalName = 'ga.one@lab.example'; UserType = 'member'; IsAdmin = $true; IsMfaRegistered = $true; MethodsRegistered = @('fido2') }
}
function global:Get-MgIdentityConditionalAccessPolicy {
    [CmdletBinding()] param([switch]$All)
    if (-not $global:PremiumTenant) { Write-GraphError 'Tenant is not a B2C tenant and does not have premium license (403)' $PSBoundParameters; return }
    [pscustomobject]@{ DisplayName = 'Require MFA for admins'; Conditions = [pscustomobject]@{ Users = [pscustomobject]@{ IncludeGroups = @('g1') } } }
}
# Set to a cmdlet name to make that call fail with a non-terminating 403, like a throttled
# or under-privileged real call. The run must then stop, not write partial evidence.
$global:FailCmdlet = ''
function global:Get-MgGroup {
    [CmdletBinding()] param($GroupId)
    if ($global:FailCmdlet -eq 'Get-MgGroup') { Write-GraphError 'Forbidden (403)' $PSBoundParameters; return }
    [pscustomobject]@{ DisplayName = 'Lab admins' }
}
function global:Get-MgGroupMember {
    [CmdletBinding()] param($GroupId, [switch]$All)
    if ($global:FailCmdlet -eq 'Get-MgGroupMember') { Write-GraphError 'Forbidden (403)' $PSBoundParameters; return }
    [pscustomobject]@{ id = 'u1'; AdditionalProperties = @{ userPrincipalName = 'ga.one@lab.example'; '@odata.type' = '#microsoft.graph.user' } }
}
function global:Get-MgDirectoryRole {
    [CmdletBinding()] param([switch]$All)
    if ($global:FailCmdlet -eq 'Get-MgDirectoryRole') { Write-GraphError 'Forbidden (403)' $PSBoundParameters; return }
    [pscustomobject]@{ Id = 'r1'; DisplayName = 'Global Administrator' }
}
function global:Get-MgDirectoryRoleMember {
    [CmdletBinding()] param($DirectoryRoleId, [switch]$All)
    if ($global:FailCmdlet -eq 'Get-MgDirectoryRoleMember') { Write-GraphError 'Forbidden (403)' $PSBoundParameters; return }
    [pscustomobject]@{ id = 'u1'; AdditionalProperties = @{ userPrincipalName = 'ga.one@lab.example'; '@odata.type' = '#microsoft.graph.user' } }
    [pscustomobject]@{ id = 'sp1'; AdditionalProperties = @{ '@odata.type' = '#microsoft.graph.servicePrincipal' } }
}

$failures = 0
function Check([bool]$ok, [string]$what) {
    if ($ok) { Write-Host "PASS  $what" } else { Write-Host "FAIL  $what"; $script:failures++ }
}

try {
    foreach ($premium in $true, $false) {
        $global:PremiumTenant = $premium
        $global:GraphCalls.Clear()
        $label = if ($premium) { 'P1/P2 tenant' } else { 'Free tenant' }
        $out = Join-Path $work ("out-" + $label.Replace('/', '').Replace(' ', '-'))
        New-Item -ItemType Directory -Path $out | Out-Null
        & $script -OutputPath $out -WarningAction SilentlyContinue -ErrorAction SilentlyContinue | Out-Null
        $run = Get-ChildItem -LiteralPath $out -Directory | Select-Object -First 1
        $names = (Get-ChildItem -LiteralPath $run.FullName -File).Name
        $summary = Get-Content (Join-Path $run.FullName 'summary.json') -Raw | ConvertFrom-Json

        Check ($names -contains 'entra-users.csv' -and $names -contains 'entra-admin-roles.csv') "$label`: users and roles exported"
        Check (@(Import-Csv (Join-Path $run.FullName 'entra-users.csv')).Count -eq 1) "$label`: user list is not empty"
        $roles = Import-Csv (Join-Path $run.FullName 'entra-admin-roles.csv')
        Check (($roles[0].PSObject.Properties.Name -join ',') -eq 'role,id,upn,type') "$label`: role export has role,id,upn,type"
        Check (($roles | Where-Object type -eq '#microsoft.graph.servicePrincipal').Count -eq 1) "$label`: service principal member typed"
        Check ($global:GraphCalls[-1] -eq 'Disconnect-MgGraph') "$label`: disconnects at the end"

        $manifest = Get-Content (Join-Path $run.FullName 'manifest-sha256.txt')
        $okHash = $true
        foreach ($line in $manifest) {
            $hash, $file = $line -split '  ', 2
            if ((Get-FileHash -LiteralPath (Join-Path $run.FullName $file) -Algorithm SHA256).Hash.ToLower() -ne $hash) { $okHash = $false }
        }
        Check $okHash "$label`: manifest hashes match"

        if ($premium) {
            Check ($names -contains 'entra-mfa-registration.csv' -and $names -contains 'ca-policies-all.json') "$label`: MFA and CA exported"
            Check (@($summary.skipped_steps).Count -eq 0) "$label`: nothing skipped"
            Check ($summary.users_with_last_sign_in -eq 1) "$label`: sign-in activity captured"
        }
        else {
            Check (-not ($names -contains 'entra-mfa-registration.csv')) "$label`: MFA report skipped"
            Check ((@($summary.skipped_steps) -join ',') -eq 'signInActivity,mfa-registration,conditional-access') "$label`: skipped steps recorded"
        }
    }

    # A failure in a step the evidence depends on (groups, roles) must stop the run:
    # no summary, no manifest, no "run complete", and still disconnect.
    $global:PremiumTenant = $true
    foreach ($fail in 'Get-MgGroup', 'Get-MgGroupMember', 'Get-MgDirectoryRole', 'Get-MgDirectoryRoleMember') {
        $global:FailCmdlet = $fail
        $global:GraphCalls.Clear()
        $out = Join-Path $work "out-fail-$fail"
        New-Item -ItemType Directory -Path $out | Out-Null
        $stopped = $false
        try { & $script -OutputPath $out -WarningAction SilentlyContinue -ErrorAction SilentlyContinue | Out-Null } catch { $stopped = $true }
        $run = Get-ChildItem -LiteralPath $out -Directory | Select-Object -First 1
        $hasSummary = $run -and (Test-Path (Join-Path $run.FullName 'summary.json'))
        Check ($stopped -and -not $hasSummary) "$fail failure: run stops, no summary written"
        Check ($global:GraphCalls[-1] -eq 'Disconnect-MgGraph') "$fail failure: still disconnects"
    }
    $global:FailCmdlet = ''

    # Output guard: refuses the toolkit folder before any Graph call.
    $global:GraphCalls.Clear()
    $refused = $false
    try { & $script -OutputPath (Join-Path $PSScriptRoot 'out') } catch { $refused = $_.Exception.Message -like '*inside the toolkit folder*' }
    Check ($refused -and $global:GraphCalls.Count -eq 0) 'guard: refuses toolkit folder before connecting'
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}

if ($failures) { Write-Host "$failures check(s) failed"; exit 1 }
Write-Host 'All checks passed'
