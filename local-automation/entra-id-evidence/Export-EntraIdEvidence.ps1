<#
.SYNOPSIS
    Read-only Entra ID evidence export for local runs.

.DESCRIPTION
    Local-run version of compliance-automation/iam-quarterly-audit/scripts/02 and 03.
    Exports users with sign-in activity, MFA registration, Conditional Access policies,
    members of groups those policies include, and directory role members.

    Read-only: requests only *.Read.All Graph scopes and never calls a New-, Set-,
    Update-, or Remove- cmdlet. Writes only under -OutputPath, which must be outside
    this toolkit folder and outside any git working tree.

    No tenant ID, account, or secret is stored in this script. Sign-in is interactive
    through Connect-MgGraph. Pass -TenantId at run time if you have more than one tenant.

.PARAMETER OutputPath
    Required. Approved folder for evidence (for example a work evidence share).
    A timestamped subfolder is created under it.

.PARAMETER TenantId
    Optional. Tenant to sign in to. Not stored anywhere.

.EXAMPLE
    .\Export-EntraIdEvidence.ps1 -OutputPath 'D:\Evidence\IAM\2026_Q4'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [string]$TenantId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ToolName = 'entra-id-evidence'
$ToolVersion = '0.2.0'
$ReadScopes = @(
    'User.Read.All', 'AuditLog.Read.All', 'Group.Read.All', 'Directory.Read.All',
    'Policy.Read.All', 'UserAuthenticationMethod.Read.All'
)

function Resolve-SafeOutputPath {
    param([string]$Path, [string]$ToolkitRoot)
    $full = [System.IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
    $root = [System.IO.Path]::GetFullPath($ToolkitRoot).TrimEnd('\', '/')
    $sep = [System.IO.Path]::DirectorySeparatorChar
    if ($full.TrimEnd('\', '/') -ieq $root -or $full.StartsWith($root + $sep, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Output path $full is inside the toolkit folder $root. Choose an approved location outside it."
    }
    $probe = $full
    while ($probe) {
        if (Test-Path -LiteralPath (Join-Path $probe '.git')) {
            throw "Output path $full is inside a git working tree ($probe). Choose a location that is not under version control."
        }
        $parent = Split-Path -Path $probe -Parent
        if ($parent -eq $probe) { break }
        $probe = $parent
    }
    return $full
}

$toolkitRoot = Split-Path -Path $PSScriptRoot -Parent   # local-automation/
$outRoot = Resolve-SafeOutputPath -Path $OutputPath -ToolkitRoot $toolkitRoot

foreach ($m in 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Users', 'Microsoft.Graph.Groups',
               'Microsoft.Graph.Identity.SignIns', 'Microsoft.Graph.Identity.DirectoryManagement',
               'Microsoft.Graph.Reports') {
    if (-not (Get-Module -ListAvailable -Name $m)) {
        throw "Module $m is missing. Install it with: Install-Module $m -Scope CurrentUser"
    }
}

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$runDir = Join-Path $outRoot "${ToolName}_$stamp"
New-Item -ItemType Directory -Path $runDir -ErrorAction Stop | Out-Null

$connectArgs = @{ Scopes = $ReadScopes; NoWelcome = $true }
if ($TenantId) { $connectArgs.TenantId = $TenantId }
Connect-MgGraph @connectArgs

try {
    $ctx = Get-MgContext
    $writeScopes = @($ctx.Scopes | Where-Object { $_ -match 'ReadWrite|FullControl' })
    if ($writeScopes.Count -gt 0) {
        Write-Warning ("Write scopes were consented earlier for this Graph app: " + ($writeScopes -join ', ') +
                       ". This script only reads, but record this as a finding to review.")
    }

    # Steps that need Entra ID P1 or P2 are skipped with a warning on a Free tenant,
    # and listed in summary.json, so the rest of the evidence is still collected.
    $skipped = [System.Collections.Generic.List[string]]::new()

    # Users with sign-in activity (signInActivity needs P1 or P2)
    $userProps = 'id','displayName','userPrincipalName','userType','accountEnabled','createdDateTime','employeeId','employeeType','jobTitle','department','companyName','onPremisesSyncEnabled'
    try {
        $rawUsers = Get-MgUser -All -Property ($userProps + 'signInActivity') -ErrorAction Stop
    }
    catch {
        Write-Warning "Sign-in activity not available ($($_.Exception.Message)). Exporting users without it. Entra ID P1 or P2 is needed."
        $skipped.Add('signInActivity')
        $rawUsers = Get-MgUser -All -Property $userProps -ErrorAction Stop
    }
    $users = $rawUsers |
        Select-Object id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,employeeId,employeeType,jobTitle,department,companyName,onPremisesSyncEnabled,
            @{n='lastSignIn';e={$_.SignInActivity.LastSignInDateTime}},
            @{n='lastNonInteractiveSignIn';e={$_.SignInActivity.LastNonInteractiveSignInDateTime}}
    $users | Export-Csv (Join-Path $runDir 'entra-users.csv') -NoTypeInformation -Encoding utf8
    $withSignIn = @($users | Where-Object { $_.lastSignIn }).Count
    if ($withSignIn -eq 0) {
        Write-Warning 'No user has lastSignIn. AuditLog.Read.All may not be consented, or the tenant lacks Entra ID P1.'
    }

    # MFA registration (authentication methods report, needs P1 or P2)
    # Collected first, then written, so a failed call never leaves an empty CSV behind.
    try {
        $mfa = @(Get-MgReportAuthenticationMethodUserRegistrationDetail -All -ErrorAction Stop)
        $mfa | Select-Object Id,UserPrincipalName,UserType,IsAdmin,IsMfaRegistered,@{n='MethodsRegistered';e={$_.MethodsRegistered -join ';'}} |
            Export-Csv (Join-Path $runDir 'entra-mfa-registration.csv') -NoTypeInformation -Encoding utf8
    }
    catch {
        Write-Warning "MFA registration report not available ($($_.Exception.Message)). Entra ID P1 or P2 is needed."
        $skipped.Add('mfa-registration')
    }

    # Conditional Access policies and the groups they include (needs P1 or P2)
    try {
       $pol = @(Get-MgIdentityConditionalAccessPolicy -All -ErrorAction Stop)
    }
    catch {
        Write-Warning "Conditional Access policies not available ($($_.Exception.Message)). Entra ID P1 or P2 is needed."
        $skipped.Add('conditional-access')
        $pol = @()
    }
    $pol | ConvertTo-Json -Depth 10 | Out-File (Join-Path $runDir 'ca-policies-all.json') -Encoding utf8
    $groupIds = @($pol | ForEach-Object { $_.Conditions.Users.IncludeGroups } | Where-Object { $_ } | Sort-Object -Unique)
    foreach ($g in $groupIds) {
        $name = (Get-MgGroup -GroupId $g -ErrorAction Stop).DisplayName
        Get-MgGroupMember -GroupId $g -All -ErrorAction Stop |
            Select-Object @{n='group';e={$name}},id,@{n='upn';e={$_.AdditionalProperties.userPrincipalName}},@{n='type';e={$_.AdditionalProperties.'@odata.type'}} |
            Export-Csv (Join-Path $runDir "ca-group-$g.csv") -NoTypeInformation -Encoding utf8
    }

    # Directory role members
    Get-MgDirectoryRole -All -ErrorAction Stop | ForEach-Object {
        $r = $_.DisplayName
        Get-MgDirectoryRoleMember -DirectoryRoleId $_.Id -All -ErrorAction Stop |
            Select-Object @{n='role';e={$r}},id,@{n='upn';e={$_.AdditionalProperties.userPrincipalName}},@{n='type';e={$_.AdditionalProperties.'@odata.type'}}
    } | Export-Csv (Join-Path $runDir 'entra-admin-roles.csv') -NoTypeInformation -Encoding utf8

    # Run summary and SHA-256 manifest
    [ordered]@{
        tool          = $ToolName
        tool_version  = $ToolVersion
        run_utc       = (Get-Date).ToUniversalTime().ToString('o')
        tenant_id     = $ctx.TenantId
        account       = $ctx.Account
        scopes        = $ctx.Scopes
        users         = @($users).Count
        users_with_last_sign_in = $withSignIn
        ca_policies   = $pol.Count
        skipped_steps = @($skipped)
        mode          = 'read-only'
    } | ConvertTo-Json | Out-File (Join-Path $runDir 'summary.json') -Encoding utf8

    # Hash first, then write: piping straight into Out-File would list the half-written manifest itself.
    $manifestLines = @(Get-ChildItem -LiteralPath $runDir -File | Where-Object Name -ne 'manifest-sha256.txt' | Sort-Object Name | ForEach-Object {
        "{0}  {1}" -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
    })
    $manifestLines | Out-File (Join-Path $runDir 'manifest-sha256.txt') -Encoding ascii

    Write-Host "$ToolName $ToolVersion read-only run complete. Results: $runDir"
}
finally {
    Disconnect-MgGraph | Out-Null
}
