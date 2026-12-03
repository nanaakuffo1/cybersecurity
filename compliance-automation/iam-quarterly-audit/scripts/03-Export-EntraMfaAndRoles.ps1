# 03-Export-EntraMfaAndRoles.ps1
# Quarterly IAM access audit, Step 4d: export MFA registration, policy groups,
# Conditional Access policies, and admin roles.
# Run after 02-Export-EntraUsers.ps1, in the same PowerShell session and folder.
# Always run Disconnect-MgGraph when finished.

$d = Get-Date -Format yyyy-MM-dd

Get-MgReportAuthenticationMethodUserRegistrationDetail -All |
  Select Id,UserPrincipalName,UserType,IsAdmin,IsMfaRegistered,@{n='MethodsRegistered';e={$_.MethodsRegistered -join ';'}} |
  Export-Csv "entra-mfa-registration_$d.csv" -NoTypeInformation

$pol = Get-MgIdentityConditionalAccessPolicy -All
$pol | ConvertTo-Json -Depth 10 | Out-File "ca-policies-all_$d.json" -Encoding utf8
foreach ($g in ($pol | % { $_.Conditions.Users.IncludeGroups } | Sort -Unique)) {
  $name = (Get-MgGroup -GroupId $g).DisplayName
  Get-MgGroupMember -GroupId $g -All |
    Select @{n='group';e={$name}},id,@{n='upn';e={$_.AdditionalProperties.userPrincipalName}},@{n='type';e={$_.AdditionalProperties.'@odata.type'}} |
    Export-Csv "mfa-group-${g}_$d.csv" -NoTypeInformation
}

Get-MgDirectoryRole -All | % {
  $r = $_.DisplayName
  Get-MgDirectoryRoleMember -DirectoryRoleId $_.Id -All |
    Select @{n='role';e={$r}},id,@{n='upn';e={$_.AdditionalProperties.userPrincipalName}}
} | Export-Csv "entra-admin-roles_$d.csv" -NoTypeInformation

Get-ChildItem *_$d.* | Select Name, Length
Disconnect-MgGraph
