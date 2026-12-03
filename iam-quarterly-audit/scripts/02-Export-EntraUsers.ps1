# 02-Export-EntraUsers.ps1
# Quarterly IAM access audit, Steps 4b-4c: connect to Microsoft Graph (read-only)
# and export all users.
# Run from the quarter evidence folder. Edit the cd path before running.
# Scopes: User.Read.All, AuditLog.Read.All, Group.Read.All, Directory.Read.All,
# Policy.Read.All, UserAuthenticationMethod.Read.All
# If the scope list includes write scopes (anything with ReadWrite or FullControl),
# they were consented earlier for the Graph app. This script only reads, but record
# it as a finding to review.

Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
cd "<path to>\IAM\<YYYY>_Q<n>"
Connect-MgGraph -Scopes User.Read.All,AuditLog.Read.All,Group.Read.All,Directory.Read.All,Policy.Read.All,UserAuthenticationMethod.Read.All
(Get-MgContext).Scopes

$d = Get-Date -Format yyyy-MM-dd
Get-MgUser -All -Property id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,signInActivity,employeeId,employeeType,jobTitle,department,companyName,onPremisesSyncEnabled |
  Select id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,employeeId,employeeType,jobTitle,department,companyName,onPremisesSyncEnabled,
    @{n='lastSignIn';e={$_.SignInActivity.LastSignInDateTime}},
    @{n='lastNonInteractiveSignIn';e={$_.SignInActivity.LastNonInteractiveSignInDateTime}} |
  Export-Csv "entra-users_$d.csv" -NoTypeInformation
$u = Import-Csv "entra-users_$d.csv"; "$($u.Count) users; $(($u | ? lastSignIn).Count) with lastSignIn"

# If the second number is 0, sign-in data is missing (AuditLog.Read.All was not
# consented, or the tenant lacks Entra ID P1). Stop and fix this before continuing.
