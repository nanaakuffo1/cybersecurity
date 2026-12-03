# 01-Setup-Graph.ps1
# Quarterly IAM access audit, Step 4a: one-time setup.
# Installs the Microsoft Graph PowerShell modules used to collect Entra ID evidence.
# Read-only: no write scopes are requested here.
# Run this once. Close PowerShell, open a new window, then run the second block.

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Install-Module PowerShellGet -Scope CurrentUser -Force -AllowClobber

# --- In a new PowerShell window, after the commands above: ---

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Identity.DirectoryManagement, Microsoft.Graph.Reports -Scope CurrentUser

# Answer A (Yes to All) to the trust prompts.
