<#
.SYNOPSIS
    Registers a weekly Windows Task Scheduler job that runs run_prowler_scan.py.

.DESCRIPTION
    Creates one task under the current user, set to run only when that user is
    signed in (no stored password). Nothing runs until the scheduled time.
    Remove it with: Unregister-ScheduledTask -TaskName <name> -Confirm:$false

    The scan uses whatever sign-in the user already has (AWS SSO cache, az login).
    If that session has expired at run time, Prowler fails and the run folder
    records the error. Refresh the sign-in before the scheduled time, or run manually.

.EXAMPLE
    .\Register-ProwlerScanTask.ps1 -Provider aws -OutputPath 'D:\Evidence\Prowler' -AwsProfile audit -DayOfWeek Monday -At '07:00'
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][ValidateSet('aws', 'azure', 'm365')][string]$Provider,
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$AwsProfile,
    [ValidateSet('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')]
    [string]$DayOfWeek = 'Monday',
    [string]$At = '07:00',
    [string]$PythonExe = (Get-Command python -ErrorAction Stop).Source,
    [string]$TaskName = "LocalAutomation-Prowler-$Provider"
)

$ErrorActionPreference = 'Stop'
$script = Join-Path (Split-Path $PSScriptRoot -Parent) 'run_prowler_scan.py'
if (-not (Test-Path -LiteralPath $script)) { throw "Cannot find $script" }

$argList = @("`"$script`"", $Provider, '--output-path', "`"$OutputPath`"")
if ($Provider -eq 'aws' -and $AwsProfile) { $argList += @('--profile', $AwsProfile) }

# Fail fast on a bad output path before anything is registered.
& $PythonExe $script $Provider --output-path $OutputPath --dry-run | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Output path rejected by run_prowler_scan.py. Choose an approved location outside the toolkit and any git repo.' }

$action   = New-ScheduledTaskAction -Execute $PythonExe -Argument ($argList -join ' ') -WorkingDirectory (Split-Path $script)
$trigger  = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $DayOfWeek -At $At
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 4) -StartWhenAvailable
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited

if ($PSCmdlet.ShouldProcess($TaskName, 'Register weekly scheduled task')) {
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal `
        -Description 'Read-only Prowler scan (local-automation/prowler-scan). Output goes to the approved evidence folder only.'
    Write-Host "Registered $TaskName: $DayOfWeek at $At. Test it now with: Start-ScheduledTask -TaskName $TaskName"
}
