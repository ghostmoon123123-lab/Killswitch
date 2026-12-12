#Requires -RunAsAdministrator
<#
  Installs the Killswitch agent as a scheduled task that runs as SYSTEM at boot.
  From an elevated PowerShell in the repository folder:
      powershell -ExecutionPolicy Bypass -File agent\install\windows\install.ps1
  Optional: -Python "C:\Program Files\Python313\python.exe"
#>
param([string]$Python = '')
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$dir = Join-Path $env:ProgramData 'Killswitch'
$task = 'Killswitch Agent'

if (-not $Python) {
  # Use an all-users install. A per-user Python in AppData would let any program running
  # as you replace the interpreter that SYSTEM executes.
  $found = @(Get-ChildItem "$env:ProgramFiles\Python3*\python.exe" -ErrorAction SilentlyContinue |
             Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName)
  if ($found.Count -eq 0) {
    throw 'No Python in Program Files. Install Python 3 from python.org with "Install for all users" ticked, or pass -Python.'
  }
  $Python = $found[0]
}
Write-Host "Using $Python"

New-Item -ItemType Directory -Force -Path $dir | Out-Null
# Only SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) may read or change the
# agent, its config (which holds the signing key) and its state.
& icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
Copy-Item -Force (Join-Path $here '..\..\killswitch_agent.py') (Join-Path $dir 'killswitch_agent.py')

$script = Join-Path $dir 'killswitch_agent.py'
$action = New-ScheduledTaskAction -Execute $Python -Argument "-I `"$script`" run"
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

if (Test-Path (Join-Path $dir 'agent.json')) {
  Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
  Start-ScheduledTask -TaskName $task
  Write-Host "Installed and started. Log: $dir\agent.log"
} else {
  Write-Host @"
Installed. Next, in this elevated PowerShell:
  & "$Python" "$script" detect
  & "$Python" "$script" enroll --server https://YOUR-WORKER.workers.dev --code CODE-FROM-PHONE --name "My laptop" --target C:
  Start-ScheduledTask -TaskName '$task'
"@
}
