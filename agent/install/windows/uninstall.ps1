#Requires -RunAsAdministrator
# Removes the scheduled task and agent. Pass -Purge to also delete config and state.
param([switch]$Purge)
Unregister-ScheduledTask -TaskName 'Killswitch Agent' -Confirm:$false -ErrorAction SilentlyContinue
$dir = Join-Path $env:ProgramData 'Killswitch'
Remove-Item -Force (Join-Path $dir 'killswitch_agent.py') -ErrorAction SilentlyContinue
if ($Purge) { Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue; 'Config and state deleted.' }
'Uninstalled. Also remove the laptop on the phone page.'
