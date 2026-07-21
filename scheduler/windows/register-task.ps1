# register-task.ps1 -- register a daily Windows Scheduled Task for the NRD sync.
# Intended for dev/lab use; production Zeek/Corelight sensors run on Linux.
param(
    [string]$RepoDir = "C:\wf-zeek-nrd-feed",
    [string]$Time    = "18:30"
)

$python = (Get-Command python).Source
$action = New-ScheduledTaskAction -Execute $python `
    -Argument "$RepoDir\src\fetch_nrd_feed.py"
$trigger = New-ScheduledTaskTrigger -Daily -At $Time
Register-ScheduledTask -TaskName "WhoisFreaks-Zeek-NRD-Sync" `
    -Action $action -Trigger $trigger -Description "Daily WhoisFreaks NRD -> Zeek intel refresh" -Force

Write-Host "Registered task 'WhoisFreaks-Zeek-NRD-Sync' to run daily at $Time."
Write-Host "Set WHOISFREAKS_API_KEY as a machine/user environment variable before it runs."