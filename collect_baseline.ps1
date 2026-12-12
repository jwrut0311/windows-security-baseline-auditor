# Require Administrator privileges for full system baseline telemetry collection
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error '[!] Elevation required: Run this script from an elevated (Administrator) PowerShell session. No unprivileged elevation or silent bypass performed.'
    exit 1
}

$firewallProfiles = Get-NetFirewallProfile | Select-Object Name, Enabled
$smb1 = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop).State
$guestAccount = Get-LocalUser -Name 'Guest' -ErrorAction Stop
$uac = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction Stop).EnableLUA
$rdpDeny = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop).fDenyTSConnections

$telemetry = [PSCustomObject]@{
    Hostname         = $env:COMPUTERNAME
    TimestampUTC     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    FirewallProfiles = $firewallProfiles
    SMBv1State       = $smb1
    GuestEnabled     = [bool]$guestAccount.Enabled
    UACEnableLUA     = [int]$uac
    RDPDeny          = [int]$rdpDeny
}

$telemetry | ConvertTo-Json -Depth 3 | Set-Content -Path 'baseline_telemetry.json' -Encoding UTF8
Write-Host '[+] Baseline telemetry exported to baseline_telemetry.json' -ForegroundColor Green
