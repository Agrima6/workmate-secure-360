# Read-only security settings check (no admin rights needed). Prints a JSON list; changes nothing.
$ErrorActionPreference = 'SilentlyContinue'
$r = New-Object System.Collections.ArrayList
function add($id, $ok, $detail) {
  $s = if ($null -eq $ok) { 'unknown' } elseif ($ok) { 'ok' } else { 'bad' }
  [void]$r.Add(@{ id = $id; status = $s; detail = [string]$detail })
}
$fw = @(Get-NetFirewallProfile)
if ($fw.Count) { $off = @($fw | Where-Object { "$($_.Enabled)" -ne 'True' }); add 'firewall' ($off.Count -eq 0) ($(if ($off.Count) { 'Off for: ' + ($off.Name -join ', ') } else { 'On' })) } else { add 'firewall' $null '' }
$av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct)
if ($av.Count) { $on = @($av | Where-Object { ($_.productState -band 0x1000) -ne 0 }); add 'antivirus' ($on.Count -gt 0) ($(if ($on.Count) { ($on.displayName | Select-Object -Unique) -join ', ' } else { 'No antivirus is switched on' })) } else { add 'antivirus' $null '' }
$bl = (New-Object -ComObject Shell.Application).NameSpace("$env:SystemDrive\").Self.ExtendedProperty('System.Volume.BitLockerProtection')
if ($bl -eq 1) { add 'disk_encryption' $true 'BitLocker on' } elseif ($bl -eq 2) { add 'disk_encryption' $false 'BitLocker off' } else { add 'disk_encryption' $null '' }
$h = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($h) { $days = [int]((Get-Date) - $h.InstalledOn).TotalDays; add 'os_updates' ($days -le 45) "Last Windows update $days days ago" } else { add 'os_updates' $null '' }
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
add 'restart_pending' (-not $pending) ($(if ($pending) { 'Restart needed to finish updates' } else { 'Nothing waiting' }))
$rdp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
if ($null -ne $rdp) { add 'remote_desktop' ($rdp -eq 1) ($(if ($rdp -eq 1) { 'Off' } else { 'Remote Desktop is on' })) } else { add 'remote_desktop' $null '' }
$uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
if ($null -ne $uac) { add 'uac' ($uac -eq 1) ($(if ($uac -eq 1) { 'On' } else { 'User Account Control is off' })) } else { add 'uac' $null '' }
ConvertTo-Json -Compress -InputObject @($r)
