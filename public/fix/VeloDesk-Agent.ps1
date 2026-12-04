<#
 VeloDesk Agent - plain text, readable, open for inspection.
 - Mode scan : READ-ONLY health scan. Writes a report to your Desktop and copies it to the clipboard.
               The report is never uploaded. No username, PC name, IP or MAC address is written into it.
               To test connectivity it DOES make these network connections: a ping to your default gateway
               and to 8.8.8.8, a DNS lookup of example.com, and one HTTPS request to https://www.microsoft.com.
               Those servers can see your public IP address like any normal connection; no report data is sent to them.
 - Other modes: ONE fixed repair from a fixed list. It shows exactly what it will run (that same text is
               what gets executed) and waits for you to type YES. It never downloads or runs anything else.
 Exit codes: 0 = done with no errors, 1 = a step failed, 2 = you cancelled, 3 = needs Administrator.
 Run:  powershell -ExecutionPolicy Bypass -File .\VeloDesk-Agent.ps1 -Mode scan
#>
param([ValidateSet('scan','dns','network','slow','audio','explorer','sfc','printer','update')][string]$Mode='scan')
$ErrorActionPreference='Continue'
$Desk=[Environment]::GetFolderPath('Desktop')
function IsAdmin{([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}

if($Mode -eq 'scan'){
 $ErrorActionPreference='SilentlyContinue'   # scan only: optional read-only checks; a check that fails is skipped or written as 'unreadable'
 $o=New-Object System.Collections.Generic.List[string]
 $os=Get-CimInstance Win32_OperatingSystem
 $o.Add("OS: $($os.Caption) build $($os.BuildNumber)")
 $o.Add("Uptime days: $([math]::Round(((Get-Date)-$os.LastBootUpTime).TotalDays,1))")
 $o.Add("CPU load pct: $((Get-CimInstance Win32_Processor|Measure-Object LoadPercentage -Average).Average)")
 $o.Add("RAM free pct: $([math]::Round($os.FreePhysicalMemory/$os.TotalVisibleMemorySize*100))")
 Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'|ForEach-Object{$o.Add("Disk $($_.DeviceID) free pct: $([math]::Round($_.FreeSpace/$_.Size*100))")}
 $o.Add('Top CPU: '+((Get-Process|Sort-Object CPU -Descending|Select-Object -First 5|ForEach-Object{$_.ProcessName}) -join ', '))
 $o.Add('Top RAM: '+((Get-Process|Sort-Object WorkingSet -Descending|Select-Object -First 5|ForEach-Object{$_.ProcessName}) -join ', '))
 $up=@(Get-NetAdapter|Where-Object{$_.Status -eq 'Up'})
 $o.Add("Network adapters up: $($up.Count) ($(($up|ForEach-Object{$_.PhysicalMediaType}) -join ', '))")
 $gw=(Get-NetRoute -DestinationPrefix '0.0.0.0/0'|Select-Object -First 1).NextHop
 $o.Add("Gateway present: $([bool]$gw)")
 if($gw){$o.Add("Ping gateway ok: $(Test-Connection $gw -Count 1 -Quiet)")}
 $o.Add("Ping 8.8.8.8 ok: $(Test-Connection 8.8.8.8 -Count 1 -Quiet)")
 $o.Add("DNS resolve ok: $([bool](Resolve-DnsName example.com -DnsOnly -QuickTimeout))")
 try{$o.Add("HTTPS test status: $((Invoke-WebRequest https://www.microsoft.com -UseBasicParsing -TimeoutSec 6).StatusCode)")}catch{$o.Add('HTTPS test status: failed')}
 foreach($s in 'Audiosrv','Spooler','wuauserv','bits','Dnscache'){$o.Add("Service $s : $((Get-Service $s).Status)")}
 $o.Add("Sound devices: $(@(Get-CimInstance Win32_SoundDevice).Count)")
 $sp="$env:windir\System32\spool\PRINTERS"
 try{$o.Add("Stuck print files: $(@(Get-ChildItem $sp -Force -ErrorAction Stop).Count)")}catch{$o.Add('Stuck print files: unreadable')}
 $o.Add("Reboot pending: $(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')")
 $bc=Get-WinEvent -FilterHashtable @{LogName='System';Id=1001;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 3
 foreach($e in $bc){if($e.Message -match '0x[0-9a-fA-F]{8}'){$o.Add("Recent bugcheck code: $($Matches[0])")}}
 Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2;StartTime=(Get-Date).AddDays(-3)} -MaxEvents 8|ForEach-Object{$o.Add("Error event: $($_.ProviderName) id $($_.Id)")}
 $txt=$o -join "`r`n"
 $txt|Out-File "$Desk\VeloDesk-Report.txt" -Encoding utf8
 $txt|Set-Clipboard
 Write-Host $txt
 Write-Host "`nDone. Report saved on your Desktop and copied. Go back to the VeloDesk page and paste it (Ctrl+V)." -ForegroundColor Green
 return
}

# >>> GENERATED from lib/fix/catalog.mjs by tools/build-fix.mjs - do not edit by hand >>>
$F=@{
 dns=@{a=$true;d='Clear the DNS cache';c='ipconfig /flushdns'}
 network=@{a=$true;d='Renew the network connection (you may disconnect for a few seconds; restart afterwards)';c='ipconfig /release; ipconfig /renew; ipconfig /flushdns; netsh winsock reset'}
 slow=@{a=$false;d='Delete temporary files in your own TEMP folder';c='Remove-Item "$env:TEMP\*" -Recurse -Force'}
 audio=@{a=$true;d='Restart the Windows audio service';c='Restart-Service Audiosrv -Force'}
 explorer=@{a=$false;d='Restart the Windows desktop and taskbar (files are not touched)';c='Stop-Process -Name explorer -Force'}
 sfc=@{a=$true;d='Scan and repair damaged Windows system files (10-20 minutes)';c='sfc /scannow'}
 printer=@{a=$true;d='Restart the print service and clear stuck print jobs';c='Stop-Service Spooler -Force; Remove-Item "$env:windir\System32\spool\PRINTERS\*" -Force; Start-Service Spooler'}
 update=@{a=$true;d='Restart the Windows Update services';c='Restart-Service wuauserv -Force; Restart-Service bits -Force'}
}
# <<< END GENERATED <<<
$x=$F[$Mode]
function Finish($outcome,$code){"$(Get-Date -Format s) $Mode $outcome exit=$code"|Out-File "$Desk\VeloDesk-Log.txt" -Append -Encoding utf8;exit $code}
Write-Host "VeloDesk will do this: $($x.d)" -ForegroundColor Cyan
Write-Host "Exact command: $($x.c)"
if($x.a -and -not (IsAdmin)){Write-Host 'This fix needs PowerShell opened as Administrator. Nothing was changed. Close this window, right-click PowerShell > Run as administrator, and run the same command again.' -ForegroundColor Yellow;Finish 'needs_admin' 3}
if((Read-Host 'Type YES to run it, anything else cancels')-cne 'YES'){Write-Host 'Cancelled. Nothing was changed.';Finish 'cancelled' 2}
# The steps are the displayed text split at '; ' - joined back they are exactly what was shown. A step that fails stops the rest.
$fail=$null
foreach($st in ($x.c -split '; ')){
 $Error.Clear();$global:LASTEXITCODE=0
 try{& ([scriptblock]::Create($st))}catch{$fail="'$st' stopped with an error: $($_.Exception.Message)";break}
 if($LASTEXITCODE -ne 0){$fail="'$st' exited with code $LASTEXITCODE";break}
 if($Error.Count -gt 0){$fail="'$st' reported an error: $($Error[0])";break}
}
if($fail){Write-Host "FAILED: $fail" -ForegroundColor Red;Write-Host 'Remaining steps were not run. This is NOT reported as fixed. Tell the VeloDesk page what you saw.' -ForegroundColor Red;Finish 'failed' 1}
Write-Host 'The command ran with no errors. That does not prove the problem is gone: restart your PC if it remains, then run the scan again and paste it on the VeloDesk page.' -ForegroundColor Green
Finish 'completed' 0
