<# Day runner for the Endpoint Agent (محاكاة تنفيذ, authored by Claude). Differences from agent/endpoint/tests/Run-AgentScenario.ps1, all declared:
   - machine state is PERSISTENT across runs (a JSON file per device: services, restore points, disk, trace, device key);
   - every stub persists its effect immediately, so a killed process (Process.Kill = SIGKILL, runs no finally) leaves the truth on disk;
   - -DieAfter 'Stop-Service Spooler' kills THIS process right after that stub's effect: «محاكاة موت العملية» (NOT a full power cut);
   - the restore-point outcome is derived from the device state (disabled / error when disk<=3% or quota full / throttled when a point is younger than 24 h / ok).
   The Agent file is the REAL one with the same three substitutions (CNG key -> persisted software P-256 key, IsAdmin -> -Admin flag, Desktop -> OutDir). #>
param([Parameter(Mandatory)][string]$StatePath,[Parameter(Mandatory)][string]$OutDir,[Parameter(Mandatory)][string]$Mode,[string]$Rule='block',[string]$Answer='YES',
      [Parameter(Mandatory)][string]$RunId,[Parameter(Mandatory)][string]$Nonce,[Parameter(Mandatory)][string]$DeviceId,[switch]$Admin,[string]$DieAfter='',[switch]$StartNoop)
$ErrorActionPreference='Stop'
$here=Split-Path -Parent $MyInvocation.MyCommand.Path
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$enc=New-Object System.Text.UTF8Encoding($false)
$src=[IO.File]::ReadAllText((Join-Path $here '../../agent/endpoint/VeloDesk-EndpointAgent.ps1'))
$a=$src.IndexOf('function Get-DeviceKey'); $b=$src.IndexOf('# ---------- decisions')
if($a -lt 0 -or $b -lt $a){throw 'substitution 1 not found'}
$src=$src.Substring(0,$a)+'function Get-DeviceKey([string]$Name,[bool]$UseTpm){ return $global:VDT.key }'+"`n`n"+$src.Substring($b)
if([regex]::Matches($src,'(?m)^function IsAdmin\{.*\}\s*$').Count -ne 1){throw 'substitution 2 not found'}
$src=[regex]::Replace($src,'(?m)^function IsAdmin\{.*\}\s*$','function IsAdmin{ return [bool]$global:VDT.admin }')
$d="[Environment]::GetFolderPath('Desktop')"; if(-not $src.Contains($d)){throw 'substitution 3 not found'}
$src=$src.Replace($d,"'"+$OutDir.Replace("'","''")+"'")
$copy=Join-Path $OutDir 'agent-under-test.ps1'; [IO.File]::WriteAllText($copy,$src,$enc)
$S=Get-Content -Raw -LiteralPath $StatePath | ConvertFrom-Json -AsHashtable -Depth 20
if($S.keyB64){ $k=[Security.Cryptography.ECDsa]::Create(); $n=0; $k.ImportPkcs8PrivateKey([Convert]::FromBase64String($S.keyB64),[ref]$n) }
else { $k=[Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256')); $S.keyB64=[Convert]::ToBase64String($k.ExportPkcs8PrivateKey()) }
$global:VDT=@{ admin=[bool]$Admin; answer=$Answer; S=$S; path=$StatePath; key=$k; die=$DieAfter; startNoop=[bool]$StartNoop; explorerUp=$true; explorerPolls=0 }
function global:Save{ ($global:VDT.S | ConvertTo-Json -Depth 20) | Set-Content -LiteralPath $global:VDT.path -Encoding utf8 }
function global:T($what){ $global:VDT.S.trace += ,$what; Save }
function global:Die($what){ if($global:VDT.die -and $what.StartsWith($global:VDT.die)){ [Diagnostics.Process]::GetCurrentProcess().Kill() } }
function global:Read-Host{param($Prompt) T 'prompt'; return $global:VDT.answer}
function global:Set-Clipboard{param($Value) T 'clipboard'}
function global:Start-Sleep{param($Milliseconds,$Seconds)}
function global:Checkpoint-Computer{[CmdletBinding()]param($Description,$RestorePointType)
 T 'Checkpoint-Computer'; $r=$global:VDT.S.restore
 if(-not $r.enabled){throw 'System Restore is turned off on this computer.'}
 if(-not $r.quotaFree -or $global:VDT.S.diskFreePct -le 3){throw 'The restore point could not be created.'}
 if($r.lastPointAgeHours -lt 24){Write-Warning 'A new system restore point cannot be created because one has already been created within the past 1440 minutes.'; return}
 $r.lastPointAgeHours=0; $r.points += ,@{Description=$Description}; Save }
function global:Get-ComputerRestorePoint{[CmdletBinding()]param() T 'Get-ComputerRestorePoint'; foreach($p in $global:VDT.S.restore.points){New-Object PSObject -Property @{Description=$p.Description}}}
function global:Get-Service{[CmdletBinding()]param($Name) $s=$global:VDT.S.services[$Name]; if(-not $s){return $null}; New-Object PSObject -Property @{Name=$Name;Status=$s}}
function global:Stop-Service{[CmdletBinding()]param($Name,[switch]$Force) T "Stop-Service $Name"; $global:VDT.S.services[$Name]='Stopped'; Save; Die "Stop-Service $Name"}
function global:Start-Service{[CmdletBinding()]param($Name) T "Start-Service $Name"; if(-not $global:VDT.startNoop){ $global:VDT.S.services[$Name]='Running' }; Save; Die "Start-Service $Name"}
function global:Restart-Service{[CmdletBinding()]param($Name,[switch]$Force) T "Restart-Service $Name"; $global:VDT.S.services[$Name]='Stopped'; Save; Die "Restart-Service $Name"; $global:VDT.S.services[$Name]='Running'; Save}
function global:Remove-Item{[CmdletBinding()]param($Path,[switch]$Recurse,[switch]$Force) T 'Remove-Item'; Die 'Remove-Item'}
function global:Stop-Process{[CmdletBinding()]param($Name,[switch]$Force) T "Stop-Process $Name"; $global:VDT.explorerUp=$false}
function global:Get-Process{[CmdletBinding()]param($Name) if($global:VDT.explorerUp){return (New-Object PSObject -Property @{Name='explorer'})}; $global:VDT.explorerPolls++; if($global:VDT.explorerPolls -gt 2){$global:VDT.explorerUp=$true; return (New-Object PSObject -Property @{Name='explorer'})}; return $null}
function global:ipconfig{T "ipconfig $args"; $global:LASTEXITCODE=0; Die "ipconfig $args"}
function global:netsh{T "netsh $args"; $global:LASTEXITCODE=0; Die "netsh $args"}
function global:sfc{T "sfc $args"; $global:LASTEXITCODE=0}
$aMode=$Mode;$aRule=$Rule;$aRun=$RunId;$aNonce=$Nonce;$aDev=$DeviceId   # dot-sourcing the Agent runs ITS param block in this scope and would overwrite these
$null=. $copy    # dot-sourced: functions only; lets the public key be written BEFORE the run (a killed process cannot write it afterwards)
[IO.File]::WriteAllText((Join-Path $OutDir 'pub.pem'),(Get-PublicKeyPem $global:VDT.key),$enc); Save
$resultFile=Join-Path $OutDir 'result.json'
$global:LASTEXITCODE=0
try{ & $copy -Mode $aMode -RestoreRule $aRule -OutFile $resultFile -KeyName 'day' -RunId $aRun -Nonce $aNonce -DeviceId $aDev *>&1 | Out-File (Join-Path $OutDir 'console.txt') -Encoding utf8 }
catch{ T ("harness-caught: "+$_.Exception.GetType().Name) }
finally{ [IO.File]::WriteAllText((Join-Path $OutDir 'summary.json'),(ConvertTo-Json @{exitCode=[int]$LASTEXITCODE} -Compress),$enc) }
