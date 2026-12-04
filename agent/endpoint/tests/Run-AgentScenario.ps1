<# Runs the REAL main flow of VeloDesk-EndpointAgent.ps1 against a simulated Windows machine (agent/endpoint/tests/windows-card.json) for one scenario.
   What is replaced, and nothing else (declared): (1) Get-DeviceKey -> a software P-256 key (no CNG on Linux); (2) IsAdmin -> the scenario's flag; (3) the Desktop folder -> OutDir.
   Windows cmdlets (Checkpoint-Computer, Get-ComputerRestorePoint, Get-Service, Start/Stop/Restart-Service, Remove-Item, Stop-Process, Get-Process, Read-Host, Set-Clipboard, Start-Sleep) and native tools
   (ipconfig, netsh, sfc) are PowerShell functions that obey the card and log a trace. Evidence label: محاكاة تنفيذ. Run with PowerShell 7 or 5.1. #>
param([Parameter(Mandatory)][string]$Id,[Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference='Stop'
$here=Split-Path -Parent $MyInvocation.MyCommand.Path
$card=Get-Content -Raw -Encoding UTF8 (Join-Path $here 'windows-card.json') | ConvertFrom-Json
$sc=@(Get-Content -Raw -Encoding UTF8 (Join-Path $here 'scenarios.json') | ConvertFrom-Json | Where-Object { $_.id -eq $Id })[0]
if(-not $sc){throw "unknown scenario $Id"}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$enc=New-Object System.Text.UTF8Encoding($false)
# ---- the test copy of the Agent: exactly three substitutions, each asserted ----
$src=[IO.File]::ReadAllText((Join-Path $here '..\VeloDesk-EndpointAgent.ps1'))
$a=$src.IndexOf('function Get-DeviceKey'); $b=$src.IndexOf('# ---------- decisions')
if($a -lt 0 -or $b -lt $a){throw 'substitution 1 not found'}
$src=$src.Substring(0,$a)+'function Get-DeviceKey([string]$Name,[bool]$UseTpm){ return $global:VDT.key }'+"`n`n"+$src.Substring($b)
$n=[regex]::Matches($src,'(?m)^function IsAdmin\{.*\}\s*$').Count; if($n -ne 1){throw 'substitution 2 not found'}
$src=[regex]::Replace($src,'(?m)^function IsAdmin\{.*\}\s*$','function IsAdmin{ return [bool]$global:VDT.admin }')
$d="[Environment]::GetFolderPath('Desktop')"; if(-not $src.Contains($d)){throw 'substitution 3 not found'}
$src=$src.Replace($d,"'"+$OutDir.Replace("'","''")+"'")
$copy=Join-Path $OutDir 'agent-under-test.ps1'; [IO.File]::WriteAllText($copy,$src,$enc)
# ---- the simulated machine ----
$svc=@{}; foreach($p in $card.services.PSObject.Properties){$svc[$p.Name]=[string]$p.Value}
if($sc.services){foreach($p in $sc.services.PSObject.Properties){$svc[$p.Name]=[string]$p.Value}}
$exits=@{ipconfig=0;netsh=0;sfc=0;dism=0}; if($sc.exits){foreach($p in $sc.exits.PSObject.Properties){$exits[$p.Name]=[int]$p.Value}}
$global:VDT=@{ admin=[bool]$sc.admin; answer=[string]$sc.answer; svc=$svc; points=@(); trace=(New-Object System.Collections.ArrayList); explorerUp=$true; explorerPolls=0
 key=[System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256')); sc=$sc; card=$card; exits=$exits }
function global:T($what){[void]$global:VDT.trace.Add($what)}
function global:Read-Host{param($Prompt) T 'prompt'; return $global:VDT.answer}
function global:Set-Clipboard{param($Value) T 'clipboard'}
function global:Start-Sleep{param($Milliseconds,$Seconds)}
function global:Checkpoint-Computer{[CmdletBinding()]param($Description,$RestorePointType)
 T 'Checkpoint-Computer'; $mode=[string]$global:VDT.sc.restore
 if($mode -eq 'ok'){$global:VDT.points+=,@{Description=$Description}; return}
 if($mode -eq 'throttled'){Write-Warning "A new system restore point cannot be created because one has already been created within the past $($global:VDT.card.systemRestore.frequencyLimitMinutes) minutes."; return}
 if($mode -eq 'disabled'){throw 'System Restore is turned off on this computer.'}
 throw 'The restore point could not be created.'
}
function global:Get-ComputerRestorePoint{[CmdletBinding()]param() T 'Get-ComputerRestorePoint'; foreach($p in $global:VDT.points){New-Object PSObject -Property @{Description=$p.Description}}}
function global:Get-Service{[CmdletBinding()]param($Name) $s=$global:VDT.svc[$Name]; if(-not $s){return $null}; New-Object PSObject -Property @{Name=$Name;Status=$s}}
function global:Stop-Service{[CmdletBinding()]param($Name,[switch]$Force) T "Stop-Service $Name"; $global:VDT.svc[$Name]='Stopped'}
function global:Start-Service{[CmdletBinding()]param($Name) T "Start-Service $Name"; if($global:VDT.sc.startNoop){return}; if($global:VDT.sc.startFails){Write-Error "Cannot start service $Name"; return}; $global:VDT.svc[$Name]='Running'}
function global:Restart-Service{[CmdletBinding()]param($Name,[switch]$Force) T "Restart-Service $Name"; if($global:VDT.sc.restartFails){$global:VDT.svc[$Name]='Stopped'; Write-Error "Failed to start service $Name"; return}; $global:VDT.svc[$Name]='Running'}
function global:Remove-Item{[CmdletBinding()]param($Path,[switch]$Recurse,[switch]$Force) T 'Remove-Item'
 if($global:VDT.sc.interruptAt -eq 'Remove-Item'){throw (New-Object System.Management.Automation.PipelineStoppedException)}
 if($global:VDT.sc.removeFails){Write-Error 'The process cannot access the file because it is being used by another process.'}}
function global:Stop-Process{[CmdletBinding()]param($Name,[switch]$Force) T "Stop-Process $Name"; $global:VDT.explorerUp=$false; $global:VDT.explorerPolls=0}
function global:Get-Process{[CmdletBinding()]param($Name)
 if($global:VDT.explorerUp){return (New-Object PSObject -Property @{Name='explorer'})}
 $global:VDT.explorerPolls++
 if($global:VDT.sc.explorerBack -and $global:VDT.explorerPolls -gt $global:VDT.card.explorer.respawnPolls){$global:VDT.explorerUp=$true; return (New-Object PSObject -Property @{Name='explorer'})}
 return $null}
function global:ipconfig{T "ipconfig $args"; $global:LASTEXITCODE=$global:VDT.exits.ipconfig}
function global:netsh{T "netsh $args"; $global:LASTEXITCODE=$global:VDT.exits.netsh}
function global:sfc{T "sfc $args"; $global:LASTEXITCODE=$global:VDT.exits.sfc}
# ---- run the real script ----
$resultFile=Join-Path $OutDir 'result.json'
$params=@{Mode=[string]$sc.mode;RestoreRule=[string]$sc.rule;OutFile=$resultFile;KeyName='scenario'}
if($sc.mode -ne 'enroll'){$params.RunId='rn_'+('c'*32);$params.Nonce=('M'*43);$params.DeviceId='dv_'+('d'*32)}
$global:LASTEXITCODE=0
try{ & $copy @params *>&1 | Out-File (Join-Path $OutDir 'console.txt') -Encoding utf8 }
catch{ T ("harness-caught: "+$_.Exception.GetType().Name) }
finally{   # runs even when the scenario ends in a stop signal (S17), which also ends this harness
 $code=$LASTEXITCODE
 $null=. $copy   # dot-sourced: loads the functions only (the Agent returns before main), so the public key is exported with the Agent's own function
 [IO.File]::WriteAllText((Join-Path $OutDir 'pub.pem'),(Get-PublicKeyPem $global:VDT.key),$enc)
 $sv=@(); foreach($k in ($global:VDT.svc.Keys|Sort-Object)){$sv+=,@{name=[string]$k;state=[string]$global:VDT.svc[$k]}}
 $summary=@{id=$Id;exitCode=[int]$code;trace=@($global:VDT.trace);services=$sv;resultExists=(Test-Path $resultFile)}
 [IO.File]::WriteAllText((Join-Path $OutDir 'summary.json'),(ConvertTo-Json $summary -Depth 6 -Compress),$enc)
 Write-Host "scenario $Id exit=$code"
}
