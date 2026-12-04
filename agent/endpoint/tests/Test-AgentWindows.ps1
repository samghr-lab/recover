<# Windows-ONLY tests of VeloDesk-EndpointAgent.ps1: real CNG key, the signed-result round trip, and the end-to-end flow (enroll, cancel, dns, printer with the service guard).
   NOT RUN by the author (no Windows was available): the first real run is the CI workflow .github/workflows/endpoint-agent.yml or the owner. Run as Administrator in Windows PowerShell 5.1:
     powershell -NoProfile -ExecutionPolicy Bypass -File .\agent\endpoint\tests\Test-AgentWindows.ps1 -OutDir $env:TEMP\vd-win
   Then verify the files with the server's code:  node tools/verify-agent-result.mjs <OutDir>\e2e-dns.json <OutDir>\enroll.json
   It creates CNG keys named VeloDesk-CI-<guid> and deletes them at the end. It restarts the Print Spooler service and clears the spool folder (the 'printer' fix), so do not run it on a PC that is printing. #>
param([Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference='Stop'
$here=Split-Path -Parent $MyInvocation.MyCommand.Path; $agent=Join-Path $here '..\VeloDesk-EndpointAgent.ps1'
if(-not $IsWindows -and $PSVersionTable.PSEdition -eq 'Core'){throw 'Windows only'}
. $agent
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$fails=@(); function Check([bool]$ok,[string]$what){ if($ok){Write-Host "PASS  $what"}else{Write-Host "FAIL  $what" -ForegroundColor Red; $script:fails+=$what} }
$tag='VeloDesk-CI-'+[guid]::NewGuid().ToString('N').Substring(0,12); $names=@($tag,"$tag-e2e")
try{
 # 1. the CNG key: created, persisted, non-exportable, ECDSA P-256; signs; public part exports
 $k=Get-DeviceKey $tag $false
 Check ($k.Key.ExportPolicy -eq [System.Security.Cryptography.CngExportPolicies]::None) 'CNG key export policy is None'
 $threw=$false; try{[void]$k.ExportParameters($true)}catch{$threw=$true}; Check $threw 'the private key cannot be exported'
 Check ($k.KeySize -eq 256) 'key is P-256'
 $k2=Get-DeviceKey $tag $false; Check ($k2.Key.UniqueName -eq $k.Key.UniqueName) 'the same persisted key is found again (not re-created)'
 $pem=Get-PublicKeyPem $k; [IO.File]::WriteAllText((Join-Path $OutDir 'pub.pem'),$pem)
 $r=New-ResultObject @{mode='sfc';outcome='completed';admin=$true;command=$F['sfc'].c;started='2026-11-23T08:00:00Z';steps=@(@{tool='sfc';exitCode=0});rp=@{status='created';at=1800000000000};services=@();changes=$true;after=@('Exit class sfc: ok');runId='rn_'+('a'*32);nonce=('N'*43);deviceId='dv_'+('b'*32)}
 $signed=Get-SignedResult $r $k; [IO.File]::WriteAllText((Join-Path $OutDir 'cng-signed.json'),(ConvertTo-Canonical $signed),(New-Object System.Text.UTF8Encoding($false)))
 $body=@{}; foreach($x in $signed.Keys){if($x -ne 'sig'){$body[$x]=$signed[$x]}}
 Check ($k.VerifyData((Get-CanonicalBytes $body),[Convert]::FromBase64String(($signed.sig.Replace('-','+').Replace('_','/')+'==').Substring(0,88)),[System.Security.Cryptography.HashAlgorithmName]::SHA256)) 'CNG signature verifies locally (P1363)'
 # 2. restore point + exit-code logic that only Windows can run
 $rp=New-VdRestorePoint 'sfc' ('rn_'+[guid]::NewGuid().ToString('N')); Write-Host "INFO  restore point status on this machine: $($rp.status)"; Check (@('created','failed','skipped_throttled') -contains $rp.status) 'restore point returns one of the three evidence values (any of them is fine on CI)'
 [IO.File]::WriteAllText((Join-Path $OutDir 'restore-status.txt'),$rp.status)
 # 3. end to end through the real script (answers YES on stdin)
 $ps=(Get-Process -Id $PID).Path; $common=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$agent,'-KeyName',"$tag-e2e",'-RunId',('rn_'+('c'*32)),'-Nonce',('M'*43),'-DeviceId',('dv_'+('d'*32)))
 & $ps -NoProfile -ExecutionPolicy Bypass -File $agent -Mode enroll -KeyName "$tag-e2e" -EnrollmentToken ('T'*43) -OutFile (Join-Path $OutDir 'enroll.json') | Out-Null; Check ($LASTEXITCODE -eq 0) 'enroll writes the request'
 'no' | & $ps @common -Mode dns -OutFile (Join-Path $OutDir 'e2e-cancel.json') | Out-Null; Check ($LASTEXITCODE -eq 2) 'answering anything but YES cancels (exit 2)'
 'YES' | & $ps @common -Mode dns -OutFile (Join-Path $OutDir 'e2e-dns.json') | Out-Null; Check ($LASTEXITCODE -eq 0) 'dns runs end to end (exit 0)'
 $before=(Get-Service Spooler).Status
 'YES' | & $ps @common -Mode printer -RestoreRule log_override -OutFile (Join-Path $OutDir 'e2e-printer.json') | Out-Null; Write-Host "INFO  printer exit code $LASTEXITCODE"; Check (@(0,1) -contains $LASTEXITCODE) 'printer run finishes with 0 or 1 (never blocked: override rule given)'
 Check ((Get-Service Spooler).Status -eq $before) 'SERVICE GUARD: the Print Spooler is back in its original state'
 'YES' | & $ps @common -Mode printer -RestoreRule block -OutFile (Join-Path $OutDir 'e2e-printer-block.json') | Out-Null; Write-Host "INFO  printer(block) exit code $LASTEXITCODE (4 = blocked by restore point, 0 = restore point was created)"; Check (@(0,1,4) -contains $LASTEXITCODE) 'printer under rule block: blocked (4) or ran because a restore point exists'
 Check ((Get-Service Spooler).Status -eq $before) 'SERVICE GUARD again after the second run'
}
finally{
 foreach($n in $names){ try{ $prov=[System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider; if([System.Security.Cryptography.CngKey]::Exists($n,$prov)){[System.Security.Cryptography.CngKey]::Open($n,$prov).Delete()} }catch{ Write-Host "WARN  could not delete key $n" } }
}
if($fails.Count -gt 0){Write-Host "`n$($fails.Count) FAILED: $($fails -join ' | ')" -ForegroundColor Red; exit 1}
Write-Host "`nAll Windows checks passed. Now verify the files with node tools/verify-agent-result.mjs." -ForegroundColor Green
