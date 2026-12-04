<#
 Upgrade-Blobs.ps1 - C1 package. Run on YOUR Windows PC (PowerShell 5.1+), from anywhere. It does NOT deploy and does NOT touch Netlify.
 Default = DRY RUN: it only reads (node/npm versions, registry metadata) and prints what it would do.
 With -Apply: backs up package.json, installs the EXACT version, creates package-lock.json, checks the library really contains conditional-write support, runs the test suite.
 Usage:   powershell -ExecutionPolicy Bypass -File .\tools\Upgrade-Blobs.ps1                      (dry run, picks dist-tag "latest")
          powershell -ExecutionPolicy Bypass -File .\tools\Upgrade-Blobs.ps1 -Version 10.0.0 -Apply   (version number is an EXAMPLE: use the one the dry run recommends/you chose)
 NOT TESTED on Windows by Claude (no PowerShell was available when it was written): read the output carefully and send it back if anything looks wrong.
#>
param([string]$Version = "", [switch]$Apply)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
function Step($m) { Write-Host "`n== $m" -ForegroundColor Cyan }
function Fail($m) { Write-Host "FAIL: $m" -ForegroundColor Red; exit 1 }

Step "1. Tools"
$nodeV = (node -v).Trim(); $npmV = (npm -v).Trim()
Write-Host "node $nodeV   npm $npmV"
if (-not (Test-Path package.json)) { Fail "package.json not found in $root" }
Write-Host ("current dependency line: " + (Select-String -Path package.json -Pattern '@netlify/blobs').Line.Trim())

Step "2. Registry (read-only)"
$tags = npm view '@netlify/blobs' dist-tags --json | ConvertFrom-Json
Write-Host ("dist-tags: " + ($tags | ConvertTo-Json -Compress))
if (-not $Version) { $Version = $tags.latest }
if (-not $Version) { Fail "could not determine a version; pass -Version X.Y.Z" }
$eng = (npm view "@netlify/blobs@$Version" engines.node 2>$null)
if ($eng) { $eng = $eng.Trim() }
Write-Host "chosen version: $Version   engines.node: '$eng'"
if ($eng -match '>=\s*(\d+)(\.(\d+))?') {
  $needMajor = [int]$Matches[1]; $needMinor = 0; if ($Matches[3]) { $needMinor = [int]$Matches[3] }
  $have = $nodeV.TrimStart('v').Split('.'); $haveMajor = [int]$have[0]; $haveMinor = [int]$have[1]
  if (($haveMajor -lt $needMajor) -or ($haveMajor -eq $needMajor -and $haveMinor -lt $needMinor)) { Fail "your node $nodeV is older than required ($eng). Install a newer Node (and set NODE_VERSION to the same in Netlify later)." }
  Write-Host "node is compatible with engines.node" -ForegroundColor Green
} else { Write-Host "engines.node not in simple '>=' form: check it by hand against node $nodeV" -ForegroundColor Yellow }

if (-not $Apply) {
  Step "DRY RUN finished - nothing changed"
  Write-Host "Next: re-run with  -Version $Version -Apply   (after you have read the engines line above)."
  exit 0
}

Step "3. Backup + install exact version"
Copy-Item package.json package.json.bak -Force
if (Test-Path package-lock.json) { Copy-Item package-lock.json package-lock.json.bak -Force }
npm install --save-exact "@netlify/blobs@$Version"
if ($LASTEXITCODE -ne 0) { Fail "npm install failed (backup kept as package.json.bak)" }

Step "4. Verify"
$line = (Select-String -Path package.json -Pattern '@netlify/blobs').Line.Trim()
Write-Host "package.json now: $line"
if ($line -match '[\^~]') { Fail "version is not pinned exactly (found ^ or ~)" }
if (-not (Test-Path package-lock.json)) { Fail "package-lock.json was not created" }
npm ls '@netlify/blobs'
if ($LASTEXITCODE -ne 0) { Fail "npm ls reports a problem" }
$dist = Get-ChildItem -Recurse -File node_modules\@netlify\blobs\dist -Include *.js,*.cjs,*.mjs -ErrorAction SilentlyContinue
$hitMatch = $dist | Select-String -Pattern 'onlyIfMatch' -List
$hitNew = $dist | Select-String -Pattern 'onlyIfNew' -List
if (-not $hitMatch -or -not $hitNew) { Fail "the installed library source does NOT mention onlyIfMatch/onlyIfNew: do NOT use this version. Restore: Copy-Item package.json.bak package.json -Force" }
Write-Host "library source mentions onlyIfMatch and onlyIfNew (static evidence only; real behaviour is proven on Netlify at deployment time by tools/storage-bench.mjs)" -ForegroundColor Green

Step "5. Test suite"
node --test tests/*.test.mjs
if ($LASTEXITCODE -ne 0) { Fail "tests failed - do not commit. Restore: Copy-Item package.json.bak package.json -Force; Remove-Item package-lock.json" }

Step "DONE (local only, nothing deployed)"
Write-Host "Commit TOGETHER: package.json + package-lock.json. Do NOT commit node_modules, *.bak."
Write-Host "Send back this whole output if you want me to review it."
