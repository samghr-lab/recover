<#
 Sign-VeloDesk.ps1 - run on YOUR Windows PC (PowerShell 5.1+), from the project root.
 1) Creates a self-signed code-signing certificate "VeloDesk IT" in your personal store (once).
 2) Signs the downloadable .ps1 files under public\.
 3) Exports the PUBLIC certificate (public\assets\VeloDesk-IT-signing.cer) and writes public\SHA256SUMS.txt.
 Then re-deploy the site. The private key never leaves your PC. Never publish a .pfx.
 Usage:  powershell -ExecutionPolicy Bypass -File .\tools\Sign-VeloDesk.ps1
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$files = @("public\health\Collect-VeloDesk.ps1","public\audit\VeloDesk-Export.ps1","public\fix\VeloDesk-Agent.ps1") | ForEach-Object { Join-Path $root $_ } | Where-Object { Test-Path $_ }

$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -eq "CN=VeloDesk IT" -and $_.NotAfter -gt (Get-Date).AddDays(30) } | Select-Object -First 1
if (-not $cert) {
  $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=VeloDesk IT" -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(3)
  Write-Host "Created certificate $($cert.Thumbprint)"
}
Export-Certificate -Cert $cert -FilePath (Join-Path $root "public\assets\VeloDesk-IT-signing.cer") -Force | Out-Null

foreach ($f in $files) {
  # Authenticode signing needs a consistent encoding: re-save as UTF-8 with BOM first.
  $txt = [IO.File]::ReadAllText($f)
  $txt = $txt -replace "(?s)\r?\n# SIG # Begin signature block.*$", ""
  [IO.File]::WriteAllText($f, $txt.TrimEnd() + "`r`n", (New-Object Text.UTF8Encoding($true)))
  $r = Set-AuthenticodeSignature -FilePath $f -Certificate $cert -HashAlgorithm SHA256 -TimestampServer "http://timestamp.digicert.com"
  Write-Host ("{0,-28} {1}" -f (Split-Path $f -Leaf), $r.Status)
}

$sums = foreach ($f in $files) { $h = (Get-FileHash $f -Algorithm SHA256).Hash.ToLower(); "$h  $(($f.Substring($root.Length+1)) -replace '\\','/')" }
$sums | Set-Content (Join-Path $root "public\SHA256SUMS.txt") -Encoding ascii
Write-Host "`nCertificate thumbprint (publish this on your site): $($cert.Thumbprint)"
Write-Host "Done. NEXT (sign-then-hash): node tools\seal.mjs   (hashes the FINAL signed files into public\MANIFEST.json; set VD_SIGNING_KEY to also sign it), then node tools\seal.mjs --check. Hashes: public\SHA256SUMS.txt"
