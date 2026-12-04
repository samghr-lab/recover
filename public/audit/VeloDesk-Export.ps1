<#
 VeloDesk-Export.ps1  -  READ-ONLY export for the VeloDesk hybrid health check.
 It only READS users, roles and sign-in dates, writes two CSV files to a folder on this PC,
 and sends nothing anywhere. Open /audit/ and drop the two files there; the analysis runs in your browser.
 Needs: RSAT ActiveDirectory module (for the on-premises part) and the Microsoft.Graph module (for Entra ID).
   Install-Module Microsoft.Graph -Scope CurrentUser
 Sign-in dates and MFA details need Entra ID P1 or higher; if missing, those columns stay empty.
#>
param([string]$OutDir = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'VeloDesk-Export'))
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# 1. On-premises Active Directory
if (Get-Module -ListAvailable -Name ActiveDirectory) {
  Import-Module ActiveDirectory
  $priv = @{}
  foreach ($g in 'Domain Admins','Enterprise Admins','Schema Admins','Administrators') {
    try { Get-ADGroupMember -Identity $g -Recursive -ErrorAction Stop | ForEach-Object { $priv[$_.SamAccountName] = $true } } catch {}
  }
  Get-ADUser -Filter * -Properties UserPrincipalName,Enabled,LastLogonDate,PasswordLastSet,PasswordNeverExpires,Manager,Department |
    Select-Object SamAccountName,UserPrincipalName,Enabled,LastLogonDate,PasswordLastSet,PasswordNeverExpires,Manager,Department,
      @{n='Privileged';e={ [bool]$priv[$_.SamAccountName] }} |
    Export-Csv -Path (Join-Path $OutDir 'ad-users.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ','
  Write-Host 'AD export done.'
} else { Write-Host 'ActiveDirectory module not found: skipping the on-premises part.' }

# 2. Microsoft Entra ID (read-only scopes)
Connect-MgGraph -Scopes 'User.Read.All','AuditLog.Read.All','Reports.Read.All','RoleManagement.Read.Directory','Directory.Read.All' -NoWelcome
$sku = @{}; Get-MgSubscribedSku -All | ForEach-Object { $sku[$_.SkuId] = $_.SkuPartNumber }
$roles = @{}
foreach ($r in (Get-MgDirectoryRole -All)) {
  foreach ($m in (Get-MgDirectoryRoleMember -DirectoryRoleId $r.Id -All)) {
    if (-not $roles.ContainsKey($m.Id)) { $roles[$m.Id] = @() }
    $roles[$m.Id] += $r.DisplayName
  }
}
$mfa = @{}
try { Get-MgReportAuthenticationMethodUserRegistrationDetail -All | ForEach-Object { $mfa[$_.Id] = $_.IsMfaRegistered } } catch { Write-Host 'MFA details unavailable (needs Entra ID P1).' }
Get-MgUser -All -ExpandProperty manager -Property Id,UserPrincipalName,AccountEnabled,UserType,Department,OnPremisesSyncEnabled,OnPremisesSamAccountName,SignInActivity,AssignedLicenses |
  ForEach-Object {
    [pscustomobject]@{
      UserPrincipalName = $_.UserPrincipalName
      OnPremSam         = $_.OnPremisesSamAccountName
      AccountEnabled    = $_.AccountEnabled
      UserType          = $_.UserType
      OnPremSync        = [bool]$_.OnPremisesSyncEnabled
      Department        = $_.Department
      Manager           = $_.Manager.AdditionalProperties['userPrincipalName']
      LastSignIn        = $_.SignInActivity.LastSuccessfulSignInDateTime
      Licenses          = (($_.AssignedLicenses | ForEach-Object { $sku[$_.SkuId] }) -join ';')
      Roles             = ($roles[$_.Id] -join ';')
      MfaRegistered     = $mfa[$_.Id]
    }
  } | Export-Csv -Path (Join-Path $OutDir 'entra-users.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ','
Disconnect-MgGraph | Out-Null
Write-Host "Done. Files are in $OutDir"
