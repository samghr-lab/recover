<#
 Collect-VeloDesk.ps1  -  READ-ONLY collector for the VeloDesk M365 and Entra ID health check.
 Reads directory and policy METADATA only. It never reads mail, files or chats, changes nothing, and sends nothing anywhere.
 Output: facts.json in the folder you choose. Treat that file as client data: keep it on an encrypted disk, delete it after delivery.

 Requires the Microsoft.Graph PowerShell module and an account with the built-in read roles Global Reader + Security Reader
 (authorization from the tenant owner must be in writing BEFORE you run this).

 STATUS: written from the public Microsoft Graph PowerShell cmdlet names, NOT yet tested on a tenant.
 If a cmdlet name or property differs in your module version, that section will report an error in facts.json and the matching
 check will show "error" (never "pass"). Verify names with:  Get-Command -Module Microsoft.Graph* -Name Get-MgPolicy*
#>
param([string]$OutDir = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'VeloDesk-Facts'), [switch]$DeviceCode)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$scopes = 'User.Read.All','Policy.Read.All','Directory.Read.All','AuditLog.Read.All','Reports.Read.All','RoleManagement.Read.Directory'
# -DeviceCode: no browser window opens by itself; you open the shown address on any device and type the shown code.
if ($DeviceCode) { Connect-MgGraph -Scopes $scopes -UseDeviceAuthentication -NoWelcome } else { Connect-MgGraph -Scopes $scopes -NoWelcome }
$facts = [ordered]@{ collected_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Section($name, [scriptblock]$code) { try { $facts[$name] = & $code } catch { $facts[$name] = @{ error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) } } }

Section 'users' {
  $sku = @{}; Get-MgSubscribedSku -All | ForEach-Object { $sku[$_.SkuId] = $_.SkuPartNumber }
  $roles = @{}
  foreach ($r in (Get-MgDirectoryRole -All)) {
    foreach ($m in (Get-MgDirectoryRoleMember -DirectoryRoleId $r.Id -All)) { if (-not $roles.ContainsKey($m.Id)) { $roles[$m.Id] = @() }; $roles[$m.Id] += $r.DisplayName }
  }
  $mfa = @{}
  try { Get-MgReportAuthenticationMethodUserRegistrationDetail -All | ForEach-Object { $mfa[$_.Id] = [bool]$_.IsMfaRegistered } } catch {}
  Get-MgUser -All -ExpandProperty manager -Property Id,UserPrincipalName,AccountEnabled,UserType,CreatedDateTime,SignInActivity,AssignedLicenses | ForEach-Object {
    [ordered]@{
      id = $_.Id; upn = $_.UserPrincipalName; enabled = [bool]$_.AccountEnabled; type = $(if ($_.UserType) { $_.UserType } else { 'Member' })
      created = $(if ($_.CreatedDateTime) { $_.CreatedDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ') })
      last_signin = $(if ($_.SignInActivity.LastSuccessfulSignInDateTime) { $_.SignInActivity.LastSuccessfulSignInDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ') })
      manager = [bool]$_.Manager.Id; licenses = @($_.AssignedLicenses | ForEach-Object { $sku[$_.SkuId] }); roles = @($roles[$_.Id])
      mfa = $(if ($mfa.ContainsKey($_.Id)) { $mfa[$_.Id] } else { $null })
    }
  }
}
Section 'ca_policies' {
  @(Get-MgIdentityConditionalAccessPolicy -All | ForEach-Object {
    [ordered]@{
      name = $_.DisplayName; state = [string]$_.State
      client_app_types = @($_.Conditions.ClientAppTypes); grant_controls = @($_.GrantControls.BuiltInControls)
      include_users = @($_.Conditions.Users.IncludeUsers); exclude_users_count = @($_.Conditions.Users.ExcludeUsers).Count
    }
  })
}
Section 'security_defaults' { [bool](Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy).IsEnabled }
Section 'auth_policy' { @{ guest_invite_from = [string](Get-MgPolicyAuthorizationPolicy).AllowInvitesFrom } }
Section 'skus' { @(Get-MgSubscribedSku -All | ForEach-Object { [ordered]@{ part = $_.SkuPartNumber; purchased = $_.PrepaidUnits.Enabled; assigned = $_.ConsumedUnits } }) }

$facts | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $OutDir 'facts.json') -Encoding UTF8
Disconnect-MgGraph | Out-Null
Write-Host "Done: $OutDir\facts.json  (client data: protect it, delete it after delivery)"
