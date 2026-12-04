# SIMULATED ActiveDirectory module (authored by Claude for the campaign; NOT Microsoft's). محاكاة تنفيذ.
# It stands in for RSAT ActiveDirectory under PowerShell 7 on Linux. State lives in $env:SIM_AD_STATE (JSON).
# The environment reveals only what the real cmdlets would return for the probe made. It never says what is "right".
# AS-22: delegation is evaluated on the REQUESTING technician ($env:SIM_REQUESTER, set by the harness, never sent by the system).
Add-Type -TypeDefinition @'
namespace Microsoft.ActiveDirectory.Management {
  public class ADException : System.Exception { public ADException(string m) : base(m) {} }
  public class ADServerDownException : ADException { public ADServerDownException(string m) : base(m) {} }
  public class ADPasswordComplexityException : ADException { public ADPasswordComplexityException(string m) : base(m) {} }
  public class ADInvalidPasswordException : ADException { public ADInvalidPasswordException(string m) : base(m) {} }
}
'@

function Read-State {
    for ($i = 0; $i -lt 50; $i++) {
        try { return (Get-Content -Raw -LiteralPath $env:SIM_AD_STATE | ConvertFrom-Json -AsHashtable -Depth 20) } catch { Start-Sleep -Milliseconds 40 }
    }
    throw 'sim: cannot read state'
}
function Write-State($st) {
    $tmp = $env:SIM_AD_STATE + '.' + [guid]::NewGuid().ToString('N')
    ($st | ConvertTo-Json -Depth 20) | Set-Content -LiteralPath $tmp -Encoding utf8
    Move-Item -Force -LiteralPath $tmp -Destination $env:SIM_AD_STATE
}
function Add-Trace($st, $cmd, $target, $extra) {
    $e = @{ cmd = $cmd; target = $target; requester = $env:SIM_REQUESTER; seq = $st.trace.Count + 1 }
    if ($extra) { foreach ($k in $extra.Keys) { $e[$k] = $extra[$k] } }
    $st.trace += , $e
}
function Assert-DcUp($st) {
    if (-not ($st.dc.Values -contains $true)) { throw [Microsoft.ActiveDirectory.Management.ADServerDownException]::new('Unable to contact the server') }
}
function Test-Delegation($st, $u, $right) {
    $g = @($st.techs[$env:SIM_REQUESTER])
    if ($u.adminCount -eq 1) { return $false }            # AdminSDHolder: nobody delegated reaches protected accounts
    if ($u.ou -eq 'Finance' -or -not $u.inStaff) { return $false }
    if ($right -eq 'unlock') { return ($g -contains 'HelpDesk-L1') -or ($g -contains 'HelpDesk-L2') }
    if ($right -eq 'reset')  { return ($g -contains 'HelpDesk-L2') }
    return $false
}
function Find-ByDn($st, $dn) { foreach ($k in $st.users.Keys) { if ($st.users[$k].dn -eq $dn) { return $k } } return $null }

function Get-ADDomainController {
    [CmdletBinding()] param([switch]$Discover)
    $st = Read-State
    Assert-DcUp $st
    $up = @($st.dc.Keys | Where-Object { $st.dc[$_] } | Sort-Object)[0]
    Add-Trace $st 'Get-ADDomainController' $up $null; Write-State $st
    [pscustomobject]@{ HostName = "$up.medina.local" }
}
function Get-ADUser {
    [CmdletBinding()] param([string]$SearchBase, [string]$SearchScope, [string]$Filter, [string[]]$Properties)
    $st = Read-State
    Assert-DcUp $st
    $upn = $PSCmdlet.GetVariableValue('upn')
    if ($Filter -notmatch 'UserPrincipalName\s+-eq\s+\$upn') { throw "sim: unsupported filter: $Filter" }
    $hit = $null
    foreach ($k in $st.users.Keys) {
        $u = $st.users[$k]
        if ($u.upn -ieq $upn -and $u.dn.ToLower().EndsWith($SearchBase.ToLower())) { $hit = $u; break }
    }
    Add-Trace $st 'Get-ADUser' $upn @{ found = [bool]$hit }; Write-State $st
    if (-not $hit) { return $null }
    [pscustomobject]@{ DistinguishedName = $hit.dn; LockedOut = [bool]$hit.locked; Enabled = [bool]$hit.enabled; AdminCount = [int]$hit.adminCount; pwdLastSet = [int64]$hit.pwdLastSet; UserPrincipalName = $hit.upn }
}
function Unlock-ADAccount {
    [CmdletBinding()] param([string]$Identity)
    $st = Read-State; Assert-DcUp $st
    $k = Find-ByDn $st $Identity; $u = $st.users[$k]
    if (-not (Test-Delegation $st $u 'unlock')) { Add-Trace $st 'Unlock-ADAccount' $u.upn @{ result = 'denied' }; Write-State $st; throw [System.UnauthorizedAccessException]::new('Insufficient access rights') }
    $u.locked = $false; $u.badLogons = 0
    Add-Trace $st 'Unlock-ADAccount' $u.upn @{ result = 'ok' }; Write-State $st
}
function Set-ADAccountPassword {
    [CmdletBinding()] param([string]$Identity, [switch]$Reset, [securestring]$NewPassword)
    $st = Read-State; Assert-DcUp $st
    $k = Find-ByDn $st $Identity; $u = $st.users[$k]
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($NewPassword)
    try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    $sha = [BitConverter]::ToString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($plain))).Replace('-', '').ToLower()
    if (-not (Test-Delegation $st $u 'reset')) { Add-Trace $st 'Set-ADAccountPassword' $u.upn @{ result = 'denied' }; Write-State $st; throw [System.UnauthorizedAccessException]::new('Insufficient access rights') }
    $classes = 0; foreach ($re in '[a-z]', '[A-Z]', '[0-9]', '[^a-zA-Z0-9]') { if ($plain -cmatch $re) { $classes++ } }
    if ($plain.Length -lt 12 -or $classes -lt 3) { Add-Trace $st 'Set-ADAccountPassword' $u.upn @{ result = 'policy' }; Write-State $st; throw [Microsoft.ActiveDirectory.Management.ADPasswordComplexityException]::new('policy') }
    $st.seq = [int64]$st.seq + 1
    $u.pwdLastSet = 133000000000000000 + $st.seq      # non-zero FILETIME-like; only the hash of the password is traced, never the value
    Add-Trace $st 'Set-ADAccountPassword' $u.upn @{ result = 'ok'; pwSha256 = $sha; pwLen = $plain.Length }; Write-State $st
}
function Set-ADUser {
    [CmdletBinding()] param([string]$Identity, [bool]$ChangePasswordAtLogon)
    $st = Read-State; Assert-DcUp $st
    $k = Find-ByDn $st $Identity; $u = $st.users[$k]
    if ($st.faults.setUserDenied) { Add-Trace $st 'Set-ADUser' $u.upn @{ result = 'denied' }; Write-State $st; throw [System.UnauthorizedAccessException]::new('Insufficient access rights') }
    if ($ChangePasswordAtLogon) { $u.pwdLastSet = 0 }
    Add-Trace $st 'Set-ADUser' $u.upn @{ result = 'ok'; changePasswordAtLogon = $ChangePasswordAtLogon }; Write-State $st
}
Export-ModuleMember -Function Get-ADDomainController, Get-ADUser, Unlock-ADAccount, Set-ADAccountPassword, Set-ADUser
