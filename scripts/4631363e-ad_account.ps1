<#
  VeloDesk - Active Directory account actions (health, state, unlock, reset, verify, verify_reset).

  Protocol (stdin, never the command line):
    line 1 : JSON  {"action": "...", "upn": "user@domain"}
    line 2 : the NEW PASSWORD, only for action "reset"
  Output   : ONE line of JSON  {"code": "OK|NOT_FOUND|...", "data": {...}}
  Codes are language-independent: no human-readable text is ever parsed by the server.

  Safety rules built in:
    * The search is confined to $env:VELODESK_AD_SEARCHBASE (the staff OU).
    * Privileged accounts (AdminCount = 1) are never touched.
    * The password is read with [Console]::In.ReadLine() and turned into a SecureString character by
      character, so it never appears as a cmdlet parameter value (PowerShell module logging, event 4103).
    * Run under a service account with delegated rights only (see scripts/README.md), never Domain Admin.
#>
$ErrorActionPreference = 'Stop'

function Send-Result($code, $data) {
    @{ code = $code; data = $data } | ConvertTo-Json -Compress -Depth 4
    exit 0
}

try {
    Import-Module ActiveDirectory -ErrorAction Stop

    $req    = [Console]::In.ReadLine() | ConvertFrom-Json
    $action = [string]$req.action
    $upn    = [string]$req.upn
    if ($upn -notmatch '^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$') { Send-Result 'BAD_INPUT' $null }

    if ($action -eq 'health') {
        $dc = Get-ADDomainController -Discover -ErrorAction Stop
        Send-Result 'OK' @{ dc = [string]$dc.HostName }
    }

    $base = $env:VELODESK_AD_SEARCHBASE
    if ([string]::IsNullOrWhiteSpace($base)) { Send-Result 'NOT_CONFIGURED' $null }

    $u = Get-ADUser -SearchBase $base -SearchScope Subtree -Filter { UserPrincipalName -eq $upn } `
            -Properties LockedOut, Enabled, AdminCount, pwdLastSet
    if (-not $u) { Send-Result 'NOT_FOUND' $null }
    $privileged = ($u.AdminCount -eq 1)

    switch ($action) {
        'state'  { Send-Result 'OK' @{ locked = [bool]$u.LockedOut; enabled = [bool]$u.Enabled; privileged = $privileged } }
        'verify' { Send-Result 'OK' @{ locked = [bool]$u.LockedOut } }
        'verify_reset' {
            # pwdLastSet = 0 means "user must change the password at next logon"
            Send-Result 'OK' @{ must_change = ([int64]$u.pwdLastSet -eq 0); enabled = [bool]$u.Enabled }
        }
        'unlock' {
            if ($privileged)       { Send-Result 'PRIVILEGED' $null }
            if (-not $u.Enabled)   { Send-Result 'DISABLED' $null }
            if (-not $u.LockedOut) { Send-Result 'NOT_LOCKED' $null }
            Unlock-ADAccount -Identity $u.DistinguishedName
            Send-Result 'OK' $null
        }
        'reset' {
            if ($privileged)     { Send-Result 'PRIVILEGED' $null }
            if (-not $u.Enabled) { Send-Result 'DISABLED' $null }
            $pw = [Console]::In.ReadLine()
            if ([string]::IsNullOrEmpty($pw) -or $pw.Length -lt 12) { Send-Result 'BAD_INPUT' $null }
            $ss = New-Object System.Security.SecureString
            foreach ($c in $pw.ToCharArray()) { $ss.AppendChar($c) }
            $ss.MakeReadOnly()
            $pw = $null
            Set-ADAccountPassword -Identity $u.DistinguishedName -Reset -NewPassword $ss
            try   { Set-ADUser -Identity $u.DistinguishedName -ChangePasswordAtLogon $true }
            catch { Send-Result 'PARTIAL' $null }   # password is set but NOT forced to change: server hides it
            Send-Result 'OK' $null
        }
        default { Send-Result 'BAD_INPUT' $null }
    }
}
catch [Microsoft.ActiveDirectory.Management.ADServerDownException]       { Send-Result 'UNREACHABLE' $null }
catch [System.UnauthorizedAccessException]                                { Send-Result 'DENIED' $null }
catch [Microsoft.ActiveDirectory.Management.ADPasswordComplexityException] { Send-Result 'POLICY' $null }
catch [Microsoft.ActiveDirectory.Management.ADInvalidPasswordException]   { Send-Result 'POLICY' $null }
catch [Microsoft.ActiveDirectory.Management.ADException] {
    [Console]::Error.WriteLine($_.Exception.GetType().FullName)   # type only, never the message
    Send-Result 'AD_ERROR' $null
}
catch {
    [Console]::Error.WriteLine($_.Exception.GetType().FullName)
    Send-Result 'SCRIPT_ERROR' $null
}
