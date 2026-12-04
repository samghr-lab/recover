# VeloDesk scripts (real execution)

Used only with `VELODESK_ENV=production`. The web app can only run the scripts in this folder, with parameters it has
already validated. Protocol: line 1 of stdin = JSON request, line 2 = the new password (reset only). Output = one JSON line with a code.

## Before the first real run (do this in a VM lab first)
1. Run VeloDesk on a **domain-joined Windows host** with RSAT "Active Directory module for PowerShell".
2. Create a dedicated service account (for example `svc-velodesk`) and run VeloDesk under it.
3. In *Active Directory Users and Computers* -> right-click the staff OU -> *Delegate Control* -> that account:
   * Common task **"Reset user passwords and force password change at next logon"** (mission 1)
   * Custom task, user objects: **Read + Write `lockoutTime`** (mission 2, unlock)
   * Read general user properties (including `adminCount`)
   Never Domain Admin, never the whole domain.
4. Set `VELODESK_AD_SEARCHBASE` to that OU, for example `OU=Staff,DC=corp,DC=local`. The scripts search only there.
5. Sign the scripts (recommended) so `AllSigned` policies and EDR products accept them:
   `Set-AuthenticodeSignature .\ad_account.ps1 -Certificate (Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert)`
   If you cannot sign yet (lab only): `set VELODESK_PS_BYPASS=1`.
6. Test the script by hand (read-only):
   `'{"action":"state","upn":"jdoe@corp.local"}' | powershell -NoProfile -File .\ad_account.ps1`

## Lab test plan
1. Unlock: lock a test user on purpose (5 wrong passwords), run **Account Unlock**. Expect 4 green steps.
2. Reset: create a ticket, request **Password Reset** as technician A, approve as technician B or a lead.
   Expect: a one-time panel with the temporary password; signing in as the test user forces a new password.
3. Negative tests: (a) a test user in "Domain Admins" or with adminCount=1 -> refused at step 2; (b) a disabled user -> refused;
   (c) a user outside the OU -> "not found"; (d) a password that your policy rejects (lower the generated length is not possible:
   raise the domain minimum length to 20 and expect "rejected by the domain password policy"); (e) approve as the same person -> 403.
4. Check the audit page: MISSION_START, MISSION_APPROVED, CREDENTIAL_ISSUED (who saw the password), MISSION_DONE; run Verify.
5. If PowerShell Script Block / Module logging is on, check the event logs: the password must not appear (it is read with
   `[Console]::In.ReadLine()` and turned into a SecureString character by character).

## Limits you should know
* It queries whichever domain controller answers first. After a change the post-check re-reads up to 3 times (2 s apart) because replication is not instant.
* `adminCount=1` is also set on accounts that were privileged in the past. That errs on the safe side: such accounts are refused.
* If "force change at next sign-in" cannot be written, the script reports PARTIAL and the server does NOT show the password; fix the delegation and run again.
* Cloud-only (Entra ID) accounts are not handled by these scripts yet (Graph executor not built).
