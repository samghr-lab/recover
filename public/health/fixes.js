/* Fix scripts (Microsoft Graph PowerShell) and plain-language explanations for managers.
   Scripts are NOT run by the site: the user copies them. Policies are created in REPORT-ONLY mode so nothing is blocked until an admin enables them. */
(function(){
const H="# VeloDesk IT - review every line before running. Run as an admin of YOUR tenant, ideally on a test first.\n# Needs: Install-Module Microsoft.Graph -Scope CurrentUser\n";
const FIX={
"vd.mfa_coverage":H+`Connect-MgGraph -Scopes "AuditLog.Read.All","Reports.Read.All"
# Lists accounts WITHOUT MFA registered (read-only). Send them the registration link: https://aka.ms/mysecurityinfo
Get-MgReportAuthenticationMethodUserRegistrationDetail -All -Filter "isMfaRegistered eq false" |
  Select-Object UserPrincipalName, IsAdmin, DefaultMfaMethod | Export-Csv .\\no-mfa.csv -NoTypeInformation
Import-Csv .\\no-mfa.csv | Format-Table`,
"vd.ca_mfa":H+`Connect-MgGraph -Scopes "Policy.ReadWrite.ConditionalAccess"
# Creates a policy requiring MFA for everyone in REPORT-ONLY mode (nothing is enforced yet).
# Exclude your emergency (break-glass) accounts: put their object IDs in $break.
$break = @()
New-MgIdentityConditionalAccessPolicy -BodyParameter @{
  displayName="VeloDesk - Require MFA (report-only)"; state="enabledForReportingButNotEnforced"
  conditions=@{ users=@{ includeUsers=@("All"); excludeUsers=$break }; applications=@{ includeApplications=@("All") } }
  grantControls=@{ operator="OR"; builtInControls=@("mfa") } }
# After reviewing sign-in logs for a week, switch the state to "enabled" in the Entra portal.`,
"vd.legacy_auth":H+`Connect-MgGraph -Scopes "Policy.ReadWrite.ConditionalAccess"
# Creates a policy blocking legacy authentication (POP/IMAP/SMTP/old Office) in REPORT-ONLY mode.
$break = @()
New-MgIdentityConditionalAccessPolicy -BodyParameter @{
  displayName="VeloDesk - Block legacy authentication (report-only)"; state="enabledForReportingButNotEnforced"
  conditions=@{ clientAppTypes=@("exchangeActiveSync","other"); users=@{ includeUsers=@("All"); excludeUsers=$break }; applications=@{ includeApplications=@("All") } }
  grantControls=@{ operator="OR"; builtInControls=@("block") } }
# Check sign-in logs for devices still using legacy protocols, fix them, then set the policy to "enabled".`,
"vd.ca_report_only":H+`Connect-MgGraph -Scopes "Policy.Read.All","Policy.ReadWrite.ConditionalAccess"
# Shows which policies are still report-only.
Get-MgIdentityConditionalAccessPolicy | Select-Object DisplayName, State, Id | Format-Table
# When you have reviewed the impact of one policy, enable it (replace the ID):
# Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId "<POLICY-ID>" -State "enabled"`,
"vd.priv_holders":H+`Connect-MgGraph -Scopes "RoleManagement.Read.Directory","Directory.Read.All"
# Lists who holds each admin role (read-only). Remove roles that are not needed; keep 2 to 4 Global Administrators.
Get-MgDirectoryRole -All | ForEach-Object { $r=$_; Get-MgDirectoryRoleMember -DirectoryRoleId $r.Id -All |
  ForEach-Object { [pscustomobject]@{ Role=$r.DisplayName; User=$_.AdditionalProperties.userPrincipalName } } } |
  Sort-Object Role, User | Format-Table -AutoSize`,
"vd.dormant_accounts":H+`Connect-MgGraph -Scopes "User.Read.All","AuditLog.Read.All"
# Lists enabled accounts with no successful sign-in for 90+ days (read-only).
$cut=(Get-Date).AddDays(-90)
$old = Get-MgUser -All -Filter "accountEnabled eq true" -Property DisplayName,UserPrincipalName,SignInActivity |
  Where-Object { $_.SignInActivity.LastSuccessfulSignInDateTime -lt $cut -or -not $_.SignInActivity.LastSuccessfulSignInDateTime }
$old | Select-Object DisplayName,UserPrincipalName,@{n='LastSignIn';e={$_.SignInActivity.LastSuccessfulSignInDateTime}} | Format-Table
# After confirming with managers, disable (not delete) them:
# $old | ForEach-Object { Update-MgUser -UserId $_.Id -AccountEnabled:$false }`,
"vd.orphaned_accounts":H+`Connect-MgGraph -Scopes "User.Read.All"
# Lists enabled users with no manager assigned (read-only).
Get-MgUser -All -Filter "accountEnabled eq true" -ExpandProperty manager -Property DisplayName,UserPrincipalName |
  Where-Object { -not $_.Manager } | Select-Object DisplayName,UserPrincipalName | Format-Table`,
"vd.guests":H+`Connect-MgGraph -Scopes "User.Read.All"
# Lists guest accounts and when they were created (read-only). Remove guests that are no longer needed.
Get-MgUser -All -Filter "userType eq 'Guest'" -Property DisplayName,UserPrincipalName,CreatedDateTime |
  Select-Object DisplayName,UserPrincipalName,CreatedDateTime | Sort-Object CreatedDateTime | Format-Table`,
"vd.unused_licenses":H+`Connect-MgGraph -Scopes "Organization.Read.All"
# Shows paid vs assigned licences per plan (read-only). Unassigned = money you can stop paying.
Get-MgSubscribedSku | Select-Object SkuPartNumber,
  @{n='Paid';e={$_.PrepaidUnits.Enabled}}, @{n='Assigned';e={$_.ConsumedUnits}}, @{n='Unused';e={$_.PrepaidUnits.Enabled-$_.ConsumedUnits}} | Format-Table`
};
const MGR={
"vd.mfa_coverage":{en:"Some staff log in with a password only. If one password leaks, an attacker reads company mail and files. Cost to fix: a few minutes per person, usually free.",fr:"Certains employés se connectent avec un simple mot de passe. Si l'un fuit, un attaquant lit les e-mails et fichiers de l'entreprise. Coût de correction : quelques minutes par personne, souvent gratuit.",ar:"بعض الموظفين يدخلون بكلمة مرور فقط. إن تسربت واحدة يقرأ المهاجم بريد الشركة وملفاتها. تكلفة الإصلاح: دقائق لكل موظف وغالبا مجانا."},
"vd.ca_mfa":{en:"There is no company-wide rule that forces a second login step. Adding one is the single biggest protection against account theft.",fr:"Aucune règle globale n'impose une seconde étape de connexion. En ajouter une est la protection la plus efficace contre le vol de comptes.",ar:"لا توجد قاعدة شاملة تفرض خطوة تحقق ثانية. إضافتها أكبر حماية ضد سرقة الحسابات."},
"vd.legacy_auth":{en:"Old email protocols still work and they bypass the second login step. Attackers look for them first. Blocking them is safe once old devices are updated.",fr:"D'anciens protocoles de messagerie fonctionnent encore et contournent la seconde étape de connexion. Les attaquants les cherchent en premier. Les bloquer est sans risque une fois les anciens appareils mis à jour.",ar:"بروتوكولات بريد قديمة ما زالت تعمل وتتجاوز خطوة التحقق الثانية، وهي أول ما يبحث عنه المهاجمون. حظرها آمن بعد تحديث الأجهزة القديمة."},
"vd.ca_report_only":{en:"Security rules were written but are only observing, not protecting yet. Turning them on is a quick decision after a short review.",fr:"Des règles de sécurité existent mais ne font qu'observer, sans protéger. Les activer est une décision rapide après une courte revue.",ar:"قواعد الأمان موجودة لكنها تراقب فقط ولا تحمي بعد. تفعيلها قرار سريع بعد مراجعة قصيرة."},
"vd.priv_holders":{en:"Too many people hold full control of the company's systems. Every extra administrator is one more account an attacker can target. Fewer admins means less risk at no cost.",fr:"Trop de personnes ont le contrôle total des systèmes. Chaque administrateur en plus est une cible. Moins d'administrateurs = moins de risque, sans coût.",ar:"أشخاص كثيرون لديهم تحكم كامل بأنظمة الشركة، وكل مدير إضافي حساب يمكن استهدافه. مديرون أقل يعني خطرا أقل دون تكلفة."},
"vd.dormant_accounts":{en:"Accounts of people who no longer sign in are still active. Nobody notices if they are misused. Disabling them costs nothing and may free paid licences.",fr:"Des comptes de personnes qui ne se connectent plus sont toujours actifs. Personne ne remarque s'ils sont détournés. Les désactiver est gratuit et peut libérer des licences payantes.",ar:"حسابات أشخاص لا يدخلون منذ مدة ما زالت فعالة ولن يلاحظ أحد إن أُسيء استخدامها. تعطيلها مجاني وقد يوفر تراخيص مدفوعة."},
"vd.orphaned_accounts":{en:"Some accounts have no responsible manager, so nobody can confirm if they should still exist.",fr:"Certains comptes n'ont pas de responsable, personne ne peut confirmer s'ils doivent encore exister.",ar:"بعض الحسابات بلا مدير مسؤول، فلا أحد يؤكد إن كان يجب أن تبقى."},
"vd.guests":{en:"External people still have access to your tenant. Review who still needs it.",fr:"Des personnes externes ont encore accès à votre environnement. Vérifiez qui en a encore besoin.",ar:"أشخاص من خارج الشركة ما زال لهم وصول. راجع من يحتاجه فعلا."},
"vd.unused_licenses":{en:"You are paying for licences nobody uses. Removing them lowers the monthly bill immediately.",fr:"Vous payez des licences que personne n'utilise. Les retirer réduit la facture mensuelle immédiatement.",ar:"تدفع مقابل تراخيص لا يستخدمها أحد. إزالتها تخفض الفاتورة الشهرية فورا."}
};
window.VDFix={FIX,MGR};
})();
