
const USERS=[
 {n:"Alex Turner",sam:"aturner",upn:"alex.turner@corp.local",ou:"Engineering",dev:"Compliant",c:"ok"},
 {n:"Sarah Connor",sam:"sconnor",upn:"sarah.connor@corp.local",ou:"Sales (Entra ID)",dev:"Sync pending",c:"warn"},
 {n:"Omar Ben Ali",sam:"obenali",upn:"omar.benali@corp.local",ou:"Finance",dev:"Non-compliant",c:"bad"},
 {n:"Lina Haddad",sam:"lhaddad",upn:"lina.haddad@corp.local",ou:"HR",dev:"Compliant",c:"ok"},
 {n:"Youssef Mansour",sam:"ymansour",upn:"youssef.mansour@corp.local",ou:"IT Operations",dev:"Compliant",c:"ok"}
];
const M=[
 {cat:"Identity",i:"🔓",t:"Unlock account",d:"Unlock AD account and force a password change",cmd:"Unlock-ADAccount -Identity {sam}",kw:"unlock locked password account"},
 {cat:"Identity",i:"📱",t:"Reset MFA",d:"Clear stuck Authenticator methods",cmd:"Graph: DELETE /users/{upn}/authentication/microsoftAuthenticatorMethods/{id}",kw:"mfa authenticator multi factor"},
 {cat:"Identity",i:"👥",t:"Change group membership",d:"Add or remove AD security groups",cmd:"Add-ADGroupMember -Identity \"GRP-Finance\" -Members {sam}",kw:"group security membership access"},
 {cat:"Identity",i:"🚫",t:"Emergency freeze",d:"Disable a compromised user and revoke sessions",danger:1,cmd:"Disable-ADAccount -Identity {sam}; Revoke-MgUserSignInSession -UserId {upn}",kw:"freeze disable compromised lock"},
 {cat:"Mailbox",i:"📬",t:"Shared mailbox",d:"Create it and grant FullAccess",cmd:"New-Mailbox -Shared -Name \"Support\"; Add-MailboxPermission -User {upn} -AccessRights FullAccess",kw:"shared mailbox exchange permission"},
 {cat:"Mailbox",i:"✈️",t:"Out-of-office",d:"Auto-reply and forwarding",cmd:"Set-MailboxAutoReplyConfiguration -Identity {upn} -AutoReplyState Enabled",kw:"out of office auto reply forwarding vacation"},
 {cat:"Mailbox",i:"🛡️",t:"Email quarantine",d:"Review and release blocked messages",cmd:"Get-QuarantineMessage -RecipientAddress {upn}",kw:"quarantine spam defender release email"},
 {cat:"Mailbox",i:"@",t:"Email aliases",d:"Add or remove secondary addresses",cmd:"Set-Mailbox -Identity {upn} -EmailAddresses @{add=\"alias@corp.local\"}",kw:"alias address email secondary"},
 {cat:"Devices",i:"🔑",t:"BitLocker recovery key",d:"Retrieve the recovery key",cmd:"Graph: GET /informationProtection/bitlocker/recoveryKeys?$filter=deviceId eq '{id}'",kw:"bitlocker recovery key encryption"},
 {cat:"Devices",i:"🔄",t:"Intune policy sync",d:"Force an immediate MDM sync",cmd:"Graph: POST /deviceManagement/managedDevices/{id}/syncDevice",kw:"intune sync policy mdm push"},
 {cat:"Devices",i:"✅",t:"Device compliance",d:"Check OS security standards",cmd:"Graph: GET /deviceManagement/managedDevices?$filter=userPrincipalName eq '{upn}'",kw:"compliance device os security check"},
 {cat:"Devices",i:"🗑️",t:"Remote wipe",d:"Wipe a lost or stolen laptop",danger:1,cmd:"Graph: POST /deviceManagement/managedDevices/{id}/wipe",kw:"wipe lost stolen laptop reset"},
 {cat:"Network & policy",i:"🌐",t:"IP & DNS reset",d:"Release, renew IP and flush DNS",cmd:"ipconfig /release; ipconfig /renew; ipconfig /flushdns",kw:"ip dns network internet flush renew"},
 {cat:"Network & policy",i:"📜",t:"Link GPO to OU",d:"Link a GPO and force an update",cmd:"New-GPLink -Name \"Disable_USB_Storage\" -Target \"OU=Sales,DC=corp,DC=local\"; Invoke-GPUpdate -Force",kw:"gpo policy group ou usb link update"},
 {cat:"Licenses",i:"💰",t:"Reclaim unused licenses",d:"Revoke licenses unused for 30+ days",danger:1,cmd:"Set-MgUserLicense -UserId {upn} -RemoveLicenses @(...) -AddLicenses @{}",kw:"reclaim license cost unused revoke e5"},
 {cat:"Licenses",i:"📈",t:"License tier change",d:"Move a user to the right plan by role",cmd:"Set-MgUserLicense -UserId {upn} -AddLicenses @(...) -RemoveLicenses @()",kw:"license tier upgrade role plan"},
 {cat:"Lifecycle",i:"🆕",t:"New employee (joiner)",d:"Create account, mailbox, groups and license",cmd:"New-ADUser -SamAccountName {sam} -UserPrincipalName {upn} -Enabled $true; Add-ADGroupMember -Identity 'GRP-AllStaff' -Members {sam}; Set-MgUserLicense -UserId {upn} -AddLicenses @(...) -RemoveLicenses @()",kw:"new joiner onboarding hire create account employee start"},
 {cat:"Lifecycle",i:"🔀",t:"Role change (mover)",d:"Update department, groups and license",cmd:"Set-ADUser -Identity {sam} -Department 'Sales'; Remove-ADGroupMember -Identity 'GRP-Old' -Members {sam}; Add-ADGroupMember -Identity 'GRP-New' -Members {sam}",kw:"mover transfer role change department promotion"},
 {cat:"Lifecycle",i:"👋",t:"Employee leaves (leaver)",d:"Disable, remove access, convert mailbox, reclaim license",danger:1,cmd:"Disable-ADAccount -Identity {sam}; Revoke-MgUserSignInSession -UserId {upn}; Set-Mailbox -Identity {upn} -Type Shared; Set-MgUserLicense -UserId {upn} -RemoveLicenses @(...) -AddLicenses @{}",kw:"leaver offboarding terminate resign exit remove access"},
 {cat:"Lifecycle",i:"⏳",t:"Extend contractor expiry",d:"Extend the account expiry date by 90 days",cmd:"Set-ADAccountExpiration -Identity {sam} -DateTime (Get-Date).AddDays(90)",kw:"contractor expiry extend temporary expire"},
 {cat:"Identity",i:"🔐",t:"Reset password",d:"Temporary password, change required at next logon",cmd:"Set-ADAccountPassword -Identity {sam} -Reset; Set-ADUser -Identity {sam} -ChangePasswordAtLogon $true",kw:"password reset forgot temporary change"},
 {cat:"Identity",i:"📅",t:"Check password expiry",d:"Show last change and expiry status",cmd:"Get-ADUser -Identity {sam} -Properties PasswordLastSet,PasswordExpired,PasswordNeverExpires",kw:"password expiry expire expired last set"},
 {cat:"Identity",i:"🧾",t:"Review sign-in logs",d:"Show recent sign-ins and failures",cmd:"Graph: GET /auditLogs/signIns?$filter=userPrincipalName eq '{upn}'&$top=20",kw:"sign in logs login failed audit suspicious"},
 {cat:"Mailbox",i:"🔎",t:"Message trace",d:"Find out where an email went",cmd:"Get-MessageTraceV2 -RecipientAddress {upn} -StartDate (Get-Date).AddDays(-2)",kw:"message trace email not received delivery missing"},
 {cat:"Mailbox",i:"📣",t:"Distribution list",d:"Add or remove list members",cmd:"Add-DistributionGroupMember -Identity 'all-sales@corp.local' -Member {upn}",kw:"distribution list group email dl member"},
 {cat:"Mailbox",i:"📦",t:"Increase mailbox quota",d:"Raise the storage limit",cmd:"Set-Mailbox -Identity {upn} -ProhibitSendQuota 95GB -IssueWarningQuota 90GB",kw:"mailbox full quota storage size limit"},
 {cat:"Devices",i:"🦠",t:"Defender quick scan",d:"Start a malware scan on the device",cmd:"Graph: POST /deviceManagement/managedDevices/{id}/windowsDefenderScan",kw:"defender scan malware virus antivirus"},
 {cat:"Devices",i:"🔁",t:"Restart device",d:"Reboot a managed device remotely",cmd:"Graph: POST /deviceManagement/managedDevices/{id}/rebootNow",kw:"restart reboot device slow frozen"},
 {cat:"Network & policy",i:"🎫",t:"GPO & Kerberos refresh",d:"Refresh policy and purge Kerberos tickets",cmd:"gpupdate /force; klist purge",kw:"gpupdate kerberos refresh policy ticket access denied"},
 {cat:"Network & policy",i:"🖨️",t:"Restart print spooler",d:"Fix stuck print jobs",cmd:"Restart-Service -Name Spooler",kw:"printer print spooler stuck queue"},
 {cat:"Network & policy",i:"📡",t:"Connectivity test",d:"Test DNS and domain controller access",cmd:"Test-NetConnection -ComputerName dc01.corp.local -Port 389; Resolve-DnsName corp.local",kw:"connectivity network test vpn wifi dns domain controller slow"},
 {cat:"Network & policy",i:"☁️",t:"Force AD to Entra sync",d:"Run a delta sync cycle",cmd:"Start-ADSyncSyncCycle -PolicyType Delta",kw:"sync entra connect delta azure hybrid"},
 {cat:"Licenses",i:"📊",t:"License usage report",d:"Show assigned vs available licenses",cmd:"Get-MgSubscribedSku | Select SkuPartNumber,ConsumedUnits,PrepaidUnits",kw:"license report usage available assigned cost"},
 {cat:"Security & Web",i:"🔒",t:"Web SSL Cert Check",d:"Check web domain HTTPS SSL certificate validity and expiration",cmd:"[Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}; $req = [Net.HttpWebRequest]::Create('https://corp.local'); $req.GetResponse(); $req.ServicePoint.Certificate",kw:"ssl tls certificate web domain https expire security"}
];
const $=id=>document.getElementById(id);
let user=USERS[0],cat="All",runs=0,pending=null,role="tech.01",A=[];

function log(msg,cls){const p=document.createElement("p");p.className=cls||"";p.textContent=msg;$("log").appendChild(p);$("log").scrollTop=$("log").scrollHeight}
function ts(){return new Date().toLocaleTimeString([], {hour12:false})}

function renderUsers(){
  $("users").tBodies[0].innerHTML="";
  const uq=($("usearch")?$("usearch").value:"").toLowerCase();
  USERS.filter(u=>(u.n+u.upn+u.ou).toLowerCase().includes(uq)).forEach(u=>{
    const tr=document.createElement("tr");tr.tabIndex=0;tr.setAttribute("aria-selected",u===user);
    tr.innerHTML=`<td><b></b><br><small style="color:var(--muted)"></small></td><td></td><td class="${u.c}"></td>`;
    tr.children[0].children[0].textContent=u.n;tr.children[0].children[2].textContent=u.upn;
    tr.children[1].textContent=u.ou;tr.children[2].textContent=u.dev;
    const pick=()=>{user=u;renderUsers();log(`[${ts()}] Selected ${u.upn}`,"t")};
    tr.onclick=pick;tr.onkeydown=e=>{if(e.key==="Enter")pick()};
    $("users").tBodies[0].appendChild(tr);
  });
}
function renderTabs(){
  const cats=["All",...new Set(M.map(m=>m.cat))];$("tabs").innerHTML="";
  cats.forEach(c=>{const b=document.createElement("button");b.className="tab";b.textContent=c;b.setAttribute("aria-pressed",c===cat);b.onclick=()=>{cat=c;renderTabs();renderGrid()};$("tabs").appendChild(b)});
}
function renderGrid(){
  const q=$("search").value.toLowerCase().trim();$("grid").innerHTML="";
  M.filter(m=>(cat==="All"||m.cat===cat)&&(!q||(m.t+" "+m.d+" "+m.kw).toLowerCase().includes(q))).forEach(m=>{
    const b=document.createElement("button");b.className="m"+(m.danger?" d":"");
    b.innerHTML=`<b></b><span></span>${m.danger?'<div class="tag">⚠ Needs approval</div>':""}`;
    b.children[0].textContent=m.i+" "+m.t;b.children[1].textContent=m.d;
    b.onclick=()=>start(m);$("grid").appendChild(b);
  });
  if(!$("grid").children.length){$("grid").innerHTML='<p style="color:var(--muted)">No mission matches your search.</p>'}
}
const PARAMS={
 "Change group membership":[["Group","GRP-Finance"]],
 "Link GPO to OU":[["GPO name","Disable_USB_Storage"],["Target OU","OU=Sales,DC=corp,DC=local"]],
 "Email aliases":[["New alias","alias@corp.local"]],
 "Distribution list":[["List address","all-sales@corp.local"]],
 "Increase mailbox quota":[["Send limit","95GB"],["Warning limit","90GB"]],
 "Role change (mover)":[["Department","Sales"],["Old group","GRP-Old"],["New group","GRP-New"]],
 "Extend contractor expiry":[["Days","90"]],
 "Connectivity test":[["Server","dc01.corp.local"]]
};
const SENS=["Unlock account","Reset MFA","Reset password"];
const UNDO={"Emergency freeze":"Enable-ADAccount -Identity {sam}","Change group membership":"Remove-ADGroupMember -Identity 'GRP-Finance' -Members {sam}","Email aliases":"Set-Mailbox -Identity {upn} -EmailAddresses @{remove='alias@corp.local'}","Link GPO to OU":"Remove-GPLink -Name 'Disable_USB_Storage' -Target 'OU=Sales,DC=corp,DC=local'"};
let stamps=[],cur=null;
function devs(u){const s=u.sam.toUpperCase();return ["LAPTOP-"+s,"PHONE-"+s]}
function build(tpl,vals,dev,u){let c=tpl;(vals||[]).forEach(v=>{c=c.split(v.d).join(v.v)});return c.replaceAll("{sam}",u.sam).replaceAll("{upn}",u.upn).replaceAll("{id}",dev||"<deviceId>")}
function notify(t){const e=$("toast");e.textContent="🔔 "+t+" (simulated Teams/email notification)";e.classList.add("on");clearTimeout(notify.h);notify.h=setTimeout(()=>e.classList.remove("on"),2800)}
function field(label,el){const l=document.createElement("label");l.style.cssText="font-size:12px;color:var(--muted);display:block;margin-top:8px";l.append(label,el);return l}
function prev(){$("prev").textContent=build(cur.m.cmd,cur.vals,cur.dev,user)}
function start(m){
  const now=Date.now();stamps=stamps.filter(t=>now-t<60000);
  if(stamps.length>=5){log("⛔ Rate limit: max 5 actions per minute. Wait and try again.","w");notify("Rate limit reached");return}
  cur={m,vals:(PARAMS[m.t]||[]).map(p=>({l:p[0],d:p[1],v:p[1]})),dev:null};pending=m;
  $("dlgT").textContent=(m.danger?"⚠ High-risk: ":"Review: ")+m.t;
  $("dlgP").textContent=`Target: ${user.upn}`+(m.danger?" · needs a second person to approve":"");
  const f=$("dlgF");f.innerHTML="";
  cur.vals.forEach(v=>{const i=document.createElement("input");i.type="text";i.value=v.v;i.oninput=()=>{v.v=i.value;prev()};f.appendChild(field(v.l,i))});
  if(m.cmd.includes("{id}")){const s=document.createElement("select");devs(user).forEach(d=>{const o=document.createElement("option");o.textContent=d;s.appendChild(o)});cur.dev=s.value;s.onchange=()=>{cur.dev=s.value;prev()};f.appendChild(field("Device",s))}
  $("tk").value="";$("vf").checked=false;$("vrow").style.display=SENS.includes(m.t)?"block":"none";$("err").textContent="";
  $("yes").textContent=m.danger?"Submit for approval":"Run";$("yes").className="btn"+(m.danger?" danger":"");
  prev();$("dlg").showModal();
}
function submit(){
  const tk=$("tk").value.trim();
  if(!/^[A-Za-z]{2,6}-\d{2,8}$/.test(tk)){$("err").textContent="Enter a valid ticket number, e.g. INC-10234.";return}
  if(SENS.includes(cur.m.t)&&!$("vf").checked){$("err").textContent="Confirm that you verified the requester’s identity.";return}
  if(cur.vals.some(v=>!v.v.trim())){$("err").textContent="Fill in all parameters.";return}
  $("dlg").close();stamps.push(Date.now());
  const ctx={tk:tk.toUpperCase(),cmd:build(cur.m.cmd,cur.vals,cur.dev,user),vals:cur.vals,dev:cur.dev};
  if(cur.m.danger)request(cur.m,ctx);else run(cur.m,user,role,null,ctx);
  pending=null;
}
function undo(r){log(`[${ts()}] ↩ Undo ${r.m.t}: `+build(UNDO[r.m.t],r.vals,r.dev,r.u),"c");r.s="Undone";renderAudit();notify("Undone: "+r.m.t)}
function request(m,ctx){
  A.push({t:ts(),m,u:user,by:role,s:"Pending approval",tk:ctx.tk,cmd:ctx.cmd,vals:ctx.vals,dev:ctx.dev});renderAudit();notify("Approval requested: "+m.t);
  log(`[${ts()}] Approval requested: ${m.t} → ${user.upn} (by ${role})`,"w");
  log("Waiting for a different approver. Switch “Signed in as” to Team lead to review.","t");
}
function run(m,u,by,row,ctx){
  runs++;$("sMissions").textContent=runs;
  const r=row||{t:ts(),m,u,by,s:"Running…",tk:ctx&&ctx.tk,cmd:ctx&&ctx.cmd,vals:ctx&&ctx.vals,dev:ctx&&ctx.dev};
  if(row)r.s="Running…";else A.push(r);
  renderAudit();
  log(`[${ts()}] > ${m.t} → ${u.upn}`,"c");
  setTimeout(()=>{
    log(r.cmd||m.cmd,"c");
    log("✔ Simulated only: nothing was changed. A real run would return the actual result here.","s");
    log("Audit entry written: who, what, when, target.","t");
    r.s="Done";renderAudit();notify("Done: "+m.t+" → "+u.upn);
  },450);
}
function approve(r){log(`[${ts()}] Approved by ${role}: ${r.m.t} → ${r.u.upn}`,"w");run(r.m,r.u,r.by,r)}
function reject(r){r.s="Rejected";log(`[${ts()}] Rejected by ${role}: ${r.m.t} → ${r.u.upn}`,"w");renderAudit()}
function renderAudit(){
  const tb=$("audit").tBodies[0];tb.innerHTML="";
  A.slice().reverse().forEach(r=>{
    const tr=document.createElement("tr");
    [r.t,r.tk||"-",r.m.t,r.u.upn,r.by==="lead.01"?"Team lead":"Technician"].forEach(x=>{const td=document.createElement("td");td.textContent=x;tr.appendChild(td)});
    const td=document.createElement("td"),st=document.createElement("span");
    st.textContent=r.s;st.className=r.s==="Done"?"ok":(r.s==="Rejected")?"bad":"warn";td.appendChild(st);
    if(r.s==="Pending approval"){
      const ok=role==="lead.01"&&r.by!==role;
      const a=document.createElement("button"),b=document.createElement("button");
      a.className="btn";a.textContent="Approve";b.className="btn ghost";b.textContent="Reject";
      a.disabled=b.disabled=!ok;a.title=b.title=ok?"":"Only a different approver (Team lead) can decide";
      a.onclick=()=>approve(r);b.onclick=()=>reject(r);td.append(a,b);
    }
    if(r.s==="Done"&&UNDO[r.m.t]){const ub=document.createElement("button");ub.className="btn ghost";ub.textContent="Undo";ub.onclick=()=>undo(r);td.appendChild(ub)}
    tr.appendChild(td);tb.appendChild(tr);
  });
  $("auditEmpty").style.display=A.length?"none":"block";
  $("sPend").textContent=A.filter(r=>r.s==="Pending approval").length;
}
function ask(){
  const q=$("ask").value.trim().toLowerCase();if(!q)return;$("ask").value="";
  log(`[${ts()}] You: ${q}`,"c");
  const words=q.split(/\W+/).filter(w=>w.length>2);
  let best=null,score=0;
  M.forEach(m=>{const s=words.filter(w=>(m.t+" "+m.kw).toLowerCase().includes(w)).length;if(s>score){score=s;best=m}});
  if(best){log(`Matched mission: ${best.t}`,"w");start(best)}else log("No matching mission. Try words like unlock, MFA, GPO, mailbox, wipe, license.","w");
}
function roi(){
  const e=+$("emp").value,t=+$("tpe").value||0,a=+$("auto").value/100,mi=+$("mins").value||0,r=+$("rate").value||0;
  const h=e*t*a*mi/60;$("empL").textContent=e;$("autoL").textContent=Math.round(a*100)+"%";
  $("saved").textContent="$"+Math.round(h*r).toLocaleString();$("hours").textContent=`≈ ${h.toFixed(1)} support hours saved per month`;
}
$("search").oninput=renderGrid;$("send").onclick=ask;$("ask").onkeydown=e=>{if(e.key==="Enter")ask()};
$("clear").onclick=()=>{$("log").innerHTML=""};
$("yes").onclick=submit;
$("role").onchange=()=>{role=$("role").value;renderAudit();log(`[${ts()}] Signed in as ${role}`,"t")};
$("usearch").oninput=renderUsers;
$("no").onclick=()=>{$("dlg").close();log(`[${ts()}] Cancelled: ${pending?pending.t:""}`,"w");pending=null};
["emp","tpe","auto","mins","rate"].forEach(id=>$(id).oninput=roi);
$("sTotal").textContent=M.length;$("sRisk").textContent=M.filter(m=>m.danger).length;
renderUsers();renderTabs();renderGrid();roi();renderAudit();
log("VeloDesk demo ready. Pick an employee, then a mission.","t");
