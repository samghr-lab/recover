"use strict";
/* VeloDesk /audit: pure analysis (no DOM). Loaded by the page and by tests/audit.test.mjs. */
(function(g){
const bool=v=>/^(true|1|yes|oui|vrai|\$true)$/i.test(String(v||"").trim());
/* Returns a Date, or null. date.amb is set when a dd/mm vs mm/dd ambiguity was resolved as day/month. */
function date(v){v=String(v||"").trim();if(!v)return null;
 const m=v.match(/^(\d{1,2})[\/.](\d{1,2})[\/.](\d{4})(?:[ T]+(\d{1,2}):(\d{2}))?/);
 if(m){let a=+m[1],b=+m[2],day=a,mon=b,amb=false;
  if(a<=12&&b>12){day=b;mon=a}
  else if(a<=12&&b<=12&&a!==b)amb=true;
  const d=new Date(+m[3],mon-1,day,+(m[4]||0),+(m[5]||0));
  if(d.getMonth()!==mon-1||d.getDate()!==day)return null;
  if(amb)d.amb=true;return d}
 const d=new Date(v);return isNaN(d)?null:d}
const SVC=/^(svc|srv|sa|service|sql|backup|scan|batch|task)[-_.]|[-_.](svc|service)$/i;
const isSvc=(...n)=>n.some(x=>x&&SVC.test(String(x).split("@")[0]));
const lc=s=>String(s||"").toLowerCase();
const list=s=>String(s||"").split(";").map(x=>x.trim()).filter(Boolean);

/* ---- Column aliases -> canonical names. Matching ignores case, spaces, "_" and "-".
   Aliases = VeloDesk export script names + property names of Get-ADUser / Microsoft Graph as we understand them.
   Only the CSV layouts in tests/fixtures are actually tested; real Microsoft exports are NOT verified. */
const ALIAS={
 ad:{samaccountname:["samaccountname"],userprincipalname:["userprincipalname","upn"],enabled:["enabled"],lastlogondate:["lastlogondate"],
  passwordlastset:["passwordlastset"],passwordneverexpires:["passwordneverexpires"],manager:["manager","managerupn"],department:["department"],privileged:["privileged"]},
 en:{userprincipalname:["userprincipalname","upn"],onpremsam:["onpremsam","onpremsamaccountname","onpremisessamaccountname"],
  accountenabled:["accountenabled","enabled"],usertype:["usertype"],onpremsync:["onpremsync","onpremisessyncenabled"],department:["department"],
  manager:["manager","managerupn"],lastsignin:["lastsignin","lastsignindatetime","signinactivitylastsignindatetime","lastsuccessfulsignindatetime"],
  licenses:["licenses","assignedlicenses"],roles:["roles","directoryroles"],mfaregistered:["mfaregistered","ismfaregistered"]}};
const NOTUSED=["displayname","objecttype","memberof","mail","id","objectid"];
const K=s=>String(s).toLowerCase().replace(/[^a-z0-9]/g,"");
function normalize(rows,kind){
 const map={};for(const c in ALIAS[kind])ALIAS[kind][c].forEach(a=>map[K(a)]=c);
 const present=!!(rows&&rows.length),cols={},unknown=[],unused=[],hmap={};
 (present?Object.keys(rows[0]):[]).forEach(h=>{const c=map[K(h)];if(c){hmap[h]=c;cols[c]=true}else if(NOTUSED.includes(K(h)))unused.push(h);else unknown.push(h)});
 const out=(rows||[]).map(r=>{const o={};for(const h in hmap){const c=hmap[h];if(o[c]===undefined||o[c]==="")o[c]=r[h]}return o});
 return {rows:out,cols,unknown,unused,present}}
/* Licenses: None / null / n/a / - / [] / empty are "no license". Separators: ; , | */
const NOLIC=/^(none|null|n\/a|na|nil|-|--|\[\]|\{\})$/i;
const licList=v=>String(v==null?"":v).split(/[;,|]/).map(x=>x.trim()).filter(x=>x&&!NOLIC.test(x));

/* Which checks can be judged, from the columns actually present: ok | partial | ne (Not evaluated). */
function coverage(A,E){
 const st={},why={};
 const set=(k,missing,partial)=>{st[k]=!missing.length?"ok":(partial?"partial":"ne");why[k]=missing};
 const both=A.present&&E.present,any=A.present||E.present;
 const need=(c,f,l)=>f.present&&!f.cols[c]?[c+" ("+l+")"]:[];
 const dt=[...need("lastlogondate",A,"AD"),...need("lastsignin",E,"Entra")];
 set("leaver",both?[...need("enabled",A,"AD"),...need("accountenabled",E,"Entra")]:["AD + Entra files"]);
 set("dormant",any?dt:["date column"]);set("never",any?dt:["date column"]);
 const pm=[...(A.present&&!A.cols.privileged?["privileged (AD)"]:[]),...(E.present&&!E.cols.roles?["roles (Entra)"]:[])];
 set("priv",any?pm:["privileged / roles"],(A.present&&A.cols.privileged)||(E.present&&E.cols.roles));
 set("nomfa",E.present?need("mfaregistered",E,"Entra"):["Entra file"]);
 const mm=[...(A.present&&!A.cols.manager?["manager (AD)"]:[]),...(E.present&&!E.cols.manager?["manager (Entra)"]:[])];
 set("nomgr",any?mm:["manager"],(A.present&&A.cols.manager)||(E.present&&E.cols.manager));
 set("lic",E.present?need("licenses",E,"Entra"):["Entra file"]);
 if(st.lic==="ok"&&st.dormant==="ne"){st.lic="partial";why.lic=["dormancy not evaluated: only disabled accounts checked"]}
 set("pwd",A.present?need("passwordneverexpires",A,"AD"):["AD file"]);
 set("syncad",both?[]:["AD + Entra files"]);
 set("syncen",both?need("onpremsync",E,"Entra"):["AD + Entra files"]);
 const noEnabled=!((A.present&&A.cols.enabled)||(E.present&&E.cols.accountenabled));
 if(noEnabled)for(const k in st){st[k]="ne";why[k]=["enabled / accountenabled"]}
 return {st,why}}

function analyze(adRaw,enRaw,N,cost,now){
 now=now||Date.now();const days=d=>d?Math.floor((now-d.getTime())/864e5):null;
 const NA=normalize(adRaw,"ad"),NE=normalize(enRaw,"en"),ad=NA.rows,en=NE.rows,cov=coverage(NA,NE),ok=k=>cov.st[k]!=="ne";
 const F=[];let guests=0,lic=0,amb=0,bad=0;
 const eU=new Map(),eS=new Map(),aU=new Map(),aS=new Map();
 en.forEach(e=>{eU.set(lc(e.userprincipalname),e);if(e.onpremsam)eS.set(lc(e.onpremsam),e)});
 ad.forEach(a=>{aU.set(lc(a.userprincipalname),a);aS.set(lc(a.samaccountname),a)});
 const users=[];const seen=new Set();
 ad.forEach(a=>{const e=eU.get(lc(a.userprincipalname))||eS.get(lc(a.samaccountname))||null;if(e)seen.add(e);users.push({a,e})});
 en.forEach(e=>{if(!seen.has(e)){const a=aU.get(lc(e.userprincipalname))||aS.get(lc(e.onpremsam))||null;if(!a)users.push({a:null,e})}});
 users.forEach(({a,e})=>{
  if(e&&lc(e.usertype)==="guest"){guests++;return}
  const who=(a&&(a.userprincipalname||a.samaccountname))||(e&&e.userprincipalname)||"?";
  const aOn=a&&NA.cols.enabled?bool(a.enabled):null,eOn=e&&NE.cols.accountenabled?bool(e.accountenabled):null;
  const enabled=(aOn===true)||(eOn===true);
  const rd=v=>{if(!String(v||"").trim())return null;const d=date(v);if(!d)bad++;else if(d.amb)amb++;return d};
  const la=a&&ok("dormant")?rd(a.lastlogondate):null,le=e&&ok("dormant")?rd(e.lastsignin):null;
  const svc=isSvc(a&&a.samaccountname,a&&a.userprincipalname,e&&e.onpremsam,e&&e.userprincipalname);
  const last=[la,le].filter(Boolean).sort((x,y)=>y-x)[0]||null;const idle=days(last);
  const dorm=ok("dormant")&&enabled&&last&&idle>N, never=ok("never")&&enabled&&!last&&(a||e);
  const privileged=ok("priv")&&((a&&bool(a.privileged))||(e&&list(e.roles).length>0));
  const noMfa=ok("nomfa")&&e&&e.mfaregistered!==""&&e.mfaregistered!==undefined&&enabled&&eOn&&!bool(e.mfaregistered);
  const add=(sev,k,p)=>F.push({sev,k,who,p:p||{},svc});
  if(ok("leaver")&&a&&e&&aOn===false&&eOn===true)add("high","leaver");
  if(dorm)add(privileged?"high":"med","dormant",{d:idle});
  else if(never)add("low","never");
  if(privileged&&(dorm||noMfa))add("high","priv",{dorm:!!dorm,nomfa:!!noMfa});
  if(noMfa)add(privileged?"high":"med","nomfa");
  const mgr=(a&&a.manager)||(e&&e.manager);
  if(ok("nomgr")&&enabled&&!mgr&&(a||e))add("low","nomgr");
  const nl=ok("lic")&&e?licList(e.licenses).length:0;
  if(nl&&(!enabled||dorm)){add("med","lic",{n:nl});lic+=nl}
  if(ok("pwd")&&a&&aOn&&bool(a.passwordneverexpires))add("low","pwd");
  if(ok("syncad")&&a&&aOn&&en.length&&!e)add("low","syncad");
  if(ok("syncen")&&!a&&e&&ad.length&&bool(e.onpremsync))add("med","syncen");
 });
 const o={high:0,med:1,low:2};F.sort((x,y)=>o[x.sev]-o[y.sev]);
 const tag=(l,s)=>l.map(x=>x+" ("+s+")");
 return {F,cov:{checks:cov.st,why:cov.why,unknown:[...tag(NA.unknown,"AD"),...tag(NE.unknown,"Entra")],unused:[...tag(NA.unused,"AD"),...tag(NE.unused,"Entra")]},
  stats:{users:users.length-guests,guests,n:F.length,lic,ambDates:amb,badDates:bad,sav:cost>0?lic*cost:null,high:F.filter(f=>f.sev==="high").length}};}
g.VDAudit={analyze,date,bool,licList,normalize};
})(typeof globalThis!=="undefined"?globalThis:window);
