import test from "node:test";import assert from "node:assert/strict";
import fs from "node:fs";import vm from "node:vm";
const ctx={};vm.createContext(ctx);
vm.runInContext(fs.readFileSync("public/audit/analysis.js","utf8"),ctx);
const {analyze,date}=ctx.VDAudit;
/* Minimal CSV parser for fixtures (same header lower-casing as the page). */
function csv(f){const [h,...r]=fs.readFileSync("tests/fixtures/"+f,"utf8").trim().split(/\r?\n/);const k=h.split(",").map(x=>x.toLowerCase());return r.map(l=>{const c=l.split(",");const o={};k.forEach((x,i)=>o[x]=c[i]||"");return o})}
const NOW=Date.parse("2026-11-08T12:00:00Z");
const run=(cost)=>analyze(csv("ad.csv"),csv("entra.csv"),90,cost,NOW);
const has=(r,k,who)=>r.F.some(f=>f.k===k&&f.who===who);
test("leaver gap: disabled in AD, enabled in cloud",()=>assert.ok(has(run(0),"leaver","bob@corp.local")));
test("dormant uses the most recent of AD and cloud sign-in",()=>{const r=run(0);assert.ok(has(r,"dormant","carol@corp.local"));assert.ok(!has(r,"dormant","erin@corp.local"),"erin signed in recently in the cloud")});
test("dormant privileged account is high + priv",()=>{const r=run(0);assert.ok(r.F.some(f=>f.k==="dormant"&&f.who==="dave@corp.local"&&f.sev==="high"));assert.ok(has(r,"priv","dave@corp.local"))});
test("cloud-only Global Admin without MFA",()=>{const r=run(0);assert.ok(has(r,"priv","hank@corp.com"));assert.ok(has(r,"nomfa","hank@corp.com"))});
test("license on dormant account counted",()=>{const r=run(0);assert.ok(has(r,"lic","carol@corp.local"));assert.equal(r.stats.lic,1)});
test("matching by OnPremSam works across different UPN domains",()=>{const r=run(0);assert.ok(!r.F.some(f=>f.k==="syncad"&&f.who==="alice@corp.local"))});
test("guests are skipped and counted",()=>assert.equal(run(0).stats.guests,1));
test("healthy account has no findings",()=>assert.ok(!run(0).F.some(f=>f.who==="alice@corp.local")));
test("no financial saving without a real entered price",()=>{assert.equal(run(0).stats.sav,null);assert.equal(run(NaN).stats.sav,null);assert.equal(run(10).stats.sav,10)});
test("US-format date (3/15/2026) is read as 15 March, not rolled into 2027",()=>{const d=date("3/15/2026 8:30:00 AM");assert.equal(d.getFullYear(),2026);assert.equal(d.getMonth(),2);assert.equal(d.getDate(),15)});
test("US-format account is reported dormant",()=>assert.ok(has(run(0),"dormant","judy@corp.local")));
test("day/month dates still read as day/month",()=>{const d=date("20/04/2026 08:00");assert.equal(d.getMonth(),3);assert.equal(d.getDate(),20)});
test("ambiguous date (04/05/2026) is read day/month and counted",()=>{const r=run(0);assert.ok(r.stats.ambDates>=1)});
test("unreadable date is counted, not silently dropped",()=>assert.ok(run(0).stats.badDates>=1));
test("service-account-looking names are flagged but not excluded",()=>{const r=run(0);const f=r.F.find(x=>x.k==="syncad"&&x.who==="svc-backup@corp.local");assert.ok(f,"still reported");assert.equal(f.svc,true);assert.ok(!r.F.find(x=>x.who==="gina@corp.local"&&x.svc))});

/* ---------- Column aliases, warnings, "Not evaluated" (synthetic CSVs only; real Microsoft exports NOT verified) ---------- */
function csvf(path){const [h,...r]=fs.readFileSync(path,"utf8").trim().split(/\r?\n/);const k=h.split(",").map(x=>x.toLowerCase());return r.map(l=>{const c=l.split(",");const o={};k.forEach((x,i)=>o[x]=(c[i]||"").trim());return o})}
const MS=()=>analyze(csvf("tests/fixtures/ms/ad.csv"),csvf("tests/fixtures/ms/entra.csv"),90,0,NOW);
const f=(r,k,who)=>r.F.some(x=>x.k===k&&x.who===who);
test("MS-style headers: aliases are recognized (LastSignInDateTime, OnPremSamAccountName, AssignedLicenses)",()=>{
 const r=MS();assert.ok(!f(r,"dormant","erin@corp.example"),"erin signed in recently in Entra (needs LastSignInDateTime)");
 assert.ok(!f(r,"dormant","bob@corp.example"));assert.ok(!f(r,"never","hank@cloud.example"));
 assert.ok(f(r,"leaver","bob@corp.example"));assert.ok(f(r,"dormant","carol@corp.example"));assert.ok(f(r,"dormant","dave@corp.example"));
 assert.ok(f(r,"lic","carol@corp.example")&&f(r,"lic","dave@corp.example"));assert.ok(f(r,"nomfa","hank@cloud.example"))});
test("MS-style headers: unrecognized/unused columns are listed, none silently lost",()=>{
 const r=MS();assert.equal(r.cov.unknown.length,0);assert.ok(r.cov.unused.includes("memberof (AD)")&&r.cov.unused.includes("objecttype (AD)")&&r.cov.unused.includes("displayname (Entra)"))});
test("MS-style headers: checks whose columns are absent are Not evaluated, not guessed",()=>{
 const r=MS(),c=r.cov.checks;assert.equal(c.priv,"ne");assert.equal(c.nomgr,"ne");assert.equal(c.pwd,"ne");assert.equal(c.syncen,"ne");
 assert.ok(!r.F.some(x=>x.k==="nomgr"||x.k==="pwd"||x.k==="priv"),"no findings from unevaluated checks");
 assert.equal(c.leaver,"ok");assert.equal(c.dormant,"ok");assert.equal(c.nomfa,"ok");assert.equal(c.lic,"ok");assert.equal(c.syncad,"ok")});
test("VeloDesk-style fixtures: all checks evaluated",()=>{const r=run(0);for(const k in r.cov.checks)assert.equal(r.cov.checks[k],"ok",k);assert.equal(r.cov.unknown.length,0)});
test("MS-style and VeloDesk-style give the same findings for the same accounts (shared checks)",()=>{
 const a=MS();const norm=analyze(csvf("tests/fixtures/ms/ad.csv").map(r=>({...r})),csvf("tests/fixtures/ms/entra.csv"),90,0,NOW);assert.equal(a.F.length,norm.F.length)});
test("License values None/null/n-a/-/[]/empty are not licenses",()=>{const L=ctx.VDAudit.licList;
 for(const v of["None","none"," NULL ","n/a","N/A","-","[]","","  ",undefined,null])assert.equal(L(v).length,0,String(v));
 assert.equal(L("E5").length,1);assert.equal(L("E5;Business Basic").length,2);assert.equal(L("E5, Business Basic").length,2);assert.equal(L("E5;None").length,1)});
test("a 'None' license does not create a license finding on a dormant account",()=>{
 const en=csvf("tests/fixtures/ms/entra.csv");en.find(x=>x.userprincipalname==="carol@corp.example").assignedlicenses="None";
 const r=analyze(csvf("tests/fixtures/ms/ad.csv"),en,90,0,NOW);assert.ok(!f(r,"lic","carol@corp.example"))});
const mk=(h,rows)=>rows.map(r=>Object.fromEntries(h.map((k,i)=>[k,r[i]])));
test("Entra without a date column: dormant/never Not evaluated, never guessed from AD dates",()=>{
 const en=mk(["userprincipalname","accountenabled"],[["a@x.com","True"]]),ad=mk(["samaccountname","userprincipalname","enabled","lastlogondate"],[["a","a@x.com","True","2020-01-01T00:00:00Z"]]);
 const r=analyze(ad,en,90,0,NOW);assert.equal(r.cov.checks.dormant,"ne");assert.equal(r.cov.checks.never,"ne");assert.ok(!r.F.some(x=>x.k==="dormant"||x.k==="never"));assert.ok(r.cov.why.dormant[0].includes("lastsignin"))});
test("missing MFA column: no MFA finding, check Not evaluated; empty MFA value is unknown, not a failure",()=>{
 const en=mk(["userprincipalname","accountenabled","lastsignin"],[["a@x.com","True","2026-11-01T00:00:00Z"]]);
 assert.equal(analyze(null,en,90,0,NOW).cov.checks.nomfa,"ne");
 const en2=mk(["userprincipalname","accountenabled","mfaregistered"],[["a@x.com","True",""]]);assert.ok(!analyze(null,en2,90,0,NOW).F.some(x=>x.k==="nomfa"))});
test("missing manager column: no 'no manager' findings",()=>{
 const en=mk(["userprincipalname","accountenabled"],[["a@x.com","True"]]);const r=analyze(null,en,90,0,NOW);assert.equal(r.cov.checks.nomgr,"ne");assert.ok(!r.F.some(x=>x.k==="nomgr"))});
test("single file: AD-only or Entra-only evaluates only what applies",()=>{
 const adOnly=analyze(csv("ad.csv"),null,90,0,NOW);assert.equal(adOnly.cov.checks.leaver,"ne");assert.equal(adOnly.cov.checks.syncad,"ne");assert.equal(adOnly.cov.checks.nomfa,"ne");assert.ok(adOnly.F.some(x=>x.k==="dormant"));assert.ok(!adOnly.F.some(x=>x.k==="syncad"));
 const enOnly=analyze(null,csv("entra.csv"),90,0,NOW);assert.equal(enOnly.cov.checks.pwd,"ne");assert.ok(enOnly.F.some(x=>x.k==="nomfa"))});
test("no enabled/accountenabled column anywhere: every check Not evaluated, no findings",()=>{
 const ad=mk(["samaccountname","userprincipalname","lastlogondate"],[["a","a@x.com","2020-01-01T00:00:00Z"]]);const r=analyze(ad,null,90,0,NOW);
 assert.ok(Object.values(r.cov.checks).every(v=>v==="ne"));assert.equal(r.F.length,0)});
test("unknown columns are reported",()=>{
 const en=mk(["userprincipalname","accountenabled","lastsignin","foo_bar"],[["a@x.com","True","2026-11-01T00:00:00Z","x"]]);assert.equal(analyze(null,en,90,0,NOW).cov.unknown.join(),"foo_bar (Entra)")});
test("header matching ignores case, spaces, underscores and hyphens",()=>{
 const en=mk(["User Principal Name","Account_Enabled","Last-Sign-In-DateTime"],[["a@x.com","True","2020-01-01T00:00:00Z"]]);const r=analyze(null,en,90,0,NOW);assert.equal(r.cov.checks.dormant,"ok");assert.ok(r.F.some(x=>x.k==="dormant"))});
