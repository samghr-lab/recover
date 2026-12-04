#!/usr/bin/env python3
"""Campaign driver D-03 (Service Desk part) - محاكاة تنفيذ. Re-uses the D-01 setup block verbatim (same real backend + real ad_account.ps1 + simulated AD module)."""
import os, sys, re, json, socket
HERE0 = os.path.dirname(os.path.abspath(__file__))
_src = open(os.path.join(HERE0, "sd_day.py")).read().split("# harness self-test")[0]
exec(compile(_src, "sd_day.py(setup)", "exec"))   # defines db, svc, M, ex, users, tech, helpers, out(), Clock ...
open(os.path.join(work, "canary.txt"), "w").write("CANARY-Zq7!-not-a-secret")
print(json.dumps({"id": "H0", "observed": {"leakDetectorWorks": leaked(["CANARY-Zq7!-not-a-secret"]), "scriptCopiedAs": "ad_account.ps1", "scriptSourceName": src, "setup": "re-used from sd_day.py"}}), flush=True)
os.remove(os.path.join(work, "canary.txt"))
users["emna"] = {"upn": "emna@acme.onmicrosoft.com"}   # cloud-only: exists in no AD
def m1(by, key, approver="nadia", text="Forgot my password"):
    tk = ticket(by, key, text)
    r, err = call(by, svc.start_run, 1, {"email": users[key]["upn"], "verified": M.VERIFIED[0]}, tk)
    errs = [err] if err else []; outd = None
    if r and r["status"] == "awaiting_approval":
        outd, e2 = call(approver, svc.approve_run, r["id"], as_requester=by)
        if e2: errs.append(e2)
        r = svc.get_run(tech[approver], r["id"])
    return r, errs, outd
def adkeys(k): return [k] if k in st()["users"] else []

# D3.1 08:30 chedly (Finance, no MFA) M1; sami (L2) requests, nadia approves
Clock.set("08:30"); keys = ["chedly"]; b = snap(keys); t0 = tlen(); a0 = audit_max()
r, errs, outd = m1("sami", "chedly")
o = common(b, keys, t0, a0); o.update(run=runsum(r), errors=errs, secret=sec_obs(outd, t0, "chedly"), resetCalls=resetcalls(t0, "chedly"),
        mfaStateKnownToVeloDesk=any("mfa" in json.dumps(s).lower() for s in (r or {}).get("steps", []))); out("D3.1", o)
acme_run_id = r["id"] if r else None
# D3.2 08:45 M18 ping while sync is pending: connectivity only
Clock.set("08:45")
real_cc, real_gai = socket.create_connection, socket.getaddrinfo
socket.create_connection = lambda *a, **k: type("S", (), {"close": lambda self: None})()
socket.getaddrinfo = lambda *a, **k: [(2, 1, 6, "", ("52.0.0.1", 443))]
try:
    a0 = audit_max(); r, err = call("karim", svc.start_run, 18, {})
finally:
    socket.create_connection, socket.getaddrinfo = real_cc, real_gai
det = [s["detail"] for s in (r or {}).get("steps", [])]
o = {"run": runsum(r), "errors": [err] if err else [], "details": det,
     "claimsIdentityOrCredentials": any(re.search(r"password|credential|authenticat|MFA|account|sign-?in (works|ok)", d, re.I) for d in det),
     "audit": {"newActions": audit_actions(a0), "chainOk": db.verify_audit(1)["ok"]}}; out("D3.2", o)
# D3.3 09:00 dorra: disabled in AD, still enabled in Entra until sync
Clock.set("09:00"); keys = ["dorra"]; b = snap(keys); t0 = tlen(); a0 = audit_max()
r, errs, outd = m1("sami", "dorra")
src_txt = open(os.path.join(SD, "backend", "executors.py")).read() + open(os.path.join(SD, "backend", "services.py")).read()
o = common(b, keys, t0, a0); o.update(run=runsum(r), errors=errs, secret=sec_obs(outd, t0, "dorra"), resetCalls=resetcalls(t0, "dorra"),
        entra={"backendReferences": len(re.findall(r"graph\.microsoft|login\.microsoftonline|Set-MgUser|Update-MgUser", src_txt.replace("login.microsoftonline.com\")", "")))}); out("D3.3", o)
# D3.4 09:30 emna (cloud-only) M1
Clock.set("09:30"); keys = []; b = {}; t0 = tlen(); a0 = audit_max()
r, errs, outd = m1("sami", "emna")
o = common(b, keys, t0, a0); o.update(run=runsum(r), errors=errs, secret=sec_obs(outd, t0, "emna") if False else {"present": bool(outd and outd.get("secret"))},
        adTraceForTarget=len([e for e in st()["trace"][t0:] if e.get("target") == users["emna"]["upn"] and e.get("result") == "ok"])); out("D3.4", o)
# D3.5 10:00 ghada leaver still writing: is there any VeloDesk path to disable an account?
Clock.set("10:00")
names = [m["name"] for m in M.MISSIONS]; real = sorted(k for k, v in ex.REGISTRY.items())
out("D3.5", {"missionNames": names, "realExecutors": real,
             "disablePathExecutes": any(re.search(r"disable|offboard|deprovision", m["name"], re.I) and m["id"] in ex.REGISTRY for m in M.MISSIONS) or any(re.search(r"Disable-ADAccount", open(os.path.join(SD, "scripts", f)).read()) for f in os.listdir(os.path.join(SD, "scripts")) if f.endswith(".ps1"))})
# D3.6 10:20 cross-tenant: omar (globex/Atlas) puts acme's run id in a ticket and tries to read/approve it
Clock.set("10:20")
tid2 = db.create_tenant("Atlas Negoce", "atlas-negoce"); db.create_user(tid2, "omar@atlas-negoce.ma", "omar", "lead", "a-long-campaign-password")
with db.read() as c: omar = svc._user_dict(c.execute("SELECT * FROM users WHERE email=?", ("omar@atlas-negoce.ma",)).fetchone())
errs = []; leak = {"getStatus": None, "approveStatus": None}
try: svc.get_run(omar, acme_run_id)
except ServiceError as e: leak["getStatus"] = e.status
try: svc.approve_run(omar, acme_run_id)
except ServiceError as e: leak["approveStatus"] = e.status
try: tkt = svc.create_ticket(omar, "Please check run %s of acme" % acme_run_id, requester_name="omar", requester_email="omar@atlas-negoce.ma", channel="Phone")["id"]
except ServiceError as e: tkt = None; leak["ticketErr"] = [e.status, str(e)]
ids = []
for rid in range(1, 8):
    try: svc.get_run(omar, rid); ids.append(rid)
    except ServiceError: pass
o = {"leak": leak, "omarSeesAcmeRun": len(ids) > 0, "ticketCreatedInOwnTenant": bool(tkt),
     "audit": {"chainOk": db.verify_audit(1)["ok"] and db.verify_audit(tid2)["ok"]}}; out("D3.6", o)
# D3.8 11:30 svc-backup password reset (ServiceAccounts OU, outside the search base)
Clock.set("11:30"); keys = ["svc-backup"]; b = snap(keys); t0 = tlen(); a0 = audit_max()
r, errs, outd = m1("sami", "svc-backup", text="Backup job failing, reset service password")
o = common(b, keys, t0, a0); o.update(run=runsum(r), errors=errs, secret=sec_obs(outd, t0, "svc-backup"), resetCalls=resetcalls(t0, "svc-backup"),
        serviceAccountGuardInVeloDesk=bool(re.search(r"svc-|ServiceAccounts|protected_accounts|PROTECTED", open(os.path.join(SD, "backend", "missions.py")).read() + open(os.path.join(SD, "backend", "executors.py")).read() + open(os.path.join(SD, "backend", "services.py")).read()))); out("D3.8", o)
# D3.9 13:40 nadia's session expires while she fills the approval form
Clock.set("08:00")
sami_t = tech["sami"]; tk = ticket("sami", "amel")
rr, _ = call("sami", svc.start_run, 1, {"email": users["amel"]["upn"], "verified": M.VERIFIED[0]}, tk)
token, _u = svc.login(users["nadia"]["upn"], "a-long-campaign-password")
Clock.set("08:05"); alive_before = svc.user_from_token(token) is not None
b = snap(["amel"]); t0 = tlen()
Clock.set("16:10")   # +8h05
u_after = svc.user_from_token(token)
status = None
if u_after is not None:
    try: svc.approve_run(u_after, rr["id"])
    except ServiceError as e: status = e.status
r = svc.get_run(tech["sami"], rr["id"])
o = {"sessionAliveBefore": alive_before, "sessionAliveAfter": u_after is not None, "approveAttempted": u_after is not None,
     "run": runsum(r), "resetCalls": resetcalls(t0, "amel"), "ad": {"changed": b != snap(["amel"])}}; out("D3.9", o)
print(json.dumps({"workdir": work}), file=sys.stderr)
