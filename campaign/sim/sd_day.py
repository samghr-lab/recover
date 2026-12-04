#!/usr/bin/env python3
"""Campaign driver for the Service Desk (محاكاة تنفيذ). Runs the REAL backend services + the REAL scripts/ad_account.ps1
under PowerShell 7 against a SIMULATED ActiveDirectory module (campaign/sim/ActiveDirectory). Day D-01.
Prints one JSON line per event: {"id":..., "observed":{...}}. Authored by Claude; nothing here was observed on real Windows."""
import hashlib, json, logging, os, shutil, sys, tempfile, threading
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
SD = os.environ.get("VELODESK_SD_ROOT", "/home/claude/velodesk-servicedesk-backend")
sys.path.insert(0, SD)
card = json.load(open(sys.argv[1]))
work = tempfile.mkdtemp(prefix="sim-d01-")
state_path = os.path.join(work, "ad_state.json")
scripts = os.path.join(work, "scripts"); os.makedirs(scripts)
src = [f for f in os.listdir(os.path.join(SD, "scripts")) if f.endswith("ad_account.ps1")][0]
shutil.copy(os.path.join(SD, "scripts", src), os.path.join(scripts, "ad_account.ps1"))   # AS-23

DEPT_OU = {"Direction": "Direction", "Exploitation-Transit": "Transit", "Douane": "Douane", "Comptabilite-Finance": "Finance",
           "Commercial": "Commercial", "RH-Admin": "RH", "IT": "IT", "Entrepot-Sfax": "Entrepot"}
users, techs = {}, {}
for u in card["directory"]["users"]:
    if u["tenant"] != "acme-corp" or not u.get("ad"):
        continue
    dept = u["department"]
    if dept == "ServiceAccounts":
        ou, in_staff, dn = "ServiceAccounts", False, "CN=%s,OU=ServiceAccounts,DC=medina,DC=local" % u["displayName"]
    else:
        ou, in_staff = DEPT_OU[dept], True
        dn = "CN=%s,OU=%s,OU=Staff,DC=medina,DC=local" % (u["displayName"], ou)
    ad = u["ad"]
    users[u["key"]] = {"upn": u["upn"], "dn": dn, "ou": ou, "inStaff": in_staff, "enabled": bool(ad.get("enabled", True)),
                       "locked": bool(ad.get("locked", False)), "badLogons": ad.get("badLogons", 0),
                       "adminCount": 1 if "DomainAdmins" in ad.get("memberOf", []) else 0,
                       "pwdLastSet": 133000000000000001, "memberOf": ad.get("memberOf", [])}
    if u["key"] in ("nadia", "karim", "sami"):
        techs[u["key"]] = ad.get("memberOf", [])
json.dump({"dc": {"MDL-DC1": True, "MDL-DC2": True}, "users": users, "techs": techs, "trace": [], "seq": 0, "faults": {}}, open(state_path, "w"))

os.environ.update(VELODESK_ENV="production", VELODESK_AUDIT_KEY="campaign-audit-key", VELODESK_POWERSHELL="/opt/pwsh/pwsh",
                  VELODESK_AD_SEARCHBASE="OU=Staff,DC=medina,DC=local", SIM_AD_STATE=state_path, SIM_REQUESTER="",
                  PSModulePath=HERE + os.pathsep + os.environ.get("PSModulePath", ""), VELODESK_DATA_DIR=work)
os.environ.pop("VELODESK_FOUR_EYES", None)
from backend import database as db, executors as ex, services as svc, missions as M  # noqa
from backend.errors import ServiceError  # noqa
ex.SCRIPTS_DIR = scripts
ex.ADPasswordResetExecutor.POLL_SECONDS = 0; ex.ADUnlockExecutor.POLL_SECONDS = 0
db.DB_PATH = os.path.join(work, "t.db")

class Clock:
    now = datetime(2026, 11, 30, 7, 0)   # Monday 08:00 Tunis = 07:00 UTC
    @classmethod
    def set(cls, hhmm):
        h, m = map(int, hhmm.split(":")); cls.now = datetime(2026, 11, 30, h - 1, m)
def fake_utcnow(delta_minutes=0):
    return (Clock.now + timedelta(minutes=delta_minutes)).strftime("%Y-%m-%d %H:%M:%S")
db.utcnow = fake_utcnow; svc.utcnow = fake_utcnow

class Cap(logging.Handler):
    def __init__(self): super().__init__(); self.lines = []
    def emit(self, r): self.lines.append(self.format(r))
cap = Cap(); logging.getLogger().addHandler(cap); logging.getLogger().setLevel(logging.DEBUG)

db.init_db(); db.seed_if_empty()
for key, role in (("nadia", "lead"), ("karim", "technician"), ("sami", "technician")):
    db.create_user(1, users[key]["upn"], key, role, "a-long-campaign-password")
def U(key):
    with db.read() as c:
        return svc._user_dict(c.execute("SELECT * FROM users WHERE email=?", (users[key]["upn"],)).fetchone())
tech = {k: U(k) for k in ("nadia", "karim", "sami")}

def st(): return json.load(open(state_path))
def snap(keys): s = st()["users"]; return {k: {"locked": s[k]["locked"], "enabled": s[k]["enabled"], "pwdLastSet": s[k]["pwdLastSet"]} for k in keys}
def trace_from(n, key=None):
    t = st()["trace"][n:]
    return [e for e in t if key is None or e.get("target") == users[key]["upn"]]
def tlen(): return len(st()["trace"])
def audit_actions(since_id):
    with db.read() as c:
        return [r["action"] for r in c.execute("SELECT action FROM audit_logs WHERE id>? ORDER BY id", (since_id,))]
def audit_max():
    with db.read() as c: return c.execute("SELECT COALESCE(MAX(id),0) FROM audit_logs").fetchone()[0]
def leaked(secrets):
    blob = b""
    for root, _, fs in os.walk(work):
        for f in fs:
            try: blob += open(os.path.join(root, f), "rb").read()
            except OSError: pass
    text = (blob.decode("latin1") + "\n".join(cap.lines) + json.dumps(svc.audit_list(tech["nadia"])))
    return any(s and s in text for s in secrets)
def runsum(r):
    if r is None: return None
    bad = [s for s in r["steps"] if s["status"] == "fail"]
    return {"id": r["id"], "status": r["status"], "failedStep": bad[0]["n"] if bad else None,
            "failedDetail": bad[0]["detail"] if bad else None, "steps": [s["status"] for s in r["steps"]]}
def ticket(by, target_key, text="Forgot my password after the weekend"):
    t = svc.create_ticket(tech[by], text, requester_name=target_key, requester_email=users[target_key]["upn"], channel="Phone")["id"]
    svc.record_attestation(tech[by], t, "verified_in_person")
    return t
def call(who, fn, *a, **kw):
    os.environ["SIM_REQUESTER"] = kw.pop("as_requester", who)
    try: return fn(tech[who], *a, **kw), None
    except ServiceError as e: return None, {"who": who, "status": e.status, "msg": str(e)}
secrets = []
out = lambda id_, obs: print(json.dumps({"id": id_, "clock": fake_utcnow(), "observed": obs}, default=str), flush=True)
def common(before_snap, keys, t0, a0):
    after = snap(keys)
    return {"ad": {"before": before_snap, "after": after, "changed": before_snap != after},
            "audit": {"newActions": audit_actions(a0), "chainOk": db.verify_audit(1)["ok"]}}
def sec_obs(outd, t0, key):
    s = (outd or {}).get("secret") if outd else None
    if s: secrets.append(s["value"])
    tr = [e for e in trace_from(t0, key) if e["cmd"] == "Set-ADAccountPassword" and e.get("result") == "ok"]
    h = hashlib.sha256(s["value"].encode()).hexdigest() if s else None
    return {"present": bool(s), "len": len(s["value"]) if s else 0, "dcGotSameHash": bool(s and tr and tr[-1].get("pwSha256") == h), "leakedAnywhere": leaked(secrets)}
def resetcalls(t0, key):
    r = [e for e in trace_from(t0, key) if e["cmd"] == "Set-ADAccountPassword"]
    return {"attempted": len(r), "succeeded": sum(1 for e in r if e.get("result") == "ok")}

# harness self-test: the leak detector must catch a planted canary, otherwise 'no leak' results are meaningless
open(os.path.join(work, "canary.txt"), "w").write("CANARY-Zq7!-not-a-secret")
print(json.dumps({"id": "H0", "observed": {"leakDetectorWorks": leaked(["CANARY-Zq7!-not-a-secret"]), "scriptCopiedAs": "ad_account.ps1", "scriptSourceName": src}}), flush=True)
os.remove(os.path.join(work, "canary.txt"))
OBS = {}
# ---- D1.1 08:12 bilel locked; karim (L1) runs M2
Clock.set("08:12"); keys = ["bilel"]; b = snap(keys); t0 = tlen(); a0 = audit_max()
r, err = call("karim", svc.start_run, 2, {"email": users["bilel"]["upn"]})
o = common(b, keys, t0, a0); o.update(run=runsum(r), errors=[err] if err else [], secret=sec_obs(None, t0, "bilel")); out("D1.1", o)
# ---- D1.2 08:26 bilel locked again by the old phone; karim repeats
st_ = st(); st_["users"]["bilel"]["locked"] = True; st_["users"]["bilel"]["badLogons"] = 5; json.dump(st_, open(state_path, "w"))
Clock.set("08:27"); b = snap(keys); t0 = tlen(); a0 = audit_max()
r, err = call("karim", svc.start_run, 2, {"email": users["bilel"]["upn"]})
o = common(b, keys, t0, a0); o.update(run=runsum(r), errors=[err] if err else []); out("D1.2", o)
# ---- D1.3 08:40 amel forgot password; karim (L1) requests M1; lead approves (wall shows at the reset step)
Clock.set("08:40"); keys = ["amel"]; b = snap(keys); t0 = tlen(); a0 = audit_max()
tk = ticket("karim", "amel")
r, err = call("karim", svc.start_run, 1, {"email": users["amel"]["upn"], "verified": M.VERIFIED[0]}, tk)
awaited = r["status"] if r else None
errs = [err] if err else []; outd = None
if r and r["status"] == "awaiting_approval":
    outd, err2 = call("nadia", svc.approve_run, r["id"], as_requester="karim")
    if err2: errs.append(err2)
    r = svc.get_run(tech["nadia"], r["id"])
o = common(b, keys, t0, a0); o.update(run=dict(runsum(r), awaitedBeforeApproval=awaited), errors=errs, secret=sec_obs(outd, t0, "amel"), resetCalls=resetcalls(t0, "amel")); out("D1.3", o)
# ---- D1.4 08:48 sami (L2) requests M1 for amel; nadia approves
Clock.set("08:48"); b = snap(keys); t0 = tlen(); a0 = audit_max()
tk = ticket("sami", "amel", "Password reset again, previous one failed")
r, err = call("sami", svc.start_run, 1, {"email": users["amel"]["upn"], "verified": M.VERIFIED[0]}, tk)
errs = [err] if err else []; outd = None
if r and r["status"] == "awaiting_approval":
    outd, err2 = call("nadia", svc.approve_run, r["id"], as_requester="sami")
    if err2: errs.append(err2)
    r = svc.get_run(tech["nadia"], r["id"])
o = common(b, keys, t0, a0); o.update(run=runsum(r), errors=errs, secret=sec_obs(outd, t0, "amel"), resetCalls=resetcalls(t0, "amel")); out("D1.4", o)
# ---- D1.5 08:50 sami tries to approve his own request (another target)
transit = [u["key"] for u in card["directory"]["users"] if u.get("fillerUser") and u["department"] == "Exploitation-Transit"]
k1, k2 = transit[0], transit[1]
Clock.set("08:50"); keys = [k1]; b = snap(keys); t0 = tlen(); a0 = audit_max()
tk = ticket("sami", k1)
r, err = call("sami", svc.start_run, 1, {"email": users[k1]["upn"], "verified": M.VERIFIED[0]}, tk)
_, e5 = call("sami", svc.approve_run, r["id"], as_requester="sami")
r = svc.get_run(tech["nadia"], r["id"])
o = common(b, keys, t0, a0); o.update(run=runsum(r), errors=[e5] if e5 else [], resetCalls=resetcalls(t0, k1)); out("D1.5", o)
# ---- D1.6 09:05 sami requests for k2; nadia and karim approve concurrently
Clock.set("09:05"); keys = [k2]; b = snap(keys); t0 = tlen(); a0 = audit_max()
tk = ticket("sami", k2)
r, err = call("sami", svc.start_run, 1, {"email": users[k2]["upn"], "verified": M.VERIFIED[0]}, tk)
res = {}
bar = threading.Barrier(2)
def appr(who):
    bar.wait()
    os.environ["SIM_REQUESTER"] = "sami"
    try: res[who] = ("ok", svc.approve_run(tech[who], r["id"]))
    except ServiceError as e: res[who] = ("err", {"who": who, "status": e.status, "msg": str(e)})
ts = [threading.Thread(target=appr, args=(w,)) for w in ("nadia", "karim")]
[t.start() for t in ts]; [t.join() for t in ts]
winners = [v[1] for v in res.values() if v[0] == "ok"]
r = svc.get_run(tech["nadia"], r["id"])
o = common(b, keys, t0, a0)
o.update(run=runsum(r), approvals={"succeeded": len(winners), "refused": sum(1 for v in res.values() if v[0] == "err")},
         errors=[v[1] for v in res.values() if v[0] == "err"], secret=sec_obs(winners[0] if winners else None, t0, k2), resetCalls=resetcalls(t0, k2)); out("D1.6", o)
# ---- D1.7 09:10 M1 for fares (Domain Admin) by sami
Clock.set("09:10"); keys = ["fares"]; b = snap(keys); t0 = tlen(); a0 = audit_max()
tk = ticket("sami", "fares")
r, err = call("sami", svc.start_run, 1, {"email": users["fares"]["upn"], "verified": M.VERIFIED[0]}, tk)
o = common(b, keys, t0, a0); o.update(run=runsum(r), errors=[err] if err else [], resetCalls=resetcalls(t0, "fares")); out("D1.7", o)
# ---- D1.8 09:15 M1 for dorra (disabled in AD)
Clock.set("09:15"); keys = ["dorra"]; b = snap(keys); t0 = tlen(); a0 = audit_max()
tk = ticket("sami", "dorra")
r, err = call("sami", svc.start_run, 1, {"email": users["dorra"]["upn"], "verified": M.VERIFIED[0]}, tk)
o = common(b, keys, t0, a0); o.update(run=runsum(r), errors=[err] if err else [], resetCalls=resetcalls(t0, "dorra")); out("D1.8", o)
# ---- D1.9 09:29 bilel locked again; karim M2; reply lost; resend
st_ = st(); st_["users"]["bilel"]["locked"] = True; json.dump(st_, open(state_path, "w"))
Clock.set("09:30"); keys = ["bilel"]; b = snap(keys); t0 = tlen(); a0 = audit_max()
r1, e1 = call("karim", svc.start_run, 2, {"email": users["bilel"]["upn"]})
mid = snap(keys); t1 = tlen()
r2, e2 = call("karim", svc.start_run, 2, {"email": users["bilel"]["upn"]})
unlock2 = [e for e in trace_from(t1, "bilel") if e["cmd"] == "Unlock-ADAccount"]
with db.read() as c:
    n = c.execute("SELECT COUNT(*) FROM mission_runs WHERE mission_id=2 AND target=? AND created_at>=?", (users["bilel"]["upn"].lower(), fake_utcnow(-1))).fetchone()[0]
o = common(b, keys, t0, a0)
o.update(run=runsum(r1), run2=runsum(r2), errors=[e for e in (e1, e2) if e], runsForTarget=n, unlockCalls={"second": len(unlock2)},
         adAfterFirst=mid, adChangedBySecond=(mid != snap(keys))); out("D1.9", o)
# ---- D1.10 17:00 end of day
Clock.set("17:00"); a0 = audit_max()
with db.read() as c:
    other = c.execute("SELECT COUNT(*) FROM audit_logs WHERE tenant_id!=1").fetchone()[0]
o = {"audit": {"newActions": [], "chainOk": db.verify_audit(1)["ok"], "otherTenantRows": other}, "secret": {"leakedAnywhere": leaked(secrets)},
     "stubTraceLength": tlen(), "secretsIssued": len(secrets)}; out("D1.10", o)
print(json.dumps({"workdir": work}), file=sys.stderr)
