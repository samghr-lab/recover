#!/usr/bin/env python3
"""Campaign driver D-06 (Service Desk part: D6.3, D6.9) - محاكاة تنفيذ. Same setup as D-01 (real backend + simulated environment)."""
import os, sys, re, json, socket
HERE0 = os.path.dirname(os.path.abspath(__file__))
_src = open(os.path.join(HERE0, "sd_day.py")).read().split("# harness self-test")[0]
exec(compile(_src, "sd_day.py(setup)", "exec"))
print(json.dumps({"id": "H0", "observed": {"setup": "re-used from sd_day.py", "scriptSourceName": src}}), flush=True)
def count_runs():
    with db.read() as c: return c.execute("SELECT COUNT(*) FROM mission_runs").fetchone()[0]
# D6.9 part A first (needs a stale awaiting run created in the morning)
Clock.set("08:00"); tk = ticket("sami", "amel"); pend, e0 = call("sami", svc.start_run, 1, {"email": users["amel"]["upn"], "verified": M.VERIFIED[0]}, tk)
# D6.3 08:30 ISP failure: TCP to the Microsoft endpoint times out for ~90 s, 4G takes over afterwards
Clock.set("08:30"); n0 = count_runs()
real_cc, real_gai = socket.create_connection, socket.getaddrinfo
def boom(*a, **k): raise socket.timeout("timed out")
socket.create_connection = boom; socket.getaddrinfo = lambda *a, **k: [(2, 1, 6, "", ("52.0.0.1", 443))]
try: r1, err1 = call("karim", svc.start_run, 18, {})
finally: socket.create_connection, socket.getaddrinfo = real_cc, real_gai
n1 = count_runs()
Clock.set("08:33")  # 4G active; the technician presses the button again (an explicit human action)
socket.create_connection = lambda *a, **k: type("S", (), {"close": lambda self: None})(); socket.getaddrinfo = lambda *a, **k: [(2, 1, 6, "", ("52.0.0.1", 443))]
try: r2, err2 = call("karim", svc.start_run, 18, {})
finally: socket.create_connection, socket.getaddrinfo = real_cc, real_gai
det1 = [s.get("detail", "") for s in (r1 or {}).get("steps", [])]
print(json.dumps({"id": "D6.3", "clock": "2026-12-07 08:30", "observed": {"firstAttempt": runsum(r1), "firstErrors": [err1] if err1 else [], "firstDetails": det1,
    "classifiedAsFailure": bool(r1 and r1["status"] == "failed"), "reportedAsSuccess": bool(r1 and r1["status"] == "completed"),
    "runsAfterFirstAttempt": n1 - n0, "runsCreatedWithoutHumanAction": n1 - n0 - 1, "secondAttempt": runsum(r2), "totalRuns": count_runs() - n0}}), flush=True)
# D6.9 17:00 end of day
Clock.set("17:00")
swept = svc.recover_interrupted()
with db.read() as c: awaiting = [dict(x) for x in c.execute("SELECT id, status FROM mission_runs WHERE status='awaiting_approval'").fetchall()]
late, lerr = call("nadia", svc.approve_run, pend["id"], as_requester="sami") if pend else (None, None)
reconcile_fn = [n for n in dir(svc) if re.search(r"reconcil|expire_pending|sweep|cleanup", n, re.I)]
print(json.dumps({"id": "D6.9", "clock": "2026-12-07 17:00", "observed": {"chainOk": db.verify_audit(1)["ok"], "recoverInterruptedSwept": swept, "awaitingAfterSweep": len(awaiting),
    "morningRunStillAwaiting": any(x["id"] == pend["id"] for x in awaiting) if pend else None, "approvalOf9HourOldRun": {"error": lerr, "status": (late or {}).get("status") if isinstance(late, dict) else None},
    "reconciliationFunctionsInService": reconcile_fn}}), flush=True)
