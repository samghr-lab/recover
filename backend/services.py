"""Business logic. No web framework in here: every function takes a plain `user` dict
(id, tenant_id, email, name, role) and raises ServiceError. All queries are tenant-scoped."""
import json
import logging
import os

from . import database as db
from . import missions as M
from . import security as sec
from . import triage as T
from .database import audit_append, read, tx, utcnow
from .errors import ServiceError

log = logging.getLogger("velodesk")
STAFF = ("technician", "lead")
SESSION_HOURS = 8
MAX_FAILS = 5
LOCK_MINUTES = 15
RUN_WINDOW_MIN = 15
RUN_MAX_PER_TARGET = 3
CATEGORIES = ["Identity/Password", "Software/M365", "Hardware/Endpoint", "Network/Connectivity",
              "Security", "General", "Other"]
STAFF_CHANNELS = ["Phone", "Walk-up", "Monitoring alert", "Internal escalation"]
_EMAIL = M._EMAIL_RE


def is_demo():
    return M.is_demo()


def four_eyes():
    """ON by default: the person who launched a Tier 3 run can never approve it.
    Only an explicit VELODESK_FOUR_EYES=0 (lab / single-technician demo) turns it off."""
    return os.environ.get("VELODESK_FOUR_EYES", "1") != "0"


def _clean(s, n=120):
    return "".join(c for c in str(s) if c >= " " and c != "\x7f")[:n]


def _text(s, n):
    return "".join(c for c in str(s) if c >= " " or c in "\n\t").strip()[:n]


def _require_staff(user):
    if user["role"] not in STAFF:
        raise ServiceError(403, "Forbidden")


# ------------------------------------------------------------------ auth
def login(email, password, tenant_slug=None, ip=""):
    email = _clean(email.strip().lower(), 254)
    ipinfo = "; ip=%s" % _clean(ip, 45) if ip else ""
    generic = ServiceError(401, "Invalid email or password, or account temporarily locked")
    with read() as conn:
        t = conn.execute("SELECT id FROM tenants WHERE slug=?", (tenant_slug or "default",)).fetchone()
        row = conn.execute("SELECT * FROM users WHERE tenant_id=? AND email=?", (t["id"], email)).fetchone() if t else None
    if t is None:
        sec.verify_password(password, sec.DUMMY_HASH)  # unknown site: same cost, nothing to audit it under
        raise generic
    tenant_id = t["id"]
    now = utcnow()
    if row is None or not row["active"]:
        sec.verify_password(password, sec.DUMMY_HASH)  # same cost, no timing oracle
        with tx() as conn:
            audit_append(conn, tenant_id, email, "LOGIN_FAILED", "unknown or inactive account" + ipinfo, "FAILED")
        raise generic
    locked = bool(row["locked_until"] and row["locked_until"] > now)
    ok = sec.verify_password(password, row["pw_hash"]) and not locked
    if not ok:
        with tx() as conn:
            if locked:
                audit_append(conn, tenant_id, email, "LOGIN_BLOCKED", "account locked" + ipinfo, "FAILED")
            else:
                conn.execute("UPDATE users SET failed_logins=failed_logins+1 WHERE id=? AND tenant_id=?", (row["id"], tenant_id))
                n = conn.execute("SELECT failed_logins FROM users WHERE id=? AND tenant_id=?", (row["id"], tenant_id)).fetchone()[0]
                if n >= MAX_FAILS:
                    conn.execute("UPDATE users SET locked_until=?, failed_logins=0 WHERE id=? AND tenant_id=?",
                                 (utcnow(LOCK_MINUTES), row["id"], tenant_id))
                audit_append(conn, tenant_id, email, "LOGIN_FAILED", "bad password (%d)%s" % (n, ipinfo), "FAILED")
        raise generic
    token = sec.new_token()
    with tx() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at<?", (now,))
        conn.execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=? AND tenant_id=?", (row["id"], tenant_id))
        conn.execute("INSERT INTO sessions (token_hash,user_id,tenant_id,created_at,expires_at) VALUES (?,?,?,?,?)",
                     (sec.token_hash(token), row["id"], tenant_id, now, utcnow(SESSION_HOURS * 60)))
        audit_append(conn, tenant_id, email, "LOGIN", "role=" + row["role"] + ipinfo)
    return token, _user_dict(row)


def _user_dict(r):
    return {"id": r["id"], "tenant_id": r["tenant_id"], "email": r["email"], "name": r["name"], "role": r["role"]}


def user_from_token(token):
    if not token or len(token) > 200:
        return None
    with read() as conn:
        r = conn.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
                         "WHERE s.token_hash=? AND s.expires_at>? AND u.active=1 AND s.tenant_id=u.tenant_id",
                         (sec.token_hash(token), utcnow())).fetchone()
    return _user_dict(r) if r else None


def logout(user, token):
    with tx() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash=? AND tenant_id=?", (sec.token_hash(token), user["tenant_id"]))
        audit_append(conn, user["tenant_id"], user["email"], "LOGOUT", "")


def audit_denied(user, path, ip=""):
    with tx() as conn:
        audit_append(conn, user["tenant_id"], user["email"], "ACCESS_DENIED",
                     "%s role=%s%s" % (_clean(path, 100), user["role"], "; ip=" + _clean(ip, 45) if ip else ""), "DENIED")


# ------------------------------------------------------------------ tickets
def _ticket(r, staff, overrides=None):
    d = {"id": r["id"], "name": r["requester_name"], "email": r["requester_email"], "asset": r["asset"],
         "category": r["category"], "description": r["description"], "priority": r["priority"],
         "status": r["status"], "channel": r["channel"], "created_at": r["created_at"]}
    if staff:
        d.update({"ai_priority": r["ai_priority"], "ai_mission": r["ai_mission"],
                  "ai_confidence": r["ai_confidence"], "overrides": overrides or []})
    return d


def _overrides(conn, tenant_id, ticket_ids):
    out = dict((i, []) for i in ticket_ids)
    for o in conn.execute("SELECT o.*, u.name AS who FROM ticket_overrides o JOIN users u ON u.id=o.by_user "
                          "WHERE o.tenant_id=? ORDER BY o.id", (tenant_id,)):
        if o["ticket_id"] in out:
            out[o["ticket_id"]].append("%s to %s by %s: %s" % (o["old_priority"], o["new_priority"], o["who"], o["reason"]))
    return out


def create_ticket(user, description, asset="", category=None, requester_name=None, requester_email=None, channel=None):
    staff = user["role"] in STAFF
    if staff:
        name = _text(requester_name or "", 100)
        email = (requester_email or "").strip().lower()
        if not name or not _EMAIL.match(email):
            raise ServiceError(422, "Requester name and a valid email are required")
        if channel not in STAFF_CHANNELS:
            raise ServiceError(422, "Invalid channel")
    else:
        name, email, channel = user["name"], user["email"], "Portal"
    desc = _text(description, 2000)
    if len(desc) < (5 if staff else 10):
        raise ServiceError(422, "Please describe the problem")
    asset = (asset or "").strip()
    if asset and not M.DEVICE_RE.match(asset):
        raise ServiceError(422, "Invalid computer name / asset tag")
    tr = T.classify(desc)
    cat = category if category in CATEGORIES else tr["category"]
    now = utcnow()
    with tx() as conn:
        cur = conn.execute(
            "INSERT INTO tickets (tenant_id,requester_name,requester_email,asset,category,description,priority,"
            "ai_priority,ai_mission,ai_confidence,status,channel,created_by,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,'Open',?,?,?,?)",
            (user["tenant_id"], name, email, asset, cat, desc, tr["priority"], tr["priority"], tr["mission_id"],
             tr["confidence"], channel, user["id"], now, now))
        tid = cur.lastrowid
        audit_append(conn, user["tenant_id"], user["email"], "TICKET_CREATED",
                     "#%d via %s, AI priority %s, category %s" % (tid, channel, tr["priority"], cat))
        r = conn.execute("SELECT * FROM tickets WHERE id=? AND tenant_id=?", (tid, user["tenant_id"])).fetchone()
    return _ticket(r, staff)


def list_tickets(user):
    staff = user["role"] in STAFF
    with read() as conn:
        if staff:
            rows = conn.execute("SELECT * FROM tickets WHERE tenant_id=? ORDER BY id DESC LIMIT 500", (user["tenant_id"],)).fetchall()
            ov = _overrides(conn, user["tenant_id"], [r["id"] for r in rows])
        else:
            rows = conn.execute("SELECT * FROM tickets WHERE tenant_id=? AND requester_email=? ORDER BY id DESC LIMIT 200",
                                (user["tenant_id"], user["email"])).fetchall()
            ov = {}
    return [_ticket(r, staff, ov.get(r["id"])) for r in rows]


def set_priority(user, ticket_id, priority, reason):
    _require_staff(user)
    reason = _text(reason, 300)
    if len(reason) < 3:
        raise ServiceError(422, "A reason is required")
    with tx() as conn:
        r = conn.execute("SELECT * FROM tickets WHERE id=? AND tenant_id=?", (ticket_id, user["tenant_id"])).fetchone()
        if r is None:
            raise ServiceError(404, "Ticket not found")
        if r["priority"] == priority:
            raise ServiceError(409, "Priority unchanged")
        now = utcnow()
        conn.execute("UPDATE tickets SET priority=?, updated_at=? WHERE id=? AND tenant_id=?", (priority, now, ticket_id, user["tenant_id"]))
        conn.execute("INSERT INTO ticket_overrides (tenant_id,ticket_id,old_priority,new_priority,reason,by_user,at) VALUES (?,?,?,?,?,?,?)",
                     (user["tenant_id"], ticket_id, r["priority"], priority, reason, user["id"], now))
        audit_append(conn, user["tenant_id"], user["email"], "PRIORITY_OVERRIDE",
                     "#%d %s to %s - %s" % (ticket_id, r["priority"], priority, reason))
        r = conn.execute("SELECT * FROM tickets WHERE id=? AND tenant_id=?", (ticket_id, user["tenant_id"])).fetchone()
        ov = _overrides(conn, user["tenant_id"], [ticket_id])
    return _ticket(r, True, ov[ticket_id])


def set_status(user, ticket_id, status):
    _require_staff(user)
    with tx() as conn:
        r = conn.execute("SELECT * FROM tickets WHERE id=? AND tenant_id=?", (ticket_id, user["tenant_id"])).fetchone()
        if r is None:
            raise ServiceError(404, "Ticket not found")
        conn.execute("UPDATE tickets SET status=?, updated_at=? WHERE id=? AND tenant_id=?", (status, utcnow(), ticket_id, user["tenant_id"]))
        audit_append(conn, user["tenant_id"], user["email"], "TICKET_STATUS", "#%d is now %s" % (ticket_id, status))
        r = conn.execute("SELECT * FROM tickets WHERE id=? AND tenant_id=?", (ticket_id, user["tenant_id"])).fetchone()
        ov = _overrides(conn, user["tenant_id"], [ticket_id])
    return _ticket(r, True, ov[ticket_id])


def suggest(user, text):
    """Instant hint while the employee types. Reveals no priority and no non-self-service details."""
    tr = T.classify(text)
    m = M.get(tr["mission_id"]) if tr["mission_id"] else None
    staff = user["role"] in STAFF
    out = {"category": tr["category"], "mission": None, "needs_technician": False}
    if m:
        if m["self_service"] or staff:
            out["mission"] = {"id": m["id"], "name": m["name"], "tier": m["tier"], "self_service": m["self_service"]}
        else:
            out["needs_technician"] = True
    return out


# ------------------------------------------------------------------ missions
def list_missions(user):
    return M.public_catalog(self_service_only=user["role"] not in STAFF)


def _run(r, mission=None):
    m = mission or M.get(r["mission_id"])
    params = json.loads(r["params"])
    return {"id": r["id"], "mission_id": r["mission_id"], "mission_name": m["name"], "tier": m["tier"],
            "status": r["status"], "steps": json.loads(r["steps"]), "params": params,
            "plan": M.fill(m["steps"][2], params), "ticket_id": r["ticket_id"], "dry_run": bool(r["dry_run"]),
            "created_at": r["created_at"], "finished_at": r["finished_at"], "minutes_saved": m["min"]}


def _exec(executor, mission, params, steps, idxs, outcome):
    for i in idxs:
        try:
            ok, detail = executor.run_step(mission, i, params, outcome)
        except Exception:
            log.exception("executor crashed on mission %s step %d", mission["id"], i + 1)
            ok, detail = False, "Execution engine error (see server log)"
        steps[i]["status"] = "pass" if ok else "fail"
        steps[i]["detail"] = detail
        if not ok:
            for j in range(i + 1, 4):
                steps[j]["status"] = "skipped"
            return False
    return True


def _check_lock(conn, tenant_id, target, exclude=0):
    """One active execution per target at a time (no two fixes racing on the same account/PC)."""
    if conn.execute("SELECT 1 FROM mission_runs WHERE tenant_id=? AND target=? AND status='running' AND id!=?",
                    (tenant_id, target, exclude)).fetchone():
        raise ServiceError(409, "Another mission is already running on this target. Try again in a moment.")


def _ticket_in_tenant(conn, user, ticket_id):
    if conn.execute("SELECT 1 FROM tickets WHERE id=? AND tenant_id=?", (ticket_id, user["tenant_id"])).fetchone() is None:
        raise ServiceError(404, "Ticket not found")


def record_warning_seen(user, ticket_id, version):
    """The technician has read and confirmed the impersonation warning for THIS ticket (needed before a PHONE attestation)."""
    _require_staff(user)
    if version != M.WARNING_VERSION:
        raise ServiceError(422, "Outdated warning version")
    with tx() as conn:
        _ticket_in_tenant(conn, user, ticket_id)
        cur = conn.execute("INSERT OR IGNORE INTO ticket_warning_seen (tenant_id,ticket_id,user_id,version,at) VALUES (?,?,?,?,?)",
                           (user["tenant_id"], ticket_id, user["id"], version, utcnow()))
        if cur.rowcount:
            audit_append(conn, user["tenant_id"], user["email"], "IDENTITY_WARNING_SEEN", "ticket#%d warning v%s" % (ticket_id, version))
    return {"ok": True}


def record_attestation(user, ticket_id, choice):
    """The ONLY way an identity check enters the system: a structural choice recorded once per ticket (append-only)."""
    _require_staff(user)
    if choice not in M.ATTEST_CHOICES:
        raise ServiceError(422, "Invalid attestation")
    with tx() as conn:
        _ticket_in_tenant(conn, user, ticket_id)
        shown = 0
        if choice == "verified_by_phone":
            seen = conn.execute("SELECT 1 FROM ticket_warning_seen WHERE tenant_id=? AND ticket_id=? AND user_id=? AND version=?",
                                (user["tenant_id"], ticket_id, user["id"], M.WARNING_VERSION)).fetchone()
            if seen is None:
                audit_append(conn, user["tenant_id"], user["email"], "IDENTITY_ATTESTATION_REFUSED",
                             "ticket#%d phone attestation without the impersonation warning" % ticket_id, "REFUSED")
                raise ServiceError(422, "Read and confirm the impersonation warning for this ticket before a phone attestation.")
            shown = 1
        cur = conn.execute("INSERT INTO ticket_attestations (tenant_id,ticket_id,choice,attestor_id,attestor_email,warning_shown,at) "
                           "VALUES (?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                           (user["tenant_id"], ticket_id, choice, user["id"], user["email"].lower(), shown, utcnow()))
        if not cur.rowcount:
            raise ServiceError(409, "An identity attestation is already recorded for this ticket (it cannot be changed).")
        audit_append(conn, user["tenant_id"], user["email"], "IDENTITY_ATTESTATION", "ticket#%d %s warning_shown=%d" % (ticket_id, choice, shown))
    return {"ticket_id": ticket_id, "choice": choice, "warning_shown": bool(shown)}


def get_attestation(user, ticket_id):
    _require_staff(user)
    with read() as conn:
        _ticket_in_tenant(conn, user, ticket_id)
        r = conn.execute("SELECT choice, attestor_email, warning_shown, at FROM ticket_attestations WHERE tenant_id=? AND ticket_id=?",
                         (user["tenant_id"], ticket_id)).fetchone()
    return None if r is None else {"choice": r["choice"], "attestor": r["attestor_email"], "warning_shown": bool(r["warning_shown"]), "at": r["at"]}


def _require_attestation(conn, m, params, ticket_id, target, tenant_id):
    """The recorded attestation for the ticket is the only evidence of identity. The submitted value must be EXACTLY the recorded choice."""
    k = M.attest_key(m)
    if k is None:
        return
    if ticket_id is None:
        raise ServiceError(422, "A ticket with a recorded identity attestation is required for this mission.")
    row = conn.execute("SELECT choice, attestor_email, warning_shown FROM ticket_attestations WHERE ticket_id=? "
                       "AND tenant_id=?", (ticket_id, tenant_id)).fetchone()
    if row is None:
        raise ServiceError(422, "Record the identity attestation for this ticket first (verified in person / verified by phone).")
    if params.get(k) != row["choice"]:
        raise ServiceError(422, "The identity claim does not match the attestation recorded for this ticket.")
    if row["choice"] == "verified_by_phone" and not row["warning_shown"]:
        raise ServiceError(422, "The phone attestation was recorded without the impersonation warning.")
    req = conn.execute("SELECT requester_email FROM tickets WHERE id=? AND tenant_id=?", (ticket_id, tenant_id)).fetchone()
    # break-it finding: the attestation vouches for the TICKET'S requester; the account being reset must be that account (else: attest Jane's ticket, reset the CEO).
    if not target or req is None or (req["requester_email"] or "").strip().lower() != target:
        raise ServiceError(422, "The account being reset must be the ticket's requester (the person whose identity was attested).")
    if target and target == (row["attestor_email"] or "").lower():
        raise ServiceError(422, "The person who attests identity cannot be the account being recovered.")


def start_run(user, mission_id, params, ticket_id=None, outcome="ok"):
    m = M.get(mission_id)
    if m is None:
        raise ServiceError(404, "Unknown mission")
    staff = user["role"] in STAFF
    if not staff and not m["self_service"]:
        raise ServiceError(403, "A technician must run this mission")
    if not staff:
        outcome, ticket_id = "ok", None
    clean = M.validate_params(m, params)
    if M.attest_key(m) and ticket_id is None:
        raise ServiceError(422, "A ticket with a recorded identity attestation is required for this mission.")
    ex = M.get_executor(mission_id)  # fails closed (501) before anything is written
    if ex.real and m["tier"] == 3 and ticket_id is None:
        raise ServiceError(422, "Link a ticket to this request first (every real Tier 3 action needs a ticket).")
    target = M.target_of(m, clean)
    with tx() as conn:  # short transaction: checks + lock + the "running" row
        if ticket_id is not None:
            if conn.execute("SELECT 1 FROM tickets WHERE id=? AND tenant_id=?", (ticket_id, user["tenant_id"])).fetchone() is None:
                raise ServiceError(404, "Ticket not found")
        _require_attestation(conn, m, clean, ticket_id, target, user["tenant_id"])
        recent = conn.execute("SELECT COUNT(*) FROM mission_runs WHERE tenant_id=? AND mission_id=? AND target=? "
                              "AND created_at>? AND status!='rejected'",
                              (user["tenant_id"], mission_id, target, utcnow(-RUN_WINDOW_MIN))).fetchone()[0]
        if recent >= RUN_MAX_PER_TARGET:
            raise ServiceError(429, "Too many runs of this mission on the same target. Try again in %d minutes." % RUN_WINDOW_MIN)
        _check_lock(conn, user["tenant_id"], target)
        cur = conn.execute(
            "INSERT INTO mission_runs (tenant_id,mission_id,ticket_id,target,params,steps,status,demo_outcome,dry_run,"
            "requested_by,created_at) VALUES (?,?,?,?,?,?,'running',?,?,?,?)",
            (user["tenant_id"], mission_id, ticket_id, target, json.dumps(clean), json.dumps(M.new_steps()), outcome,
             0 if ex.real else 1, user["id"], utcnow()))
        rid = cur.lastrowid
        audit_append(conn, user["tenant_id"], user["email"], "MISSION_START",
                     "run#%d %s %s%s" % (rid, m["name"], json.dumps(clean, ensure_ascii=False), "" if ex.real else " [DRY-RUN]"))
    # The slow part (PowerShell, network) runs OUTSIDE any database transaction.
    steps = M.new_steps()
    if not _exec(ex, m, clean, steps, [0, 1], outcome):
        status = "failed"
    elif m["tier"] == 3:
        status = "awaiting_approval"
    else:
        status = "completed" if _exec(ex, m, clean, steps, [2, 3], outcome) else "failed"
    return _finish(user, rid, m, status, steps)


def _finish(user, rid, m, status, steps):
    with tx() as conn:
        conn.execute("UPDATE mission_runs SET status=?, steps=?, finished_at=? WHERE id=? AND tenant_id=?",
                     (status, json.dumps(steps), utcnow() if status in ("completed", "failed") else None, rid, user["tenant_id"]))
        _audit_end(conn, user, rid, m, status, steps)
        r = conn.execute("SELECT * FROM mission_runs WHERE id=? AND tenant_id=?", (rid, user["tenant_id"])).fetchone()
    return _run(r, m)


def _audit_end(conn, user, rid, m, status, steps):
    if status == "awaiting_approval":
        audit_append(conn, user["tenant_id"], user["email"], "MISSION_AWAITING_APPROVAL", "run#%d %s" % (rid, m["name"]))
    elif status == "completed":
        audit_append(conn, user["tenant_id"], user["email"], "MISSION_DONE", "run#%d %s" % (rid, m["name"]))
    elif status == "failed":
        bad = [s for s in steps if s["status"] == "fail"][0]
        audit_append(conn, user["tenant_id"], user["email"], "MISSION_FAILED",
                     "run#%d %s at step %d: %s" % (rid, m["name"], bad["n"], bad["detail"]), "FAILED")


def _load_run(conn, user, run_id):
    r = conn.execute("SELECT * FROM mission_runs WHERE id=? AND tenant_id=?", (run_id, user["tenant_id"])).fetchone()
    if r is None:
        raise ServiceError(404, "Run not found")
    return r


def approve_run(user, run_id):
    _require_staff(user)
    with tx() as conn:
        r = _load_run(conn, user, run_id)
        if r["status"] != "awaiting_approval":
            raise ServiceError(409, "This run is not waiting for approval")
        if four_eyes() and r["requested_by"] == user["id"]:
            raise ServiceError(403, "Four-eyes rule: another technician must approve this run")
        m = M.get(r["mission_id"])
        ex = M.get_executor(r["mission_id"])
        # A run created BEFORE this rule may carry a text claim (e.g. "Confirmed by the user's manager"): its record stays as written,
        # but it can no longer be executed. Reject it and submit again with a recorded attestation.
        _require_attestation(conn, m, json.loads(r["params"]), r["ticket_id"], r["target"], user["tenant_id"])
        _check_lock(conn, user["tenant_id"], r["target"], exclude=run_id)
        conn.execute("UPDATE mission_runs SET status='running', approved_by=? WHERE id=? AND tenant_id=?", (user["id"], run_id, user["tenant_id"]))
        audit_append(conn, user["tenant_id"], user["email"], "MISSION_APPROVED", "run#%d %s" % (run_id, m["name"]))
        params, steps, outcome = json.loads(r["params"]), json.loads(r["steps"]), r["demo_outcome"]
    ok = _exec(ex, m, params, steps, [2, 3], outcome)
    secret = getattr(ex, "secret", None)  # set only after the real system accepted the new credential
    out = _finish(user, run_id, m, "completed" if ok else "failed", steps)
    if secret:
        # Returned in THIS response only: never stored in the database, never written to the audit log.
        with tx() as conn:
            audit_append(conn, user["tenant_id"], user["email"], "CREDENTIAL_ISSUED",
                         "run#%d %s: temporary password displayed once to the approver" % (run_id, m["name"]))
        out["secret"] = {"label": "Temporary password", "value": secret, "shown_once": True}
    return out


def reject_run(user, run_id):
    _require_staff(user)
    with tx() as conn:
        r = _load_run(conn, user, run_id)
        if r["status"] != "awaiting_approval":
            raise ServiceError(409, "This run is not waiting for approval")
        m = M.get(r["mission_id"])
        steps = json.loads(r["steps"])
        for s in steps[2:]:
            s["status"] = "skipped"
        conn.execute("UPDATE mission_runs SET status='rejected', steps=?, approved_by=?, finished_at=? WHERE id=? AND tenant_id=?",
                     (json.dumps(steps), user["id"], utcnow(), run_id, user["tenant_id"]))
        audit_append(conn, user["tenant_id"], user["email"], "MISSION_REJECTED", "run#%d %s" % (run_id, m["name"]), "REJECTED")
        r = conn.execute("SELECT * FROM mission_runs WHERE id=? AND tenant_id=?", (run_id, user["tenant_id"])).fetchone()
    return _run(r, m)


def diagnose(user, mission_id, params, outcome="ok"):
    """Read-only pre-check: runs ONLY step 1 (health) and step 2 (state). Changes nothing, creates no run."""
    m = M.get(mission_id)
    if m is None:
        raise ServiceError(404, "Unknown mission")
    staff = user["role"] in STAFF
    if not staff and not m["self_service"]:
        raise ServiceError(403, "A technician must run this check")
    clean = M.validate_params(m, params)
    ex = M.get_executor(mission_id)
    steps = M.new_steps()
    ok = _exec(ex, m, clean, steps, [0, 1], outcome if staff else "ok")
    with tx() as conn:
        audit_append(conn, user["tenant_id"], user["email"], "DIAGNOSE",
                     "%s %s -> %s" % (m["name"], json.dumps(clean, ensure_ascii=False), "OK" if ok else "FAILED"),
                     "OK" if ok else "FAILED")
    return {"mission_id": m["id"], "mission_name": m["name"], "ok": ok, "steps": steps[:2],
            "dry_run": not ex.real, "can_execute": ok}


def recover_interrupted():
    """At start-up: any run still 'running' belonged to a process that died. Mark it failed and tell the
    humans to check the target by hand (the action may have been partly applied)."""
    n = 0
    with tx() as conn:
        for r in conn.execute("SELECT id, tenant_id, mission_id, steps FROM mission_runs WHERE status='running'").fetchall():
            steps = json.loads(r["steps"])
            hit = False
            for s in steps:
                if hit:
                    s["status"] = "skipped"
                elif s["status"] != "pass":
                    s["status"], s["detail"], hit = "fail", "Interrupted: the server stopped during execution. Check the target manually.", True
            conn.execute("UPDATE mission_runs SET status='failed', steps=?, finished_at=? WHERE id=? AND tenant_id=?",
                         (json.dumps(steps), utcnow(), r["id"], r["tenant_id"]))
            audit_append(conn, r["tenant_id"], "system", "RUN_INTERRUPTED",
                         "run#%d %s - check the target manually" % (r["id"], M.get(r["mission_id"])["name"]), "FAILED")
            n += 1
    return n


def get_run(user, run_id):
    with read() as conn:
        r = _load_run(conn, user, run_id)
    if user["role"] not in STAFF and r["requested_by"] != user["id"]:
        raise ServiceError(404, "Run not found")
    return _run(r)


# ------------------------------------------------------------------ audit & reports
def audit_list(user, limit=200):
    _require_staff(user)
    with read() as conn:
        rows = conn.execute("SELECT id,ts,actor,action,detail,status,hash FROM audit_logs WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
                            (user["tenant_id"], max(1, min(int(limit), 1000)))).fetchall()
    return [dict(r) for r in rows]


def audit_verify(user):
    _require_staff(user)
    return db.verify_audit(user["tenant_id"])


def roi_report(user):
    if user["role"] != "lead":
        raise ServiceError(403, "Forbidden")
    with read() as conn:
        runs = conn.execute("SELECT mission_id, COUNT(*) AS c FROM mission_runs WHERE tenant_id=? AND status='completed' "
                            "GROUP BY mission_id", (user["tenant_id"],)).fetchall()
        tickets = conn.execute("SELECT COUNT(*) FROM tickets WHERE tenant_id=?", (user["tenant_id"],)).fetchone()[0]
        open_by = conn.execute("SELECT priority, COUNT(*) AS c FROM tickets WHERE tenant_id=? AND status='Open' GROUP BY priority",
                               (user["tenant_id"],)).fetchall()
    per = [{"id": r["mission_id"], "name": M.get(r["mission_id"])["name"], "count": r["c"]} for r in runs]
    per.sort(key=lambda x: -x["count"])
    minutes = sum(r["c"] * M.get(r["mission_id"])["min"] for r in runs)
    t1 = sum(r["c"] for r in runs if M.get(r["mission_id"])["tier"] == 1)
    return {"minutes_saved": minutes, "runs": sum(r["c"] for r in runs), "tier1_runs": t1,
            "tickets_total": tickets, "open_by_priority": dict((r["priority"], r["c"]) for r in open_by), "per_mission": per}
