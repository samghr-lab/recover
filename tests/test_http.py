"""End-to-end tests against a REAL running server (stdlib only).
Run from the project folder:  python -m unittest tests.test_http -v"""
import http.cookiejar
import json
import os
import shutil
import sqlite3
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Client(object):
    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, method, path, body=None, csrf=True, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if csrf:
            req.add_header("X-Requested-With", "VeloDesk")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            r = self.op.open(req)
            return r.status, json.loads(r.read() or b"null"), r.headers
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw), e.headers
            except ValueError:
                return e.code, raw, e.headers


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        env = dict(os.environ, VELODESK_DATA_DIR=cls.tmp, VELODESK_ENV="demo", VELODESK_LOGIN_LIMIT="1000",
                   VELODESK_FOUR_EYES="0")  # these tests approve with the same technician; four-eyes is tested in test_password_reset
        cls.env = env
        # seed in a child process so we know the random passwords
        out = subprocess.run([sys.executable, "-m", "backend.database", "init"], cwd=ROOT, env=env,
                             capture_output=True, text=True, check=True, input="").stdout
        cls.pw = {}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 3 and "@" in parts[0]:
                cls.pw[parts[1]] = (parts[0], parts[2])
        port = free_port()
        cls.base = "http://127.0.0.1:%d" % port
        cls.proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "main:app", "--port", str(port), "--workers", "1",
                                     "--log-level", "warning"], cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for _ in range(60):
            try:
                urllib.request.urlopen(cls.base + "/api/health", timeout=1)
                break
            except Exception:
                time.sleep(0.25)
        else:
            raise RuntimeError("server did not start")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=10)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def login(self, role):
        c = Client(self.base)
        email, pw = self.pw[role]
        st, body, _ = c.call("POST", "/api/login", {"email": email, "password": pw})
        self.assertEqual(st, 200, body)
        return c

    # ---------------------------------------------------------------- auth
    def test_unauthenticated_is_401(self):
        c = Client(self.base)
        for m, p in [("GET", "/api/tickets"), ("GET", "/api/audit"), ("GET", "/api/missions"), ("GET", "/api/reports/roi")]:
            self.assertEqual(c.call(m, p)[0], 401, p)

    def test_login_cookie_flags_and_bad_password(self):
        c = Client(self.base)
        email, pw = self.pw["employee"]
        st, _, _ = c.call("POST", "/api/login", {"email": email, "password": pw + "x"})
        self.assertEqual(st, 401)
        st, body, hdr = c.call("POST", "/api/login", {"email": email, "password": pw})
        self.assertEqual(st, 200)
        cookie = hdr.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=strict", cookie)
        self.assertNotIn("pw_hash", json.dumps(body))

    def test_csrf_header_required(self):
        c = self.login("employee")
        st, body, _ = c.call("POST", "/api/tickets", {"description": "my printer is broken"}, csrf=False)
        self.assertEqual(st, 403)
        st, _, _ = c.call("POST", "/api/tickets", {"description": "my printer is broken"},
                          headers={"Origin": "http://evil.example"})
        self.assertEqual(st, 403)

    def test_security_headers(self):
        st, _, hdr = Client(self.base).call("GET", "/api/health")
        self.assertIn("script-src 'self'", hdr.get("Content-Security-Policy"))
        self.assertEqual(hdr.get("X-Frame-Options"), "DENY")

    # ---------------------------------------------------------------- RBAC
    def test_employee_cannot_use_staff_routes(self):
        c = self.login("employee")
        self.assertEqual(c.call("GET", "/api/audit")[0], 403)
        self.assertEqual(c.call("GET", "/api/audit/verify")[0], 403)
        self.assertEqual(c.call("GET", "/api/reports/roi")[0], 403)
        self.assertEqual(c.call("PATCH", "/api/tickets/1/priority", {"priority": "P1", "reason": "because"})[0], 403)
        self.assertEqual(c.call("POST", "/api/runs/1/approve")[0], 403)
        # catalogue only exposes self-service missions
        st, body, _ = c.call("GET", "/api/missions")
        self.assertTrue(all(m["self_service"] for m in body["missions"]))
        self.assertNotIn(1, [m["id"] for m in body["missions"]])
        # Tier 3 and identity missions refused even if called directly
        st, body, _ = c.call("POST", "/api/runs", {"mission_id": 1, "params": {"email": "boss@company.com"}})
        self.assertEqual(st, 403)
        st, _, _ = c.call("POST", "/api/runs", {"mission_id": 2, "params": {"email": "boss@company.com"}})
        self.assertEqual(st, 403)

    def test_employee_sees_only_own_tickets_without_ai_fields(self):
        c = self.login("employee")
        st, body, _ = c.call("GET", "/api/tickets")
        self.assertEqual(st, 200)
        self.assertTrue(body["tickets"])
        for t in body["tickets"]:
            self.assertEqual(t["email"], "samer@company.local")
            self.assertNotIn("ai_priority", t)
            self.assertNotIn("overrides", t)

    def test_employee_cannot_spoof_requester(self):
        c = self.login("employee")
        st, body, _ = c.call("POST", "/api/tickets", {"description": "my screen is flickering badly",
                                                       "requester_email": "ceo@company.com", "requester_name": "CEO"})
        self.assertEqual(st, 201)
        self.assertEqual(body["ticket"]["email"], "samer@company.local")
        self.assertEqual(body["ticket"]["channel"], "Portal")

    # ---------------------------------------------------------------- tickets
    def test_ticket_triage_and_override(self):
        t = self.login("technician")
        st, body, _ = t.call("POST", "/api/tickets", {"description": "ransomware message on the finance PC",
                                                       "requester_name": "Finance", "requester_email": "fin@company.com",
                                                       "channel": "Phone"})
        self.assertEqual(st, 201)
        tk = body["ticket"]
        self.assertEqual(tk["priority"], "P1")
        self.assertEqual(tk["ai_priority"], "P1")
        # override needs a reason
        self.assertEqual(t.call("PATCH", "/api/tickets/%d/priority" % tk["id"], {"priority": "P3", "reason": "x"})[0], 422)
        st, body, _ = t.call("PATCH", "/api/tickets/%d/priority" % tk["id"], {"priority": "P3", "reason": "false alarm, tested"})
        self.assertEqual(st, 200)
        self.assertEqual(body["ticket"]["priority"], "P3")
        self.assertEqual(body["ticket"]["ai_priority"], "P1")  # AI value is preserved
        self.assertIn("false alarm", body["ticket"]["overrides"][0])

    def test_input_validation(self):
        t = self.login("technician")
        self.assertEqual(t.call("POST", "/api/tickets", {"description": "ok ok ok ok", "evil": 1})[0], 422)
        self.assertEqual(t.call("POST", "/api/tickets", {"description": "x" * 5000})[0], 422)
        self.assertEqual(t.call("POST", "/api/runs", {"mission_id": 2, "params": {"email": "not-an-email"}})[0], 422)
        self.assertEqual(t.call("POST", "/api/runs", {"mission_id": 2, "params": {"email": "a@b.com", "x": "y"}})[0], 422)
        self.assertEqual(t.call("POST", "/api/runs", {"mission_id": 999, "params": {}})[0], 404)
        self.assertEqual(t.call("POST", "/api/runs", {"mission_id": 11, "params": {"device": "PC1", "service": "cmd.exe"}})[0], 422)
        self.assertEqual(t.call("PATCH", "/api/tickets/abc/priority", {"priority": "P1", "reason": "abc"})[0], 404)

    # ---------------------------------------------------------------- missions
    def test_tier1_runs_immediately(self):
        t = self.login("technician")
        st, body, _ = t.call("POST", "/api/runs", {"mission_id": 15, "params": {"device": "DESKTOP-T1A"}})
        self.assertEqual(st, 201)
        run = body["run"]
        self.assertEqual(run["status"], "completed")
        self.assertEqual([s["status"] for s in run["steps"]], ["pass"] * 4)
        self.assertTrue(run["dry_run"])

    def test_tier3_waits_for_approval_then_runs(self):
        t = self.login("technician")
        tid = t.call("POST", "/api/tickets", {"description": "I forgot my password and cannot sign in", "requester_name": "U One", "requester_email": "user1@company.com", "channel": "Phone"})[1]["ticket"]["id"]
        self.assertEqual(t.call("POST", "/api/tickets/%d/warning-seen" % tid, {"version": "1"})[0], 200)
        self.assertEqual(t.call("POST", "/api/tickets/%d/attestation" % tid, {"choice": "verified_by_phone"})[0], 201)
        st, body, _ = t.call("POST", "/api/runs", {"mission_id": 1, "ticket_id": tid, "params": {"email": "user1@company.com", "verified": "verified_by_phone"}})
        run = body["run"]
        self.assertEqual(run["status"], "awaiting_approval")
        self.assertEqual([s["status"] for s in run["steps"]], ["pass", "pass", "pending", "pending"])
        st, body, _ = t.call("POST", "/api/runs/%d/approve" % run["id"])
        self.assertEqual(st, 200)
        self.assertEqual(body["run"]["status"], "completed")
        # cannot approve twice
        self.assertEqual(t.call("POST", "/api/runs/%d/approve" % run["id"])[0], 409)

    def test_http_direct_call_with_old_text_or_manager_claim_is_refused(self):
        t = self.login("technician")
        tid = t.call("POST", "/api/tickets", {"description": "I forgot my password and cannot sign in", "requester_name": "U One", "requester_email": "user3@company.com", "channel": "Phone"})[1]["ticket"]["id"]
        # (a few HTTP calls only: /api/runs has a shared rate limit; the full matrix of old strings is covered at service level)
        body = {"mission_id": 1, "ticket_id": tid, "params": {"email": "user3@company.com", "verified": "Confirmed by the user's manager"}}
        self.assertEqual(t.call("POST", "/api/runs", body)[0], 422)
        # the diagnose endpoint is shape-only but must not accept the old values either
        self.assertEqual(t.call("POST", "/api/tickets/%d/attestation" % tid, {"choice": "Confirmed by the user's manager"})[0], 422)
        # a phone attestation without the warning is refused over HTTP; in-person works; it cannot be changed afterwards
        self.assertEqual(t.call("POST", "/api/tickets/%d/attestation" % tid, {"choice": "verified_by_phone"})[0], 422)
        self.assertEqual(t.call("POST", "/api/tickets/%d/attestation" % tid, {"choice": "verified_in_person"})[0], 201)
        self.assertEqual(t.call("POST", "/api/tickets/%d/attestation" % tid, {"choice": "verified_in_person"})[0], 409)
        self.assertEqual(t.call("POST", "/api/tickets/%d/attestation" % tid, {"choice": "verified_by_phone"})[0], 422)  # still refused
        mismatch = {"mission_id": 1, "ticket_id": tid, "params": {"email": "user3@company.com", "verified": "verified_by_phone"}}
        self.assertEqual(t.call("POST", "/api/runs", mismatch)[0], 422)
        ok = {"mission_id": 1, "ticket_id": tid, "params": {"email": "user3@company.com", "verified": "verified_in_person"}}
        self.assertEqual(t.call("POST", "/api/runs", ok)[0], 201)

    def test_reject_and_failure_paths(self):
        t = self.login("technician")
        run = t.call("POST", "/api/runs", {"mission_id": 4, "params": {"email": "user2@company.com"}})[1]["run"]
        st, body, _ = t.call("POST", "/api/runs/%d/reject" % run["id"])
        self.assertEqual(body["run"]["status"], "rejected")
        self.assertEqual(t.call("POST", "/api/runs/%d/approve" % run["id"])[0], 409)
        run = t.call("POST", "/api/runs", {"mission_id": 9, "params": {"device": "PC-FAIL"}, "demo_outcome": "2"})[1]["run"]
        self.assertEqual(run["status"], "failed")
        self.assertEqual([s["status"] for s in run["steps"]], ["pass", "fail", "skipped", "skipped"])

    def test_failure_at_step3_after_approval(self):
        t = self.login("technician")
        run = t.call("POST", "/api/runs", {"mission_id": 3, "params": {"email": "user3@company.com"}, "demo_outcome": "3"})[1]["run"]
        self.assertEqual(run["status"], "awaiting_approval")
        done = t.call("POST", "/api/runs/%d/approve" % run["id"])[1]["run"]
        self.assertEqual(done["status"], "failed")
        self.assertEqual([s["status"] for s in done["steps"]], ["pass", "pass", "fail", "skipped"])

    def test_employee_self_service_and_ownership(self):
        e = self.login("employee")
        st, body, _ = e.call("POST", "/api/runs", {"mission_id": 10, "params": {"device": "DESKTOP-AB123"}, "demo_outcome": "3"})
        self.assertEqual(st, 201)
        run = body["run"]
        self.assertEqual(run["status"], "completed")  # employee cannot inject failures
        self.assertEqual(e.call("GET", "/api/runs/%d" % run["id"])[0], 200)
        # another employee-level view: technician can read it, but the other way round is blocked
        t = self.login("technician")
        trun = t.call("POST", "/api/runs", {"mission_id": 16, "params": {"device": "DESKTOP-ZZ"}})[1]["run"]
        self.assertEqual(e.call("GET", "/api/runs/%d" % trun["id"])[0], 404)

    def test_per_target_rate_limit(self):
        t = self.login("technician")
        codes = [t.call("POST", "/api/runs", {"mission_id": 17, "params": {"device": "DESKTOP-RATE"}})[0] for _ in range(4)]
        self.assertEqual(codes, [201, 201, 201, 429])

    # ---------------------------------------------------------------- audit
    def test_audit_chain_and_append_only(self):
        t = self.login("technician")
        t.call("POST", "/api/runs", {"mission_id": 18, "params": {}})
        st, body, _ = t.call("GET", "/api/audit/verify")
        self.assertTrue(body["ok"], body)
        self.assertGreaterEqual(body["checked"], 4)
        st, body, _ = t.call("GET", "/api/audit")
        actions = [e["action"] for e in body["entries"]]
        for a in ("LOGIN", "MISSION_START", "MISSION_DONE"):
            self.assertIn(a, actions)
        # denied access is itself audited
        e = self.login("employee")
        e.call("GET", "/api/audit")
        self.assertIn("ACCESS_DENIED", [x["action"] for x in t.call("GET", "/api/audit")[1]["entries"]])
        # the database itself refuses edits and deletes
        con = sqlite3.connect(os.path.join(self.tmp, "velodesk.db"))
        with self.assertRaises(sqlite3.DatabaseError):
            con.execute("UPDATE audit_logs SET detail='forged' WHERE id=1")
        with self.assertRaises(sqlite3.DatabaseError):
            con.execute("DELETE FROM audit_logs WHERE id=1")
        con.close()

    def test_tampering_is_detected(self):
        """Someone with raw DB access drops the trigger and edits a row -> verify fails."""
        t = self.login("technician")
        lead = self.login("lead")
        db_path = os.path.join(self.tmp, "velodesk.db")
        con = sqlite3.connect(db_path)
        con.execute("DROP TRIGGER audit_no_update")
        row = con.execute("SELECT id, detail FROM audit_logs ORDER BY id LIMIT 1 OFFSET 3").fetchone()
        con.execute("UPDATE audit_logs SET detail='forged' WHERE id=?", (row[0],))
        con.commit()
        st, body, _ = lead.call("GET", "/api/audit/verify")
        self.assertFalse(body["ok"])
        self.assertEqual(body["broken_at"], row[0])
        con.execute("UPDATE audit_logs SET detail=? WHERE id=?", (row[1], row[0]))  # restore for other tests
        con.commit()
        con.close()
        self.assertTrue(lead.call("GET", "/api/audit/verify")[1]["ok"])

    def test_roi_only_for_lead(self):
        self.assertEqual(self.login("technician").call("GET", "/api/reports/roi")[0], 403)
        st, body, _ = self.login("lead").call("GET", "/api/reports/roi")
        self.assertEqual(st, 200)
        self.assertGreater(body["minutes_saved"], 0)

    def test_logout_invalidates_session(self):
        c = self.login("employee")
        self.assertEqual(c.call("GET", "/api/me")[0], 200)
        self.assertEqual(c.call("POST", "/api/logout")[0], 200)
        self.assertEqual(c.call("GET", "/api/me")[0], 401)

    def test_zz_account_lockout(self):
        c = Client(self.base)
        email = self.pw["employee"][0]
        codes = [c.call("POST", "/api/login", {"email": email, "password": "wrong%d" % i})[0] for i in range(6)]
        self.assertEqual(codes[:5], [401] * 5)
        # now locked: even the right password is refused
        st, _, _ = c.call("POST", "/api/login", {"email": email, "password": self.pw["employee"][1]})
        self.assertEqual(st, 401)


class LimiterUnit(unittest.TestCase):
    def test_sliding_window(self):
        sys.path.insert(0, ROOT)
        from backend.security import RateLimiter
        rl = RateLimiter()
        self.assertEqual([rl.hit("k", 3, 60) for _ in range(5)], [True, True, True, False, False])
        self.assertTrue(rl.hit("other", 3, 60))


if __name__ == "__main__":
    unittest.main()
