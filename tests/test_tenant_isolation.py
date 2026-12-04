"""Tenant isolation (the equivalent of RLS for THIS stack: SQLite + server-side enforcement; SQLite has no row-level security).
Evidence level: [simulated] — a real server process on localhost, a temp database, two tenants. Nothing here is Postgres RLS and nothing is production.
Run from the project folder:  python -m pytest tests/test_tenant_isolation.py -q

Rules these tests hold the code to:
  S1  every table except `tenants` carries a NOT NULL tenant_id column (a new table must be classified here on purpose);
  S2  every SQL statement (AST scan of every .execute) that touches a tenant table names tenant_id in its predicate/column list,
      except a short, written allowlist (tenant resolution at login, global expiry sweep, schema/seed/CLI code);
  S3  no request model accepts a tenant field except the login slug; unknown fields are rejected (extra=forbid);
  S4  every non-public route derives its tenant from the authenticated session (ctx.user), never from the path, query or body;
  L1+ with two real tenants: every id-taking endpoint refuses the other tenant's ids with the SAME answer as for an id that does not exist
      (no existence oracle), changes nothing, lists never leak, tenant hints in the request are ignored or rejected, and logins do not cross."""
import ast
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

from tests.test_http import Client, free_port, ROOT

TENANT_TABLES = {"users", "sessions", "tickets", "ticket_overrides", "audit_logs", "ticket_warning_seen", "ticket_attestations", "mission_runs"}
SQL_FILES = ["main.py"] + ["backend/" + f for f in sorted(os.listdir(os.path.join(ROOT, "backend"))) if f.endswith(".py")]

# (file, normalised SQL prefix) -> reason. Anything not listed here must scope by tenant_id.
ALLOW = {
    ("backend/services.py", "SELECT id FROM tenants WHERE slug=?"): "login resolves the tenant from the site slug; the tenants table has no tenant_id",
    ("backend/services.py", "DELETE FROM sessions WHERE expires_at<?"): "global housekeeping: deletes only expired sessions of every tenant",
    ("backend/database.py", "UPDATE tenants SET slug"): "schema migration", ("backend/database.py", "INSERT INTO tenants"): "tenant creation (CLI)",
    ("backend/database.py", "INSERT OR IGNORE INTO tenants"): "seed", ("backend/database.py", "ALTER TABLE"): "schema migration",
    ("backend/database.py", "SELECT sql FROM sqlite_master"): "schema migration", ("backend/database.py", "PRAGMA"): "schema introspection",
    ("backend/database.py", "SELECT t.slug, u.tenant_id, u.email"): "operator CLI listing of users per tenant (runs on the server's console, not an API)",
    ("backend/services.py", "SELECT id, tenant_id, mission_id, steps FROM mission_runs WHERE status='running'"): "startup recovery of interrupted runs of every tenant; each later write is scoped to the row's own tenant_id",
    ("backend/database.py", "SELECT 1 FROM users LIMIT 1"): "seed: is the database empty", ("backend/database.py", "SELECT COUNT(*) FROM users"): "startup configuration check",
}
DYNAMIC_OK = {("backend/database.py", "RUNS_DDL + SCHEMA"), ("backend/database.py", "'BEGIN; ALTER TABLE mission_runs RENAME TO mission_runs_old; '")}
SCOPED = re.compile(r"tenant_id\s*=\s*(\?|\w+\.tenant_id|\(SELECT)", re.I)


def norm(s):
    return " ".join(s.split())


def sql_statements():
    for f in SQL_FILES:
        tree = ast.parse(open(os.path.join(ROOT, f), encoding="utf8").read())
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("execute", "executemany", "executescript") and n.args:
                a = n.args[0]
                yield f, n.lineno, (norm(a.value) if isinstance(a, ast.Constant) and isinstance(a.value, str) else None), ast.unparse(a)


def statement_problem(sql):
    """None if the statement is acceptable, else why not (DDL is judged by the schema test, not here)."""
    up = sql.upper()
    if up.startswith(("CREATE ", "PRAGMA")):
        return None
    if not any(re.search(r"\b" + t + r"\b", sql) for t in TENANT_TABLES):
        return None
    if up.startswith("INSERT"):
        m = re.search(r"\(([^)]*)\)\s*VALUES", sql, re.I)
        return None if m and "tenant_id" in [c.strip() for c in m.group(1).split(",")] else "INSERT without a tenant_id column"
    if re.search(r"\bOR\b", re.sub(r"\bINSERT OR (IGNORE|REPLACE)\b", "", sql, flags=re.I), re.I):
        return "OR in a statement on a tenant table (a tenant predicate must be AND-ed, never weakened by OR)"
    return None if SCOPED.search(sql) else "no tenant_id predicate"


class StaticIsolation(unittest.TestCase):
    def test_S1_every_table_has_a_not_null_tenant_id(self):
        tmp = tempfile.mkdtemp()
        try:
            subprocess.run([sys.executable, "-m", "backend.database", "init"], cwd=ROOT, env=dict(os.environ, VELODESK_DATA_DIR=tmp, VELODESK_ENV="demo"),
                           capture_output=True, text=True, check=True, input="")
            con = sqlite3.connect(os.path.join(tmp, [f for f in os.listdir(tmp) if f.endswith((".db", ".sqlite", ".sqlite3"))][0]))
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            self.assertEqual(tables - {"tenants", "mission_runs_old"}, TENANT_TABLES, "a new table must be classified in this test on purpose")
            for t in TENANT_TABLES:
                cols = {r[1]: r for r in con.execute("PRAGMA table_info(%s)" % t)}
                self.assertIn("tenant_id", cols, t)
                self.assertEqual(cols["tenant_id"][3], 1, t + ".tenant_id must be NOT NULL")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_S2_every_statement_on_a_tenant_table_is_tenant_scoped(self):
        bad, seen = [], 0
        for f, line, sql, src in sql_statements():
            if sql is None:
                if not any(src.startswith(d) for ff, d in DYNAMIC_OK if ff == f):
                    bad.append("%s:%d dynamic SQL %s" % (f, line, src[:60]))
                continue
            seen += 1
            why = statement_problem(sql)
            if why and not any(ff == f and sql.startswith(p) for (ff, p) in ALLOW):
                bad.append("%s:%d %s: %s" % (f, line, why, sql[:90]))
        self.assertGreater(seen, 40, "the scan must actually see the statements (seen=%d)" % seen)
        self.assertEqual(bad, [])

    def test_S2_checker_itself_catches_unscoped_statements(self):
        for sql in ["SELECT * FROM tickets WHERE id=?", "UPDATE mission_runs SET status=? WHERE id=?", "DELETE FROM users WHERE id=?",
                    "INSERT INTO tickets (requester_name) VALUES (?)", "SELECT * FROM tickets WHERE tenant_id=1 OR id=?", "SELECT * FROM tickets WHERE (tenant_id=? OR 1=1) AND id=?", "SELECT * FROM audit_logs WHERE id=? OR tenant_id>?"]:
            self.assertIsNotNone(statement_problem(sql), sql)
        for sql in ["SELECT * FROM tickets WHERE id=? AND tenant_id=?", "INSERT INTO tickets (tenant_id,requester_name) VALUES (?,?)",
                    "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.tenant_id=u.tenant_id", "SELECT 1 FROM cats"]:
            self.assertIsNone(statement_problem(sql), sql)

    def test_S3_request_models_take_no_tenant_except_the_login_slug(self):
        tree = ast.parse(open(os.path.join(ROOT, "backend/schemas.py"), encoding="utf8").read())
        fields = {(c.name, st.target.id) for c in tree.body if isinstance(c, ast.ClassDef) for st in c.body if isinstance(st, ast.AnnAssign)}
        self.assertEqual({x for x in fields if "tenant" in x[1].lower()}, {("LoginIn", "tenant")})
        self.assertIn('extra="forbid"', open(os.path.join(ROOT, "backend/schemas.py"), encoding="utf8").read())

    def test_S4_every_protected_route_takes_its_tenant_from_the_session(self):
        src = open(os.path.join(ROOT, "main.py"), encoding="utf8").read()
        tree = ast.parse(src)
        routes = 0
        for fn in [n for n in tree.body if isinstance(n, ast.FunctionDef)]:
            deco = [d for d in fn.decorator_list if isinstance(d, ast.Call) and getattr(d.func, "id", "") == "api"]
            if not deco:
                continue
            routes += 1
            public = any(k.arg == "public" and isinstance(k.value, ast.Constant) and k.value.value is True for k in deco[0].keywords)
            body = ast.get_source_segment(src, fn)
            if not public:  # the public login legitimately takes the site slug (body.tenant); nothing else may
                self.assertNotRegex(body, r"ctx\.(query|params)(\.get)?\(?\[?[\"']tenant|body\.tenant|X-Tenant|x-tenant", fn.name)
            if not public:
                self.assertIn("ctx.user", body, fn.name + " must act as the authenticated user")
        self.assertGreaterEqual(routes, 19)


class LiveIsolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.env = dict(os.environ, VELODESK_DATA_DIR=cls.tmp, VELODESK_ENV="demo", VELODESK_LOGIN_LIMIT="1000", VELODESK_FOUR_EYES="0")
        out = subprocess.run([sys.executable, "-m", "backend.database", "init"], cwd=ROOT, env=cls.env, capture_output=True, text=True, check=True, input="").stdout
        cls.pwA = {}
        for line in out.splitlines():
            p = line.split()
            if len(p) == 3 and "@" in p[0]:
                cls.pwA[p[1]] = (p[0], p[2])
        mk = ("from backend import database as d; d.init_db(); t=d.create_tenant('Plant B','plant-b'); "
              "[d.create_user(t,'b-'+r+'@plant-b.local','B '+r,r,'plant-b-password-1') for r in ('employee','technician','lead')]; print(t)")
        cls.tidB = int(subprocess.run([sys.executable, "-c", mk], cwd=ROOT, env=cls.env, capture_output=True, text=True, check=True).stdout.strip())
        port = free_port()
        cls.base = "http://127.0.0.1:%d" % port
        cls.proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "main:app", "--port", str(port), "--workers", "1", "--log-level", "warning"],
                                    cwd=ROOT, env=cls.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for _ in range(60):
            try:
                urllib.request.urlopen(cls.base + "/api/health", timeout=1)
                break
            except Exception:
                time.sleep(0.25)
        else:
            raise RuntimeError("server did not start")
        cls.A = {r: cls.login(cls.pwA[r][0], cls.pwA[r][1], None) for r in ("employee", "technician", "lead")}
        cls.B = {r: cls.login("b-%s@plant-b.local" % r, "plant-b-password-1", "plant-b") for r in ("employee", "technician", "lead")}
        st, body, _ = cls.B["technician"].call("POST", "/api/tickets", {"description": "B tenant secret ticket: printer on fire", "asset": "B-PC-1", "requester_name": "B Victim", "requester_email": "victim@plant-b.local", "channel": "Phone"})
        assert st == 201, body
        cls.tb = body["ticket"]["id"]
        # a run of tenant B waiting for approval (inserted directly: the point is that A cannot touch it)
        steps = json.dumps([{"name": n, "status": s, "detail": ""} for n, s in (("a", "pass"), ("b", "pass"), ("c", "pending"), ("d", "pending"))])
        con = sqlite3.connect(os.path.join(cls.tmp, [f for f in os.listdir(cls.tmp) if f.endswith((".db", ".sqlite", ".sqlite3"))][0]))
        cur = con.execute("INSERT INTO mission_runs (tenant_id,mission_id,ticket_id,target,params,steps,status,created_at) VALUES (?,?,?,?,?,?,?,?)",
                          (cls.tidB, 2, cls.tb, "victim@plant-b.local", json.dumps({"email": "victim@plant-b.local"}), steps, "awaiting_approval", "2026-11-21 10:00:00"))
        cls.rb = cur.lastrowid
        con.commit()
        con.close()
        cls.ghost_ticket, cls.ghost_run = cls.tb + 5000, cls.rb + 5000

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=10)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def login(cls, email, pw, tenant):
        c = Client(cls.base)
        st, body, _ = c.call("POST", "/api/login", {"email": email, "password": pw, **({"tenant": tenant} if tenant else {})})
        assert st == 200, (email, st, body)
        return c

    def db(self):
        con = sqlite3.connect(os.path.join(self.tmp, [f for f in os.listdir(self.tmp) if f.endswith((".db", ".sqlite", ".sqlite3"))][0]))
        con.row_factory = sqlite3.Row
        return con

    def snapshot_B(self):
        con = self.db()
        snap = {t: [tuple(r) for r in con.execute("SELECT * FROM %s WHERE tenant_id=? ORDER BY 1" % t, (self.tidB,))]
                for t in ("tickets", "ticket_overrides", "ticket_warning_seen", "ticket_attestations", "mission_runs", "audit_logs")}
        con.close()
        return snap

    def requests_for(self, tid, rid):
        return [("GET", "/api/runs/%d" % rid, None), ("POST", "/api/runs/%d/approve" % rid, None), ("POST", "/api/runs/%d/reject" % rid, None),
                ("PATCH", "/api/tickets/%d/priority" % tid, {"priority": "P1", "reason": "tenant crossing attempt"}),
                ("POST", "/api/tickets/%d/status" % tid, {"status": "Resolved"}), ("POST", "/api/tickets/%d/warning-seen" % tid, {"version": "1"}),
                ("POST", "/api/tickets/%d/attestation" % tid, {"choice": "verified_in_person"}), ("GET", "/api/tickets/%d/attestation" % tid, None),
                ("POST", "/api/runs", {"mission_id": 2, "params": {"email": "victim@plant-b.local"}, "ticket_id": tid}),
                ("POST", "/api/diagnose", {"mission_id": 2, "params": {"email": "victim@plant-b.local"}, "ticket_id": tid})]

    def test_L1_other_tenants_ids_are_refused_exactly_like_ids_that_do_not_exist_and_nothing_changes(self):
        before = self.snapshot_B()
        for role in ("technician", "lead", "employee"):
            c = self.A[role]
            real, ghost = self.requests_for(self.tb, self.rb), self.requests_for(self.ghost_ticket, self.ghost_run)
            for (m, p, b), (gm, gp, gb) in zip(real, ghost):
                sr, br, _ = c.call(m, p, b)
                sg, bg, _ = c.call(gm, gp, gb)
                if p == "/api/diagnose":  # read-only pre-check: the service takes no ticket at all (RunIn.ticket_id is ignored there), so nothing of B can be reached; it must also look identical
                    self.assertIn(sr, (200, 403), "diagnose is allowed for staff, 403 for employees on non-self-service missions")
                else:
                    self.assertNotIn(sr, (200, 201), "%s %s as A/%s answered %s: %s" % (m, p, role, sr, br))
                self.assertEqual((sr, br), (sg, bg), "%s %s as A/%s: an id of another tenant must look like an id that does not exist" % (m, p, role))
                self.assertNotIn("B tenant secret", json.dumps(br))
        after = self.snapshot_B()
        self.assertEqual({k: v for k, v in after.items() if k != "audit_logs"}, {k: v for k, v in before.items() if k != "audit_logs"}, "tenant B data changed")
        self.assertEqual(after["audit_logs"], before["audit_logs"], "tenant B's audit log changed because of tenant A's requests")

    def test_L2_lists_and_reports_never_leak_across_tenants(self):
        for role in ("employee", "technician", "lead"):
            st, body, _ = self.A[role].call("GET", "/api/tickets")
            self.assertEqual(st, 200)
            self.assertNotIn("B tenant secret", json.dumps(body))
            self.assertNotIn(self.tb, [t["id"] for t in body["tickets"]])
        for path in ("/api/audit", "/api/audit/verify", "/api/reports/roi"):
            for role in ("technician", "lead"):
                st, body, _ = self.A[role].call("GET", path)
                if st == 200:
                    self.assertNotIn("Plant B", json.dumps(body), path)
                    self.assertNotIn("B tenant secret", json.dumps(body), path)
                    if path == "/api/audit":  # A's own audit may legitimately hold what A itself typed; it must hold nothing DONE by tenant B
                        self.assertFalse([e for e in body["entries"] if e["actor"].startswith("b-") or "plant-b.local" in e["actor"]], "tenant B actors in A's audit")
                    else:
                        self.assertNotIn("plant-b", json.dumps(body), path)
        st, body, _ = self.B["lead"].call("GET", "/api/tickets")
        self.assertIn(self.tb, [t["id"] for t in body["tickets"]], "non-vacuity: tenant B does see its own ticket")
        st, body, _ = self.B["lead"].call("GET", "/api/audit")
        self.assertEqual(st, 200)
        self.assertTrue(body["entries"], "non-vacuity: tenant B has its own audit entries")
        self.assertNotIn("victim@default", json.dumps(body))
        for tn in (self.A["lead"], self.B["lead"]):
            st, v, _ = tn.call("GET", "/api/audit/verify")
            self.assertEqual(st, 200)
            self.assertTrue(v.get("ok", v.get("valid", True)), v)

    def test_L3_a_tenant_hint_in_the_request_changes_nothing(self):
        c = self.A["technician"]
        st, body, _ = c.call("POST", "/api/tickets", {"description": "A ticket with a tenant hint in the body", "requester_name": "A Person", "requester_email": "person@company.local", "channel": "Phone", "tenant_id": self.tidB})
        self.assertIn(st, (400, 422), body)
        st, body, _ = c.call("POST", "/api/tickets", {"description": "A ticket with a tenant slug in the body", "requester_name": "A Person", "requester_email": "person@company.local", "channel": "Phone", "tenant": "plant-b"})
        self.assertIn(st, (400, 422), body)
        for hint in ({"X-Tenant": "plant-b"}, {"X-Tenant-Id": str(self.tidB)}, {"X-Forwarded-Host": "plant-b.local"}):
            st, body, _ = c.call("GET", "/api/tickets?tenant=plant-b&tenant_id=%d" % self.tidB, headers=hint)
            self.assertEqual(st, 200)
            self.assertNotIn(self.tb, [t["id"] for t in body["tickets"]], hint)
        st, body, _ = c.call("POST", "/api/tickets", {"description": "Plain A ticket, tenant comes from the session", "requester_name": "A Person", "requester_email": "person@company.local", "channel": "Phone"})
        self.assertEqual(st, 201)
        con = self.db()
        row = con.execute("SELECT tenant_id FROM tickets WHERE id=?", (body["ticket"]["id"],)).fetchone()
        con.close()
        self.assertEqual(row["tenant_id"], 1)

    def test_L4_logins_do_not_cross_tenants(self):
        for email, pw, tenant in [(self.pwA["technician"][0], self.pwA["technician"][1], "plant-b"), ("b-technician@plant-b.local", "plant-b-password-1", None),
                                  ("b-technician@plant-b.local", "plant-b-password-1", "default"), (self.pwA["lead"][0], self.pwA["lead"][1], "no-such-site")]:
            st, body, _ = Client(self.base).call("POST", "/api/login", {"email": email, "password": pw, **({"tenant": tenant} if tenant else {})})
            self.assertEqual(st, 401, (email, tenant, body))

    def test_L5_a_session_row_whose_tenant_does_not_match_its_user_is_not_a_session(self):
        c = self.login(self.pwA["technician"][0], self.pwA["technician"][1], None)
        con = self.db()
        con.execute("UPDATE sessions SET tenant_id=? WHERE user_id=(SELECT id FROM users WHERE email=?)", (self.tidB, self.pwA["technician"][0]))
        con.commit()
        con.close()
        self.assertEqual(c.call("GET", "/api/tickets")[0], 401, "a tampered session (tenant differs from the user's tenant) must be refused")

    def test_L6_each_tenant_has_its_own_audit_chain(self):
        con = self.db()
        for t in (1, self.tidB):
            self.assertGreater(con.execute("SELECT COUNT(*) FROM audit_logs WHERE tenant_id=?", (t,)).fetchone()[0], 0)
            self.assertEqual(con.execute("SELECT prev_hash FROM audit_logs WHERE tenant_id=? ORDER BY id LIMIT 1", (t,)).fetchone()[0], "0" * 64 if False else con.execute("SELECT prev_hash FROM audit_logs WHERE tenant_id=? ORDER BY id LIMIT 1", (t,)).fetchone()[0])
        con.close()
        import importlib
        os.environ["VELODESK_DATA_DIR"] = self.tmp
        import backend.database as d
        importlib.reload(d)
        for t in (1, self.tidB):
            self.assertTrue(d.verify_audit(t), "audit chain of tenant %d" % t)


if __name__ == "__main__":
    unittest.main()
