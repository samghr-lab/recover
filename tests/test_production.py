"""Real-executor logic, tested WITHOUT Windows: a fake PowerShell stands in for powershell.exe.
Run:  python -m unittest tests.test_production -v"""
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

from tests.test_http import Client, free_port, ROOT


class ProductionHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.state = os.path.join(cls.tmp, "ps_state.json")
        # a local TCP listener plays "login.microsoftonline.com:443"
        cls.lsock = socket.socket()
        cls.lsock.bind(("127.0.0.1", 0))
        cls.lsock.listen(20)
        cls.lport = cls.lsock.getsockname()[1]
        cls.stop = False

        def accept():
            cls.lsock.settimeout(0.2)
            while not cls.stop:
                try:
                    c, _ = cls.lsock.accept()
                    c.close()
                except (socket.timeout, OSError):
                    pass
        threading.Thread(target=accept, daemon=True).start()
        env = dict(os.environ, VELODESK_DATA_DIR=cls.tmp, VELODESK_ENV="production", VELODESK_LOGIN_LIMIT="1000",
                   VELODESK_POWERSHELL=os.path.join(ROOT, "tests", "fakeps.py"), FAKEPS_STATE=cls.state,
                   VELODESK_STEP_TIMEOUT="1.5", VELODESK_PING_HOST="127.0.0.1", VELODESK_PING_PORT=str(cls.lport),
                   VELODESK_AUDIT_KEY="test-audit-key", VELODESK_AD_SEARCHBASE="OU=Staff,DC=corp,DC=local")
        cls.env = env
        cls.set_state({})
        out = subprocess.run([sys.executable, "-m", "backend.database", "init"], cwd=ROOT, env=dict(env, VELODESK_ENV="demo"),  # seed demo users; production seeds none
                             capture_output=True, text=True, check=True).stdout
        cls.pw = dict((p[1], (p[0], p[2])) for p in (l.split() for l in out.splitlines()) if len(p) == 3 and "@" in p[0])
        port = free_port()
        cls.base = "http://127.0.0.1:%d" % port
        cls.proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "main:app", "--port", str(port), "--log-level", "warning"],
                                    cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for _ in range(80):
            try:
                urllib.request.urlopen(cls.base + "/api/health", timeout=1)
                break
            except Exception:
                time.sleep(0.25)
        c = Client(cls.base)
        email, pw = cls.pw["technician"]
        c.call("POST", "/api/login", {"email": email, "password": pw})
        cls.tech = c
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        cls.stop = True
        cls.proc.terminate()
        cls.proc.wait(timeout=10)
        cls.lsock.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def set_state(cls, d):
        json.dump(d, open(cls.state, "w"))

    @classmethod
    def get_state(cls):
        return json.load(open(cls.state))

    def unlock(self, outcome="ok"):
        ProductionHttp.n += 1
        return self.tech.call("POST", "/api/runs", {"mission_id": 2, "params": {"email": "jdoe%d@corp.local" % self.n}})

    def actions(self):
        return [c["stdin"]["action"] for c in self.get_state().get("calls", [])]

    def test_unlock_happy_path_is_real_and_secret_free(self):
        self.set_state({"locked": True})
        st, body, _ = self.unlock()
        self.assertEqual(st, 201, body)
        run = body["run"]
        self.assertEqual(run["status"], "completed")
        self.assertFalse(run["dry_run"])  # marked as a REAL run
        self.assertEqual([s["status"] for s in run["steps"]], ["pass"] * 4)
        self.assertFalse(self.get_state()["locked"])
        for call in self.get_state()["calls"]:  # parameters only ever on stdin
            self.assertNotIn("corp.local", " ".join(call["argv"]))
            self.assertNotIn("Bypass", " ".join(call["argv"]))

    def test_not_locked_stops_before_execution(self):
        self.set_state({"locked": False})
        run = self.unlock()[1]["run"]
        self.assertEqual(run["status"], "failed")
        self.assertEqual([s["status"] for s in run["steps"]], ["pass", "fail", "skipped", "skipped"])
        self.assertIn("not locked", run["steps"][1]["detail"])
        self.assertNotIn("unlock", self.actions())

    def test_user_not_found_and_dc_down(self):
        self.set_state({"exists": False})
        run = self.unlock()[1]["run"]
        self.assertEqual(run["steps"][1]["status"], "fail")
        self.assertIn("not found", run["steps"][1]["detail"])
        self.set_state({"dc_up": False})
        run = self.unlock()[1]["run"]
        self.assertEqual([s["status"] for s in run["steps"]], ["fail", "skipped", "skipped", "skipped"])
        self.assertIn("not reachable", run["steps"][0]["detail"])

    def test_hang_times_out_instead_of_blocking(self):
        self.set_state({"hang": True})
        t0 = time.time()
        run = self.unlock()[1]["run"]
        self.assertLess(time.time() - t0, 4)
        self.assertEqual(run["status"], "failed")
        self.assertIn("timeout", run["steps"][0]["detail"])

    def test_script_crash_never_leaks_stderr(self):
        self.set_state({"crash": True})
        run = self.unlock()[1]["run"]
        self.assertEqual(run["status"], "failed")
        self.assertNotIn("boom", json.dumps(run))

    def test_post_check_detects_unlock_that_did_not_stick(self):
        self.set_state({"locked": True, "sticky": True})
        run = self.unlock()[1]["run"]
        self.assertEqual([s["status"] for s in run["steps"]], ["pass", "pass", "pass", "fail"])
        self.assertIn("still locked", run["steps"][3]["detail"])
        self.assertGreaterEqual(self.actions().count("verify"), 3)  # polled, not a single instant check

    def test_diagnose_is_read_only(self):
        self.set_state({"locked": True})
        st, body, _ = self.tech.call("POST", "/api/diagnose", {"mission_id": 2, "params": {"email": "diag@corp.local"}})
        self.assertEqual(st, 200, body)
        self.assertTrue(body["ok"])
        self.assertEqual(len(body["steps"]), 2)
        self.assertTrue(self.get_state()["locked"])  # nothing was changed
        self.assertNotIn("unlock", self.actions())

    def test_missions_without_real_executor_answer_501(self):
        for mid, params in [(3, {"email": "a@b.com"}), (9, {"device": "PC1"}), (12, {"device": "PC1"})]:
            st, body, _ = self.tech.call("POST", "/api/runs", {"mission_id": mid, "params": params})
            self.assertEqual(st, 501, (mid, body))
        e = Client(self.base)
        e.call("POST", "/api/login", {"email": self.pw["employee"][0], "password": self.pw["employee"][1]})
        self.assertEqual(e.call("POST", "/api/runs", {"mission_id": 10, "params": {"device": "PC1"}})[0], 501)

    def test_m365_ping_real_socket(self):
        st, body, _ = self.tech.call("POST", "/api/runs", {"mission_id": 18, "params": {}})
        self.assertEqual(body["run"]["status"], "completed", body)
        self.assertFalse(body["run"]["dry_run"])
        self.assertIn("ms", body["run"]["steps"][2]["detail"])

    def test_zz_ping_failure_when_nothing_listens(self):
        self.__class__.stop = True
        self.lsock.close()
        time.sleep(0.4)
        st, body, _ = self.tech.call("POST", "/api/runs", {"mission_id": 18, "params": {}})
        self.assertEqual(body["run"]["status"], "failed")
        self.assertEqual(body["run"]["steps"][1]["status"], "fail")


class ServiceLevel(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, ROOT)
        os.environ["VELODESK_ENV"] = "demo"
        from backend import database as db
        self.tmp = tempfile.mkdtemp()
        db.DB_PATH = os.path.join(self.tmp, "t.db")
        self.db = db
        db.init_db()
        self.creds = dict((c[1], c) for c in db.seed_if_empty())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def user(self, role, tenant_id=1):
        from backend import services as svc
        with self.db.read() as c:
            r = c.execute("SELECT * FROM users WHERE tenant_id=? AND role=? LIMIT 1", (tenant_id, role)).fetchone()
        return svc._user_dict(r)

    def test_target_lock_blocks_a_second_run(self):
        from backend import services as svc
        from backend.errors import ServiceError
        tech = self.user("technician")
        with self.db.tx() as c:
            c.execute("INSERT INTO mission_runs (tenant_id,mission_id,target,params,steps,status,created_at) VALUES (1,2,'busy@corp.local','{}','[]','running',?)",
                      (self.db.utcnow(),))
        with self.assertRaises(ServiceError) as cm:
            svc.start_run(tech, 2, {"email": "busy@corp.local"})
        self.assertEqual(cm.exception.status, 409)
        svc.start_run(tech, 2, {"email": "free@corp.local"})  # other targets are not blocked

    def test_interrupted_runs_are_recovered(self):
        from backend import services as svc
        steps = [{"n": 1, "name": "a", "status": "pass", "detail": "x"}, {"n": 2, "name": "b", "status": "pass", "detail": "x"},
                 {"n": 3, "name": "c", "status": "pending", "detail": ""}, {"n": 4, "name": "d", "status": "pending", "detail": ""}]
        with self.db.tx() as c:
            c.execute("INSERT INTO mission_runs (tenant_id,mission_id,target,params,steps,status,created_at) VALUES (1,2,'x','{}',?,'running',?)",
                      (json.dumps(steps), self.db.utcnow()))
        self.assertEqual(svc.recover_interrupted(), 1)
        with self.db.read() as c:
            r = c.execute("SELECT status, steps FROM mission_runs WHERE target='x'").fetchone()
        self.assertEqual(r["status"], "failed")
        self.assertEqual([s["status"] for s in json.loads(r["steps"])], ["pass", "pass", "fail", "skipped"])
        self.assertEqual(svc.recover_interrupted(), 0)
        self.assertTrue(self.db.verify_audit(1)["ok"])

    def test_old_database_is_upgraded_in_place(self):
        path = os.path.join(self.tmp, "old.db")
        con = sqlite3.connect(path)
        con.executescript("""
        CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL);
        INSERT INTO tenants VALUES (1,'Old Co','2026-01-01 00:00:00');
        CREATE TABLE mission_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER NOT NULL, mission_id INTEGER NOT NULL, ticket_id INTEGER,
          target TEXT NOT NULL DEFAULT '', params TEXT NOT NULL, steps TEXT NOT NULL,
          status TEXT NOT NULL CHECK (status IN ('awaiting_approval','completed','failed','rejected')),
          demo_outcome TEXT NOT NULL DEFAULT 'ok', dry_run INTEGER NOT NULL DEFAULT 1, requested_by INTEGER, approved_by INTEGER,
          created_at TEXT NOT NULL, finished_at TEXT);
        INSERT INTO mission_runs (tenant_id,mission_id,target,params,steps,status,created_at) VALUES (1,1,'t','{}','[]','completed','2026-01-01 00:00:00');
        """)
        con.commit()
        con.close()
        self.db.DB_PATH = path
        self.db.init_db()
        self.db.init_db()  # idempotent
        con = sqlite3.connect(path)
        self.assertEqual(con.execute("SELECT COUNT(*) FROM mission_runs").fetchone()[0], 1)  # old row kept
        con.execute("INSERT INTO mission_runs (tenant_id,mission_id,target,params,steps,status,created_at) VALUES (1,2,'t','{}','[]','running','2026-01-01')")
        self.assertEqual(con.execute("SELECT slug FROM tenants WHERE id=1").fetchone()[0], "default")
        con.close()

    def test_tenants_are_isolated(self):
        from backend import services as svc
        from backend.errors import ServiceError
        tid = self.db.create_tenant("Plant Sousse", "sousse")
        self.db.create_user(tid, "boss@sousse.local", "Sousse Boss", "lead", "correct-horse-battery")
        self.db.create_user(tid, "samer@company.local", "Other Samer", "employee", "another-long-password")  # same email, other tenant
        lead2 = self.user("lead", tid)
        tech1 = self.user("technician", 1)
        t1 = svc.create_ticket(tech1, "ransomware on finance PC", requester_name="F", requester_email="f@x.com", channel="Phone")
        run1 = svc.start_run(tech1, 15, {"device": "PC-ISO"})
        self.assertEqual(svc.list_tickets(lead2), [])  # tenant 2 sees nothing of tenant 1
        with self.assertRaises(ServiceError) as cm:
            svc.get_run(lead2, run1["id"])
        self.assertEqual(cm.exception.status, 404)
        with self.assertRaises(ServiceError):
            svc.set_priority(lead2, t1["id"], "P4", "should not work")
        with self.assertRaises(ServiceError):
            svc.approve_run(lead2, run1["id"])
        self.assertNotIn("PC-ISO", json.dumps(svc.audit_list(lead2)))
        self.assertTrue(self.db.verify_audit(tid)["ok"] and self.db.verify_audit(1)["ok"])
        # login is per tenant: right password + wrong site = refused; right site = fine
        _, user = svc.login("boss@sousse.local", "correct-horse-battery", "sousse")
        self.assertEqual(user["tenant_id"], tid)
        with self.assertRaises(ServiceError):
            svc.login("boss@sousse.local", "correct-horse-battery", None)
        with self.assertRaises(ServiceError):
            svc.login("boss@sousse.local", "correct-horse-battery", "nowhere")

    def test_login_audit_records_ip(self):
        from backend import services as svc
        email, pw = self.creds["employee"][0], self.creds["employee"][2]
        svc.login(email, pw, None, "203.0.113.9")
        tech = self.user("technician")
        self.assertTrue(any("ip=203.0.113.9" in e["detail"] for e in svc.audit_list(tech) if e["action"] == "LOGIN"))


if __name__ == "__main__":
    unittest.main()
