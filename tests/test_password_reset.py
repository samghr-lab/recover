"""Real-executor logic for Password Reset (mission 1) and Account Unlock (mission 2), service level.
No web server and no Windows needed: a fake PowerShell stands in for powershell.exe.
Run:  python -m unittest tests.test_password_reset -v"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from backend import database as db        # noqa: E402
from backend import executors as ex       # noqa: E402
from backend import missions as M         # noqa: E402
from backend import security as sec       # noqa: E402
from backend import services as svc       # noqa: E402
from backend.errors import ServiceError   # noqa: E402

BASE = "OU=Staff,DC=corp,DC=local"


class Base(unittest.TestCase):
    def setUp(self):
        self._env = dict(os.environ)
        self.tmp = tempfile.mkdtemp()
        self.state = os.path.join(self.tmp, "ps_state.json")
        os.environ.update(VELODESK_ENV="production", VELODESK_AUDIT_KEY="unit-test-audit-key",
                          VELODESK_POWERSHELL=os.path.join(ROOT, "tests", "fakeps.py"), FAKEPS_STATE=self.state,
                          VELODESK_AD_SEARCHBASE=BASE, VELODESK_STEP_TIMEOUT="1.5")
        os.environ.pop("VELODESK_FOUR_EYES", None)  # the DEFAULT must be "on"
        self.old_path, self.old_poll = db.DB_PATH, ex.ADPasswordResetExecutor.POLL_SECONDS
        ex.ADPasswordResetExecutor.POLL_SECONDS = 0
        ex.ADUnlockExecutor.POLL_SECONDS = 0
        db.DB_PATH = os.path.join(self.tmp, "t.db")
        self.set_state({})
        db.init_db()
        db.seed_if_empty()
        for email, name, role in [("tech@x.local", "Tech One", "technician"), ("tech2@x.local", "Tech Two", "technician"),
                                  ("lead@x.local", "Lead One", "lead"), ("emp@x.local", "Emp One", "employee")]:
            db.create_user(1, email, name, role, "a-long-test-password")
        self.tech, self.tech2 = self.user("tech@x.local"), self.user("tech2@x.local")
        self.lead, self.emp = self.user("lead@x.local"), self.user("emp@x.local")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        db.DB_PATH = self.old_path
        ex.ADPasswordResetExecutor.POLL_SECONDS = self.old_poll
        shutil.rmtree(self.tmp, ignore_errors=True)

    def set_state(self, d):
        with open(self.state, "w") as f:
            json.dump(d, f)

    def get_state(self):
        with open(self.state) as f:
            return json.load(f)

    def user(self, email):
        with db.read() as c:
            return svc._user_dict(c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone())

    def ticket(self, attest="verified_in_person", email="jdoe@corp.local"):
        """A ticket; by default with the structural identity attestation already recorded (the only accepted evidence)."""
        tid = svc.create_ticket(self.tech, "I forgot my password and cannot sign in", requester_name="Jane Doe",
                                requester_email=email, channel="Phone")["id"]
        if attest:
            if attest == "verified_by_phone":
                svc.record_warning_seen(self.tech, tid, M.WARNING_VERSION)
            svc.record_attestation(self.tech, tid, attest)
        return tid

    def reset_params(self, email="jdoe@corp.local", verified=None):
        return {"email": email, "verified": verified or M.VERIFIED[0]}

    def actions(self):
        return [c["stdin"]["action"] for c in self.get_state().get("calls", [])]

    def everything_on_disk(self):
        blob = b""
        for name in os.listdir(self.tmp):
            with open(os.path.join(self.tmp, name), "rb") as f:
                blob += f.read()
        return blob


class PasswordReset(Base):
    def test_happy_path_password_is_real_shown_once_and_never_stored(self):
        run = svc.start_run(self.tech, 1, self.reset_params(), self.ticket())
        self.assertEqual(run["status"], "awaiting_approval")
        self.assertEqual([s["status"] for s in run["steps"]], ["pass", "pass", "pending", "pending"])
        self.assertNotIn("reset", self.actions())          # nothing changed before approval
        out = svc.approve_run(self.lead, run["id"])
        self.assertEqual(out["status"], "completed")
        self.assertFalse(out["dry_run"])
        secret = out["secret"]["value"]
        self.assertEqual(len(secret), 16)
        self.assertTrue(out["secret"]["shown_once"])
        call = [c for c in self.get_state()["calls"] if c["stdin"]["action"] == "reset"][0]
        self.assertEqual(call["pw_sha256"], hashlib.sha256(secret.encode()).hexdigest())  # the DC got exactly this password
        self.assertEqual(call["searchbase"], BASE)
        for c in self.get_state()["calls"]:                 # never on the command line
            self.assertNotIn(secret, " ".join(c["argv"]))
            self.assertNotIn("corp.local", " ".join(c["argv"]))
        self.assertNotIn(secret.encode(), self.everything_on_disk())   # not in the DB, the WAL or the state file
        self.assertNotIn(secret, json.dumps(svc.audit_list(self.lead)))
        again = svc.get_run(self.lead, run["id"])
        self.assertNotIn("secret", again)
        self.assertNotIn(secret, json.dumps(again))
        actions = [e["action"] for e in svc.audit_list(self.lead)]
        self.assertIn("CREDENTIAL_ISSUED", actions)
        self.assertTrue(db.verify_audit(1)["ok"])

    def test_four_eyes_is_on_by_default(self):
        run = svc.start_run(self.tech, 1, self.reset_params(), self.ticket())
        with self.assertRaises(ServiceError) as cm:
            svc.approve_run(self.tech, run["id"])           # the requester cannot approve his own run
        self.assertEqual(cm.exception.status, 403)
        self.assertNotIn("reset", self.actions())
        self.assertEqual(svc.approve_run(self.tech2, run["id"])["status"], "completed")  # another technician can

    def test_four_eyes_can_be_switched_off_explicitly_for_a_lab(self):
        os.environ["VELODESK_FOUR_EYES"] = "0"
        run = svc.start_run(self.tech, 1, self.reset_params(), self.ticket())
        self.assertEqual(svc.approve_run(self.tech, run["id"])["status"], "completed")

    def test_privileged_account_is_refused_and_not_touched(self):
        self.set_state({"privileged": True})
        run = svc.start_run(self.tech, 1, self.reset_params("admin@corp.local"), self.ticket(email="admin@corp.local"))
        self.assertEqual(run["status"], "failed")
        self.assertEqual([s["status"] for s in run["steps"]], ["pass", "fail", "skipped", "skipped"])
        self.assertIn("Privileged", run["steps"][1]["detail"])
        self.assertNotIn("reset", self.actions())

    def test_disabled_and_missing_accounts_stop_before_any_change(self):
        self.set_state({"enabled": False})
        run = svc.start_run(self.tech, 1, self.reset_params("old@corp.local"), self.ticket(email="old@corp.local"))
        self.assertIn("disabled", run["steps"][1]["detail"])
        self.set_state({"exists": False})
        run = svc.start_run(self.tech, 1, self.reset_params("nobody@corp.local"), self.ticket(email="nobody@corp.local"))
        self.assertIn("not found", run["steps"][1]["detail"])
        self.assertNotIn("reset", self.actions())

    def test_policy_rejection_returns_no_secret(self):
        self.set_state({"policy_fail": True})
        run = svc.start_run(self.tech, 1, self.reset_params(), self.ticket())
        out = svc.approve_run(self.lead, run["id"])
        self.assertEqual(out["status"], "failed")
        self.assertIn("password policy", out["steps"][2]["detail"])
        self.assertNotIn("secret", out)

    def test_partial_reset_hides_the_password(self):
        self.set_state({"partial": True})   # password set, but "change at next sign-in" could not be enforced
        run = svc.start_run(self.tech, 1, self.reset_params(), self.ticket())
        out = svc.approve_run(self.lead, run["id"])
        self.assertEqual(out["status"], "failed")
        self.assertIn("could not be enforced", out["steps"][2]["detail"])
        self.assertNotIn("secret", out)

    def test_failed_post_check_still_hands_over_the_password_that_was_set(self):
        self.set_state({"reset_noforce": True})   # reset worked, but the re-read does not show the flag
        run = svc.start_run(self.tech, 1, self.reset_params(), self.ticket())
        out = svc.approve_run(self.lead, run["id"])
        self.assertEqual(out["status"], "failed")
        self.assertEqual([s["status"] for s in out["steps"]], ["pass", "pass", "pass", "fail"])
        self.assertIn("secret", out)   # the old password is already gone, so the technician needs this one

    def test_real_tier3_needs_a_ticket_and_a_valid_identity_check(self):
        with self.assertRaises(ServiceError) as cm:
            svc.start_run(self.tech, 1, self.reset_params())
        self.assertEqual(cm.exception.status, 422)
        for bad in ({"email": "jdoe@corp.local"}, self.reset_params(verified="because I said so"),
                    self.reset_params(verified="Called back on the number on file")):
            with self.assertRaises(ServiceError) as cm:
                svc.start_run(self.tech, 1, bad, self.ticket())
            self.assertEqual(cm.exception.status, 422)
        self.assertEqual(self.actions(), [])

    def test_employee_cannot_start_it(self):
        with self.assertRaises(ServiceError) as cm:
            svc.start_run(self.emp, 1, self.reset_params())
        self.assertEqual(cm.exception.status, 403)

    def test_server_refuses_to_start_without_a_confined_search_base(self):
        del os.environ["VELODESK_AD_SEARCHBASE"]
        with self.assertRaises(ServiceError) as cm:
            svc.start_run(self.tech, 1, self.reset_params(), self.ticket())
        self.assertEqual(cm.exception.status, 501)
        self.assertEqual(self.actions(), [])


class UnlockHardening(Base):
    def test_unlock_refuses_privileged_accounts(self):
        self.set_state({"privileged": True, "locked": True})
        run = svc.start_run(self.tech, 2, {"email": "admin@corp.local"})
        self.assertEqual(run["status"], "failed")
        self.assertIn("Privileged", run["steps"][1]["detail"])
        self.assertNotIn("unlock", self.actions())

    def test_unlock_happy_path_is_confined_to_the_search_base(self):
        self.set_state({"locked": True})
        run = svc.start_run(self.tech, 2, {"email": "jdoe@corp.local"})
        self.assertEqual(run["status"], "completed")
        self.assertTrue(all(c["searchbase"] == BASE for c in self.get_state()["calls"]))


class Config(Base):
    def test_production_refuses_an_audit_key_stored_next_to_the_database(self):
        del os.environ["VELODESK_AUDIT_KEY"]
        with self.assertRaises(RuntimeError):
            db._audit_key()
        with self.assertRaises(SystemExit):
            db.check_config()

    def test_production_seeds_no_demo_accounts(self):
        db.DB_PATH = os.path.join(self.tmp, "fresh.db")
        db.init_db()
        self.assertEqual(db.seed_if_empty(), [])
        self.assertEqual(db.user_count(), 0)
        with db.read() as c:
            self.assertEqual(c.execute("SELECT slug FROM tenants WHERE id=1").fetchone()[0], "default")
        self.assertEqual(db.seed_if_empty(), [])   # idempotent
        self.assertTrue(db.verify_audit(1)["ok"])

    def test_temp_password_generator(self):
        seen = set()
        for _ in range(200):
            p = sec.generate_temp_password()
            seen.add(p)
            self.assertEqual(len(p), 16)
            self.assertTrue(any(c.islower() for c in p) and any(c.isupper() for c in p))
            self.assertTrue(any(c.isdigit() for c in p) and any(c in "!#$%&*+-=?@" for c in p))
            self.assertFalse(set(p) & set("lIO01\"'\\ <>`"))
        self.assertEqual(len(seen), 200)
        with self.assertRaises(ValueError):
            sec.generate_temp_password(8)

    def test_secret_is_redacted_from_logs(self):
        with self.assertLogs("velodesk.executors", level="ERROR") as cm:
            self.set_state({"crash": True})
            ex.run_script("ad_account.ps1", {"action": "state", "upn": "a@b.com"}, secret="Sup3r-Secret-Value!")
        self.assertNotIn("Sup3r-Secret-Value!", "\n".join(cm.output))


if __name__ == "__main__":
    unittest.main()
