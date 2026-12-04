"""The ONLY accepted identity evidence for Password Reset is a structural attestation recorded per ticket
(verified_in_person | verified_by_phone). Free text / the old 'manager' claim / any caller-supplied claim is refused.
Run:  python -m unittest tests.test_attestation -v"""
import json
import os
import sqlite3
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tests.test_password_reset import Base           # noqa: E402
from backend import database as db                   # noqa: E402
from backend import missions as M                    # noqa: E402
from backend import services as svc                  # noqa: E402
from backend.errors import ServiceError              # noqa: E402

OLD_MANAGER = "Confirmed by the user's manager"
OLD_STRINGS = ["Verified in person with ID", "Called back on the number on file", OLD_MANAGER,
               "Called back on the number on file ", "because I said so", "", "VERIFIED_IN_PERSON", " verified_in_person",
               "verified_in_person ", "manager", None, 1, True, ["verified_in_person"], {"v": "verified_in_person"}]


class Attestation(Base):
    def plain_ticket(self):
        return self.ticket(attest=None)

    def refused(self, fn, status=422):
        with self.assertRaises(ServiceError) as cm:
            fn()
        self.assertEqual(cm.exception.status, status)
        self.assertNotIn("reset", self.actions())   # nothing was changed in the directory

    # --- the old claim values are dead, through the service ----------------------------------------------
    def test_old_text_and_manager_claims_are_refused_even_with_a_recorded_attestation(self):
        tid = self.ticket()   # in-person attestation recorded
        for bad in OLD_STRINGS:
            self.refused(lambda b=bad: svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": b}, tid))
        self.refused(lambda: svc.start_run(self.tech, 1, {"email": "jdoe@corp.local"}, tid))

    def test_old_claims_are_refused_without_any_attestation(self):
        tid = self.plain_ticket()
        for bad in OLD_STRINGS:
            self.refused(lambda b=bad: svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": b}, tid))

    def test_no_attestation_recorded_means_refused_even_with_a_valid_key(self):
        tid = self.plain_ticket()
        self.refused(lambda: svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": "verified_in_person"}, tid))

    def test_claim_must_match_the_recorded_attestation(self):
        tid = self.ticket("verified_in_person")
        self.refused(lambda: svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": "verified_by_phone"}, tid))
        tid2 = self.ticket("verified_by_phone")
        self.refused(lambda: svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": "verified_in_person"}, tid2))

    def test_attestation_of_another_ticket_does_not_count(self):
        self.ticket("verified_in_person")
        other = self.plain_ticket()
        self.refused(lambda: svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": "verified_in_person"}, other))

    def test_a_ticket_is_required(self):
        self.refused(lambda: svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": "verified_in_person"}))

    def test_legitimate_flow_works_for_both_choices(self):
        for choice in ("verified_in_person", "verified_by_phone"):
            tid = self.ticket(choice)
            run = svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": choice}, tid)
            self.assertEqual(run["status"], "awaiting_approval")
            self.assertEqual(svc.approve_run(self.lead, run["id"])["status"], "completed")
            self.set_state({})   # let the next run execute against a fresh directory state

    # --- phone needs the warning ---------------------------------------------------------------------------
    def test_phone_attestation_requires_the_warning_to_be_confirmed_first(self):
        tid = self.plain_ticket()
        self.refused(lambda: svc.record_attestation(self.tech, tid, "verified_by_phone"))
        self.assertIsNone(svc.get_attestation(self.tech, tid))
        svc.record_warning_seen(self.tech2, tid, M.WARNING_VERSION)   # someone ELSE's confirmation does not count
        self.refused(lambda: svc.record_attestation(self.tech, tid, "verified_by_phone"))
        with self.assertRaises(ServiceError):
            svc.record_warning_seen(self.tech, tid, "0")               # wrong version
        svc.record_warning_seen(self.tech, tid, M.WARNING_VERSION)
        self.assertTrue(svc.record_attestation(self.tech, tid, "verified_by_phone")["warning_shown"])

    def test_phone_attestation_row_without_warning_is_not_enough_at_run_time(self):
        tid = self.plain_ticket()
        with db.tx() as c:   # simulate a row that bypassed the service (defence in depth)
            c.execute("INSERT INTO ticket_attestations (tenant_id,ticket_id,choice,attestor_id,attestor_email,warning_shown,at) "
                      "VALUES (1,?,?,?,?,0,'2026-01-01 00:00:00')", (tid, "verified_by_phone", self.tech["id"], self.tech["email"]))
        self.refused(lambda: svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": "verified_by_phone"}, tid))

    def test_invalid_choices_cannot_be_recorded(self):
        tid = self.plain_ticket()
        for bad in (OLD_MANAGER, "Called back on the number on file", "manager", "", "VERIFIED_IN_PERSON", None):
            self.refused(lambda b=bad: svc.record_attestation(self.tech, tid, b))
        self.assertIsNone(svc.get_attestation(self.tech, tid))

    # --- append-only ------------------------------------------------------------------------------------------
    def test_attestation_is_recorded_once_and_cannot_change(self):
        tid = self.ticket("verified_in_person")
        self.refused(lambda: svc.record_attestation(self.tech, tid, "verified_in_person"), 409)
        self.refused(lambda: svc.record_attestation(self.tech2, tid, "verified_in_person"), 409)
        self.assertEqual(svc.get_attestation(self.tech, tid)["choice"], "verified_in_person")

    def test_database_triggers_forbid_update_and_delete(self):
        tid = self.ticket("verified_in_person")
        for sql in ("UPDATE ticket_attestations SET choice='verified_by_phone'", "DELETE FROM ticket_attestations"):
            with self.assertRaises(sqlite3.DatabaseError):
                with db.tx() as c:
                    c.execute(sql)
        self.assertEqual(svc.get_attestation(self.tech, tid)["choice"], "verified_in_person")

    def test_the_account_being_reset_must_be_the_ticket_requester(self):
        """Break-it: attest Jane's ticket, then try to reset somebody ELSE's account on it (e.g. the CEO). Refused for every spelling that is not the requester."""
        tid = self.ticket("verified_in_person", email="jdoe@corp.local")   # requester = jdoe
        for other in ("ceo@corp.local", "admin@corp.local", "jdoe@corp.local.evil", "jdoe2@corp.local", "xjdoe@corp.local"):
            self.refused(lambda o=other: svc.start_run(self.tech, 1, {"email": o, "verified": "verified_in_person"}, tid))
        run = svc.start_run(self.tech, 1, {"email": "JDOE@corp.local", "verified": "verified_in_person"}, tid)   # same account, any case
        self.assertEqual(run["status"], "awaiting_approval")

    def test_the_attestor_cannot_be_the_account_being_recovered(self):
        tid = self.ticket("verified_in_person", email="tech@x.local")   # requester = the attestor himself
        self.refused(lambda: svc.start_run(self.tech, 1, {"email": "tech@x.local", "verified": "verified_in_person"}, tid))

    def test_employee_cannot_record_an_attestation(self):
        tid = self.plain_ticket()
        self.refused(lambda: svc.record_attestation(self.emp, tid, "verified_in_person"), 403)

    # --- historical data stays as written; legacy in-flight runs can no longer execute ----------------
    def test_legacy_run_with_a_manager_claim_cannot_be_approved_and_its_record_is_untouched(self):
        tid = self.ticket()
        run = svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": "verified_in_person"}, tid)
        legacy = json.dumps({"email": "jdoe@corp.local", "verified": OLD_MANAGER})
        with db.tx() as c:   # the state a pre-fix run was left in
            c.execute("UPDATE mission_runs SET params=? WHERE id=?", (legacy, run["id"]))
        self.refused(lambda: svc.approve_run(self.lead, run["id"]))
        with db.read() as c:
            row = c.execute("SELECT params,status FROM mission_runs WHERE id=?", (run["id"],)).fetchone()
        self.assertEqual(row["params"], legacy)                 # historical text untouched
        self.assertEqual(row["status"], "awaiting_approval")     # not executed

    def test_init_db_does_not_rewrite_historical_params(self):
        tid = self.ticket()
        run = svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": "verified_in_person"}, tid)
        legacy = json.dumps({"email": "jdoe@corp.local", "verified": "Called back on the number on file"})
        with db.tx() as c:
            c.execute("UPDATE mission_runs SET params=? WHERE id=?", (legacy, run["id"]))
        db.init_db()
        with db.read() as c:
            self.assertEqual(c.execute("SELECT params FROM mission_runs WHERE id=?", (run["id"],)).fetchone()["params"], legacy)

    def test_the_text_claim_is_not_a_valid_mission_field_anymore(self):
        m = M.get(1)
        self.assertEqual([f["t"] for f in m["fields"] if f["k"] == "verified"], ["attest"])
        self.assertEqual(M.VERIFIED, ["verified_in_person", "verified_by_phone"])
        self.assertFalse(any("manager" in v.lower() for v in M.VERIFIED))

    def test_validate_params_accepts_only_the_exact_structural_values(self):
        m = M.get(1)
        for bad in OLD_STRINGS + ["manager", "verified_by_phone\n", "Verified_By_Phone"]:
            with self.assertRaises(ServiceError) as cm:
                M.validate_params(m, {"email": "jdoe@corp.local", "verified": bad})
            self.assertEqual(cm.exception.status, 422)
        for good in ("verified_in_person", "verified_by_phone"):
            self.assertEqual(M.validate_params(m, {"email": "jdoe@corp.local", "verified": good})["verified"], good)

    def test_diagnose_cannot_be_used_to_smuggle_a_claim_into_a_run(self):
        # diagnose only shape-validates and changes no state; the claim is still refused at start/approve
        tid = self.ticket()
        self.refused(lambda: svc.start_run(self.tech, 1, {"email": "jdoe@corp.local", "verified": OLD_MANAGER}, tid))


if __name__ == "__main__":
    unittest.main()
