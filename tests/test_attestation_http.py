"""HTTP refusal matrix: every old / free-text identity claim, sent straight to POST /api/runs, must be refused (422).
Own server instance => own rate-limit window, isolated from the other HTTP tests.
Run:  python -m unittest tests.test_attestation_http -v"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tests import test_http as _h   # noqa: E402  (module import: its test classes must not be collected twice)

CLAIMS = ["Confirmed by the user's manager", "Called back on the number on file", "Verified in person with ID",
          "because I said so", "manager", "", " ", "VERIFIED_IN_PERSON", "verified_in_person ", " verified_by_phone",
          "Verified_By_Phone", "verified_in_person\n"]


class AttestationHttpMatrix(unittest.TestCase):
    setUpClass = classmethod(_h.ApiTests.setUpClass.__func__)
    tearDownClass = classmethod(_h.ApiTests.tearDownClass.__func__)
    login = _h.ApiTests.login

    def test_every_old_or_free_text_claim_is_refused_over_http(self):
        t = self.login("technician")
        tid = t.call("POST", "/api/tickets", {"description": "I forgot my password and cannot sign in", "requester_name": "U Four",
                                              "requester_email": "user4@company.com", "channel": "Phone"})[1]["ticket"]["id"]
        self.assertEqual(t.call("POST", "/api/tickets/%d/attestation" % tid, {"choice": "verified_in_person"})[0], 201)
        results = []
        for claim in CLAIMS:   # with a valid recorded in-person attestation present: still refused
            st = t.call("POST", "/api/runs", {"mission_id": 1, "ticket_id": tid, "params": {"email": "user4@company.com", "verified": claim}})[0]
            results.append((claim, st))
        for claim, st in results:
            self.assertEqual(st, 422, repr(claim))
        print("HTTP matrix:", ", ".join("%r=%d" % r for r in results))
        # non-string types
        for bad in (None, 1, True, ["verified_in_person"]):
            self.assertEqual(t.call("POST", "/api/runs", {"mission_id": 1, "ticket_id": tid, "params": {"email": "user4@company.com", "verified": bad}})[0], 422, repr(bad))
        # the legitimate call still works after all the refusals (nothing was consumed or recorded by them)
        ok = t.call("POST", "/api/runs", {"mission_id": 1, "ticket_id": tid, "params": {"email": "user4@company.com", "verified": "verified_in_person"}})
        self.assertEqual(ok[0], 201)

    def test_claims_are_also_refused_with_no_ticket_and_with_no_attestation(self):
        t = self.login("lead")
        tid = t.call("POST", "/api/tickets", {"description": "I forgot my password and cannot sign in", "requester_name": "U Five",
                                              "requester_email": "user5@company.com", "channel": "Phone"})[1]["ticket"]["id"]
        for claim in ("Confirmed by the user's manager", "verified_in_person"):
            self.assertEqual(t.call("POST", "/api/runs", {"mission_id": 1, "ticket_id": tid, "params": {"email": "user5@company.com", "verified": claim}})[0], 422)
            self.assertEqual(t.call("POST", "/api/runs", {"mission_id": 1, "params": {"email": "user5@company.com", "verified": claim}})[0], 422)


if __name__ == "__main__":
    unittest.main()
