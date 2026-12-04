"""Seeded fuzzing of the Service Desk's identity-claim parsing. Property: never an exception other than ServiceError; accepted ONLY for the two exact keys.
Run:  python -m unittest tests.test_attestation_fuzz -v"""
import copy
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pydantic import ValidationError  # noqa: E402
from backend import missions as M     # noqa: E402
from backend import schemas as S      # noqa: E402
from backend.errors import ServiceError  # noqa: E402

JUNK = [None, True, False, 0, 1, -1, 1.5, float("nan"), float("inf"), 2 ** 70, "", " ", "\0", "\n", "x" * 5000, "é", "‮", "\ud800", "👍", [], {}, [[]], [None], {"a": {"b": {}}},
        "__proto__", "manager", "Confirmed by the user's manager", "Called back on the number on file", "Verified in person with ID", "VERIFIED_IN_PERSON", "verified_in_person ", " verified_by_phone",
        "verified_in_person\n", "verifiedіn_person", "../../x", "' OR 1=1 --", "<script>"]


def mutate(r, v, depth=0):
    if isinstance(v, dict) and v:
        c = dict(v); k = r.choice(list(c)); op = r.randrange(6)
        if op == 0: del c[k]
        elif op == 1: c[k] = r.choice(JUNK)
        elif op == 2: c[r.choice(["__proto__", "constructor", "admin", "ok", "x"])] = r.choice(JUNK)
        elif op == 3 and depth < 3: c[k] = mutate(r, c[k], depth + 1)
        elif op == 4: c[k + "2"] = c[k]
        else: c[k] = r.choice(JUNK)
        return c
    if isinstance(v, str) and v and r.random() < .5:
        i = r.randrange(len(v)); return v[:i] + r.choice(["", "\0", "A", "і", " ", "\n"]) + v[i + 1:]
    return r.choice(JUNK)


class Fuzz(unittest.TestCase):
    N = 12000

    def test_validate_params_accepts_only_exact_structural_claims(self):
        r = random.Random(1717); m = M.get(1); base = {"email": "jdoe@corp.local", "verified": "verified_in_person"}; acc = 0
        for i in range(self.N):
            p = base
            for _ in range(r.randrange(1, 4)): p = mutate(r, p)
            try:
                out = M.validate_params(m, copy.deepcopy(p))
            except ServiceError:
                continue
            except Exception as e:   # any other exception type is a crash = a finding
                self.fail("seed=1717 case=%d: %s: %s for %r" % (i, type(e).__name__, e, p))
            acc += 1
            self.assertIn(out["verified"], M.ATTEST_CHOICES, "case %d accepted %r" % (i, out["verified"]))
            self.assertEqual(out["verified"], p["verified"])
            self.assertEqual(set(out), {"email", "verified"})
        self.assertGreater(acc, 50, "not vacuous")

    def test_request_schemas_accept_only_the_two_choices_and_version_1(self):
        r = random.Random(2828); acc = 0
        for i in range(self.N):
            body = {"choice": "verified_in_person"} if r.random() < .1 else mutate(r, {"choice": "verified_in_person"})
            try:
                a = S.AttestationIn(**body) if isinstance(body, dict) else S.AttestationIn.model_validate(body)
                acc += 1
                self.assertIn(a.choice, M.ATTEST_CHOICES)
            except (ValidationError, TypeError, ValueError):
                pass
            wb = {"version": "1"} if r.random() < .1 else mutate(r, {"version": "1"})
            try:
                w = S.WarningSeenIn(**wb) if isinstance(wb, dict) else S.WarningSeenIn.model_validate(wb)
                self.assertEqual(w.version, "1")
            except (ValidationError, TypeError, ValueError):
                pass
        self.assertGreater(acc, 50)


if __name__ == "__main__":
    unittest.main()
