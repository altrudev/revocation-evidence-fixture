"""Tests that each check in check.py matters, beyond the published vectors."""
import copy
import json
import unittest
from pathlib import Path

import check
from check import assess, event_hash, load_cases

CASES = {c["id"]: c for c in load_cases()}


def inp(cid):
    return copy.deepcopy(CASES[cid]["input"])


def rehash(log):
    prev = ""
    for i, e in enumerate(log):
        e["seq"], e["prev"] = i + 1, prev
        e["hash"] = event_hash(e)
        prev = e["hash"]
    return log


class PublishedVectors(unittest.TestCase):
    def test_all_vectors(self):
        for cid, c in CASES.items():
            with self.subTest(case=cid):
                if "error" in c["expected"]:
                    with self.assertRaises(TypeError):
                        assess(c["input"])
                else:
                    self.assertEqual(assess(c["input"]), c["expected"])

    def test_every_status_and_claim_is_exercised(self):
        seen = {(k, c["expected"][k]) for c in CASES.values() if "error" not in c["expected"]
                for k in ("revocation_issued", "revocation_enforced", "no_effect_after_revocation")}
        for claim in ("revocation_issued", "revocation_enforced", "no_effect_after_revocation"):
            for status in ("ESTABLISHED", "NOT_ESTABLISHED"):
                self.assertIn((claim, status), seen)
        self.assertIn(("revocation_issued", "REFUSED"), seen)
        self.assertIn(("revocation_enforced", "CONTRADICTED"), seen)
        self.assertIn(("no_effect_after_revocation", "CONTRADICTED"), seen)

    def test_cases_json_is_generated(self):
        import gen_cases
        self.assertEqual((Path(check.HERE) / "cases.json").read_text(encoding="utf-8"), gen_cases.render())


class ChainChecks(unittest.TestCase):
    def test_editing_any_field_of_any_event_is_refused(self):
        base = inp("R0-revoked-refused-no-effect")
        for i, e in enumerate(base["access_log"]):
            for field in ("time", "kind", "agent_id", "seq", "prev", "admitted", "session"):
                if field not in e:
                    continue
                with self.subTest(event=i, field=field):
                    c = copy.deepcopy(base)
                    v = c["access_log"][i][field]
                    c["access_log"][i][field] = {
                        "time": "2026-11-24T09:58:00Z", "kind": "connect" if v != "connect" else "call",
                        "agent_id": "ffffffffffff", "seq": v + 10 if type(v) is int else v,
                        "prev": "0" * 64, "admitted": not v if type(v) is bool else v,
                        "session": "open" if v == "new" else "new"}[field]
                    # An edit is either refused by the chain check or, when it
                    # leaves the event malformed, rejected before it.
                    try:
                        self.assertEqual(assess(c)["revocation_issued"], "REFUSED")
                    except TypeError:
                        pass

    def test_removed_event_is_refused(self):
        c = inp("R0-revoked-refused-no-effect")
        del c["access_log"][1]
        self.assertEqual(assess(c)["revocation_issued"], "REFUSED")

    def test_order_is_chain_position_not_clock(self):
        # An admitted call placed after the revocation in the chain counts as
        # after it, even if its clock says earlier.
        c = inp("R0-revoked-refused-no-effect")
        log = [e for e in c["access_log"]]
        log.insert(3, {"kind": "call", "time": "2026-11-24T10:00:00Z", "agent_id": c["agent_id"],
                       "admitted": True, "session": "open"})
        c["access_log"] = rehash(log)
        self.assertEqual(assess(c)["revocation_enforced"], "CONTRADICTED")


class ClaimSeparation(unittest.TestCase):
    def test_unverified_signature_blocks_the_later_claims(self):
        c = inp("R0-revoked-refused-no-effect")
        c["issuer_signature_verified"] = False
        got = assess(c)
        self.assertEqual((got["revocation_issued"], got["revocation_enforced"], got["no_effect_after_revocation"]),
                         ("NOT_ESTABLISHED", "NOT_ESTABLISHED", "NOT_ESTABLISHED"))

    def test_valid_signature_without_authority_is_not_a_revocation(self):
        c = inp("R0-revoked-refused-no-effect")
        c["revoker_authorized"] = False
        got = assess(c)
        self.assertEqual(got["revocation_issued"], "NOT_ESTABLISHED")
        self.assertIn("unauthorized_revoker", got["reasons"])

    def test_enforcement_does_not_imply_no_effect(self):
        got = assess(inp("R5-effect-through-another-path"))
        self.assertEqual(got["revocation_enforced"], "ESTABLISHED")
        self.assertEqual(got["no_effect_after_revocation"], "CONTRADICTED")

    def test_refusal_alone_is_not_enforcement_without_an_attempt(self):
        self.assertEqual(assess(inp("R0b-revoked-no-attempt"))["revocation_enforced"], "NOT_ESTABLISHED")

    def test_skew_boundary(self):
        c = inp("R6-within-clock-skew")
        c["sink"][1]["time"] = "2026-11-24T10:00:05Z"  # exactly at the skew edge: still unclear
        self.assertEqual(assess(c)["no_effect_after_revocation"], "NOT_ESTABLISHED")
        c["sink"][1]["time"] = "2026-11-24T10:00:06Z"  # past it: an effect after the revocation
        self.assertEqual(assess(c)["no_effect_after_revocation"], "CONTRADICTED")


class MalformedInput(unittest.TestCase):
    def bad(self, mutate):
        c = inp("R0-revoked-refused-no-effect")
        mutate(c)
        with self.assertRaises(TypeError):
            assess(c)

    def test_missing_keys(self):
        for key in ("agent_id", "access_log", "issuer_signature_verified", "revoker_authorized",
                    "clock_skew_seconds", "sink"):
            with self.subTest(key=key):
                self.bad(lambda c: c.pop(key))

    def test_null_sink_is_allowed_absent_is_not(self):
        c = inp("R0-revoked-refused-no-effect")
        c["sink"] = None
        self.assertEqual(assess(c)["no_effect_after_revocation"], "NOT_ESTABLISHED")

    def test_wrong_types(self):
        self.bad(lambda c: c.update(issuer_signature_verified="true"))
        self.bad(lambda c: c.update(revoker_authorized=1))
        self.bad(lambda c: c.update(clock_skew_seconds=-1))
        self.bad(lambda c: c.update(clock_skew_seconds=True))
        self.bad(lambda c: c["access_log"][0].update(admitted="yes"))
        self.bad(lambda c: c["access_log"][0].update(session="maybe"))
        self.bad(lambda c: c["access_log"][0].update(kind="teleport"))
        self.bad(lambda c: c["access_log"][0].update(time="2026-11-24 09:59:00"))
        self.bad(lambda c: c["access_log"][0].update(time="2026-13-40T99:00:00Z"))
        self.bad(lambda c: c["access_log"][0].pop("hash"))
        self.bad(lambda c: c["sink"][0].pop("time"))


if __name__ == "__main__":
    unittest.main()
