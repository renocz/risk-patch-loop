import unittest

from rpl import isolation

DAY = 86400
T0 = 1_000_000.0


class ReviewGate(unittest.TestCase):
    def test_no_blocking_point_acts_and_is_traced(self):
        ok, _reason, trace = isolation.review_gate({"reachable": True, "blocking": [], "id": "abc", "version": "v2"})
        self.assertTrue(ok)
        self.assertEqual(trace["review"], {"id": "abc", "version": "v2", "blocking": 0})

    def test_blocking_point_means_no_action(self):
        ok, _reason, trace = isolation.review_gate({"reachable": True, "blocking": ["x"], "id": "abc", "version": "v2"})
        self.assertFalse(ok)
        self.assertEqual(trace["review"]["blocking"], 1)

    def test_unreachable_or_missing_review_abstains(self):
        for answer in (None, {}, {"reachable": False}):
            ok, reason, trace = isolation.review_gate(answer)
            self.assertFalse(ok)
            self.assertIn("unreachable", reason)
            self.assertIsNone(trace["review"])


class Limits(unittest.TestCase):
    def test_one_per_day(self):
        journal = isolation.record({}, "a", T0, ["CVE-1"], {}, "c.yaml", "c.yaml.bak")
        self.assertFalse(isolation.may_isolate(journal, "b", T0 + 3600)[0])
        self.assertTrue(isolation.may_isolate(journal, "b", T0 + DAY + 1)[0])

    def test_already_isolated(self):
        journal = isolation.record({}, "a", T0, ["CVE-1"], {}, "c", "b")
        self.assertEqual(isolation.may_isolate(journal, "a", T0 + 5 * DAY), (False, "already isolated"))

    def test_empty_journal(self):
        self.assertTrue(isolation.may_isolate(None, "a", T0)[0])


class Ending(unittest.TestCase):
    def setUp(self):
        self.journal = isolation.record({}, "a", T0, ["CVE-1"], {"review": {"id": "x"}}, "c", "b")
        self.entry = self.journal["isolations"]["a"]

    def test_kept_during_the_period(self):
        self.assertEqual(isolation.decide(self.entry, T0 + 2 * DAY, False)[0], "keep")

    def test_notice_before_the_expiry(self):
        self.assertEqual(isolation.decide(self.entry, T0 + 7 * DAY - 3600, False)[0], "alert-before-expiry")

    def test_past_the_expiry_it_is_never_reopened_by_time(self):
        for days in (7, 8, 30, 365):
            self.assertEqual(isolation.decide(self.entry, T0 + days * DAY + 1, False)[0], "alert-overdue")

    def test_a_verified_fix_reopens_even_before_the_expiry(self):
        self.assertEqual(isolation.decide(self.entry, T0 + DAY, True)[0], "reopen")

    def test_an_accepted_risk_reopens(self):
        self.entry["risk_accepted"] = True
        self.assertEqual(isolation.decide(self.entry, T0 + DAY, False)[0], "reopen")

    def test_review_skips_reopened_entries_and_leaves_the_journal_alone(self):
        self.journal = isolation.record(self.journal, "b", T0, ["CVE-2"], {}, "c", "b")
        self.journal["isolations"]["b"]["status"] = "reopened"
        before = repr(self.journal)
        rows = isolation.review(self.journal, T0 + 9 * DAY, {"a"})
        self.assertEqual([r[0] for r in rows], ["a"])
        self.assertEqual(rows[0][1], "reopen")
        self.assertEqual(repr(self.journal), before)


if __name__ == "__main__":
    unittest.main()
