"""rpl mitigation: observation only. Doubles only, no file of a real host."""
import unittest

from rpl import mitigation as m


def row(level="internet-auth", kev=True, fixed="", score=70.0, cve="CVE-2026-0001", image="registry.example.test/app:1"):
    return {"image": image, "cve": cve, "kev": kev, "fixed": fixed, "level": level, "score": score}


class Classify(unittest.TestCase):
    def test_exploited_without_fix_on_the_internet_is_a_candidate(self):
        self.assertEqual(m.classify(True, None, False, "internet-auth"), "evaluate")
        self.assertEqual(m.classify(True, None, False, "internet-no-auth"), "evaluate")

    def test_exploited_without_fix_off_the_internet_is_isolated(self):
        for level in m.NOT_EXPOSED:
            self.assertEqual(m.classify(True, None, False, level), "isolated", level)

    def test_high_epss_counts_as_exploited(self):
        self.assertEqual(m.classify(False, 0.95, False, "internet-auth"), "evaluate")
        self.assertEqual(m.classify(False, 0.5, False, "internet-auth"), "")

    def test_a_fix_means_patch_not_mitigate(self):
        self.assertEqual(m.classify(True, 0.99, True, "internet-auth"), "")

    def test_unknown_exposure_says_nothing(self):
        self.assertEqual(m.classify(True, None, False, "unknown"), "")

    def test_a_boolean_is_not_an_epss(self):
        self.assertEqual(m.classify(False, True, False, "internet-auth"), "")


class Candidates(unittest.TestCase):
    NAMES = {"registry.example.test/app:1": ["app-1"]}

    def run_(self, rows=None, allowed=("app-1",), control=(), threshold=60):
        return m.candidates(rows or [row()], {}, self.NAMES, set(allowed), set(control), threshold)

    def test_listed_and_above_threshold_would_mitigate(self):
        self.assertTrue(self.run_()[0]["verdict"].startswith("would mitigate"))

    def test_not_listed_is_refused(self):
        self.assertIn("not in the list", self.run_(allowed=())[0]["verdict"])

    def test_below_threshold_is_refused(self):
        self.assertIn("below the threshold", self.run_([row(score=50)])[0]["verdict"])

    def test_control_plane_is_never_a_candidate_even_if_listed(self):
        self.assertIn("control plane", self.run_(control=("app-1",))[0]["verdict"])

    def test_epss_alone_is_an_alert_never_a_cut(self):
        out = m.candidates([row(kev=False)], {"CVE-2026-0001": 0.95}, self.NAMES, {"app-1"}, set(), 60)
        self.assertTrue(out[0]["verdict"].startswith("alert only"))

    def test_nothing_is_selected_outside_the_allow_list_whatever_the_case(self):
        for kev in (True, False):
            for epss in (None, 0.95):
                for fixed in ("", "2"):
                    for level in m.EXPOSED + m.NOT_EXPOSED + ("unknown",):
                        out = m.candidates([row(kev=kev, fixed=fixed, level=level)], {"CVE-2026-0001": epss} if epss else {}, self.NAMES, set(), set(), 60)
                        self.assertFalse([c for c in out if c["verdict"].startswith("would mitigate")], (kev, epss, fixed, level))

    def test_only_candidates_are_listed(self):
        self.assertEqual(self.run_([row(level="lan-proxy"), row(fixed="2"), row(kev=False)]), [])

    def test_digest_is_ignored_and_unknown_container_is_refused(self):
        self.assertEqual(len(self.run_([row(image="registry.example.test/app:1@sha256:abc")])), 1)
        out = m.candidates([row(image="other.example.test/x:1")], {}, {}, {"app-1"}, set(), 60)
        self.assertEqual(out[0]["container"], "(no known container)")
        self.assertTrue(out[0]["verdict"].startswith("refused"))


class Journal(unittest.TestCase):
    FOUND = [{"container": "app-1", "score": 70.0, "cves": ["CVE-2026-0001"], "verdict": "would mitigate: x"}]

    def test_observation_ends_on_day_7(self):
        j = m.update({}, self.FOUND, 1000.0)
        self.assertEqual((j["observation_days"], j["observation_done"], j["mode"]), (0, False, "observation"))
        j = m.update(j, self.FOUND, 1000.0 + 7 * 86400)
        self.assertTrue(j["observation_done"])
        self.assertEqual(j["entries"]["app-1|would mitigate"]["passes"], 2)
        self.assertEqual(j["observation_start"], 1000.0)

    def test_a_case_that_went_away_is_kept_30_days(self):
        j = m.update({}, self.FOUND, 0.0)
        self.assertEqual(len(m.update(j, [], 10 * 86400.0)["entries"]), 1)
        self.assertEqual(m.update(j, [], 31 * 86400.0)["entries"], {})

    def test_there_is_no_active_mode(self):
        self.assertEqual(m.main(["--apply"]), 2)


if __name__ == "__main__":
    unittest.main()
