import unittest

from rpl import risk


class Score(unittest.TestCase):
    def test_exposure_orders_scores(self):
        s = lambda lvl: risk.score("HIGH", False, lvl, False)
        order = ["internet-no-auth", "internet-auth", "lan-port", "lan-proxy-auth", "localhost", "internal"]
        vals = [s(x) for x in order]
        self.assertEqual(vals, sorted(vals, reverse=True))
        self.assertEqual(len(set(vals)), len(vals))

    def test_kev_socket_and_role_raise_the_score(self):
        base = risk.score("HIGH", False, "internet-auth", False)
        self.assertGreater(risk.score("HIGH", True, "internet-auth", False), base)
        self.assertGreater(risk.score("HIGH", False, "internet-auth", True), base)
        self.assertGreater(risk.score("HIGH", False, "internet-auth", False, risk.POINTS_CONTROL), base)

    def test_critical_on_internal_service_stays_low(self):
        self.assertLess(risk.score("CRITICAL", False, "internal", False), risk.T_PLAN)

    def test_kev_on_exposed_service_is_act(self):
        self.assertEqual(risk.decision(risk.score("HIGH", True, "internet-no-auth", False), True), "ACT")

    def test_no_fix_means_watch_only(self):
        self.assertEqual(risk.decision(risk.score("CRITICAL", True, "internet-no-auth", True), False), "WATCH (no fix)")

    def test_unknown_level_is_never_treated_as_internal(self):
        self.assertGreater(risk.score("HIGH", False, "unknown", False), risk.score("HIGH", False, "internal", False))
        self.assertGreater(risk.FACTOR["unknown"], risk.FACTOR["lan-proxy-auth"])


INV = {
    "a": {"image": "x/app:1", "level": "internal", "sensitive_mounts": [], "rights": []},
    "b": {"image": "x/app:1", "level": "internet-auth", "sensitive_mounts": ["/var/run/docker.sock"], "rights": []},
    "c": {"image": "x/db:1", "level": "internal", "sensitive_mounts": [], "rights": []},
}


class Inventory(unittest.TestCase):
    def test_shared_image_takes_the_most_exposed_level(self):
        e = risk.exposure_by_image(INV)
        self.assertEqual(e["x/app:1"], ("internet-auth", True))
        self.assertEqual(e["x/db:1"], ("internal", False))

    def test_evaluate_sorts_and_decides(self):
        fin = {"A": [{"image": "x/app:1", "cve": "CVE-1", "pkg": "p", "fixed": "2", "severity": "HIGH"},
                     {"image": "x/db:1", "cve": "CVE-2", "pkg": "p", "fixed": "2", "severity": "HIGH"}],
               "B": [{"image": "x/app:1", "cve": "CVE-3", "pkg": "q", "fixed": "", "severity": "HIGH"}], "C": []}
        rows = risk.evaluate(fin, INV)
        self.assertEqual(rows[0]["cve"], "CVE-3")
        self.assertEqual(rows[0]["decision"], "WATCH (no fix)")
        self.assertEqual({r["cve"]: r["decision"] for r in rows}["CVE-2"], "WATCH")

    def test_image_missing_from_inventory_is_unknown(self):
        fin = {"A": [{"image": "y/z:1", "cve": "CVE-9", "pkg": "p", "fixed": "2", "severity": "HIGH"}], "B": [], "C": []}
        self.assertEqual(risk.evaluate(fin, INV)[0]["level"], "unknown")

    def test_role_bonus_applies_by_container_name(self):
        roles = {"control_plane": ["c"], "untrusted_input": []}
        self.assertEqual(risk.bonus_by_image(INV, roles)["x/db:1"], risk.POINTS_CONTROL)


D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64


class ImagePinnedByDigest(unittest.TestCase):
    """`rpl patch` pins an image by digest, so the inventory (docker inspect) names a container's image `tag@sha256:...` while the scan names
    it `tag`. The two were compared as plain strings: the exposure of every pinned image was lost and its rows were read as `unknown`. The
    other modules already treat `image@digest` as the same image as `image` (proposals, fixcheck, group apply)."""

    def finding(self, image, kev=False, fixed="2"):
        return {"A": [{"image": image, "cve": "CVE-1", "pkg": "p", "fixed": fixed, "severity": "HIGH"}] if not kev else [],
                "B": [{"image": image, "cve": "CVE-1", "pkg": "p", "fixed": fixed, "severity": "HIGH"}] if kev else [], "C": []}

    def inv(self, image, level="internet-no-auth", name="a"):
        return {name: {"image": image, "level": level, "sensitive_mounts": [], "rights": []}}

    def test_a_pinned_inventory_image_matches_the_scanned_name(self):
        rows = risk.evaluate(self.finding("x/app:1"), self.inv(f"x/app:1@{D1}"))
        self.assertEqual(rows[0]["level"], "internet-no-auth")

    def test_a_pinned_scanned_name_matches_the_inventory_image(self):
        rows = risk.evaluate(self.finding(f"x/app:1@{D1}"), self.inv("x/app:1"))
        self.assertEqual(rows[0]["level"], "internet-no-auth")

    def test_the_row_keeps_the_name_the_scan_gave(self):
        rows = risk.evaluate(self.finding("x/app:1"), self.inv(f"x/app:1@{D1}"))
        self.assertEqual(rows[0]["image"], "x/app:1")

    def test_the_role_bonus_follows_the_pinned_image(self):
        bonus = risk.bonus_by_image(self.inv(f"x/app:1@{D1}", name="c"), {"control_plane": ["c"], "untrusted_input": []})
        self.assertEqual(bonus["x/app:1"], risk.POINTS_CONTROL)
        rows = risk.evaluate(self.finding("x/app:1"), self.inv(f"x/app:1@{D1}", name="c"), {"control_plane": ["c"], "untrusted_input": []})
        plain = risk.evaluate(self.finding("x/app:1"), self.inv(f"x/app:1@{D1}", name="c"), {})
        self.assertGreater(rows[0]["score"], plain[0]["score"])

    def test_a_pinned_and_a_plain_container_share_the_most_exposed_level(self):
        inv = {**self.inv(f"x/app:1@{D1}", "internal", "a"), **self.inv("x/app:1", "internet-auth", "b")}
        self.assertEqual(risk.exposure_by_image(inv)["x/app:1"][0], "internet-auth")

    def test_a_registry_with_a_port_is_not_cut_at_its_colon(self):
        rows = risk.evaluate(self.finding("reg:5000/x/app:1"), self.inv(f"reg:5000/x/app:1@{D1}"))
        self.assertEqual(rows[0]["level"], "internet-no-auth")

    def test_another_image_is_still_unknown(self):
        rows = risk.evaluate(self.finding("x/other:1"), self.inv(f"x/app:1@{D1}"))
        self.assertEqual(rows[0]["level"], "unknown")

    def test_a_different_tag_is_a_different_image(self):
        rows = risk.evaluate(self.finding("x/app:2"), self.inv(f"x/app:1@{D1}"))
        self.assertEqual(rows[0]["level"], "unknown")

    def test_a_kev_row_on_a_pinned_exposed_image_is_ranked_act_not_unknown(self):
        rows = risk.evaluate(self.finding("x/app:1", kev=True), self.inv(f"x/app:1@{D1}"))
        self.assertEqual((rows[0]["level"], rows[0]["decision"]), ("internet-no-auth", "ACT"))

    def test_a_missing_image_name_does_not_break_the_lookup(self):
        inv = {"a": {"image": None, "level": "internal", "sensitive_mounts": [], "rights": []}}
        self.assertEqual(risk.evaluate(self.finding("x/app:1"), inv)[0]["level"], "unknown")


class Backtest(unittest.TestCase):
    def test_agreement_and_false_acts(self):
        inv = {"s1": {"level": "internet-no-auth"}, "s2": {"level": "internal"}}
        labels = [{"service": "s1", "severity": "HIGH", "kev": True, "verdict": "A"},
                  {"service": "s2", "severity": "HIGH", "kev": False, "verdict": "R"},
                  {"service": "s2", "severity": "CRITICAL", "kev": False, "verdict": "A"}]
        rows, agree, found, false = risk.backtest(inv, labels)
        self.assertEqual((agree, found, false), (2, 1, 0))

    def test_labels_carry_no_cve_so_epss_cannot_move_them(self):
        """The replay of owner verdicts has no CVE id: the cached EPSS never reaches it, only the findings pipeline."""
        inv = {"s1": {"level": "internet-no-auth"}}
        labels = [{"service": "s1", "severity": "HIGH", "kev": False, "verdict": "A"}]
        before = risk.backtest(inv, labels)
        after = risk.score("HIGH", False, "internet-no-auth", False, 0, risk.points(0.95))
        self.assertEqual(before[0][0]["score"], risk.score("HIGH", False, "internet-no-auth", False))
        self.assertGreater(after, before[0][0]["score"])


if __name__ == "__main__":
    unittest.main()
