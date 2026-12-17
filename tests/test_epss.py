"""rpl epss: the EPSS signal, kept apart from the score. No network: the API is a double."""
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from rpl import config, epss, risk
from tests import fakes

TIERS = [[0.9, 20], [0.5, 10], [0.1, 5]]


def api(answers, calls):
    def opener(req, timeout=None):
        calls.append(req.full_url)
        cves = req.full_url.split("cve=")[1].split(",")
        return io.BytesIO(json.dumps({"status": "OK", "data": [{"cve": c, "epss": str(answers[c])} for c in cves if c in answers]}).encode())
    return opener


def cfg_in(directory, **extra):
    path = fakes.rpl_config(directory, **extra)
    with mock.patch.dict(os.environ, {"RPL_CONFIG": path}):
        return config.load()


class Points(unittest.TestCase):
    def test_one_tier_only(self):
        self.assertEqual([risk.points(v, TIERS) for v in (0.99, 0.9, 0.6, 0.1, 0.05)], [20, 20, 10, 5, 0])

    def test_missing_or_invalid_gives_nothing(self):
        for v in (None, "0.9", True):
            self.assertEqual(risk.points(v, TIERS), 0)


class Load(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.cfg = cfg_in(self.dir)

    def test_asks_then_uses_the_cache_for_24_hours(self):
        calls = []
        op = api({"CVE-2026-0001": 0.7, "CVE-2026-0002": 0.01}, calls)
        got = epss.load(["CVE-2026-0001", "CVE-2026-0002"], self.cfg, now=1000, opener=op)
        self.assertEqual(got, {"CVE-2026-0001": 0.7, "CVE-2026-0002": 0.01})
        epss.load(["CVE-2026-0001"], self.cfg, now=1000 + 3600, opener=op)
        self.assertEqual(len(calls), 1)
        epss.load(["CVE-2026-0001"], self.cfg, now=1000 + 25 * 3600, opener=op)
        self.assertEqual(len(calls), 2)

    def test_a_network_failure_never_raises_and_returns_the_cache(self):
        epss.load(["CVE-2026-0001"], self.cfg, now=0, opener=api({"CVE-2026-0001": 0.7}, []))

        def broken(req, timeout=None):
            raise OSError("network down")
        got = epss.load(["CVE-2026-0001", "CVE-2026-0009"], self.cfg, now=30 * 3600, opener=broken)
        self.assertEqual(got, {"CVE-2026-0001": 0.7})

    def test_unreadable_answer(self):
        self.assertEqual(epss.load(["CVE-2026-0001"], self.cfg, now=0, opener=lambda r, timeout=None: io.BytesIO(b"not json")), {})

    def test_unknown_cve_is_not_asked_again_for_24_hours(self):
        calls = []
        op = api({}, calls)
        epss.load(["CVE-2026-0007"], self.cfg, now=0, opener=op)
        epss.load(["CVE-2026-0007"], self.cfg, now=3600, opener=op)
        self.assertEqual(len(calls), 1)

    def test_batches_and_ignores_what_is_not_a_cve(self):
        calls = []
        epss.load(["CVE-2026-%04d" % i for i in range(epss.BATCH * 2 + 5)] + ["nope", None], self.cfg, now=0, opener=api({}, calls))
        self.assertEqual(len(calls), 3)

    def test_cached_never_uses_the_network(self):
        epss.load(["CVE-2026-0001"], self.cfg, now=0, opener=api({"CVE-2026-0001": 0.4}, []))
        self.assertEqual(risk.cached_epss(self.cfg), {"CVE-2026-0001": 0.4})


class Effect(unittest.TestCase):
    IMG = "registry.example.test/app:1"
    INV = {"app-1": {"image": IMG, "level": "lan-proxy"}}

    def findings(self, kev):
        row = {"image": self.IMG, "cve": "CVE-2026-0001", "pkg": "p", "severity": "HIGH", "fixed": "2"}
        return {"A": [] if kev else [row], "B": [row] if kev else [], "C": []}

    def test_epss_is_counted_in_the_score(self):
        f = self.findings(kev=True)
        without = risk.evaluate(f, self.INV, {})[0]
        with_ = risk.evaluate(f, self.INV, {}, {"CVE-2026-0001": 0.99})[0]
        self.assertEqual((without["score"], without["epss_points"], without["epss"]), (30.0, 0, None))   # (25 + 35) x 0.5
        self.assertEqual((with_["score"], with_["epss_points"], with_["epss"]), (40.0, 20, 0.99))        # (25 + 35 + 20) x 0.5

    def test_no_epss_gives_the_score_of_before(self):
        f = self.findings(kev=True)
        self.assertEqual(risk.evaluate(f, self.INV, {}), risk.evaluate(f, self.INV, {}, {}))

    def test_a_row_that_crosses_a_threshold_is_reported(self):
        roles = {"control_plane": ["app-1"]}
        f = self.findings(kev=True)
        changes = epss.effect(f, self.INV, roles, {"CVE-2026-0001": 0.99}, TIERS)     # (75 + 20) x 0.5 = 47.5 instead of 37.5
        self.assertEqual([(c["before"], c["after"]) for c in changes], [("PLAN", "ACT")])
        self.assertEqual(epss.effect(f, self.INV, {}, {"CVE-2026-0001": 0.99}, TIERS), [])   # 40: still PLAN

    def test_a_row_without_a_fix_stays_watch_whatever_epss_says(self):
        f = {"A": [], "B": [{"image": self.IMG, "cve": "CVE-2026-0001", "pkg": "p", "severity": "CRITICAL", "fixed": ""}], "C": []}
        self.assertEqual(risk.evaluate(f, self.INV, {}, {"CVE-2026-0001": 1.0})[0]["decision"], "WATCH (no fix)")

    def test_evaluate_cfg_reads_the_cache_and_the_tiers(self):
        d = tempfile.mkdtemp()
        cfg = cfg_in(d, epss_tiers=[[0.5, 100]])
        epss.load(["CVE-2026-0001"], cfg, now=0, opener=api({"CVE-2026-0001": 0.6}, []))
        row = risk.evaluate_cfg(cfg, self.findings(kev=True), self.INV)[0]
        self.assertEqual(row["epss_points"], 100)

    def test_main_rejects_options(self):
        self.assertEqual(epss.main(["--x"]), 2)


if __name__ == "__main__":
    unittest.main()
