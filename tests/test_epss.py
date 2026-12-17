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
        self.assertEqual([epss.points(v, TIERS) for v in (0.99, 0.9, 0.6, 0.1, 0.05)], [20, 20, 10, 5, 0])

    def test_missing_or_invalid_gives_nothing(self):
        for v in (None, "0.9", True):
            self.assertEqual(epss.points(v, TIERS), 0)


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
        self.assertEqual(epss.cached(self.cfg), {"CVE-2026-0001": 0.4})


class WhatIf(unittest.TestCase):
    INV = {"app-1": {"image": "registry.example.test/app:1", "level": "lan-proxy"}}

    def rows(self, kev=True):
        findings = {"A": [] if kev else [{"image": "registry.example.test/app:1", "cve": "CVE-2026-0001", "pkg": "p", "severity": "HIGH", "fixed": "2"}],
                    "B": [{"image": "registry.example.test/app:1", "cve": "CVE-2026-0001", "pkg": "p", "severity": "HIGH", "fixed": "2"}] if kev else [], "C": []}
        return risk.evaluate(findings, self.INV, {})

    def test_what_if_does_not_change_the_score_functions(self):
        rows = self.rows()
        before = [dict(r) for r in rows]
        epss.what_if(rows, {"CVE-2026-0001": 0.99}, self.INV, {}, TIERS)
        self.assertEqual(rows, before)

    def test_a_row_that_crosses_a_threshold_is_reported(self):
        rows = self.rows(kev=False)                      # HIGH 25 x 0.5 = 12.5 : WATCH
        self.assertEqual(rows[0]["decision"], "WATCH")
        changes = epss.what_if(rows, {"CVE-2026-0001": 0.99}, self.INV, {}, TIERS)   # (25 + 20) x 0.5 = 22.5 : still WATCH
        self.assertEqual(changes, [])
        rows = self.rows(kev=True)                       # (25 + 35) x 0.5 = 30 : PLAN
        self.assertEqual(rows[0]["decision"], "PLAN")
        changes = epss.what_if(rows, {"CVE-2026-0001": 0.99}, self.INV, {}, TIERS)   # (25 + 35 + 20) x 0.5 = 40 : still PLAN
        self.assertEqual(changes, [])

    def test_a_local_exploited_flaw_can_reach_act_with_a_control_plane_role(self):
        inv = {"app-1": {"image": "registry.example.test/app:1", "level": "lan-proxy"}}
        roles = {"control_plane": ["app-1"]}
        findings = {"A": [], "B": [{"image": "registry.example.test/app:1", "cve": "CVE-2026-0001", "pkg": "p", "severity": "HIGH", "fixed": "2"}], "C": []}
        rows = risk.evaluate(findings, inv, roles)       # (25 + 35 + 15) x 0.5 = 37.5 : PLAN
        self.assertEqual(rows[0]["decision"], "PLAN")
        changes = epss.what_if(rows, {"CVE-2026-0001": 0.99}, inv, roles, TIERS)     # (75 + 20) x 0.5 = 47.5 : ACT
        self.assertEqual([(c["before"], c["after"]) for c in changes], [("PLAN", "ACT")])

    def test_main_rejects_options(self):
        self.assertEqual(epss.main(["--x"]), 2)


if __name__ == "__main__":
    unittest.main()
