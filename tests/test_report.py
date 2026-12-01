"""`rpl report`: a static, read-only HTML report, in two outputs (a private one and a shareable one).

Every fixture here is synthetic: names, hosts, images, paths, ports and CVE ids carry the marker "zzmark" (or the digits 48123 and 77123) so
that a test can look for them anywhere in a whole document.
"""
import html
import json
import os
import re
import stat
import tempfile
import unittest
from html.parser import HTMLParser
from unittest import mock

from rpl import __version__, config, messages, report, risk

NOW = 1_800_000_000.0
H = 3600.0

DIGEST = "sha256:" + "c" * 64
MARKERS = ["zzmark", "48123", "77123", "CVE-2099"]

INV = {
    "zzmark-web": {"image": f"reg.zzmark.test/zzmark/app:1.0@{DIGEST}", "level": "internet-no-auth", "internet": "yes",
                   "hosts": ["zzmark-host-1.zzmark.test", "zzmark-host-2.zzmark.test"], "auth": False, "gated": False,
                   "ports": ["0.0.0.0:48123->48123/tcp"], "network_of": None, "sensitive_mounts": ["/zzmarkpath/docker.sock"], "rights": []},
    "zzmark-gate": {"image": "reg.zzmark.test/zzmark/portal:2", "level": "internet-auth", "internet": "yes",
                    "hosts": ["zzmark-host-3.zzmark.test"], "auth": False, "gated": True, "ports": [], "network_of": None,
                    "sensitive_mounts": [], "rights": []},
    "zzmark-db": {"image": "zzmark/db:9", "level": "internal", "internet": "no", "hosts": [], "auth": False, "gated": False,
                  "ports": [], "network_of": None, "sensitive_mounts": [], "rights": []},
}
ROLES = {"control_plane": ["zzmark-gate"], "untrusted_input": ["zzmark-web"]}
FINDINGS = {
    "A": [{"image": "reg.zzmark.test/zzmark/portal:2", "cve": "CVE-2099-77123", "pkg": "zzmark-lib", "fixed": "2.1", "severity": "HIGH"},
          {"image": "zzmark/db:9", "cve": "CVE-2099-77124", "pkg": "zzmark-db-lib", "fixed": "9.1", "severity": "HIGH"}],
    "B": [{"image": "reg.zzmark.test/zzmark/app:1.0", "cve": "CVE-2099-77125", "pkg": "zzmark-ssl", "fixed": "1.1", "severity": "CRITICAL"}],
    "C": [{"image": "reg.zzmark.test/zzmark/app:1.0", "cve": "CVE-2099-77126", "pkg": "zzmark-nofix", "fixed": "", "severity": "HIGH"}],
}
FIXCHECK = {"ts": NOW - 2 * H, "images": [{"image": "reg.zzmark.test/zzmark/app:1.0", "act": 1, "max_score": 75.0, "verdict": "NO NEWER VERSION"}]}
PROPOSALS = {"ts": NOW - 2 * H, "proposals": [], "not_proposed": [{"image": "reg.zzmark.test/zzmark/app:1.0",
                                                                    "reason": "no proven fix (NO NEWER VERSION)"}], "sha256": "x"}
PATCHES = [{"ts": NOW - 30 * H, "service": "zzmark-svc", "from": "zzmark/a:1", "to": "zzmark/a:2", "result": "ok"}]
NIGHTLY = {"ts": NOW - 2 * H, "status": "ok", "reason": ""}


class Tags(HTMLParser):
    """Everything a browser would see in a document: tags, attributes, text nodes (the <style> text is code, not text), comments."""

    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.tags, self.attrs, self.texts, self.body_texts, self.comments = [], [], [], [], []
        self._stack = []
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self._stack.append(tag)
        self.attrs += [(tag, k, v) for k, v in attrs]

    def handle_endtag(self, tag):
        if tag in self._stack:
            while self._stack and self._stack.pop() != tag:
                pass

    def handle_data(self, data):
        if data.strip() and "style" not in self._stack:
            self.texts.append(data.strip())
            if "body" in self._stack:
                self.body_texts.append(data.strip())

    def handle_comment(self, data):
        self.comments.append(data)


ALLOWED_TAGS = {"html", "head", "meta", "title", "style", "body", "main", "header", "footer", "section", "h1", "h2", "h3", "p", "table",
                "thead", "tbody", "tr", "th", "td", "ul", "li", "code", "pre", "div", "span", "strong"}
ALLOWED_ATTRS = {"lang", "charset", "http-equiv", "content", "name", "class", "scope"}


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = os.path.realpath(self.tmp.name)
        self.state = os.path.join(self.d, "state")
        os.makedirs(self.state)
        self.cfg = dict(config.DEFAULTS)
        self.cfg.update(state_dir=self.state, roles_file=os.path.join(self.d, "roles.json"))
        with open(self.cfg["roles_file"], "w") as f:
            json.dump(ROLES, f)
        self.put_all()

    def put(self, name, obj, age_h=None):
        path = os.path.join(self.state, name)
        with open(path, "w") as f:
            json.dump(obj, f)
        if age_h is not None:
            os.utime(path, (NOW - age_h * H, NOW - age_h * H))
        return path

    def put_all(self, findings_ts=NOW - 5 * H, inventory_age=4.5, risk_age=4.0):
        findings = dict(FINDINGS, ts=findings_ts, images=[])
        self.put("findings.json", findings)
        self.put("inventory.json", INV, inventory_age)
        rows = risk.evaluate(FINDINGS, INV, ROLES)
        self.put("risk.json", {"rows": rows, "summary": risk.summary(rows)}, risk_age)
        self.put("fixcheck.json", FIXCHECK)
        self.put("proposals.json", PROPOSALS)
        self.put("patches.json", PATCHES)
        self.put("nightly.json", NIGHTLY)

    HOSTILE = ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>', "-->", "</style><script>alert(2)</script>",
               "javascript:alert(3)", "a\x00b\x1b[31mc\x07d\ne", "‮reversed", "A" * 20000, "'; DROP TABLE x; --", "{0} {name} %s %(x)s"]

    def hostile_state(self):
        inv = {}
        for i, bad in enumerate(self.HOSTILE):
            inv[f"{bad}-{i}"] = {"image": f"{bad}:{i}", "level": "internet-no-auth", "internet": "yes", "hosts": [bad, bad + "2"], "auth": False,
                                 "gated": False, "ports": [bad], "network_of": None, "sensitive_mounts": [bad], "rights": [bad]}
        findings = {"A": [{"image": f"{bad}:{i}", "cve": bad, "pkg": bad, "fixed": bad, "severity": "CRITICAL"} for i, bad in enumerate(self.HOSTILE)],
                    "B": [{"image": f"{bad}:{i}", "cve": bad + "k", "pkg": bad, "fixed": bad, "severity": "HIGH"} for i, bad in enumerate(self.HOSTILE)],
                    "C": [], "ts": NOW - 5 * H, "images": []}
        self.put("findings.json", findings)
        self.put("inventory.json", inv, 4.5)
        rows = risk.evaluate(findings, inv, {})
        self.put("risk.json", {"rows": rows, "summary": []}, 4.0)
        self.put("fixcheck.json", {"ts": NOW - 2 * H, "images": [{"image": f"{bad}:{i}", "verdict": bad, "candidate": bad, "act": 1}
                                                              for i, bad in enumerate(self.HOSTILE)]})
        self.put("proposals.json", {"ts": NOW - 2 * H, "proposals": [], "not_proposed": [{"image": bad, "reason": bad} for bad in self.HOSTILE]})
        self.put("patches.json", [{"ts": NOW - H, "service": bad, "from": bad, "to": bad, "result": bad} for bad in self.HOSTILE])
        self.put("nightly.json", {"ts": NOW - 2 * H, "status": "failed", "reason": self.HOSTILE[0]})

    def render(self, share=False, cfg=None, lang="en", now=NOW):
        state = report.load_state(cfg or self.cfg)
        return report.render(state, cfg or self.cfg, now, share=share, lang=lang)

    def doc(self, share=False, **kw):
        return Tags(self.render(share=share, **kw))


class Determinism(Fixture):
    def test_two_renderings_are_the_same_bytes(self):
        for share in (False, True):
            self.assertEqual(self.render(share=share).encode(), self.render(share=share).encode())

    def test_the_clock_is_only_the_one_given(self):
        a, b = self.render(now=NOW), self.render(now=NOW + 60)
        self.assertNotEqual(a, b)                                   # the age of the data is in the document
        with mock.patch("time.time", side_effect=AssertionError("the clock was read during the rendering")):
            self.render(now=NOW)


class Safety(Fixture):
    def test_hostile_names_are_text_and_nothing_else(self):
        self.hostile_state()
        for share in (False, True):
            text = self.render(share=share)
            doc = Tags(text)
            self.assertLessEqual(set(doc.tags), ALLOWED_TAGS, share)
            self.assertLessEqual({a for _, a, _ in doc.attrs}, ALLOWED_ATTRS, share)
            self.assertEqual(doc.comments, [], share)
            self.assertEqual(text.lower().count("<script"), 0, share)
            self.assertEqual(text.lower().count("<img"), 0, share)
            self.assertFalse(re.search(r"[\x00-\x08\x0b-\x1f\x7f\u202e]", text), share)
            self.assertFalse([k for _, k, _ in doc.attrs if k.startswith("on")], share)

    def test_hostile_names_are_shown_escaped_in_the_private_report(self):
        self.hostile_state()
        text = self.render()
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", text)
        self.assertIn("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;", text)

    def test_very_long_strings_are_cut(self):
        self.hostile_state()
        self.assertLess(max(len(line) for line in self.render().splitlines()), 20000)
        self.assertNotIn("A" * (report.LIMIT + 1), self.render())
        self.assertIn("A" * (report.LIMIT - 1) + "\u2026", self.render())

    def test_the_format_fields_of_a_name_are_not_expanded(self):
        self.hostile_state()
        self.render()                                               # a name holding {0} or {name} must not raise or be formatted

    def test_no_script_no_handler_no_external_resource(self):
        for share in (False, True):
            doc = self.doc(share=share)
            self.assertNotIn("script", doc.tags)
            for tag, attr, value in doc.attrs:
                self.assertFalse(attr.startswith("on"), (tag, attr))
                self.assertNotIn(attr, ("src", "href", "srcset", "data", "poster", "action", "formaction", "background"))
            text = self.render(share=share)
            self.assertNotIn("url(", text.lower())
            self.assertNotIn("@import", text.lower())
            self.assertNotIn("javascript:", text.lower())

    def test_the_content_security_policy_is_the_first_element_of_the_head(self):
        text = self.render()
        head = text.split("<head>", 1)[1].lstrip()
        self.assertTrue(head.startswith('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'),
                        head[:200])

    def test_the_fixed_commands_are_never_built_from_data(self):
        self.hostile_state()
        text = self.render()
        blocks = re.findall(r"<pre>(.*?)</pre>", text, re.S)
        self.assertTrue(blocks)
        joined = html.unescape("\n".join(blocks))
        self.assertEqual({line.strip() for line in joined.splitlines() if line.strip()}, set(report.FIXED_COMMANDS))


class SharedExport(Fixture):
    def test_no_marker_of_any_name_host_image_path_port_or_cve_is_anywhere_in_the_document(self):
        text = self.render(share=True)
        for marker in MARKERS:
            self.assertNotIn(marker.lower(), text.lower(), marker)
        for fragment in ("CVE-", "sha256", ".test", "docker.sock", "0.0.0.0"):
            self.assertNotIn(fragment.lower(), text.lower(), fragment)

    def test_it_holds_the_allowed_numbers_and_nothing_per_application(self):
        doc = self.doc(share=True)
        text = " ".join(doc.texts)
        self.assertIn(__version__, text)
        self.assertEqual(doc.comments, [])
        self.assertNotIn("zzmark", self.render(share=True).lower())

    def test_hostile_names_do_not_reach_the_export(self):
        self.hostile_state()
        text = self.render(share=True)
        for fragment in ("alert(", "onerror", "DROP TABLE", "reversed"):
            self.assertNotIn(fragment, text)

    def test_the_act_rows_are_aggregated_by_verdict_never_listed(self):
        text = self.render(share=True)
        for r in risk.evaluate(FINDINGS, INV, ROLES):
            for field in (r["cve"], r["pkg"], r["image"]):
                self.assertNotIn(field, text)
        self.assertIn(messages.text("en", "share_verdict_row", verdict="NO NEWER VERSION", rows=messages.text("en", "n_act_rows", count=1)), " ".join(self.doc(share=True).texts))

    def test_the_shared_model_holds_exactly_the_whitelisted_fields_and_no_marker(self):
        model = report.build_model(report.load_state(self.cfg), self.cfg, NOW)
        shared = report.share_model(model)
        self.assertEqual(set(shared), {"version", "decisions", "unknown_rows", "applications", "levels", "act_by_verdict", "act_by_state",
                                       "oldest_hours", "warnings"})
        dumped = json.dumps(shared, default=str)
        for marker in MARKERS + ["sha256", "reg.", ".test"]:
            self.assertNotIn(marker.lower(), dumped.lower(), marker)

    def test_a_verdict_that_is_not_the_tools_own_never_reaches_the_shared_model(self):
        model = report.build_model(report.load_state(self.cfg), self.cfg, NOW)
        for r in model["act_rows"]:
            r["fix_state"], r["verdict"] = "evaluated", "<b>zzmark invented verdict</b>"
        shared = report.share_model(model)
        self.assertEqual(set(shared["act_by_verdict"]), {"UNKNOWN"})
        self.assertNotIn("zzmark", json.dumps(shared, default=str))

    def test_a_level_that_is_not_the_tools_own_is_counted_as_unknown(self):
        rows = risk.evaluate(FINDINGS, INV, ROLES)
        for r in rows:
            r["level"] = "zzmark-level"
        self.put("risk.json", {"rows": rows, "summary": []}, 4.0)
        shared = report.share_model(report.build_model(report.load_state(self.cfg), self.cfg, NOW))
        self.assertEqual(set(shared["levels"]), {"unknown"})

    def test_the_shared_banner_says_what_the_file_holds(self):
        self.assertIn(messages.text("en", "share_banner"), " ".join(self.doc(share=True).texts))
        self.assertIn(messages.text("en", "private_banner"), " ".join(self.doc().texts))

    def test_the_two_outputs_differ(self):
        self.assertNotEqual(self.render(share=True), self.render())


class Coherence(Fixture):
    def first_block(self, doc):
        return doc.body_texts[0] if doc.body_texts else ""

    def test_data_of_one_pass_is_compared_and_shown(self):
        doc = self.doc()
        text = " ".join(doc.texts)
        self.assertNotIn(messages.text("en", "warn_title"), text)
        self.assertNotIn(messages.text("en", "not_comparable"), text)
        self.assertIn("NO NEWER VERSION", text)

    def test_a_skew_beyond_the_threshold_is_said_first_and_masks_verdicts_and_exposures(self):
        self.put("fixcheck.json", dict(FIXCHECK, ts=NOW - 20 * H))
        doc = self.doc()
        self.assertEqual(self.first_block(doc), messages.text("en", "warn_title"))
        text = " ".join(doc.texts)
        self.assertIn(messages.text("en", "not_comparable"), text)
        self.assertNotIn("NO NEWER VERSION", text)

    def test_the_threshold_is_a_setting(self):
        self.put("fixcheck.json", dict(FIXCHECK, ts=NOW - 12 * H))
        self.assertEqual(self.first_block(self.doc()), messages.text("en", "warn_title"))
        loose = dict(self.cfg, report_max_skew_hours=24)
        self.assertNotEqual(self.first_block(self.doc(cfg=loose)), messages.text("en", "warn_title"))
        tight = dict(self.cfg, report_max_skew_hours=0.1)
        self.assertEqual(self.first_block(self.doc(cfg=tight)), messages.text("en", "warn_title"))

    def test_a_score_older_than_the_inventory_or_the_findings_is_said_first(self):
        self.put("risk.json", json.load(open(os.path.join(self.state, "risk.json"))), 5.5)       # inventory is 4.5 h old: score older
        doc = self.doc()
        self.assertEqual(self.first_block(doc), messages.text("en", "warn_title"))
        self.assertIn(messages.text("en", "not_comparable"), " ".join(doc.texts))
        self.put_all()
        self.put("risk.json", json.load(open(os.path.join(self.state, "risk.json"))), 6.0)       # findings are 5 h old: score older
        self.assertEqual(self.first_block(self.doc()), messages.text("en", "warn_title"))

    def test_data_older_than_36_hours_is_said_first_and_masked(self):
        self.put_all(findings_ts=NOW - 40 * H, inventory_age=39.0, risk_age=38.5)
        self.put("fixcheck.json", dict(FIXCHECK, ts=NOW - 38 * H))
        self.put("proposals.json", dict(PROPOSALS, ts=NOW - 38 * H))
        self.put("nightly.json", dict(NIGHTLY, ts=NOW - 38 * H))
        doc = self.doc()
        self.assertEqual(self.first_block(doc), messages.text("en", "warn_title"))
        text = " ".join(doc.texts)
        self.assertIn(messages.text("en", "not_comparable"), text)
        self.assertNotIn("NO NEWER VERSION", text)

    def test_what_could_not_be_evaluated_is_at_the_top_never_in_the_footer(self):
        os.remove(os.path.join(self.state, "findings.json"))
        text = self.render()
        top = text.split("</section>", 1)[0]
        self.assertIn(messages.text("en", "warn_title"), top)
        self.assertIn("findings.json", top)
        self.assertIn(messages.text("en", "file_missing"), top)

    def test_an_unreadable_file_is_named(self):
        with open(os.path.join(self.state, "inventory.json"), "w") as f:
            f.write("{not json")
        text = self.render()
        self.assertIn(messages.text("en", "file_unreadable"), text.split("</section>", 1)[0])

    def test_the_date_and_its_source_of_every_file_are_shown(self):
        text = " ".join(self.doc().texts)
        self.assertIn(messages.text("en", "source_embedded"), text)
        self.assertIn(messages.text("en", "source_file_time"), text)

    def test_the_shared_export_masks_exposure_and_verdict_counts_when_the_data_is_not_comparable(self):
        self.put("fixcheck.json", dict(FIXCHECK, ts=NOW - 20 * H))
        doc = self.doc(share=True)
        self.assertEqual(self.first_block(doc), messages.text("en", "warn_title"))
        self.assertIn(messages.text("en", "not_comparable"), " ".join(doc.texts))
        text = " ".join(doc.texts)
        for level in risk.FACTOR:
            self.assertNotIn(f"{level}: ACT", text)                  # no per-level row while the exposure is not comparable


class FixStates(Fixture):
    def act_rows_text(self, **put):
        for name, obj in put.items():
            self.put(name + ".json", obj)
        return " ".join(self.doc().texts)

    def test_no_fix_published_is_the_tool_verdict_no_newer_version(self):
        text = " ".join(self.doc().texts)
        self.assertIn(messages.text("en", "fix_no_fix_published"), text)
        self.assertIn("NO NEWER VERSION", text)

    def test_not_verified_when_the_fix_check_did_not_cover_the_image(self):
        text = self.act_rows_text(fixcheck={"ts": NOW - 2 * H, "images": []})
        self.assertIn(messages.text("en", "fix_not_verified"), text)

    def test_not_evaluated_when_the_fix_check_is_missing(self):
        os.remove(os.path.join(self.state, "fixcheck.json"))
        text = " ".join(self.doc().texts)
        self.assertIn(messages.text("en", "fix_not_evaluated"), text)
        self.assertNotIn(messages.text("en", "fix_not_verified"), text)

    def test_the_three_states_are_three_different_texts(self):
        keys = ("fix_no_fix_published", "fix_not_verified", "fix_not_evaluated")
        self.assertEqual(len({messages.text("en", k) for k in keys}), 3)

    def test_a_complete_verdict_is_shown_with_its_exact_vocabulary(self):
        text = self.act_rows_text(fixcheck={"ts": NOW - 2 * H, "images": [{"image": "reg.zzmark.test/zzmark/app:1.0", "act": 1, "max_score": 75.0,
                                                                          "verdict": "COMPLETE", "candidate": "1.2"}]})
        self.assertIn("COMPLETE", text)
        self.assertNotIn(messages.text("en", "fix_no_fix_published"), text)

    def test_an_unknown_verdict_of_the_tool_is_not_evaluated_with_its_words(self):
        text = self.act_rows_text(fixcheck={"ts": NOW - 2 * H, "images": [{"image": "reg.zzmark.test/zzmark/app:1.0", "act": 1,
                                                                          "verdict": "UNKNOWN (registry not supported or unreachable)"}]})
        self.assertIn("UNKNOWN (registry not supported or unreachable)", text)
        self.assertIn(messages.text("en", "fix_not_evaluated"), text)

    def test_a_pinned_image_finds_its_verdict_like_its_tag(self):
        text = " ".join(self.doc().texts)                            # the inventory image is `tag@sha256:...`, the fix check's is `tag`
        self.assertNotIn(messages.text("en", "fix_not_verified"), text)


class Decision(Fixture):
    def section(self):
        text = " ".join(self.doc().texts)
        return text

    def test_it_replays_the_score_with_the_engine_constants(self):
        text = self.section()
        row = next(r for r in risk.evaluate(FINDINGS, INV, ROLES) if r["decision"] == "ACT")
        self.assertIn(str(row["score"]), text)
        self.assertIn(str(risk.FACTOR[row["level"]]), text)
        self.assertIn(str(risk.T_ACT), text)

    def test_a_changed_constant_of_the_engine_changes_the_explanation(self):
        with mock.patch.dict(risk.FACTOR, {"internet-no-auth": 0.9}):
            text = " ".join(self.doc().texts)
        self.assertIn("0.9", text)

    def test_a_score_that_cannot_be_replayed_is_said_not_shown(self):
        rows = risk.evaluate(FINDINGS, INV, ROLES)
        for r in rows:
            r["score"] = r["score"] + 7
        self.put("risk.json", {"rows": rows, "summary": []}, 4.0)
        text = " ".join(self.doc().texts)
        self.assertIn(messages.text("en", "decision_not_replayable"), text)

    def test_the_role_points_come_from_the_roles_file(self):
        with open(self.cfg["roles_file"], "w") as f:
            json.dump({"control_plane": [], "untrusted_input": []}, f)
        text = " ".join(self.doc().texts)
        self.assertIn(messages.text("en", "decision_not_replayable"), text)       # the score file was computed with the role: it no longer matches

    def test_it_never_suggests_anything(self):
        banned = ("classify", "reclassify", "should", "would", "drop", "consider", "recommend", "if the", "if this", "change the", "instead")
        for key, template in messages.MESSAGES["en"].items():
            if key.startswith("decision_"):
                for word in banned:
                    self.assertNotIn(word, template.lower(), (key, word))
        text = " ".join(self.doc().texts).lower()
        for phrase in ("drops to", "would be plan", "classify the gateway", "reclassify"):
            self.assertNotIn(phrase, text)

    def test_an_act_row_on_a_gated_container_carries_the_note_in_its_exposure_cell(self):
        findings = json.loads(json.dumps(FINDINGS))
        findings["B"].append({"image": "reg.zzmark.test/zzmark/portal:2", "cve": "CVE-2099-77130", "pkg": "zzmark-gate-lib", "fixed": "2.2",
                              "severity": "CRITICAL"})
        rows = risk.evaluate(findings, INV, ROLES)
        self.assertTrue(any(r["decision"] == "ACT" and r["level"] == "internet-auth" for r in rows))
        self.put("risk.json", {"rows": rows, "summary": []}, 4.0)
        cells = [t for t in self.doc().texts if t.startswith("internet-auth ") and messages.text("en", "gate_note") in t]
        self.assertEqual(len(cells), 1)

    def test_the_gate_list_is_named_as_believed_not_tested_wherever_it_decides(self):
        rows = [dict(r) for r in risk.evaluate(FINDINGS, INV, ROLES)]
        text = " ".join(self.doc().texts)
        self.assertIn(messages.text("en", "gate_note"), text)
        self.assertGreaterEqual(text.count(messages.text("en", "gate_note")), 1)
        inv = json.loads(json.dumps(INV))
        inv["zzmark-gate"]["gated"] = False
        inv["zzmark-gate"]["level"] = "internet-no-auth"
        self.put("inventory.json", inv, 4.5)
        rows = risk.evaluate(FINDINGS, inv, ROLES)
        self.put("risk.json", {"rows": rows, "summary": []}, 4.0)
        self.assertNotIn(messages.text("en", "gate_note"), " ".join(self.doc().texts))


class Content(Fixture):
    def test_the_counts_and_the_unknown_rows_with_their_cause(self):
        inv = json.loads(json.dumps(INV))
        findings = json.loads(json.dumps(FINDINGS))
        findings["A"].append({"image": "sha256:" + "d" * 64, "cve": "CVE-2099-1", "pkg": "p", "fixed": "2", "severity": "HIGH"})
        self.put("findings.json", dict(findings, ts=NOW - 5 * H, images=[]))
        rows = risk.evaluate(findings, inv, ROLES)
        self.put("risk.json", {"rows": rows, "summary": []}, 4.0)
        text = " ".join(self.doc().texts)
        self.assertIn(messages.text("en", "unknown_cause_identifier"), text)

    def test_duplicates_are_folded_and_counted(self):
        rows = risk.evaluate(FINDINGS, INV, ROLES)
        self.put("risk.json", {"rows": rows + [dict(rows[0]), dict(rows[0])], "summary": []}, 4.0)
        state = report.load_state(self.cfg)
        model = report.build_model(state, self.cfg, NOW)
        self.assertEqual(model["duplicates"], 2)
        self.assertEqual(len(model["rows"]), len(rows))

    def test_every_application_has_its_sentence_from_the_catalog(self):
        text = " ".join(self.doc().texts)
        self.assertIn("zzmark-web", text)
        self.assertIn(messages.text("en", "app_line", hosts=messages.text("en", "n_hosts", count=2), level="internet-no-auth",
                                    origin=messages.text("en", "origin_declared"), act=messages.text("en", "n_act_rows", count=1),
                                    fix=messages.text("en", "app_fix_none")), text)
        self.assertIn(messages.text("en", "app_line_no_act", hosts=messages.text("en", "n_hosts", count=0), level="internal",
                                    origin=messages.text("en", "origin_measured")), text)

    def test_the_origin_of_a_level_is_declared_measured_or_unknown(self):
        model = report.build_model(report.load_state(self.cfg), self.cfg, NOW)
        origins = {a["name"]: a["origin"] for a in model["apps"]}
        self.assertEqual(origins["zzmark-web"], "declared")
        self.assertEqual(origins["zzmark-gate"], "declared")
        self.assertEqual(origins["zzmark-db"], "measured")

    def test_the_tool_version_and_the_pause_state_are_in_the_header(self):
        text = " ".join(self.doc().texts)
        self.assertIn(__version__, text)
        self.assertIn(messages.text("en", "pause_not_set"), text)
        with open(os.path.join(self.state, "PAUSED"), "w") as f:
            json.dump({"ts": NOW - H, "reason": "zzmark reason"}, f)
        text = " ".join(self.doc().texts)
        self.assertIn(messages.text("en", "pause_set"), text)

    def test_the_last_operations_and_the_waiting_images_are_tables(self):
        doc = self.doc()
        self.assertIn("table", doc.tags)
        text = " ".join(doc.texts)
        self.assertIn("zzmark-svc", text)
        self.assertIn("no proven fix (NO NEWER VERSION)", text)

    def test_nothing_on_the_page_can_be_acted_on(self):
        doc = self.doc()
        self.assertFalse({"form", "button", "input", "a", "select", "textarea", "script", "iframe", "object", "embed"} & set(doc.tags))

    def test_it_runs_when_every_file_is_missing(self):
        for name in os.listdir(self.state):
            os.remove(os.path.join(self.state, name))
        text = self.render()
        self.assertIn(messages.text("en", "warn_title"), text)

    def test_it_runs_when_the_state_directory_does_not_exist(self):
        cfg = dict(self.cfg, state_dir=os.path.join(self.d, "nothing-here"))
        text = self.render(cfg=cfg)
        self.assertIn(messages.text("en", "warn_title"), text)
        self.assertFalse(os.path.exists(cfg["state_dir"]))

    def test_it_writes_nothing_in_the_state_directory(self):
        before = {n: (os.stat(os.path.join(self.state, n)).st_mtime_ns, os.path.getsize(os.path.join(self.state, n)))
                  for n in os.listdir(self.state)}
        self.render()
        self.render(share=True)
        after = {n: (os.stat(os.path.join(self.state, n)).st_mtime_ns, os.path.getsize(os.path.join(self.state, n)))
                 for n in os.listdir(self.state)}
        self.assertEqual(before, after)

    def test_malformed_rows_are_left_out_and_counted(self):
        rows = risk.evaluate(FINDINGS, INV, ROLES)
        self.put("risk.json", {"rows": rows + ["x", None, {"image": 3}], "summary": []}, 4.0)
        model = report.build_model(report.load_state(self.cfg), self.cfg, NOW)
        self.assertEqual(model["malformed"], 3)


class Catalog(Fixture):
    def test_every_message_used_in_the_code_exists_and_every_message_is_used(self):
        with open(report.__file__, encoding="utf-8") as f:
            source = f.read()
        used = set(re.findall(r'\bT\(lang, "([a-z0-9_]+)"', source)) | set(re.findall(r'\bkey="([a-z0-9_]+)"', source))
        known = set(messages.MESSAGES["en"])
        self.assertEqual(sorted(used - known), [])
        self.assertEqual(sorted(known - used), [])

    def test_every_language_has_the_same_keys_as_english(self):
        for lang, catalog in messages.MESSAGES.items():
            self.assertEqual(sorted(catalog), sorted(messages.MESSAGES["en"]), lang)

    def test_no_visible_english_text_is_written_in_the_logic(self):
        """Render with a catalog where every message is `[[key]]`: whatever letters are left outside the data and the tool's own
        vocabulary were written in the code."""
        fake = {k: "[[%s]]" % k for k in messages.MESSAGES["en"]}
        with mock.patch.dict(messages.MESSAGES, {"xx": fake}):
            for share in (False, True):
                doc = Tags(self.render(share=share, lang="xx"))
                leftover = []
                data = [v for v in list(INV) + [i["image"] for i in INV.values()] + sum((i["hosts"] for i in INV.values()), [])
                        + [r["image"] for k in "ABC" for r in FINDINGS[k]]]
                allowed = list(report.TOOL_WORDS) + list(report.FIXED_COMMANDS) + data + [
                    r["cve"] for k in "ABC" for r in FINDINGS[k]] + [r["pkg"] for k in "ABC" for r in FINDINGS[k]] + [
                    "zzmark-svc", "zzmark/a:1", "zzmark/a:2", "no proven fix (NO NEWER VERSION)", "2.1", "9.1", "1.1", __version__]
                allowed.sort(key=len, reverse=True)
                for t in doc.texts:
                    s = re.sub(r"\[\[[a-z0-9_]+\]\]", " ", t)
                    for a in allowed:
                        s = s.replace(a, " ")
                    if re.search(r"[A-Za-z]{2,}", s):
                        leftover.append(s)
                self.assertEqual(leftover, [], share)

    def test_plurals_follow_the_count(self):
        self.assertEqual(messages.text("en", "n_hosts", count=1), "1 host")
        self.assertEqual(messages.text("en", "n_hosts", count=0), "0 hosts")
        self.assertEqual(messages.text("en", "n_hosts", count=2), "2 hosts")
        self.assertEqual(messages.text("en", "n_act_rows", count=1), "1 ACT row")
        with self.assertRaises(KeyError):
            messages.text("en", "n_hosts")                     # a plural message without its count is a bug, not a blank

    def test_the_legend_reads_the_thresholds_from_the_engine(self):
        with mock.patch.object(risk, "T_ACT", 77), mock.patch.object(risk, "T_PLAN", 33):
            text = " ".join(self.doc().texts)
        self.assertIn(messages.text("en", "legend", act=77, plan=33), text)

    def test_a_message_with_a_missing_parameter_is_an_error_in_the_catalog_not_a_silent_blank(self):
        with self.assertRaises(KeyError):
            messages.text("en", "app_line", hosts=1)


class Output(Fixture):
    def path(self, name="report.html"):
        directory = os.path.join(self.d, "out")
        os.makedirs(directory, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        return os.path.join(directory, name)

    def write(self, path, text="<html></html>", **kw):
        return report.write_output(path, text, **kw)

    def test_the_file_is_written_with_mode_0600_whatever_the_umask(self):
        for umask in (0o022, 0o077, 0o000, 0o277):
            old = os.umask(umask)
            try:
                path = self.path(f"r{umask}.html")
                self.write(path)
            finally:
                os.umask(old)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600, oct(umask))

    def test_a_symbolic_link_as_output_is_refused(self):
        target = os.path.join(self.d, "elsewhere.html")
        with open(target, "w") as f:
            f.write("keep")
        link = self.path("link.html")
        os.symlink(target, link)
        with self.assertRaises(report.OutputRefused):
            self.write(link, force=True)
        self.assertEqual(open(target).read(), "keep")

    def test_an_existing_file_is_not_overwritten_without_force(self):
        path = self.path()
        self.write(path, "first")
        with self.assertRaises(report.OutputRefused):
            self.write(path, "second")
        self.assertEqual(open(path).read(), "first")
        self.write(path, "second", force=True)
        self.assertEqual(open(path).read(), "second")

    def test_a_directory_as_output_is_refused(self):
        directory = self.path("adir")
        os.makedirs(directory)
        with self.assertRaises(report.OutputRefused):
            self.write(directory, force=True)

    def test_a_parent_directory_readable_by_others_is_refused_without_the_option(self):
        directory = os.path.join(self.d, "shared")
        os.makedirs(directory)
        for mode in (0o755, 0o705, 0o701, 0o750 | 0o004):
            os.chmod(directory, mode)
            with self.assertRaises(report.OutputRefused, msg=oct(mode)):
                self.write(os.path.join(directory, "r.html"))
        os.chmod(directory, 0o755)
        self.write(os.path.join(directory, "r.html"), allow_shared_dir=True)

    def test_a_parent_directory_closed_to_others_is_accepted(self):
        for mode in (0o700, 0o750, 0o770):
            directory = os.path.join(self.d, f"ok{mode}")
            os.makedirs(directory)
            os.chmod(directory, mode)
            self.write(os.path.join(directory, "r.html"))

    def test_a_missing_parent_directory_is_refused(self):
        with self.assertRaises(report.OutputRefused):
            self.write(os.path.join(self.d, "no", "such", "dir", "r.html"))

    def test_a_failure_leaves_no_temporary_file_and_the_old_file_intact(self):
        path = self.path()
        self.write(path, "old")
        with mock.patch("os.replace", side_effect=OSError("disk")):
            with self.assertRaises(OSError):
                self.write(path, "new", force=True)
        self.assertEqual(open(path).read(), "old")
        self.assertEqual(os.listdir(os.path.dirname(path)), ["report.html"])

    def test_the_temporary_file_is_in_the_same_directory_and_private(self):
        path = self.path()
        seen = []
        real = os.replace

        def spy(src, dst):
            seen.append((os.path.dirname(src), stat.S_IMODE(os.stat(src).st_mode)))
            return real(src, dst)
        with mock.patch("os.replace", spy):
            self.write(path)
        self.assertEqual(seen, [(os.path.dirname(path), 0o600)])

    def test_the_warning_says_a_file_mode_does_not_protect_against_copies(self):
        self.assertIn(messages.text("en", "output_warning"), report.OUTPUT_WARNING)


class Command(Fixture):
    def run_main(self, *argv):
        import contextlib
        import io
        out, err = io.StringIO(), io.StringIO()
        env = {"RPL_CONFIG": os.path.join(self.d, "rpl.json")}
        with open(env["RPL_CONFIG"], "w") as f:
            json.dump({"state_dir": self.state, "roles_file": self.cfg["roles_file"]}, f)
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = report.main(list(argv), now=lambda: NOW)
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def out(self):
        directory = os.path.join(self.d, "out")
        os.makedirs(directory, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        return os.path.join(directory, "r.html")

    def test_it_is_a_command_of_the_tool(self):
        from rpl import __main__ as cli
        self.assertEqual(cli.COMMANDS["report"], "report")

    def test_without_out_it_is_an_error(self):
        code, _, err = self.run_main()
        self.assertNotEqual(code, 0)
        self.assertEqual(os.listdir(self.state).count("report.html"), 0)

    def test_it_writes_the_private_report_by_default_and_the_export_with_share(self):
        path = self.out()
        code, _, _ = self.run_main("--out", path)
        self.assertEqual(code, 0)
        private = open(path, encoding="utf-8").read()
        self.assertIn("zzmark-web", private)
        shared = os.path.join(os.path.dirname(path), "s.html")
        code, _, _ = self.run_main("--out", shared, "--share")
        self.assertEqual(code, 0)
        self.assertNotIn("zzmark", open(shared, encoding="utf-8").read().lower())

    def test_it_works_while_paused_and_does_not_lift_the_pause(self):
        with open(os.path.join(self.state, "PAUSED"), "w") as f:
            json.dump({"ts": NOW, "reason": "x"}, f)
        code, _, _ = self.run_main("--out", self.out())
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(os.path.join(self.state, "PAUSED")))

    def test_a_refusal_exits_1_and_says_why(self):
        path = self.out()
        self.assertEqual(self.run_main("--out", path)[0], 0)
        code, out, err = self.run_main("--out", path)
        self.assertEqual(code, 1)
        self.assertIn("--force", out + err)

    def test_it_launches_no_other_command(self):
        with mock.patch("subprocess.run", side_effect=AssertionError("a command was started")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("a command was started")):
            self.assertEqual(self.run_main("--out", self.out())[0], 0)

    def test_the_warning_about_copies_is_printed(self):
        _, out, err = self.run_main("--out", self.out())
        self.assertIn(report.OUTPUT_WARNING, out + err)


if __name__ == "__main__":
    unittest.main()
