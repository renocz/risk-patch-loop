import unittest

from rpl import isolation, isolation_cycle as cy

COMPOSE = '''services:
  tool:
    image: y:1
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.tool.rule=Host(`t.example.org`)"
      - "traefik.http.routers.tool.middlewares=auth@docker"
'''
T0 = 1_000_000.0
GOOD = {"reachable": True, "blocking": [], "id": "r1", "version": "v2"}
LAN = "192.168.0.0/24"


class FakeIO:
    """In-memory disk and programmable results."""

    def __init__(self, valid=True, recreate=(True, True), verify=(True, True)):
        self.files = {"/c.yaml": COMPOSE}
        self.valid, self.recreate_results, self.verify_results = valid, list(recreate), list(verify)
        self.calls, self.messages = [], []

    def read(self, path):
        return self.files[path]

    def write(self, path, text):
        self.calls.append(("write", path))
        self.files[path] = text

    def validate(self, text):
        self.calls.append(("validate",))
        return self.valid

    def recreate(self, service):
        self.calls.append(("recreate", service))
        return self.recreate_results.pop(0)

    def verify(self, isolated):
        self.calls.append(("verify", isolated))
        return self.verify_results.pop(0)

    def notify(self, message):
        self.messages.append(message)


def run(io, journal=None, **kw):
    args = dict(service="tool", container="tool", path="/c.yaml", now=T0, journal={} if journal is None else journal, allowed=["tool"],
                answer=GOOD, is_control_plane=lambda n: n == "gate", io=io, cidr=LAN)
    args.update(kw)
    return cy.isolate_service(**args)


def writes(io):
    return [c for c in io.calls if c[0] in ("write", "recreate")]


class Refusals(unittest.TestCase):
    def test_control_plane_never_even_if_allowed(self):
        io = FakeIO()
        self.assertEqual(run(io, container="gate", allowed=["gate"])["status"], "refused")
        self.assertEqual(writes(io), [])

    def test_not_in_the_allow_list(self):
        io = FakeIO()
        self.assertEqual(run(io, allowed=[])["status"], "refused")
        self.assertEqual(writes(io), [])

    def test_daily_limit(self):
        journal = isolation.record({}, "other", T0 - 100, [], {}, "c", "b")
        io = FakeIO()
        self.assertEqual(run(io, journal=journal)["status"], "refused")
        self.assertEqual(writes(io), [])

    def test_blocking_or_unreachable_review_abstains_and_alerts(self):
        for answer in ({"reachable": True, "blocking": ["x"]}, None):
            io = FakeIO()
            self.assertEqual(run(io, answer=answer)["status"], "abstained")
            self.assertEqual(writes(io), [])
            self.assertEqual(len(io.messages), 1)

    def test_invalid_compose_writes_nothing(self):
        io = FakeIO(valid=False)
        self.assertEqual(run(io)["status"], "refused")
        self.assertEqual(writes(io), [])

    def test_unsupported_shape(self):
        io = FakeIO()
        io.files["/c.yaml"] = "services:\n  tool:\n    image: y\n"
        self.assertEqual(run(io)["status"], "refused")
        self.assertEqual(writes(io), [])


class Success(unittest.TestCase):
    def test_sequence_and_journal(self):
        io = FakeIO()
        result = run(io, cves=["CVE-1"])
        self.assertEqual(result["status"], "isolated")
        self.assertEqual([c[0] for c in io.calls], ["validate", "write", "write", "recreate", "verify"])   # validation BEFORE any write
        self.assertEqual(io.files[result["backup"]], COMPOSE)
        self.assertIn("rpl-lan-tool@docker", io.files["/c.yaml"])
        entry = result["journal"]["isolations"]["tool"]
        self.assertEqual(entry["status"], "active")
        self.assertEqual(entry["decision"]["review"]["id"], "r1")
        self.assertEqual(len(io.messages), 1)

    def test_already_isolated_does_nothing(self):
        first = FakeIO()
        run(first)
        second = FakeIO()
        second.files["/c.yaml"] = first.files["/c.yaml"]
        self.assertEqual(run(second)["status"], "already")
        self.assertEqual(writes(second), [])


class Failures(unittest.TestCase):
    def test_failed_verification_puts_the_original_back(self):
        io = FakeIO(verify=(False,))
        result = run(io)
        self.assertEqual(result["status"], "failed-restored")
        self.assertEqual(io.files["/c.yaml"], COMPOSE)
        self.assertNotIn("tool", result["journal"].get("isolations", {}))

    def test_failed_recreation_puts_the_original_back(self):
        io = FakeIO(recreate=(False, True))
        self.assertEqual(run(io)["status"], "failed-restored")
        self.assertEqual(io.files["/c.yaml"], COMPOSE)

    def test_failed_putting_back_is_an_urgent_alert(self):
        io = FakeIO(verify=(False,), recreate=(True, False))
        result = run(io)
        self.assertEqual(result["status"], "failed-restore")
        self.assertTrue(io.messages[-1].startswith("URGENT"))
        self.assertNotIn("tool", result["journal"].get("isolations", {}))


class Reopen(unittest.TestCase):
    def isolated(self):
        io = FakeIO()
        return io, run(io)["journal"]

    def test_reopening_restores_the_original_and_marks_reopened(self):
        io, journal = self.isolated()
        io.recreate_results, io.verify_results = [True], [True]
        result = cy.reopen_service("tool", journal, io, "fix verified and applied")
        self.assertEqual(result["status"], "reopened")
        self.assertEqual(io.files["/c.yaml"], COMPOSE)
        self.assertEqual(journal["isolations"]["tool"]["status"], "reopened")
        self.assertEqual(io.calls[-1], ("verify", False))

    def test_unverified_reopening_keeps_the_isolation_recorded(self):
        io, journal = self.isolated()
        io.recreate_results, io.verify_results = [True], [False]
        self.assertEqual(cy.reopen_service("tool", journal, io, "x")["status"], "failed-reopen")
        self.assertEqual(journal["isolations"]["tool"]["status"], "active")
        self.assertTrue(io.messages[-1].startswith("URGENT"))

    def test_nothing_to_reopen(self):
        self.assertEqual(cy.reopen_service("tool", {}, FakeIO(), "x")["status"], "nothing")


if __name__ == "__main__":
    unittest.main()
