"""The sequence that isolates a service, and the one that reopens it. NOT WIRED: no command and no timer calls it; `rpl mitigation` stays observation only.

Everything that touches the real world goes through `io` (read, write, validate, recreate, verify, notify), so the tests hand it doubles and nothing else is touched.
The order is fixed, from the least to the most risky, and every refusal comes BEFORE the first write:
  control plane -> allow-list -> daily limit -> design review without a blocking point -> shape of the compose file -> validation -> backup -> write -> recreate -> verify
A failure after the write puts the original file back and recreates the service; if even that fails the alert is urgent and the status says so.
"""
from . import isolate, isolation


def _end(status, reason, journal, **more):
    result = {"status": status, "reason": reason, "journal": journal}
    result.update(more)
    return result


def isolate_service(service, container, path, now, journal, allowed, answer, is_control_plane, io, cidr, cves=()):
    """Return {"status", "reason", "journal", ...}. status: refused, abstained, already, isolated, failed-restored, failed-restore."""
    if is_control_plane(container):
        return _end("refused", "control plane: never isolated automatically", journal)
    if container not in allowed:
        return _end("refused", "not in the allow-list of interruptible services", journal)
    ok, reason = isolation.may_isolate(journal, service, now)
    if not ok:
        return _end("refused", reason, journal)
    act, reason, trace = isolation.review_gate(answer)
    if not act:
        io.notify("isolation of %s NOT done: %s" % (service, reason))
        return _end("abstained", reason, journal)
    original = io.read(path)
    if isolate.is_isolated(original, service):
        return _end("already", "already isolated", journal)
    try:
        new, _routers = isolate.isolate(original, service, cidr)
    except isolate.Refusal as e:
        return _end("refused", str(e), journal)
    if not io.validate(new):
        return _end("refused", "invalid compose file after the change: nothing written", journal)
    backup = "%s.bak-rpl-%d" % (path, int(now))
    io.write(backup, original)
    io.write(path, new)
    if io.recreate(service) and io.verify(isolated=True):
        journal = isolation.record(journal, service, now, cves, trace, path, backup)
        io.notify("%s isolated from outside (until a verified fix or a decision); backup %s" % (service, backup))
        return _end("isolated", "isolation verified", journal, backup=backup)
    io.write(path, original)
    if io.recreate(service):
        io.notify("isolation of %s FAILED, original file put back" % service)
        return _end("failed-restored", "verification or recreation failed, original state put back", journal)
    io.notify("URGENT: isolation of %s failed AND putting it back failed: manual intervention (backup %s)" % (service, backup))
    return _end("failed-restore", "putting it back failed: manual intervention", journal, backup=backup)


def reopen_service(service, journal, io, reason):
    """Put the original file back (the backup copy), recreate the service and check that access is back. The status becomes `reopened` only if everything is verified."""
    entry = (journal or {}).get("isolations", {}).get(service)
    if not entry or entry.get("status") not in isolation.ACTIVE:
        return _end("nothing", "no active isolation", journal)
    io.write(entry["compose"], io.read(entry["backup"]))
    if io.recreate(service) and io.verify(isolated=False):
        entry["status"] = "reopened"
        entry["reopen_reason"] = reason
        io.notify("%s reopened: %s" % (service, reason))
        return _end("reopened", reason, journal)
    io.notify("URGENT: reopening %s failed: manual intervention (backup %s)" % (service, entry["backup"]))
    return _end("failed-reopen", "reopening not verified: the isolation stays recorded", journal)
