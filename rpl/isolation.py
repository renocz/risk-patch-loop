"""Rules for an isolation, and for ending one. PURE functions: no file, no network, no container, nothing wired to a command yet (`rpl mitigation` stays observation only).

They write down what a reviewer of the design asked for before any active mode may exist:
- an isolation is NEVER ended because time passed: it is kept until the fix is verified, or until the owner accepts the risk in writing;
- an alert goes out before the expiry date, and every day once it is past;
- the review of the design (the council, in the owner's setup) must have answered WITHOUT a blocking point; unreachable or blocking means no action and an immediate alert;
- the decision and the version of the review are journalled; at most one isolation per day.
"""
DURATION_DAYS = 7
NOTICE_HOURS = 24
PER_DAY = 1
ACTIVE = ("active", "overdue")


def review_gate(answer):
    """answer: {"reachable": bool, "blocking": [...], "id": str, "version": str} or None. Return (act, reason, trace); `trace` is what to journal."""
    if not answer or not answer.get("reachable"):
        return False, "review unreachable: no action, immediate alert, manual procedure", {"review": None}
    blocking = answer.get("blocking") or []
    trace = {"review": {"id": answer.get("id"), "version": answer.get("version"), "blocking": len(blocking)}}
    if blocking:
        return False, "the review raised %d blocking point(s): no action, alert" % len(blocking), trace
    return True, "review without a blocking point", trace


def may_isolate(journal, service, now):
    """Return (allowed, reason). Refuses a service already isolated and a second isolation within a day."""
    entries = (journal or {}).get("isolations", {})
    if service in entries and entries[service].get("status") in ACTIVE:
        return False, "already isolated"
    today = [e for e in entries.values() if now - e.get("start", 0) < 86400]
    if len(today) >= PER_DAY:
        return False, "limit of %d isolation per day reached" % PER_DAY
    return True, "allowed"


def record(journal, service, now, cves, trace, compose, backup):
    """Add the isolation to the journal and return it. `expires` is when the alert starts, not a date of reopening."""
    journal = journal if journal is not None else {}
    journal.setdefault("isolations", {})[service] = {
        "start": now, "expires": now + DURATION_DAYS * 86400, "cves": sorted(cves)[:10], "status": "active",
        "compose": compose, "backup": backup, "decision": trace, "risk_accepted": False}
    return journal


def decide(entry, now, fix_verified):
    """Return (action, reason); action is keep, alert-before-expiry, alert-overdue or reopen. Reopen only on a verified fix or an accepted risk, never because of time."""
    if fix_verified:
        return "reopen", "fix verified and applied"
    if entry.get("risk_accepted"):
        return "reopen", "risk accepted explicitly by the owner"
    left = entry.get("expires", 0) - now
    if left <= 0:
        return "alert-overdue", "%d h past the expiry date: isolation KEPT, the owner's decision is awaited" % int(-left // 3600)
    if left <= NOTICE_HOURS * 3600:
        return "alert-before-expiry", "expires in %d h: isolation kept, a decision is due" % int(left // 3600)
    return "keep", "isolation in progress, %d day(s) left" % int(left // 86400)


def review(journal, now, verified):
    """verified: services whose fix is verified and applied. Return [(service, action, reason)]; the journal is not modified."""
    out = []
    for service, entry in sorted((journal or {}).get("isolations", {}).items()):
        if entry.get("status") in ACTIVE:
            action, reason = decide(entry, now, service in verified)
            out.append((service, action, reason))
    return out
