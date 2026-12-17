"""`rpl mitigation`: OBSERVATION ONLY. It touches nothing: no proxy, no tunnel, no container.

A flaw that is known to be exploited (CISA KEV, or EPSS >= 0.9) with NO fix, on a service reachable from the Internet, has no patch to apply: the only remedy is to take the exposure away until the
vendor ships one (CISA BOD 26-04 counts removing a system from the Internet as a valid mitigation). This command finds those cases and writes what it WOULD do to `mitigation.json`.

  isolated    exploited, no fix, and nothing exposes the service to the Internet: the risk is already contained (a label, not an action)
  evaluate    exploited, no fix, exposed to the Internet: a candidate

A candidate is only listed as "would mitigate" if its score reaches `mitigation_threshold` (60), its container is in `mitigation_allowed` (empty by default, written by hand) and it is not a control-plane
service of roles.json (never, even if listed: cutting one cuts the way in to everything). There is no active mode: it needs a reviewed design and the owner's decision after reading the journal.
"""
import json
import os
import sys
import time

from . import config, epss as epss_mod, risk

EXPOSED = ("internet-no-auth", "internet-auth")
NOT_EXPOSED = ("lan-port", "lan-proxy", "lan-proxy-auth", "localhost", "internal")
EPSS_HIGH = 0.9
OBSERVATION_DAYS = 7


def classify(kev, epss, has_fix, level):
    """"" (nothing to say), "isolated" or "evaluate". An unknown exposure says nothing: the tool does not claim what it has not established."""
    exploited = bool(kev) or (isinstance(epss, (int, float)) and not isinstance(epss, bool) and epss >= EPSS_HIGH)
    if not exploited or has_fix:
        return ""
    if level in EXPOSED:
        return "evaluate"
    return "isolated" if level in NOT_EXPOSED else ""


def candidates(rows, epss, containers_by_image, allowed, control_plane, threshold):
    """[{container, score, cves, verdict}]. Pure function: everything comes from the arguments."""
    by_image = {}
    for r in rows:
        if classify(r["kev"], epss.get(r["cve"]), bool(r.get("fixed")), r["level"]) == "evaluate":
            by_image.setdefault(risk.image_key(r["image"]), []).append(r)
    out = []
    for image, group in sorted(by_image.items()):
        score = max(r["score"] for r in group)
        cves = sorted({r["cve"] for r in group})[:6]
        for name in sorted(containers_by_image.get(image, [])) or ["(no known container)"]:
            if not any(r["kev"] for r in group):
                verdict = "alert only: high EPSS without a KEV listing, never an automatic cut"
            elif score < threshold:
                verdict = f"refused: score {score:.0f} below the threshold {threshold:.0f}"
            elif name in control_plane:
                verdict = "refused: control plane (never mitigated automatically)"
            elif name not in allowed:
                verdict = "refused: not in the list of services allowed to be interrupted"
            else:
                verdict = "would mitigate: remove the Internet exposure (observation, nothing is touched)"
            out.append({"container": name, "score": score, "cves": cves, "verdict": verdict})
    return out


def update(journal, found, now):
    """The journal in memory: `observation_start` is set once; one entry per (container, kind of verdict) with first and last pass."""
    journal.setdefault("observation_start", now)
    journal["mode"] = "observation"
    journal["ts"] = now
    entries = journal.setdefault("entries", {})
    seen = set()
    for c in found:
        key = c["container"] + "|" + c["verdict"].split(":")[0]
        seen.add(key)
        e = entries.setdefault(key, {"container": c["container"], "first": now, "passes": 0})
        e.update({"last": now, "score": c["score"], "cves": c["cves"], "verdict": c["verdict"]})
        e["passes"] = e.get("passes", 0) + 1
    for key, e in list(entries.items()):          # a case that went away (fix shipped, exposure removed) is kept 30 days, then forgotten
        if key not in seen and now - e.get("last", 0) > 30 * 86400:
            del entries[key]
    journal["observation_days"] = int((now - journal["observation_start"]) // 86400)
    journal["observation_done"] = journal["observation_days"] >= OBSERVATION_DAYS
    return journal


def main(argv):
    if argv:
        print(f"unknown option {' '.join(argv)}. `rpl mitigation` takes none; there is no active mode.")
        return 2
    cfg = config.load()
    rows = json.load(open(config.state(cfg, "risk.json")))["rows"]
    inventory = json.load(open(config.state(cfg, "inventory.json")))
    roles = risk.load_roles(cfg)
    by_image = {}
    for name, e in inventory.items():
        by_image.setdefault(risk.image_key(e.get("image")), []).append(name)
    found = candidates(rows, epss_mod.cached(cfg), by_image, set(cfg["mitigation_allowed"]), set(roles.get("control_plane", [])), float(cfg["mitigation_threshold"]))
    for c in found:
        print(f"{c['container']}: {c['verdict']} (score {c['score']:.0f}, {', '.join(c['cves'])})")
    if not found:
        print("no exploited flaw without a fix on a service exposed to the Internet")
    path = config.state(cfg, "mitigation.json")
    try:
        journal = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        journal = {}
    journal = update(journal if isinstance(journal, dict) else {}, found, time.time())
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(journal, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
