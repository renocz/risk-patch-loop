"""`rpl epss`: fetches the probability that a flaw is exploited (EPSS, published daily by FIRST) and keeps it in the cache `epss.json` (24 h).

The score COUNTS it (rpl/risk.py): EPSS >= 0.9 +20, >= 0.5 +10, >= 0.1 +5 (one tier, key `epss_tiers`), added to the base before the exposure factor, like the role points.
`rpl risk` and the other commands read only the cache and never call the network: this command is the only one that does. After a fetch it prints which rows changed decision because of EPSS.

Fail open: a network error, an unreadable answer or a CVE unknown to FIRST gives no points and blocks nothing; an empty cache gives the score of before EPSS.
"""
import json
import os
import sys
import time
import urllib.parse
import urllib.request

from . import config, risk

BATCH = 80
TTL_S = 24 * 3600
TIMEOUT_S = 20


def _ask(cves, url, opener):
    query = url + ("&" if "?" in url else "?") + urllib.parse.urlencode({"cve": ",".join(cves)}, safe=",")
    body = json.load(opener(urllib.request.Request(query, headers={"User-Agent": "rpl-epss"}), timeout=TIMEOUT_S))
    out = {}
    for row in body.get("data") or []:
        try:
            out[row["cve"]] = float(row["epss"])
        except (KeyError, TypeError, ValueError):
            continue
    return out


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def load(cves, cfg, now=None, opener=urllib.request.urlopen):
    """{cve: probability} for the CVEs asked. Never raises: on any failure it returns what the cache already holds."""
    now = time.time() if now is None else now
    path = config.state(cfg, "epss.json")
    cache = _read(path)
    wanted = sorted({c for c in cves if isinstance(c, str) and c.startswith("CVE-")})
    stale = [c for c in wanted if not (isinstance(cache.get(c), dict) and now - cache[c].get("t", 0) < TTL_S)]
    changed = False
    for i in range(0, len(stale), BATCH):
        batch = stale[i:i + BATCH]
        try:
            found = _ask(batch, cfg["epss_url"], opener)
        except Exception:  # noqa: BLE001  (network, JSON, rate limit: no points, no error)
            break
        for c in batch:
            cache[c] = {"p": found.get(c), "t": now}      # unknown to FIRST: kept as None, not asked again for 24 h
        changed = True
    if changed:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cache, f)
        os.replace(tmp, path)
    return {c: cache[c]["p"] for c in wanted if isinstance(cache.get(c), dict) and isinstance(cache[c].get("p"), (int, float))}


def effect(findings, inventory, roles, epss, tiers):
    """Rows whose decision is not the one they had without EPSS: [{image, cve, epss, before, after, score_before, score_after}]."""
    without = {(r["image"], r["cve"], r["pkg"]): r for r in risk.evaluate(findings, inventory, roles)}
    changes = []
    for r in risk.evaluate(findings, inventory, roles, epss, tiers):
        old = without[(r["image"], r["cve"], r["pkg"])]
        if old["decision"] != r["decision"]:
            changes.append({"image": r["image"], "cve": r["cve"], "epss": r["epss"], "before": old["decision"], "after": r["decision"],
                            "score_before": old["score"], "score_after": r["score"]})
    return sorted(changes, key=lambda c: (-c["score_after"], c["image"], c["cve"]))


def main(argv):
    if argv:
        print(f"unknown option {' '.join(argv)}. `rpl epss` takes none.")
        return 2
    cfg = config.load()
    findings = json.load(open(config.state(cfg, "findings.json")))
    inventory = json.load(open(config.state(cfg, "inventory.json")))
    roles = risk.load_roles(cfg)
    cves = {r["cve"] for cls in ("A", "B", "C") for r in findings.get(cls, [])}
    got = load(cves, cfg)
    changes = effect(findings, inventory, roles, got, cfg["epss_tiers"])
    print(f"EPSS known for {len(got)} of {len(cves)} CVEs; {len(changes)} row(s) changed decision because of it (run `rpl risk` to rewrite risk.json)")
    for c in changes[:10]:
        print(f"{c['image']}: {c['cve']} EPSS {c['epss']:.2f} {c['before']} -> {c['after']} ({c['score_before']:.0f} -> {c['score_after']:.0f})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
