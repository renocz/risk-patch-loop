"""`rpl epss`: the probability that a flaw is exploited (EPSS, published daily by FIRST), as a SEPARATE signal. It is NOT part of the score.

  rpl epss      fetches EPSS for the CVEs of findings.json (cache `epss.json`, 24 h), then says which rows would change decision if EPSS points were added

Points if it were counted (one tier only, the highest reached): EPSS >= 0.9 +20, >= 0.5 +10, >= 0.1 +5 (key `epss_tiers`). They would be added to the base before the exposure factor, like the role points.
`rpl/risk.py` and `rpl/inventory.py` are NOT touched: the study's scoring fingerprint (rpl/sample.py) hashes them, so wiring EPSS into the score is a deliberate, documented change of its own.

Fail open: a network error, an unreadable answer or a CVE unknown to FIRST gives no points and blocks nothing. The tool never calls the network from any other command.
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


def points(epss, tiers):
    """Points of the highest tier reached (never added together). `tiers`: [[minimum, points], ...]. None, a string or a bool: 0."""
    if isinstance(epss, bool) or not isinstance(epss, (int, float)):
        return 0
    for minimum, pts in sorted(tiers, key=lambda t: -t[0]):
        if epss >= minimum:
            return pts
    return 0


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


def cached(cfg):
    """{cve: probability} as kept in the cache, with no network and no age check (for the commands that must never wait for the API)."""
    cache = _read(config.state(cfg, "epss.json"))
    return {k: v["p"] for k, v in cache.items() if isinstance(v, dict) and isinstance(v.get("p"), (int, float))}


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


def what_if(rows, epss, inventory, roles, tiers):
    """Rows whose decision would change if EPSS points were counted: [{image, cve, epss, before, after, score_before, score_after}]."""
    bonus = risk.bonus_by_image(inventory, roles or {})
    changes = []
    for r in rows:
        e = epss.get(r["cve"])
        extra = points(e, tiers)
        if not extra:
            continue
        after = risk.score(r.get("severity", "?"), r["kev"], r["level"], r["sensitive"], bonus.get(risk.image_key(r["image"]), 0) + extra)
        new = risk.decision(after, bool(r.get("fixed")))
        if new != r["decision"]:
            changes.append({"image": r["image"], "cve": r["cve"], "epss": e, "before": r["decision"], "after": new, "score_before": r["score"], "score_after": after})
    return sorted(changes, key=lambda c: (-c["score_after"], c["image"], c["cve"]))


def main(argv):
    if argv:
        print(f"unknown option {' '.join(argv)}. `rpl epss` takes none.")
        return 2
    cfg = config.load()
    findings = json.load(open(config.state(cfg, "findings.json")))
    inventory = json.load(open(config.state(cfg, "inventory.json")))
    rows = risk.evaluate(findings, inventory, risk.load_roles(cfg))
    epss = load({r["cve"] for r in rows}, cfg)
    changes = what_if(rows, epss, inventory, risk.load_roles(cfg), cfg["epss_tiers"])
    print(f"EPSS known for {len(epss)} of {len({r['cve'] for r in rows})} CVEs; {len(changes)} row(s) would change decision if it were counted (the score itself is unchanged)")
    for c in changes[:10]:
        print(f"{c['image']}: {c['cve']} EPSS {c['epss']:.2f} {c['before']} -> {c['after']} ({c['score_before']:.0f} -> {c['score_after']:.0f})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
