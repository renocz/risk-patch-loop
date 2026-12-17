"""`rpl report`: a static HTML report of what the other commands left in the state directory. Read-only. See docs/report.md.

    rpl report --out report.html [--share] [--force] [--allow-shared-dir]

It reads the state files that exist and writes ONE file, the one named by --out. It runs no scan, inventory, risk or fix check, applies
nothing, does not lift the pause (it works while paused), starts no other command, listens on nothing and creates nothing in the state
directory (it does not even create the directory). There is no default output path: a report must not land in a web directory by habit.

Two outputs, never mixed:
  private (default)  complete, with the real names. A banner on every page: do not publish or send it.
  shareable          built from a WHITELIST of numbers (counts by decision and exposure level, the number of applications, ACT rows by
                     fix-check verdict, the age of the data, the tool version). It never takes a name, a host, an image, a path, a port, a
                     mount or a vulnerability identifier, so it has none to leak; ACT rows are counted, never listed. Labels in place of names
                     (C1, C2...) are not a substitute: the identifiers, ports and cross-references around them identify a host.

The file itself: no script, no event handler, no external resource, a Content-Security-Policy meta tag first in the head, every value
from the state escaped as text (no value goes into an attribute or into the style), long values cut, control characters removed. The
commands shown for copying are fixed text in this file, never built from a name read in the state.

Data that does not agree is said FIRST and the verdicts and exposure levels it affects are hidden ("not comparable"): files from different
runs (more than `report_max_skew_hours`, 6 by default, apart), a score file older than the inventory or the findings it is computed from,
data older than 36 hours. What could not be read is at the top too, never in a footer. risk.json and inventory.json carry no date of their
own: their file modification time is used, and the report says which date each line is.

What the decision depends on is replayed by the score engine itself (rpl/risk.py, its own constants) and shown as arithmetic. The report
never suggests a reclassification or an action.

The output is written atomically (a private temporary file in the same directory, then a rename), is never a symbolic link, never
replaces a file without --force, and is refused in a directory that others can read or enter unless --allow-shared-dir is given. A file
mode is not a protection against copies, and the command says so.

Limits, written down: the report is only as good as the state files; it does not read a host, a registry or Docker; its text is English
until another dictionary is added to rpl/messages.py; it was read by nobody but its author and was not tried on a second host
(docs/report.md says what must happen before it is released).
"""
import argparse
import html
import json
import math
import os
import secrets
import stat
import sys
import time
import unicodedata

from . import __version__, messages, risk

T = messages.text
DEFAULT_LANG = messages.DEFAULT_LANG
MAX_AGE_H = 36
DEFAULT_SKEW_H = 6
LIMIT = 300                                      # characters of any value from the state shown in a table cell

COHERENCE_FILES = ("findings.json", "inventory.json", "risk.json", "fixcheck.json", "proposals.json", "nightly.json")
LOG_FILES = ("patches.json", "group-journal.json")                 # histories: shown, never part of the comparison, optional
ALL_FILES = COHERENCE_FILES + LOG_FILES
PAUSE_FILE = "PAUSED"

DECISIONS = ("ACT", "PLAN", "WATCH", "WATCH (no fix)")
KNOWN_VERDICTS = ("COMPLETE", "PARTIAL", "NONE", "NO NEWER VERSION")

# the commands shown for copying: fixed text, listed here and nowhere else
FIXED_COMMANDS = (
    "rpl pause status",
    "rpl proposals --list",
    "rpl fixcheck",
    "rpl risk",
    "rpl group --compose <file> --parent <container> --plan",
    "rpl report --out <path>",
)

# the words of the tool itself: the same in every language, so not in the message catalogue
TOOL_WORDS = DECISIONS + ("CRITICAL", "HIGH", "UNKNOWN", "SCAN FAILED", "ok", "failed", "json") + KNOWN_VERDICTS + tuple(risk.FACTOR) + ALL_FILES

CSP = "default-src 'none'; style-src 'unsafe-inline'"
CSS = ("body{font:15px/1.45 system-ui,sans-serif;margin:0 auto;max-width:78rem;padding:1rem;color:#1b1b1b;background:#fff}"
       "h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:1.8rem;border-bottom:1px solid #ccc}"
       "table{border-collapse:collapse;width:100%;margin:.5rem 0}th,td{border:1px solid #ccc;padding:.25rem .5rem;text-align:left;"
       "vertical-align:top;overflow-wrap:anywhere}th{background:#f1f1f1}"
       "pre{background:#f4f4f4;padding:.6rem;overflow-x:auto}"
       ".banner{background:#8a1f11;color:#fff;padding:.6rem;font-weight:bold}"
       ".warnings{background:#fff3cd;border:2px solid #a67c00;padding:.6rem;margin-bottom:1rem}"
       "@media (prefers-color-scheme:dark){body{color:#e6e6e6;background:#16181a}th{background:#2a2d30}"
       "th,td,h2{border-color:#555}pre{background:#23262a}.warnings{background:#3a3000;color:#fff}}")


class OutputRefused(Exception):
    """The output path is not acceptable. str() is the reason to print."""


# ---- text safety ----------------------------------------------------------------------------------------------------------------

def clean(value, limit=LIMIT):
    """A value from the state as one line of printable text: control, format and separator characters become spaces (so a name cannot
    hide text with a right-to-left mark or break a line), blanks are collapsed, and the length is bounded (limit=None: not bounded)."""
    s = value if isinstance(value, str) else str(value)
    s = "".join(" " if unicodedata.category(ch)[0] == "C" or unicodedata.category(ch) in ("Zl", "Zp") else ch for ch in s)
    s = " ".join(s.split())
    return s if limit is None or len(s) <= limit else s[:limit - 1] + "\u2026"


def esc(value):
    """Text for an HTML text node. No value of the state goes anywhere else in the document. The catalogue's own messages are trusted and
    are not cut; the values of the state are cut where they enter a table cell (`_table`)."""
    return html.escape(clean(value, limit=None), quote=True)


def _number(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


# ---- reading the state (read-only) ----------------------------------------------------------------------------------------------

def _is_dict_of_dicts(d):
    return isinstance(d, dict) and all(isinstance(v, dict) for v in d.values())


VALIDATORS = {
    "findings.json": lambda d: isinstance(d, dict),
    "inventory.json": _is_dict_of_dicts,
    "risk.json": lambda d: isinstance(d, dict) and isinstance(d.get("rows"), list),
    "fixcheck.json": lambda d: isinstance(d, dict) and isinstance(d.get("images"), list) and all(isinstance(e, dict) for e in d["images"]),
    "proposals.json": lambda d: (isinstance(d, dict) and isinstance(d.get("proposals"), list) and isinstance(d.get("not_proposed"), list)
                                 and all(isinstance(e, dict) for e in d["proposals"] + d["not_proposed"])),
    "nightly.json": lambda d: isinstance(d, dict) and d.get("status") in ("ok", "failed"),
    "patches.json": lambda d: isinstance(d, list) and all(isinstance(e, dict) for e in d),
    "group-journal.json": lambda d: isinstance(d, list) and all(isinstance(e, dict) for e in d),
}


def _embedded_ts(data):
    if isinstance(data, dict) and _number(data.get("ts")):
        return float(data["ts"])
    if isinstance(data, list):
        stamps = [e["ts"] for e in data if isinstance(e, dict) and _number(e.get("ts"))]
        return float(max(stamps)) if stamps else None
    return None


def read_file(state_dir, name):
    """{name, present, ok, data, ts, source, problem}. Never raises, never creates anything."""
    info = {"name": name, "present": False, "ok": False, "data": None, "ts": None, "source": None, "problem": "file_missing"}
    path = os.path.join(state_dir, name)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return info
    except OSError:
        info.update(present=True, problem="file_unreadable")
        return info
    info.update(present=True, problem="file_unreadable")
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError, RecursionError):
        return info
    if not VALIDATORS[name](data):
        return info
    embedded = _embedded_ts(data)
    info.update(ok=True, data=data, problem=None, ts=embedded if embedded is not None else st.st_mtime,
                source="embedded" if embedded is not None else "file")
    return info


def pause_state(state_dir):
    """("set" | "not_set" | "unknown", reason). The pause file is only looked at, never created or removed."""
    path = os.path.join(state_dir, PAUSE_FILE)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return "not_set", ""
    except OSError:
        return "unknown", ""
    try:
        with open(path, encoding="utf-8") as f:
            info = json.loads(f.read(4096))
        return "set", clean(info.get("reason") or "")
    except (OSError, ValueError, AttributeError):
        return "set", ""


def load_state(cfg):
    state_dir = cfg["state_dir"]
    return {"state_dir": state_dir, "files": {name: read_file(state_dir, name) for name in ALL_FILES}, "pause": pause_state(state_dir)}


# ---- the model ------------------------------------------------------------------------------------------------------------------

def _row_ok(r):
    return (isinstance(r, dict) and all(isinstance(r.get(k), str) for k in ("image", "cve", "pkg", "level")) and r.get("decision") in DECISIONS
            and _number(r.get("score")) and (r.get("severity") is None or isinstance(r.get("severity"), str))
            and (r.get("fixed") is None or isinstance(r.get("fixed"), str)))


def _fold(rows):
    """One row per (image, CVE, package): the one the score ranks highest, a tie broken by content, so the file's order does not matter.
    `risk.json` holds the same finding several times (one line per scan target or installed copy)."""
    best = {}
    for r in rows:
        key = (risk.image_key(r["image"]), r["cve"], r["pkg"])
        rank = (-r["score"], json.dumps(r, sort_keys=True, default=str))
        if key not in best or rank < best[key][0]:
            best[key] = (rank, r)
    return [best[k][1] for k in sorted(best)], len(rows) - len(best)


def _level(value):
    return value if value in risk.FACTOR else "unknown"


def _origin(entry, level):
    """declared: the level rests on a list the owner wrote (the tunnel list, the gate list); measured: it was read from the container's own
    configuration (ports, labels); unknown."""
    if level == "unknown":
        return "unknown"
    if entry.get("gated") is True or entry.get("internet") == "yes":
        return "declared"
    return "measured"


def _verdict_state(files, key, masked):
    """For an ACT row's image: ("not_comparable" | "not_evaluated" | "not_verified" | "no_fix_published" | "evaluated", verdict, candidate)."""
    if masked:
        return "not_comparable", None, None
    fc = files["fixcheck.json"]
    if not fc["ok"]:
        return "not_evaluated", None, None
    entry = next((e for e in fc["data"]["images"] if isinstance(e.get("image"), str) and risk.image_key(e["image"]) == key), None)
    if entry is None:
        return "not_verified", None, None
    verdict, candidate = entry.get("verdict"), entry.get("candidate")
    verdict = verdict if isinstance(verdict, str) else ""
    if verdict == "NO NEWER VERSION":
        return "no_fix_published", verdict, candidate
    if verdict in ("COMPLETE", "PARTIAL", "NONE"):
        return "evaluated", verdict, candidate
    return "not_evaluated", verdict, candidate


def _coherence(files, now, max_skew_h):
    """(warnings, masked). A warning is (message key, parameters). Missing and unreadable files come first."""
    warnings = []
    for name in ALL_FILES:
        info = files[name]
        if info["problem"] == "file_missing" and name in LOG_FILES:
            continue                                  # no history yet is normal
        if info["problem"]:
            warnings.append(("file", {"file": name, "problem": info["problem"]}))
    present = {n: files[n] for n in COHERENCE_FILES if files[n]["ok"]}
    masked = False
    if len(present) >= 2:
        stamps = [i["ts"] for i in present.values()]
        skew = (max(stamps) - min(stamps)) / 3600
        if skew > max_skew_h:
            warnings.append(("warn_skew", {"hours": round(skew, 1), "limit": max_skew_h}))
            masked = True
    risk_ts = present["risk.json"]["ts"] if "risk.json" in present else None
    sources = [present[n]["ts"] for n in ("findings.json", "inventory.json") if n in present]
    if risk_ts is not None and sources and risk_ts < max(sources):
        warnings.append(("warn_risk_older", {}))
        masked = True
    if present:
        oldest = (now - min(i["ts"] for i in present.values())) / 3600
        if oldest > MAX_AGE_H:
            warnings.append(("warn_old", {"limit": MAX_AGE_H, "hours": round(oldest, 1)}))
            masked = True
    return warnings, masked


def build_model(state, cfg, now):
    """Everything the two outputs may use, from the files read. No clock is read here: `now` is the one given."""
    files = state["files"]
    max_skew = cfg.get("report_max_skew_hours", DEFAULT_SKEW_H)
    if not _number(max_skew) or max_skew < 0:
        max_skew = DEFAULT_SKEW_H
    warnings, masked = _coherence(files, now, max_skew)

    raw_rows = files["risk.json"]["data"]["rows"] if files["risk.json"]["ok"] else []
    valid = [r for r in raw_rows if _row_ok(r)]
    rows, duplicates = _fold(valid)
    malformed = len(raw_rows) - len(valid)

    inventory = files["inventory.json"]["data"] if files["inventory.json"]["ok"] else {}
    roles = risk.load_roles(cfg)
    roles = roles if isinstance(roles, dict) else {}
    try:
        bonus = risk.bonus_by_image(inventory, roles)
    except (AttributeError, TypeError):
        bonus = {}

    counts = {d: 0 for d in DECISIONS}
    unknown = {"identifier": 0, "unmatched": 0}
    for r in rows:
        counts[r["decision"]] += 1
        if _level(r["level"]) == "unknown":
            unknown["identifier" if r["image"].startswith("sha256:") else "unmatched"] += 1

    by_image = {}
    for name in sorted(inventory):
        by_image.setdefault(risk.image_key(inventory[name].get("image")), []).append(name)

    apps = []
    for name in sorted(inventory):
        e = inventory[name]
        key = risk.image_key(e.get("image"))
        level = _level(e.get("level"))
        mine = [r for r in rows if risk.image_key(r["image"]) == key]
        act = [r for r in mine if r["decision"] == "ACT"]
        st, verdict, _c = _verdict_state(files, key, masked)
        fix = "na" if not act else ("proven" if st == "evaluated" and verdict == "COMPLETE" else "none")
        hosts = e.get("hosts")
        apps.append({"name": name, "hosts": len(hosts) if isinstance(hosts, list) else 0, "level": level, "origin": _origin(e, level),
                     "gated": e.get("gated") is True, "act": len(act), "plan": sum(1 for r in mine if r["decision"] == "PLAN"), "fix": fix})
    apps.sort(key=lambda a: (-a["act"], -a["plan"], a["name"]))

    act_rows = []
    for r in sorted((r for r in rows if r["decision"] == "ACT"), key=lambda r: (-r["score"], r["image"], r["cve"], r["pkg"])):
        key = risk.image_key(r["image"])
        names = by_image.get(key, [])
        level = _level(r["level"])
        state_, verdict, candidate = _verdict_state(files, key, masked)
        control = any(n in roles.get("control_plane", []) for n in names) if isinstance(roles.get("control_plane", []), list) else False
        untrusted = any(n in roles.get("untrusted_input", []) for n in names) if isinstance(roles.get("untrusted_input", []), list) else False
        act_rows.append({
            "image": r["image"], "cve": r["cve"], "pkg": r["pkg"], "severity": r.get("severity"), "kev": bool(r.get("kev")), "level": level,
            "fixed": r.get("fixed") or "", "score": r["score"], "names": names, "control": control, "untrusted": untrusted,
            "gated": any(inventory[n].get("gated") is True for n in names) and level == "internet-auth",
            "fix_state": state_, "verdict": verdict, "candidate": candidate,
            "replay": None if masked else _replay(r, bonus.get(key, 0), r.get("epss_points") if isinstance(r.get("epss_points"), (int, float)) else 0)})

    levels = {}
    for r in rows:
        lv = _level(r["level"])
        levels.setdefault(lv, {d: 0 for d in DECISIONS})[r["decision"]] += 1

    proposals = files["proposals.json"]["data"] if files["proposals.json"]["ok"] else {"proposals": [], "not_proposed": []}
    patches = files["patches.json"]["data"] if files["patches.json"]["ok"] else []
    journal = files["group-journal.json"]["data"] if files["group-journal.json"]["ok"] else []

    ages = [(now - i["ts"]) / 3600 for n, i in files.items() if n in COHERENCE_FILES and i["ok"]]
    return {
        "version": __version__, "now": now, "pause": state["pause"], "files": files, "warnings": warnings, "masked": masked,
        "rows": rows, "duplicates": duplicates, "malformed": malformed, "counts": counts, "unknown": unknown, "apps": apps,
        "applications": len(inventory), "act_rows": act_rows, "levels": levels, "oldest_hours": round(max(ages), 1) if ages else None,
        "proposals": proposals["proposals"], "not_proposed": proposals["not_proposed"],
        "patches": sorted(patches, key=lambda e: -(e["ts"] if _number(e.get("ts")) else 0))[:10],
        "journal": sorted(journal, key=lambda e: -(e["ts"] if _number(e.get("ts")) else 0))[:5],
        "nightly": files["nightly.json"]["data"] if files["nightly.json"]["ok"] else None,
    }


def _replay(row, role_points, epss_points=0):
    """The score of a row, rebuilt by the engine with its own constants. {terms..., "replayed", "recorded", "matches"}."""
    severity = risk.POINTS_SEVERITY.get(row.get("severity"), 10)
    kev = risk.POINTS_KEV if row.get("kev") else 0
    access = risk.POINTS_ACCESS if row.get("sensitive") else 0
    level = _level(row["level"])
    replayed = risk.score(row.get("severity"), row.get("kev"), row["level"], row.get("sensitive"), role_points, epss_points)
    return {"severity": severity, "kev": kev, "access": access, "role": role_points, "epss": epss_points, "base": severity + kev + access + role_points + epss_points,
            "factor": risk.FACTOR.get(level, risk.FACTOR["unknown"]), "level": level, "replayed": replayed, "recorded": row["score"],
            "matches": abs(replayed - row["score"]) < 1e-9, "threshold": risk.T_ACT}


# ---- the shareable export: a whitelist of numbers -------------------------------------------------------------------------------

def share_model(model):
    """The only things the shareable export may hold. Built from the model by NAMING each allowed field: nothing is copied by default."""
    masked = model["masked"]
    verdicts, states = {}, {}
    for r in model["act_rows"]:
        if r["fix_state"] in ("no_fix_published", "evaluated"):
            v = r["verdict"] if r["verdict"] in KNOWN_VERDICTS else "UNKNOWN"
            verdicts[v] = verdicts.get(v, 0) + 1
        else:
            states[r["fix_state"]] = states.get(r["fix_state"], 0) + 1
    return {
        "version": model["version"],
        "decisions": dict(model["counts"]),
        "unknown_rows": sum(model["unknown"].values()),
        "applications": model["applications"],
        "levels": None if masked else {lv: dict(c) for lv, c in model["levels"].items()},
        "act_by_verdict": None if masked else verdicts,
        "act_by_state": None if masked else states,
        "oldest_hours": model["oldest_hours"],
        "warnings": [(k, p) for k, p in model["warnings"]],
    }


# ---- rendering ------------------------------------------------------------------------------------------------------------------

def M(key):
    """Names a catalogue key without asking for its text yet (the catalogue test reads these and the T(lang, "...") calls)."""
    return key


PROBLEM_KEY = {"file_missing": M(key="file_missing"), "file_unreadable": M(key="file_unreadable")}
SOURCE_KEY = {"embedded": M(key="source_embedded"), "file": M(key="source_file_time")}
PAUSE_KEY = {"set": M(key="pause_set"), "not_set": M(key="pause_not_set"), "unknown": M(key="pause_unknown")}
ORIGIN_KEY = {"declared": M(key="origin_declared"), "measured": M(key="origin_measured"), "unknown": M(key="origin_unknown")}
APP_FIX_KEY = {"proven": M(key="app_fix_proven"), "none": M(key="app_fix_none")}
FIX_STATE_KEY = {"no_fix_published": M(key="fix_no_fix_published"), "not_verified": M(key="fix_not_verified"),
                 "not_evaluated": M(key="fix_not_evaluated")}
KEV_KEY = {True: M(key="kev_yes"), False: M(key="kev_no")}


def _when(lang, ts):
    try:
        return T(lang, "utc_time", when=time.strftime("%Y-%m-%d %H:%M", time.gmtime(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return T(lang, "time_unknown")


def _table(headers, rows):
    out = ["<table>\n<thead><tr>"]
    out += ["<th scope=\"col\">%s</th>" % esc(h) for h in headers]
    out.append("</tr></thead>\n<tbody>\n")
    for row in rows:
        out.append("<tr>" + "".join("<td>%s</td>" % esc(clean(c)) for c in row) + "</tr>\n")
    out.append("</tbody>\n</table>\n")
    return "".join(out)


def _list(items):
    return "<ul>\n" + "".join("<li>%s</li>\n" % esc(i) for i in items) + "</ul>\n"


def _page(lang, title, body):
    head = ("<!DOCTYPE html>\n<html lang=\"%s\">\n<head>\n<meta http-equiv=\"Content-Security-Policy\" content=\"%s\">\n"
            "<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>%s</title>\n"
            "<style>%s</style>\n</head>\n<body>\n" % (esc(lang), CSP, esc(title), CSS))
    return head + "".join(body) + "</body>\n</html>\n"


def _warnings(lang, model):
    """The first block of every document, present only when something is missing, unreadable or not comparable."""
    if not model["warnings"]:
        return ""
    items = []
    for key, params in model["warnings"]:
        if key == "file":
            items.append("%s: %s" % (clean(params["file"]), T(lang, PROBLEM_KEY[params["problem"]])))
        elif key == "warn_skew":
            items.append(T(lang, "warn_skew", **params))
        elif key == "warn_risk_older":
            items.append(T(lang, "warn_risk_older"))
        elif key == "warn_old":
            items.append(T(lang, "warn_old", **params))
    if model["masked"]:
        items.append(T(lang, "warn_hidden"))
    return "<section class=\"warnings\">\n<h2>%s</h2>\n%s</section>\n" % (esc(T(lang, "warn_title")), _list(items))


def _files_table(lang, model):
    rows = []
    for name in ALL_FILES:
        info = model["files"][name]
        if info["ok"]:
            rows.append([name, _when(lang, info["ts"]), T(lang, SOURCE_KEY[info["source"]]),
                         T(lang, "status_read")])
        elif info["problem"] == "file_missing" and name in LOG_FILES:
            continue
        else:
            rows.append([name, "", "", T(lang, PROBLEM_KEY[info["problem"]])])
    return _table([T(lang, "col_file"), T(lang, "col_date"), T(lang, "col_source"), T(lang, "col_status")], rows)


def _pause_text(lang, pause):
    kind, reason = pause
    text = T(lang, PAUSE_KEY[kind])
    return text + (": " + reason if reason else "")


def _verdict_cell(lang, r):
    state = r["fix_state"]
    if state == "not_comparable":
        return T(lang, "not_comparable")
    if state == "not_verified":
        return T(lang, FIX_STATE_KEY[state])
    if state in ("not_evaluated", "no_fix_published"):
        return T(lang, FIX_STATE_KEY[state]) + (" (%s)" % clean(r["verdict"]) if r["verdict"] else "")
    return clean(r["verdict"]) + (" %s" % clean(r["candidate"]) if r["candidate"] else "")


def _role_cell(lang, r):
    if r["control"] and r["untrusted"]:
        return T(lang, "role_both")
    if r["control"]:
        return T(lang, "role_control_plane")
    if r["untrusted"]:
        return T(lang, "role_untrusted")
    return T(lang, "role_none")


def render_private(model, lang):
    masked = model["masked"]
    nc = T(lang, "not_comparable")
    body = [_warnings(lang, model), "<p class=\"banner\">%s</p>\n" % esc(T(lang, "private_banner")), "<main>\n",
            "<h1>%s</h1>\n" % esc(T(lang, "title")), "<h2>%s</h2>\n" % esc(T(lang, "h_status")),
            _table([T(lang, "lbl_generated"), T(lang, "lbl_version"), T(lang, "lbl_pause")],
                   [[_when(lang, model["now"]), model["version"], _pause_text(lang, model["pause"])]]),
            "<h2>%s</h2>\n" % esc(T(lang, "h_files")), _files_table(lang, model)]
    nightly = model["nightly"]
    body.append("<p>%s</p>\n" % esc(T(lang, "nightly_line", status=clean(nightly["status"]), when=_when(lang, nightly["ts"]) if _number(nightly.get("ts")) else T(lang, "time_unknown"))
                                    if nightly else T(lang, "nightly_none")))

    body.append("<h2>%s</h2>\n" % esc(T(lang, "h_summary")))
    body.append(_table([T(lang, "col_decision"), T(lang, "col_count")], [[d, str(model["counts"][d])] for d in DECISIONS]))
    lines = [T(lang, "sum_total", n=len(model["rows"])), T(lang, "sum_duplicates", n=model["duplicates"]),
             T(lang, "sum_malformed", n=model["malformed"]), T(lang, "sum_unknown", n=sum(model["unknown"].values()))]
    if model["unknown"]["identifier"]:
        lines.append(T(lang, "unknown_line", rows=T(lang, "n_rows", count=model["unknown"]["identifier"]), cause=T(lang, "unknown_cause_identifier")))
    if model["unknown"]["unmatched"]:
        lines.append(T(lang, "unknown_line", rows=T(lang, "n_rows", count=model["unknown"]["unmatched"]), cause=T(lang, "unknown_cause_unmatched")))
    body.append(_list(lines))
    body.append("<p>%s</p>\n" % esc(T(lang, "legend", act=risk.T_ACT, plan=risk.T_PLAN)))

    body.append("<h2>%s</h2>\n" % esc(T(lang, "h_applications")))
    rows = []
    for a in model["apps"]:
        if masked:
            words = nc
        elif a["act"] == 0:
            words = T(lang, "app_line_no_act", hosts=T(lang, "n_hosts", count=a["hosts"]), level=a["level"], origin=_origin_text(lang, a["origin"]))
        else:
            words = T(lang, "app_line", hosts=T(lang, "n_hosts", count=a["hosts"]), level=a["level"], origin=_origin_text(lang, a["origin"]),
                      act=T(lang, "n_act_rows", count=a["act"]), fix=T(lang, APP_FIX_KEY[a["fix"]]))
        if a["gated"] and not masked:
            words += " " + T(lang, "gate_note")
        rows.append([a["name"], str(a["hosts"]), nc if masked else a["level"], nc if masked else _origin_text(lang, a["origin"]), str(a["act"]),
                     str(a["plan"]), words])
    body.append(_table([T(lang, "col_application"), T(lang, "col_hosts"), T(lang, "col_exposure"), T(lang, "col_origin"), T(lang, "col_act"),
                        T(lang, "col_plan"), T(lang, "col_summary")], rows))

    body.append("<h2>%s</h2>\n" % esc(T(lang, "h_act")))
    if model["act_rows"]:
        rows = []
        for r in model["act_rows"]:
            level = nc if masked else r["level"] + (" " + T(lang, "gate_note") if r["gated"] else "")
            rows.append([r["image"], r["cve"], r["pkg"], r["severity"] or "", T(lang, KEV_KEY[r["kev"]]), level, _role_cell(lang, r),
                         r["fixed"], _verdict_cell(lang, r)])
        body.append(_table([T(lang, "col_image"), T(lang, "col_cve"), T(lang, "col_package"), T(lang, "col_severity"), T(lang, "col_kev"),
                            T(lang, "col_level"), T(lang, "col_role"), T(lang, "col_fixed"), T(lang, "col_fix_check")], rows))
        body.append("<h2>%s</h2>\n<p>%s</p>\n" % (esc(T(lang, "h_decision")), esc(T(lang, "decision_intro"))))
        items = []
        for n, r in enumerate(model["act_rows"], 1):
            p = r["replay"]
            if p is None:
                items.append("%s %s" % (n, nc))
            elif p["matches"]:
                items.append(T(lang, "decision_line", n=n, base=p["base"], severity=p["severity"], kev=p["kev"], access=p["access"], role=p["role"],
                               factor=p["factor"], level=p["level"], score=p["recorded"], threshold=p["threshold"])
                             + (" " + T(lang, "gate_note") if r["gated"] else ""))
            else:
                items.append(T(lang, "decision_not_replayable") + " " + T(lang, "decision_mismatch", n=n, recorded=p["recorded"],
                                                                         replayed=p["replayed"], factor=p["factor"], level=p["level"]))
        body.append(_list(items))
    else:
        body.append("<p>%s</p>\n" % esc(T(lang, "none_listed")))

    for heading, decision in ((M(key="h_nofix"), "WATCH (no fix)"), (M(key="h_watch"), "WATCH")):
        body.append("<h2>%s</h2>\n" % esc(T(lang, heading)))
        if masked:
            body.append("<p>%s</p>\n" % esc(nc))
        else:
            rows = [[lv, str(model["levels"][lv][decision])] for lv in list(risk.ORDER) + ["unknown"] if lv in model["levels"] and model["levels"][lv][decision]]
            body.append(_table([T(lang, "col_level"), T(lang, "col_count")], rows) if rows else "<p>%s</p>\n" % esc(T(lang, "none_listed")))

    body.append("<h2>%s</h2>\n" % esc(T(lang, "h_proposals")))
    rows = [[p.get("service", ""), p.get("from", ""), p.get("to", ""), p.get("why", "")] for p in model["proposals"]]
    body.append(_table([T(lang, "col_service"), T(lang, "col_from"), T(lang, "col_to"), T(lang, "col_reason")], rows) if rows
                else "<p>%s</p>\n" % esc(T(lang, "none_listed")))

    body.append("<h2>%s</h2>\n" % esc(T(lang, "h_waiting")))
    rows = [[e.get("image", ""), nc if masked else e.get("reason", "")] for e in model["not_proposed"]]
    body.append(_table([T(lang, "col_image"), T(lang, "col_reason")], rows) if rows else "<p>%s</p>\n" % esc(T(lang, "none_listed")))

    body.append("<h2>%s</h2>\n" % esc(T(lang, "h_operations")))
    rows = [[_when(lang, e["ts"]) if _number(e.get("ts")) else T(lang, "time_unknown"), e.get("service", ""), e.get("from", ""), e.get("to", ""),
             e.get("result", "")] for e in model["patches"]]
    rows += [[_when(lang, e["ts"]) if _number(e.get("ts")) else T(lang, "time_unknown"), (e.get("plan") or {}).get("parent", "") if isinstance(e.get("plan"), dict) else "",
              "", "", e.get("result") if e.get("result") is not None else ""] for e in model["journal"]]
    body.append(_table([T(lang, "col_when"), T(lang, "col_service"), T(lang, "col_from"), T(lang, "col_to"), T(lang, "col_result")], rows) if rows
                else "<p>%s</p>\n" % esc(T(lang, "none_listed")))

    body.append("<h2>%s</h2>\n<p>%s</p>\n<pre>%s</pre>\n" % (esc(T(lang, "h_commands")), esc(T(lang, "commands_intro")),
                                                              "\n".join(html.escape(c, quote=True) for c in FIXED_COMMANDS)))
    body.append("</main>\n<footer><p>%s</p></footer>\n" % esc(T(lang, "footer_text", version=model["version"])))
    return _page(lang, T(lang, "title"), body)


def _origin_text(lang, origin):
    return T(lang, ORIGIN_KEY[origin])


def render_share(model, lang):
    s = share_model(model)
    nc = T(lang, "not_comparable")
    body = [_warnings(lang, model), "<p class=\"banner\">%s</p>\n" % esc(T(lang, "share_banner")), "<main>\n",
            "<h1>%s</h1>\n" % esc(T(lang, "title_share")),
            "<h2>%s</h2>\n" % esc(T(lang, "h_share_decisions")),
            _table([T(lang, "col_decision"), T(lang, "col_count")], [[d, str(s["decisions"][d])] for d in DECISIONS]),
            _list([T(lang, "sum_unknown", n=s["unknown_rows"]), T(lang, "share_apps", n=s["applications"])] +
                  ([T(lang, "share_age", hours=s["oldest_hours"])] if s["oldest_hours"] is not None else [])),
            "<h2>%s</h2>\n" % esc(T(lang, "h_share_levels"))]
    if s["levels"] is None:
        body.append("<p>%s</p>\n" % esc(nc))
    else:
        body.append(_list([T(lang, "share_level_row", level=lv, act=c["ACT"], plan=c["PLAN"], watch=c["WATCH"], nofix=c["WATCH (no fix)"])
                           for lv, c in sorted(s["levels"].items())]) if s["levels"] else "<p>%s</p>\n" % esc(T(lang, "none_listed")))
    body.append("<h2>%s</h2>\n" % esc(T(lang, "h_share_verdicts")))
    if s["act_by_verdict"] is None:
        body.append("<p>%s</p>\n" % esc(nc))
    else:
        items = [T(lang, "share_verdict_row", rows=T(lang, "n_act_rows", count=n), verdict=v) for v, n in sorted(s["act_by_verdict"].items())]
        items += [T(lang, "share_state_row", rows=T(lang, "n_act_rows", count=n), state=T(lang, FIX_STATE_KEY[k])) for k, n in sorted(s["act_by_state"].items())]
        body.append(_list(items) if items else "<p>%s</p>\n" % esc(T(lang, "none_listed")))
    body.append("</main>\n<footer><p>%s</p></footer>\n" % esc(T(lang, "footer_text", version=s["version"])))
    return _page(lang, T(lang, "title_share"), body)


def render(state, cfg, now, share=False, lang=DEFAULT_LANG):
    """The whole HTML document. Deterministic: the same state, the same `now` and the same language give the same bytes."""
    model = build_model(state, cfg, now)
    return render_share(model, lang) if share else render_private(model, lang)


# ---- the output file --------------------------------------------------------------------------------------------------------------

def output_warning(lang=DEFAULT_LANG):
    return T(lang, "output_warning")


OUTPUT_WARNING = output_warning()


def write_output(path, text, force=False, allow_shared_dir=False):
    """Write `text` to `path`: atomically, mode 0600 whatever the umask, never through a symbolic link, never over an existing file without
    `force`, never in a directory that others can read or enter unless `allow_shared_dir`. Raises OutputRefused, or OSError on a failure."""
    path = os.path.abspath(path)
    directory, name = os.path.split(path)
    if os.path.islink(path):
        raise OutputRefused(f"{path} is a symbolic link: refused")
    try:
        dst = os.stat(directory)
    except OSError:
        raise OutputRefused(f"the directory {directory} does not exist or cannot be read")
    if not stat.S_ISDIR(dst.st_mode):
        raise OutputRefused(f"{directory} is not a directory")
    if dst.st_mode & (stat.S_IROTH | stat.S_IXOTH) and not allow_shared_dir:
        raise OutputRefused(f"the directory {directory} can be read or entered by other users (mode {stat.S_IMODE(dst.st_mode):04o}): "
                            f"use a private directory, or pass --allow-shared-dir")
    if os.path.lexists(path):
        if os.path.isdir(path):
            raise OutputRefused(f"{path} is a directory: refused")
        if not force:
            raise OutputRefused(f"{path} already exists: pass --force to replace it")
    tmp = os.path.join(directory, f".{name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
            if stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
                raise OSError("the temporary file is not private")
            data = text.encode("utf-8")
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    if stat.S_IMODE(os.stat(path).st_mode) != 0o600:
        raise OSError(f"{path} is not mode 0600 after writing")


def main(argv, now=time.time):
    p = argparse.ArgumentParser(prog="rpl report", description="a static, read-only HTML report of the state files (see docs/report.md)")
    p.add_argument("--out", required=True, help="the file to write; there is no default, so a report never lands in a web directory by habit")
    p.add_argument("--share", action="store_true", help="the aggregate export: counts only, no name, host, image, path, port or vulnerability id")
    p.add_argument("--force", action="store_true", help="replace an existing output file")
    p.add_argument("--allow-shared-dir", action="store_true", help="accept an output directory that other users can read or enter")
    args = p.parse_args(argv)
    from . import config
    cfg = config.load()
    t = now()                                         # the clock is read once, here, and passed down
    text = render(load_state(cfg), cfg, t, share=args.share)
    try:
        write_output(args.out, text, force=args.force, allow_shared_dir=args.allow_shared_dir)
    except OutputRefused as e:
        print("REFUSED: " + str(e), file=sys.stderr)
        return 1
    print(f"wrote {os.path.abspath(args.out)} ({'shareable export' if args.share else 'private report'})")
    print(OUTPUT_WARNING)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
