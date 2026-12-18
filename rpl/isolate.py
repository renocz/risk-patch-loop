"""Isolation of a service by its compose file: TEXT functions only. They read no file, write no file, run no container.

Taking a service off the Internet (the remedy for an exploited flaw that has no fix) is done with two Traefik labels: an `ipallowlist` middleware ("local network only") placed IN FRONT of
the middlewares the router already has. `isolate` returns the new text, `restore` is its inverse (the normal way back is the backup copy of the file; `restore` is for a file that moved since).

A shape that cannot be changed safely is refused, never guessed: labels written as a dictionary, a router defined twice, no router at all, a network shared with another service
(`network_mode`), a file that holds a service named `gluetun` (that stack is never recreated automatically). Nothing here applies a change: `rpl mitigation` stays observation only.
"""
import re

NAME_OK = re.compile(r"^[A-Za-z0-9_.-]+$")
LABEL = re.compile(r"""^(\s*)- (["']?)(traefik\.[^=]+)=(.*?)\2\s*$""")
DICT_LABEL = re.compile(r"^\s+traefik\.\S+:\s")
CIDR = re.compile(r"^[0-9a-fA-F:.]+/\d{1,3}$")


class Refusal(Exception):
    """The compose file does not have a shape that can be changed safely."""


def middleware_name(service):
    return "rpl-lan-" + service


def _block(lines, service):
    """(first, end) line indexes of the service block; `end` is exclusive."""
    if not NAME_OK.match(service):
        raise Refusal("invalid service name")
    first = next((i for i, line in enumerate(lines) if re.match(r"^  %s:\s*(#.*)?$" % re.escape(service), line)), None)
    if first is None:
        raise Refusal("service not found in the compose file")
    end = len(lines)
    for k in range(first + 1, len(lines)):
        line = lines[k]
        if line.strip() and not line.lstrip().startswith("#") and len(line) - len(line.lstrip()) <= 2:
            end = k
            break
    return first, end


def _labels(lines, first, end):
    """[(index, indent, quote, key, value)] of the Traefik labels of the block."""
    found = []
    for i in range(first + 1, end):
        if DICT_LABEL.match(lines[i]):
            raise Refusal("Traefik labels written as a dictionary are not supported")
        m = LABEL.match(lines[i])
        if m:
            found.append((i, m.group(1), m.group(2), m.group(3), m.group(4)))
    return found


def _routers(labels):
    routers = {}
    for i, _indent, _quote, key, _value in labels:
        m = re.match(r"^traefik\.http\.routers\.([^.]+)\.(rule|middlewares)$", key)
        if m:
            routers.setdefault(m.group(1), {}).setdefault(m.group(2), []).append(i)
    return routers


def _line(indent, quote, key, value):
    return "%s- %s%s=%s%s" % (indent, quote, key, value, quote)


def is_isolated(text, service):
    lines = text.split("\n")
    try:
        first, end = _block(lines, service)
        labels = _labels(lines, first, end)
    except Refusal:
        return False
    return any(key == _definition(service) for _i, _n, _q, key, _v in labels)


def _definition(service):
    return "traefik.http.middlewares.%s.ipallowlist.sourcerange" % middleware_name(service)


def isolate(text, service, cidr):
    """Return (new_text, router_names). Idempotent: a service that is already isolated comes back unchanged. `cidr` is the range allowed to reach it, e.g. your LAN."""
    if not CIDR.match(cidr):
        raise Refusal("invalid address range")
    lines = text.split("\n")
    first, end = _block(lines, service)
    if re.search(r"^  gluetun:\s*$", text, re.M):
        raise Refusal("a service named gluetun in this file: the stack is never recreated automatically")
    if any(re.match(r"^\s+network_mode:", line) for line in lines[first:end]):
        raise Refusal("network shared with another service: no automatic recreation")
    routers = {k: v for k, v in _routers(_labels(lines, first, end)).items() if "rule" in v}
    if not routers:
        raise Refusal("no Traefik router in this service")
    for name, v in routers.items():
        if len(v.get("middlewares", [])) > 1 or len(v["rule"]) > 1:
            raise Refusal("router %s is defined several times: ambiguous" % name)
    ref = middleware_name(service) + "@docker"
    # last router first, so the indexes of the earlier ones stay valid after an insertion
    for name, v in sorted(routers.items(), key=lambda kv: -kv[1]["rule"][0]):
        if "middlewares" in v:
            i = v["middlewares"][0]
            m = LABEL.match(lines[i])
            chain = [x.strip() for x in m.group(4).split(",") if x.strip()]
            if ref not in chain:
                lines[i] = _line(m.group(1), m.group(2), m.group(3), ",".join([ref] + chain))
        else:
            i = v["rule"][0]
            m = LABEL.match(lines[i])
            lines.insert(i + 1, _line(m.group(1), m.group(2), "traefik.http.routers.%s.middlewares" % name, ref))
    labels = _labels(lines, *_block(lines, service))
    if not any(key == _definition(service) for _i, _n, _q, key, _v in labels):
        i, indent, quote, _key, _value = labels[0]
        lines.insert(i + 1, _line(indent, quote, _definition(service), cidr))
    return "\n".join(lines), sorted(routers)


def restore(text, service):
    """Inverse of `isolate`. Return (new_text, changed)."""
    lines = text.split("\n")
    first, end = _block(lines, service)
    ref = middleware_name(service) + "@docker"
    changed = False
    for i, indent, quote, key, value in sorted(_labels(lines, first, end), reverse=True):
        if key == _definition(service):
            del lines[i]
            changed = True
        elif re.match(r"^traefik\.http\.routers\.[^.]+\.middlewares$", key):
            chain = [x.strip() for x in value.split(",") if x.strip()]
            if ref in chain:
                chain = [x for x in chain if x != ref]
                if chain:
                    lines[i] = _line(indent, quote, key, ",".join(chain))
                else:
                    del lines[i]
                changed = True
    return "\n".join(lines), changed
