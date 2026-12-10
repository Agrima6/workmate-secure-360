"""Tolerant version parsing/comparison. Real-world version strings are messy
("21.07", "116.0.5845.188", "17.0.2+8", "2.14.1-beta"), so we compare the
leading dotted numeric parts only."""
import re

_NUM = re.compile(r"\d+")


def parse(v):
    if not v:
        return ()
    head = re.split(r"[-+_ ]", str(v).strip(), 1)[0]
    parts = [int(x) for x in _NUM.findall(head)]
    return tuple(parts)


def cmp(a, b):
    pa, pb = list(parse(a)), list(parse(b))
    n = max(len(pa), len(pb))
    pa += [0] * (n - len(pa))
    pb += [0] * (n - len(pb))
    return (pa > pb) - (pa < pb)


def in_range(version, r):
    """r keys: start (inclusive), end_excl, end_incl — all optional."""
    if not parse(version):
        return False
    if r.get("start") and cmp(version, r["start"]) < 0:
        return False
    if r.get("end_excl") and cmp(version, r["end_excl"]) >= 0:
        return False
    if r.get("end_incl") and cmp(version, r["end_incl"]) > 0:
        return False
    return True
