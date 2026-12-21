"""Independent version grammars/orders for the four ecosystems, written from the stage-2 text only."""
import re

NUM = r"(?:0|[1-9][0-9]{0,8})"
_IDENT = r"[0-9A-Za-z-]+"
WREN = re.compile(rf"^({NUM})\.({NUM})\.({NUM})(?:-({_IDENT}(?:\.{_IDENT})*))?(?:\+({_IDENT}(?:\.{_IDENT})*))?\Z")
HERON = re.compile(rf"^(?:({NUM})!)?({NUM}(?:\.{NUM}){{0,4}})(?:(a|b|rc)({NUM})|\.(post|dev)({NUM}))?\Z")
CRANE = re.compile(r"^(?:(" + NUM + r"):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z")
PLAIN = re.compile(rf"^({NUM})\.({NUM})\.({NUM})\Z")


def _digits_ok(s):   # crane: a digit run is at most 9 digits (leading zeros allowed)
    return all(len(m) <= 9 for m in re.findall(r"[0-9]+", s))


def valid(eco, v):
    if not isinstance(v, str) or len(v) > 64:
        return False
    if eco == "plain":
        return bool(PLAIN.match(v))
    if eco == "wren":
        m = WREN.match(v)
        if not m:
            return False
        pre = m.group(4)
        if pre:
            for i in pre.split("."):
                if i.isdigit() and not re.fullmatch(NUM, i):
                    return False
        return True
    if eco == "heron":
        return bool(HERON.match(v))
    if eco == "crane":
        m = CRANE.match(v)
        return bool(m) and _digits_ok(m.group(2)) and (m.group(3) is None or _digits_ok(m.group(3)))
    raise ValueError(eco)


HRANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _cw(c):
    return -1 if c == "~" else (1000 + ord(c) if c.isalpha() else (5000 if c == "." else 6000))


def _runs(s):
    out = []
    for nd, d in re.findall(r"([^0-9]*)([0-9]*)", s):
        if nd == "" and d == "" :
            continue
        out.append((tuple(_cw(c) for c in nd) + (0,), int(d) if d else 0))
    return out


def _cmp_part(a, b):
    ra, rb = _runs(a), _runs(b)
    n = max(len(ra), len(rb))
    pad = ((0,), 0)
    ra += [pad] * (n - len(ra)); rb += [pad] * (n - len(rb))
    return (ra > rb) - (ra < rb)


class CraneKey:
    def __init__(s, v):
        m = CRANE.match(v)
        s.epoch = int(m.group(1) or 0); s.up = m.group(2); s.rev = m.group(3) or "0"
    def _c(s, o):
        if s.epoch != o.epoch: return (s.epoch > o.epoch) - (s.epoch < o.epoch)
        c = _cmp_part(s.up, o.up)
        return c if c else _cmp_part(s.rev, o.rev)
    def __lt__(s, o): return s._c(o) < 0
    def __gt__(s, o): return s._c(o) > 0
    def __eq__(s, o): return s._c(o) == 0
    def __le__(s, o): return s._c(o) <= 0
    def __ge__(s, o): return s._c(o) >= 0
    def __hash__(s): return 0


def key(eco, v):
    if eco == "plain":
        return tuple(int(x) for x in v.split("."))
    if eco == "wren":
        m = WREN.match(v)
        maj, mi, pa, pre = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)
        if pre is None:
            return (maj, mi, pa, (1,))
        ids = tuple((1, int(i), "") if i.isdigit() else (0, 0, i) for i in pre.split("."))   # a numeric identifier is NEWER than an alphanumeric one
        return (maj, mi, pa, (0, ids))
    if eco == "heron":
        m = HERON.match(v)
        epoch = int(m.group(1) or 0)
        rel = [int(x) for x in m.group(2).split(".")]
        rel += [0] * (5 - len(rel))
        if m.group(3):
            r, n = HRANK[m.group(3)], int(m.group(4))
        elif m.group(5):
            r, n = HRANK[m.group(5)], int(m.group(6))
        else:
            r, n = HRANK[None], 0
        return (epoch, tuple(rel), r, n)
    if eco == "crane":
        return CraneKey(v)
    raise ValueError(eco)


def cmp(eco, a, b):
    ka, kb = key(eco, a), key(eco, b)
    return (ka > kb) - (ka < kb)


# strictly ascending chains
CHAINS = {
    "plain": ["0.0.0", "0.0.9", "0.1.0", "0.9.0", "0.10.0", "1.0.0", "1.9.0", "1.10.0", "2.0.0", "10.0.0", "100.0.0"],
    "wren": ["1.0.0-1a", "1.0.0-Z", "1.0.0-a", "1.0.0-a.b", "1.0.0-a.0", "1.0.0-a.1", "1.0.0-a.10", "1.0.0-a-", "1.0.0-b", "1.0.0-beta.2",
             "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0-0", "1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0", "1.0.1-0", "1.0.1", "1.1.0", "2.0.0", "10.0.0"],
    "heron": ["0.9", "1.0.dev5", "1.0a0", "1.0a1", "1.0a10", "1.0b0", "1.0rc0", "1.0rc1", "1.0", "1.0.post0", "1.0.post1", "1.0.0.1",
              "1.1.dev0", "1.1", "2", "10", "1!0", "1!0.1", "2!0"],
    "crane": ["1.0~~", "1.0~", "1.0", "1.0A", "1.0a", "1.0b", "1.0.1", "1.0+1", "1.1", "1.1-1", "1.1-1.1", "1.1-2", "1.1-10", "1.2", "1.10",
              "2", "1:0", "1:0.1", "2:0"],
}
# groups of different texts that are the same version
SAME = {
    "plain": [],
    "wren": [["1.0.0", "1.0.0+x", "1.0.0+y.2"], ["1.0.0-rc.1+a", "1.0.0-rc.1+b", "1.0.0-rc.1"]],
    "heron": [["1.0", "1.0.0", "1.0.0.0.0", "0!1.0"], ["1.0rc1", "1.0.0rc1"], ["1.0.post0", "1.0.0.post0"]],
    "crane": [["1.1", "1.1-0", "0:1.1", "1.01", "1.1-00", "001.1"], ["1a", "1a0"]],
}
VALID = {
    "plain": ["0.0.0", "1.2.3", "10.20.30", "999999999.999999999.999999999"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0", "1.0.0-0", "1.0.0-alpha-1", "1.0.0-a.b.c", "1.0.0+001",
             "1.0.0-0.3.7", "1.0.0+a-b.C", "1.0.0-0a", "1.0.0-x.7.z.92", "1.0.0--", "1.0.0-rc.999999999"],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "0!1", "1.2.3.4.5", "1a0", "1b2", "2.0a1", "0", "10",
              "999999999!999999999.999999999.999999999.999999999.999999999", "1.0.post0", "1.0.dev0", "0a0"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0", "1", "1a", "1~", "1.2~~", "0:1", "1-0", "1.2.3-1.2", "10:1.0",
              "0001", "123456789", "1.123456789", "1-123456789", "1.0+dfsg~1-2ubuntu1.3", "0:0", "1.A", "1+", "1.", "1~-~"],
}
INVALID = {
    "plain": ["", "1.2", "1", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.x", "v1.2.3", " 1.2.3", "1.2.3 ", "1.2.3-rc1", "1.2.3+b",
              "1234567890.0.0", "-1.0.0", "1..3", ".1.2", "1.2.", "1.2.3\n", "1!2.3", "1.2.3a"],
    "wren": ["", "1.4", "01.4.0", "1.4.0-", "1.4.0+", "1.4.0-rc..2", "1.4.0-01", "1.4.0-rc.", "1.4.0-ré", "1.4.0-rc_1", "1.4.0+a..b",
             "v1.4.0", "1.4.0-1.02", "1.4.0 ", "1.4.0-rc+", "1.4.0+exp+7", ".1.4.0", "1.4.0.1", "1234567890.0.0", "1.4.0-rc.2.", "1.4.0-.rc",
             "1.4.0-1234567890", "1.4.0+a b", "1.4.0-rc.01", "1.4.0\n"],
    "heron": ["", "1.2.3.4.5.6", "!1", "1!", "1!!2", "01.2", "1.02", "1.2c1", "2.0rc", "2.0.post", "2.0.dev", "2.0.rc1", "2.0-post1",
              "2.0a1b2", "2.0.post1.dev2", "1.2+local", "1.2.", ".1", "v1.0", "2.0RC1", "1!2!3", "-1!2", "1:2", "2.0 post1", "1.2a01",
              "2.0.post01", "1234567890", "1.0.1234567890", "1.0a1234567890", "1.0.0.0.0.0", "1.2.post", "01!2", "a1", "1.0.POST1", "1..2"],
    "crane": ["", "a1", ".1", "-1", "1:", ":1", "1:2:3", "1-", "1_2", "1 2", "1.2-3-4", "x:1", "01:1", "1234567890", "1.1234567890",
              "1-1234567890", "~1", "1.2\n", "1:-1", "-", "é1", "1/2", "1,2", "1.2@3", "1.2-3!", "1!2"],
}


def exact(eco, n):
    """a valid version of exactly n characters"""
    if eco == "crane": return "1." + "a" * (n - 2)
    if eco == "wren": return "1.0.0-" + "a" * (n - 6)
    if eco == "heron": return "123456789!123456789.123456789.123456789.123456789.123456789rc" + "1" * (n - 61)
    raise ValueError


if __name__ == "__main__":
    bad = 0
    for e, ch in CHAINS.items():
        for v in ch:
            if not valid(e, v): print("chain invalid", e, v); bad += 1
        for a, b in zip(ch, ch[1:]):
            if cmp(e, a, b) != -1: print("chain not ascending", e, a, b); bad += 1
        for i in range(len(ch)):
            for j in range(i + 1, len(ch)):
                if cmp(e, ch[i], ch[j]) != -1: print("chain pair", e, ch[i], ch[j]); bad += 1
    for e, gs in SAME.items():
        for g in gs:
            for v in g:
                if not valid(e, v): print("same invalid", e, v); bad += 1
                if cmp(e, g[0], v) != 0: print("not same", e, g[0], v); bad += 1
    for e in VALID:
        for v in VALID[e]:
            if not valid(e, v): print("VALID rejected", e, repr(v)); bad += 1
        for v in INVALID[e]:
            if valid(e, v): print("INVALID accepted", e, repr(v)); bad += 1
    for e in ("crane", "wren", "heron"):
        assert len(exact(e, 64)) == 64 and valid(e, exact(e, 64)), e
        assert not valid(e, exact(e, 65)), e
    print("self-check problems:", bad)
