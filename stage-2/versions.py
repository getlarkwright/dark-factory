"""Version grammars and orders of the four ecosystems (stage-2 requirements, Versions).

`key(ecosystem, text)` returns an object that sorts by the ecosystem's order and is equal
exactly for "the same version", or None when `text` is not a version of that ecosystem."""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64
_N = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(r"(?:([0-9]+):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_NUM = re.compile(_N)
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_PAD = (((0,),), 0)


def _plain(text):
    m = _PLAIN.fullmatch(text)
    return tuple(int(p) for p in m.groups()) if m else None


def _wren(text):
    m = _WREN.fullmatch(text)
    if not m:
        return None
    core = tuple(int(n) for n in m.groups()[:3])
    if m[4] is None:
        return core, 1, ()
    ids = []
    for ident in m[4].split("."):
        if ident.isdigit():
            if not _NUM.fullmatch(ident):
                return None
            ids.append((1, int(ident)))
        else:
            ids.append((0, ident))
    return core, 0, tuple(ids)


def _heron(text):
    m = _HERON.fullmatch(text)
    if not m:
        return None
    epoch, release, pre, pre_n, other, other_n = m.groups()
    nums = [int(n) for n in release.split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(nums), _RANK[kind], int(n or 0)


def _cw(ch: str):
    if ch == "~":
        return (-1,)
    if ch == ".":
        return (2,)
    if ch == "+":
        return (3,)
    return (1, ord(ch))


def _part(text: str) -> tuple:
    runs = []
    for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text):
        if letters or digits:
            if len(digits) > 9:
                return None
            runs.append((tuple(_cw(c) for c in letters) + ((0,),), int(digits or 0)))
    while runs and runs[-1] == _PAD:
        runs.pop()
    return tuple(runs)


class CraneKey:
    __slots__ = ("epoch", "up", "rev", "_h")

    def __init__(self, epoch, up, rev):
        self.epoch, self.up, self.rev = epoch, up, rev
        self._h = hash((epoch, up, rev))

    @staticmethod
    def _cmp_parts(a, b) -> int:
        n = max(len(a), len(b))
        for i in range(n):
            x = a[i] if i < len(a) else _PAD
            y = b[i] if i < len(b) else _PAD
            if x != y:
                return -1 if x < y else 1
        return 0

    def _cmp(self, o) -> int:
        if self.epoch != o.epoch:
            return -1 if self.epoch < o.epoch else 1
        c = self._cmp_parts(self.up, o.up)
        return c if c else self._cmp_parts(self.rev, o.rev)

    def __eq__(self, o):
        return self._cmp(o) == 0

    def __lt__(self, o):
        return self._cmp(o) < 0

    def __le__(self, o):
        return self._cmp(o) <= 0

    def __gt__(self, o):
        return self._cmp(o) > 0

    def __ge__(self, o):
        return self._cmp(o) >= 0

    def __hash__(self):
        return self._h


def _crane(text):
    m = _CRANE.fullmatch(text)
    if not m:
        return None
    epoch, up, rev = m.groups()
    if epoch is not None and not _NUM.fullmatch(epoch):
        return None
    up_k = _part(up)
    rev_k = _part(rev if rev is not None else "0")
    if up_k is None or rev_k is None:
        return None
    return CraneKey(int(epoch or 0), up_k, rev_k)


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def key(ecosystem, text):
    if type(ecosystem) is not str or type(text) is not str or ecosystem not in _PARSERS \
            or len(text) > LONGEST or not text.isascii():
        return None
    return _key(ecosystem, text)


@functools.lru_cache(maxsize=200000)
def _key(ecosystem: str, text: str):
    return _PARSERS[ecosystem](text)
