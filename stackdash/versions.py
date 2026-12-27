"""Compare a version you run with the affected ranges in security advisories.

The answer is one of three words, and "check" is the honest default:
- "affected": the advisory's range covers your version
- "no":       it does not
- "check":    the advisory or your version is not precise enough to say
"""
from __future__ import annotations

import re
from dataclasses import dataclass

AFFECTED, NO, CHECK = "affected", "no", "check"

_PRE = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 2, "m": 2, "preview": 2, "pre": 2,
        "rc": 3, "cr": 3}
_VERSION = re.compile(r"^\s*(?:v|go|release-)?(\d+(?:\.\d+)*)(.*)$", re.I)
_PRE_TAG = re.compile(r"^[-._]?(dev|alpha|beta|milestone|preview|pre|rc|cr|a|b|m)[-._]?(\d*)(?![a-z])", re.I)
_PATCH_TAG = re.compile(r"^[-_]?(?:p|patch|sp)(\d+)", re.I)  # OpenSSH 9.8p1
_LETTER_TAG = re.compile(r"^([a-z])$", re.I)                 # OpenSSL 1.1.1w


@dataclass(frozen=True)
class Version:
    nums: tuple[int, ...]
    tag: tuple[int, int]  # pre-releases sort before (4, 0), patch letters after it

    def key(self, width: int = 8) -> tuple:
        return (self.nums + (0,) * width)[:max(width, len(self.nums))], self.tag

    def __lt__(self, other: "Version") -> bool:
        return self.key() < other.key()

    def same(self, other: "Version") -> bool:
        return self.key() == other.key()


FINAL = (4, 0)


def parse(text: str | None) -> Version | None:
    m = _VERSION.match(text or "")
    if not m:
        return None
    nums = tuple(int(n) for n in m.group(1).split(".")[:8] if len(n) < 12)
    rest = m.group(2).strip()
    tag = FINAL
    if rest == "-0":  # "1.27.0-0" means every pre-release of 1.27.0 too
        tag = (-1, 0)
    elif pre := _PRE_TAG.match(rest):
        tag = (_PRE[pre.group(1).lower()], int(pre.group(2)[:9] or 0))
    elif patch := _PATCH_TAG.match(rest):
        tag = (5, int(patch.group(1)[:9]))
    elif letter := _LETTER_TAG.match(rest):
        tag = (5, ord(letter.group(1).lower()) - 96)
    return Version(nums, tag) if nums else None


def is_range_of(mine: Version, bound: Version) -> bool:
    """True if `mine` is shorthand for a line the bound sits inside: 3.12 and 3.12.4."""
    n = len(mine.nums)
    return mine.tag == FINAL and len(bound.nums) > n and bound.nums[:n] == mine.nums and any(bound.nums[n:])


def make_range(start: str | None = None, start_incl: bool = True,
               end: str | None = None, end_incl: bool = False, exact: str | None = None) -> dict:
    """The JSON shape ranges are stored in."""
    r: dict = {}
    if exact is not None:
        r["exact"] = exact
    if start:
        r["start"], r["start_incl"] = start, start_incl
    if end:
        r["end"], r["end_incl"] = end, end_incl
    return r


def in_range(mine: Version, r: dict) -> str:
    """Is this version inside one range? An empty range means every version."""
    if "exact" in r:
        e = parse(r["exact"])
        if e is None:
            return CHECK
        if mine.same(e):
            return AFFECTED
        return CHECK if is_range_of(mine, e) else NO
    unsure = False
    if "start" in r:
        s = parse(r["start"])
        if s is None:
            unsure = True
        elif is_range_of(mine, s):
            unsure = True
        elif mine < s or (mine.same(s) and not r.get("start_incl", True)):
            return NO
    if "end" in r:
        end_text, incl = r["end"], r.get("end_incl", False)
        wildcard = re.fullmatch(r"(.+?)\.(?:\*|x)", end_text)
        e = parse(wildcard.group(1) if wildcard else end_text)
        if e is None:
            unsure = True
        elif wildcard and incl:  # "<= 12.*" covers the whole 12 line
            if mine.nums[: len(e.nums)] > e.nums:
                return NO
        elif is_range_of(mine, e):
            unsure = True
        elif e < mine or (mine.same(e) and not incl):
            return NO
    return CHECK if unsure else AFFECTED


def assess(version: str, ranges: list[dict], loose_exact: bool = False) -> str:
    """Check a version against all ranges of one advisory.

    `loose_exact`: vendors sometimes list only the first affected version of each line
    (Grafana lists "13.0.0" and means 13.0.0 and later). A newer version than a lone
    listed one is then "check", not "no"."""
    if not ranges or any(r == {} for r in ranges):
        return AFFECTED if ranges else CHECK
    mine = parse(version)
    if mine is None:
        return CHECK
    results = [in_range(mine, r) for r in ranges]
    if AFFECTED in results:
        return AFFECTED
    if CHECK in results:
        return CHECK
    if loose_exact:
        for r in ranges:
            e = parse(r.get("exact")) if "exact" in r else None
            if e and e < mine:
                return CHECK
    return NO


def fixed_in(version: str, ranges: list[dict]) -> str:
    """First version without the problem for someone on `version`, or "" if not stated."""
    mine = parse(version)
    ends = []
    for r in ranges:
        if "end" not in r or r.get("end_incl") or (e := parse(r["end"])) is None:
            continue
        if mine is None:
            ends.append((e, r["end"]))
        elif mine < e and in_range(mine, r) != NO:
            ends.append((e, r["end"]))
    if mine is None or not ends:
        return ""
    return min(ends, key=lambda x: x[0].key())[1]


_COND = re.compile(r"(<=|>=|<|>|=)\s*([^\s,<>=]+)")


def parse_expression(text: str) -> dict | None:
    """'>= 3.6.0, < 3.11.3' -> range. None if it isn't such an expression."""
    text = (text or "").strip()
    conds = _COND.findall(text)
    if not conds or _COND.sub("", text).strip(" ,"):
        return None
    r: dict = {}
    for op, v in conds:
        if op == "=":
            return make_range(exact=v)
        if op in (">", ">="):
            r["start"], r["start_incl"] = v, op == ">="
        else:
            r["end"], r["end_incl"] = v, op == "<="
    return r
