"""Version comparison for NVD version strings.

Why not `packaging.version`? It implements PEP 440 and rejects common NVD
versions such as OpenSSL's `1.1.1k` or `0.9.8m`. NVD itself defines no
ordering, so this module documents the rules we use and tests them against
the real bounds in the knowledge base.

Rules
-----
1. A version is split into segments at `.`, `-`, `_` and `+`, and each segment
   is split again where digits and letters meet: `1.0.1g` -> 1, 0, 1, "g";
   `2.0b10` -> 2, 0, "b", 10; `9.5.0-rc1` -> 9, 5, 0, "rc", 1.
2. Numbers compare numerically (`2.4.10` > `2.4.9`).
3. Pre-release words sort BEFORE the release they precede:
   dev < alpha (a) < beta (b) < milestone (m) < pre (preview) < rc (cr) < release.
   So `9.5.0-rc1` < `9.5.0`, and `2.0b10` < `2.0`. The single letters a, b and m
   are pre-release markers only when a number follows them in the same segment
   (`1.0a1`, `2.0b10`); a trailing letter is a post-release (`1.0.1a`, OpenSSL).
4. Any other letters are post-release markers and sort AFTER the plain
   release, alphabetically: `1.0.1` < `1.0.1a` < `1.0.1g` (OpenSSL letter
   releases, `p1`/`patch1` patch levels).
5. Missing trailing parts count as zero: `1.0` == `1.0.0`.
6. At the same position: pre-release word < (nothing) < number < other word.
   So `1.0.beta` < `1.0` < `1.0.1` < `1.0.a`-style post markers. Mixed cases
   like `1.0.1k` vs `1.0.1.1` are rare in NVD and are ordered by this rule.

`*`, `-`, empty strings, strings with no digit and wildcard segments (`2.4.x`)
are not versions and raise UncomparableVersionError; callers must treat that as
"cannot decide", never as a match or non-match.
"""

from __future__ import annotations

import re
from functools import total_ordering

PRERELEASE_RANK = {
    "dev": 0,
    "snapshot": 0,
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "milestone": 3,
    "m": 3,
    "pre": 4,
    "preview": 4,
    "rc": 5,
    "cr": 5,
}

_SEP = re.compile(r"[._\-+]")
_TOKEN = re.compile(r"\d+|[a-z]+")
_VALID = re.compile(r"^[0-9A-Za-z._\-+]+$")


# Single letters are pre-release markers only when a number follows in the same
# segment (2.0b10, 1.0a1). On their own they are OpenSSL-style letter releases
# (1.0.1a, 1.0.1b), which come AFTER 1.0.1.
_SHORT_PRERELEASE = frozenset({"a", "b", "m"})
_WILDCARD_SEGMENTS = frozenset({"x", "*"})


def _is_prerelease(tok: str, following: str | None) -> bool:
    if tok not in PRERELEASE_RANK:
        return False
    if tok in _SHORT_PRERELEASE:
        return following is not None and following.isdigit()
    return True


class UncomparableVersionError(ValueError):
    """The string is not a version we can order."""


# Token kinds, in the order used when a number meets a word at one position.
_PRE, _NUM, _POST = 0, 2, 3
_END = 1  # "nothing here": after a pre-release word, before numbers and post words


def _tokens(version: str) -> tuple[tuple[int, int | str], ...]:
    raw = version.strip()
    if not raw or raw in ("*", "-") or not _VALID.match(raw) or not any(c.isdigit() for c in raw):
        raise UncomparableVersionError(f"not a comparable version: {version!r}")
    out: list[tuple[int, int | str]] = []
    for segment in _SEP.split(raw.lower()):
        if segment in _WILDCARD_SEGMENTS:
            raise UncomparableVersionError(f"version contains a wildcard: {version!r}")
        toks = _TOKEN.findall(segment)
        for i, tok in enumerate(toks):
            if tok.isdigit():
                out.append((_NUM, int(tok)))
            elif _is_prerelease(tok, toks[i + 1] if i + 1 < len(toks) else None):
                out.append((_PRE, PRERELEASE_RANK[tok]))
            else:
                out.append((_POST, tok))
    # Trailing zeros do not change the version: 1.0.0 == 1.0
    while len(out) > 1 and out[-1] == (_NUM, 0):
        out.pop()
    return tuple(out)


def _cmp_token(a: tuple[int, int | str], b: tuple[int, int | str]) -> int:
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    av, bv = a[1], b[1]
    if av == bv:
        return 0
    return -1 if av < bv else 1  # type: ignore[operator]  # same kind => same type


def compare(a: str, b: str) -> int:
    """Return -1, 0 or 1. Raises UncomparableVersionError."""
    ta, tb = _tokens(a), _tokens(b)
    end = (_END, 0)
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else end
        y = tb[i] if i < len(tb) else end
        # A missing part compared with a number behaves like 0.
        if x == end and y[0] == _NUM:
            x = (_NUM, 0)
        if y == end and x[0] == _NUM:
            y = (_NUM, 0)
        c = _cmp_token(x, y)
        if c:
            return c
    return 0


def is_comparable(version: str) -> bool:
    try:
        _tokens(version)
    except UncomparableVersionError:
        return False
    return True


_SPAN = re.compile(r"(\S+) - (\S+)|(\d+(?:\.\d+)*)-(\d+(?:\.\d+)*)")


def version_span(text: str) -> tuple[str, str] | None:
    """Both ends of "5.0.1 - 5.0.2" or "7.50-7.59", or None if it is not such a range."""
    m = _SPAN.fullmatch(text.strip())
    if m is None:
        return None
    low, high = (m[1], m[2]) if m[1] else (m[3], m[4])
    if not (is_comparable(low) and is_comparable(high)) or compare(low, high) > 0:
        return None
    return low, high


@total_ordering
class Version:
    """Convenience wrapper so versions can be sorted and compared with < and ==."""

    __slots__ = ("raw",)

    def __init__(self, raw: str) -> None:
        _tokens(raw)
        self.raw = raw

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return compare(self.raw, other.raw) == 0

    def __lt__(self, other: Version) -> bool:
        return compare(self.raw, other.raw) < 0

    def __hash__(self) -> int:
        return hash(_tokens(self.raw))

    def __repr__(self) -> str:
        return f"Version({self.raw!r})"
