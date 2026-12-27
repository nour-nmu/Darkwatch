"""Version comparator: documented rules, real NVD bounds, and ordering properties."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from darkwatch.matching.version import (
    UncomparableVersionError,
    Version,
    compare,
    is_comparable,
    version_span,
)


@pytest.mark.parametrize(
    ("smaller", "larger"),
    [
        ("2.4.9", "2.4.10"),  # numeric, not lexical
        ("1.0.1", "1.0.1a"),  # OpenSSL letter releases come after the plain release
        ("1.0.1f", "1.0.1g"),
        ("1.1.1j", "1.1.1k"),
        ("9.5.0-rc1", "9.5.0"),  # pre-releases come before the release
        ("2.0b10", "2.0"),
        ("1.0a1", "1.0"),  # a single letter followed by a number is a pre-release
        ("1.0.1", "1.0.1b"),  # a trailing single letter is an OpenSSL letter release
        ("1.0-alpha", "1.0-beta"),
        ("1.0-beta2", "1.0-rc1"),
        ("1.0-dev", "1.0-alpha"),
        ("1.0", "1.0.1"),
        ("8.1.2", "8.1.10"),
        ("7.4.33", "8.0.0"),
        ("1.18.0", "1.20.1"),
        ("4.2.0", "4.2.0.1"),
    ],
)
def test_ordering(smaller: str, larger: str) -> None:
    assert compare(smaller, larger) == -1
    assert compare(larger, smaller) == 1


@pytest.mark.parametrize(
    ("a", "b"),
    [("1.0", "1.0.0"), ("2.4.49", "2.4.49"), ("1.0.1G", "1.0.1g"), ("1_2_3", "1.2.3")],
)
def test_equal(a: str, b: str) -> None:
    assert compare(a, b) == 0
    assert Version(a) == Version(b)
    assert hash(Version(a)) == hash(Version(b))


@pytest.mark.parametrize("bad", ["*", "-", "", "  ", "latest", "1.0 beta", "1.0/2", "2.4.x", "2.*"])
def test_not_versions_raise(bad: str) -> None:
    assert not is_comparable(bad)
    with pytest.raises(UncomparableVersionError):
        compare(bad, "1.0")
    with pytest.raises(UncomparableVersionError):
        Version(bad)


def test_heartbleed_bounds() -> None:
    """CVE-2014-0160: openssl >= 1.0.1 and < 1.0.1g (real NVD bounds)."""
    inside = [v for v in ("1.0.1", "1.0.1a", "1.0.1f") if compare(v, "1.0.1") >= 0]
    assert inside == ["1.0.1", "1.0.1a", "1.0.1f"]
    assert all(compare(v, "1.0.1g") < 0 for v in inside)
    assert compare("1.0.1g", "1.0.1g") == 0  # end is excluded, so 1.0.1g is fixed
    assert compare("1.0.0z", "1.0.1") < 0


def test_sorting() -> None:
    raw = ["1.0.1g", "1.0.1", "1.0.0", "1.0.1-beta1", "1.0.2", "1.0.1a"]
    assert [v.raw for v in sorted(map(Version, raw))] == [
        "1.0.0",
        "1.0.1-beta1",
        "1.0.1",
        "1.0.1a",
        "1.0.1g",
        "1.0.2",
    ]


_segment = st.one_of(
    st.integers(min_value=0, max_value=30).map(str),
    st.sampled_from(["a", "b", "g", "rc1", "beta2", "alpha", "p1", "dev"]),
)
versions = st.lists(_segment, min_size=1, max_size=5).map(lambda parts: "1." + ".".join(parts))


@given(versions, versions)
def test_antisymmetric(a: str, b: str) -> None:
    assert compare(a, b) == -compare(b, a)


@given(versions, versions, versions)
def test_transitive(a: str, b: str, c: str) -> None:
    if compare(a, b) <= 0 and compare(b, c) <= 0:
        assert compare(a, c) <= 0


@given(versions)
def test_reflexive(a: str) -> None:
    assert compare(a, a) == 0


@pytest.mark.parametrize(
    ("text", "ends"),
    [
        ("5.0.1 - 5.0.2", ("5.0.1", "5.0.2")),
        ("7.50-7.59", ("7.50", "7.59")),
        ("5.0.9 - 5.0.10", ("5.0.9", "5.0.10")),
        ("5.0.2 - 5.0.1", None),
        ("5.0.1", None),
        ("9.5.0-rc1", None),
        ("2.4.x - 2.4.9", None),
    ],
)
def test_version_span(text: str, ends: tuple[str, str] | None) -> None:
    assert version_span(text) == ends
