"""Evaluator: one CPE criterion and one NVD configuration tree at a time."""

from __future__ import annotations

from typing import Any

import pytest

from darkwatch.kb.source import KbConfiguration, KbCveRecord, KbMatch, KbNode
from darkwatch.matching.evaluator import (
    CriterionResult,
    ObservedProduct,
    criterion_matches,
    evaluate_cve,
)

from .conftest import kb_record

APACHE = frozenset({("apache", "http_server")})


def crit(
    product: str = "http_server",
    version: str = "*",
    *,
    vendor: str = "apache",
    part: str = "a",
    update: str = "*",
    edition: str = "*",
    vulnerable: bool = True,
    **bounds: Any,
) -> KbMatch:
    return KbMatch(
        criteria=f"cpe:2.3:{part}:{vendor}:{product}:{version}:{update}:{edition}:*:*:*:*:*",
        match_criteria_id="00000000-0000-4000-8000-000000000abc",
        vulnerable=vulnerable,
        part=part,
        vendor=vendor,
        product=product,
        version=version,
        update=update,
        target_sw="*",
        start_including=bounds.get("si"),
        start_excluding=bounds.get("se"),
        end_including=bounds.get("ei"),
        end_excluding=bounds.get("ee"),
    )


def obs(version: str, products: frozenset[tuple[str, str]] = APACHE) -> ObservedProduct:
    return ObservedProduct(products, version)


M, N, U = CriterionResult.MATCH, CriterionResult.NO_MATCH, CriterionResult.UNDECIDABLE


@pytest.mark.parametrize(
    ("criterion", "version", "expected"),
    [
        (crit(version="2.4.49"), "2.4.49", M),
        (crit(version="2.4.49"), "2.4.50", N),
        (crit(si="2.4.0", ee="2.4.51"), "2.4.49", M),
        (crit(si="2.4.0", ee="2.4.51"), "2.4.51", N),  # end excluded
        (crit(ei="2.4.51"), "2.4.51", M),  # end included
        (crit(se="2.4.49"), "2.4.49", N),  # start excluded
        (crit(si="2.4.49"), "2.4.49", M),
        (crit(si="2.4.50"), "2.4.49", N),
        (crit(), "2.4.49", M),  # "*" with no bounds = every version
        (crit(version="-"), "2.4.49", N),  # "-" = not applicable
        (crit(product="tomcat"), "2.4.49", N),
        (crit(part="o"), "2.4.49", N),
        (crit(ee="2.4.51"), "latest", U),  # cannot compare -> never a match
        (crit(ee="n/a"), "2.4.49", U),
        (crit(version="8.1.2", update="alpha1"), "8.1.2-alpha1", M),
        (crit(version="8.1.2", update="alpha1"), "8.1.2", N),
        (crit(version="8.1.2", update="alpha1"), "8.1.3-alpha1", N),
        (crit(update="rc1"), "8.1.2-rc1", U),
    ],
)
def test_criterion(criterion: KbMatch, version: str, expected: CriterionResult) -> None:
    assert criterion_matches(criterion, obs(version)) is expected


def record(*configurations: KbConfiguration) -> KbCveRecord:
    return kb_record("CVE-2099-0001", configurations)


def conf(*nodes: KbNode, operator: str | None = None, index: int = 0) -> KbConfiguration:
    return KbConfiguration(index=index, operator=operator, negate=False, nodes=nodes)


def node(*matches: KbMatch, operator: str = "OR", negate: bool = False, index: int = 0) -> KbNode:
    return KbNode(index=index, operator=operator, negate=negate, matches=matches)


def test_simple_or_hit_has_no_conditions() -> None:
    ev = evaluate_cve(record(conf(node(crit(ee="2.4.51")))), obs("2.4.49"))
    assert ev.best_hit is not None
    assert ev.best_hit.conditions == ()


def test_and_configuration_records_platform_conditions() -> None:
    windows = crit(product="windows", vendor="microsoft", part="o", vulnerable=False)
    tree = conf(node(crit(ee="2.4.51")), node(windows, index=1), operator="AND")
    hit = evaluate_cve(record(tree), obs("2.4.49")).best_hit
    assert hit is not None
    assert [c.product for c, _ in hit.conditions] == ["windows"]


def test_and_node_records_sibling_criteria() -> None:
    module = crit(product="mod_proxy", vulnerable=False)
    hit = evaluate_cve(record(conf(node(crit(), module, operator="AND"))), obs("2.4.49")).best_hit
    assert hit is not None
    assert [c.product for c, _ in hit.conditions] == ["mod_proxy"]


def test_best_hit_prefers_unconditional() -> None:
    windows = crit(product="windows", vendor="microsoft", part="o", vulnerable=False)
    conditional = conf(node(crit()), node(windows, index=1), operator="AND", index=0)
    plain = conf(node(crit(ee="2.4.51")), index=1)
    ev = evaluate_cve(record(conditional, plain), obs("2.4.49"))
    assert len(ev.hits) == 2
    assert ev.best_hit is not None
    assert ev.best_hit.configuration.index == 1


def test_negated_node_is_not_a_hit() -> None:
    ev = evaluate_cve(record(conf(node(crit(), negate=True))), obs("2.4.49"))
    assert ev.best_hit is None
    assert ev.skipped_negated == 1


def test_non_vulnerable_criterion_alone_is_not_a_hit() -> None:
    ev = evaluate_cve(record(conf(node(crit(vulnerable=False)))), obs("2.4.49"))
    assert ev.best_hit is None


def test_undecidable_is_reported_not_matched() -> None:
    ev = evaluate_cve(record(conf(node(crit(ee="2.4.51")))), obs("2.4.x"))
    assert ev.best_hit is None
    assert len(ev.undecidable) == 1


def test_heartbleed_fixture() -> None:
    from .conftest import fixture_record

    heartbleed = fixture_record("CVE-2014-0160")
    openssl = frozenset({("openssl", "openssl")})
    assert evaluate_cve(heartbleed, obs("1.0.1f", openssl)).best_hit is not None
    assert evaluate_cve(heartbleed, obs("1.0.1", openssl)).best_hit is not None
    assert evaluate_cve(heartbleed, obs("1.0.1g", openssl)).best_hit is None
    assert evaluate_cve(heartbleed, obs("1.0.0", openssl)).best_hit is None


def _record(*nodes: KbNode) -> KbCveRecord:
    return kb_record(
        "CVE-2021-0001",
        tuple(KbConfiguration(i, None, False, (n,)) for i, n in enumerate(nodes)),
    )


def test_unqualified_criterion_beats_an_edition_in_the_same_node() -> None:
    win, any_build = crit(version="2.2.2", edition="win32"), crit(version="2.2.2")
    result = evaluate_cve(_record(KbNode(0, "OR", False, (win, any_build))), obs("2.2.2"))
    assert result.best_hit is not None
    assert result.best_hit.match is any_build
    assert result.alternatives == []  # an unconditional hit needs none


def test_alternatives_are_kept_when_every_hit_is_conditional() -> None:
    win, dev = crit(version="2.2.2", edition="win32"), crit(version="2.2.2", edition="dev")
    node = KbNode(0, "OR", False, (win, win, dev))
    result = evaluate_cve(_record(node), obs("2.2.2"))
    assert result.best_hit is not None
    assert result.best_hit.match is win
    assert [h.match for h in result.alternatives] == [dev]


def test_a_version_range_beats_an_unbounded_criterion() -> None:
    every, bounded = crit(), crit(ee="2.4.0")
    result = evaluate_cve(_record(KbNode(0, "OR", False, (every, bounded))), obs("2.2.2"))
    assert result.best_hit is not None
    assert result.best_hit.match is bounded
