from __future__ import annotations

import copy

import pytest
from sqlalchemy import func, insert, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from darkwatch.kb import LocalKbSource
from darkwatch.kb.models import Base, KbConfigNode, KbCpeMatch, KbCve, KbCvss, KbReference
from darkwatch.kb.store import write_cve
from tests.kb.conftest import ALL_FIXTURE_IDS, NOW, load_raw_cve, needs_db

pytestmark = needs_db


def _load_all(session: Session, run_id: int) -> None:
    for cve_id in ALL_FIXTURE_IDS:
        write_cve(session, load_raw_cve(cve_id), run_id, NOW)
    session.commit()


def _count(session: Session, model: type) -> int:
    return session.scalar(select(func.count()).select_from(model)) or 0


def test_write_stores_children(session: Session, run_id: int) -> None:
    assert write_cve(session, load_raw_cve("CVE-2021-41773"), run_id, NOW)
    session.commit()
    row = session.get(KbCve, "CVE-2021-41773")
    assert row is not None
    assert row.published.tzinfo is not None
    assert any(c.version == "3.1" and c.type == "Primary" for c in row.cvss)
    assert row.cisa_exploit_add is not None
    assert {"CWE-22"} <= {w.cwe_id for w in row.weaknesses}
    assert row.references


def test_rewriting_identical_record_is_a_no_op(session: Session, run_id: int) -> None:
    raw = load_raw_cve("CVE-2021-41773")
    assert write_cve(session, raw, run_id, NOW)
    session.commit()
    before = _count(session, KbCpeMatch)
    assert not write_cve(session, copy.deepcopy(raw), run_id, NOW)
    session.commit()
    assert _count(session, KbCpeMatch) == before


def test_nothing_is_stored_twice(session: Session, run_id: int) -> None:
    raw = copy.deepcopy(load_raw_cve("CVE-2021-23017"))
    write_cve(session, raw, run_id, NOW)
    session.commit()
    counts = [session.scalar(select(func.count()).select_from(t)) for t in (KbReference, KbCvss)]

    link = raw["references"][0]
    raw["references"].append({**link, "source": "another publisher", "tags": ["Extra"]})
    for metrics in raw["metrics"].values():
        metrics.append(metrics[0])
    assert write_cve(session, raw, run_id, NOW)
    assert not write_cve(session, raw, run_id, NOW)
    session.commit()

    assert session.scalar(select(func.count()).select_from(KbCve)) == 1
    assert counts == [
        session.scalar(select(func.count()).select_from(t)) for t in (KbReference, KbCvss)
    ]
    stored = session.scalars(select(KbReference).where(KbReference.url == link["url"])).one()
    assert (stored.source, stored.tags) == (link["source"], [*link.get("tags", []), "Extra"])


@pytest.mark.parametrize("model", [KbCve, KbReference, KbCvss])
def test_the_database_refuses_a_copy(session: Session, run_id: int, model: type[Base]) -> None:
    write_cve(session, load_raw_cve("CVE-2021-23017"), run_id, NOW)
    session.commit()
    row = session.scalars(select(model)).first()
    values = {c.key: getattr(row, c.key) for c in inspect(model).column_attrs if c.key != "id"}
    with pytest.raises(IntegrityError, match="duplicate key"):
        session.execute(insert(model).values(**values))


def test_changed_record_replaces_children(session: Session, run_id: int) -> None:
    raw = load_raw_cve("CVE-2021-41773")
    write_cve(session, raw, run_id, NOW)
    session.commit()
    changed = copy.deepcopy(raw)
    changed["references"] = changed["references"][:1]
    changed["lastModified"] = "2026-12-01T00:00:00.000"
    assert write_cve(session, changed, run_id, NOW)
    session.commit()
    assert _count(session, KbReference) == 1
    assert _count(session, KbCve) == 1
    nodes = _count(session, KbConfigNode)
    assert nodes == sum(len(c["nodes"]) for c in raw["configurations"])
    assert _count(session, KbCvss) == len(
        [m for ms in raw["metrics"].values() if isinstance(ms, list) for m in ms if "cvssData" in m]
    )


def test_cves_for_product_uses_exact_vendor_and_product(session: Session, run_id: int) -> None:
    _load_all(session, run_id)
    kb = LocalKbSource(session)

    apache = {r.cve_id for r in kb.cves_for_product("apache", "http_server")}
    assert {"CVE-2021-41773", "CVE-2021-42013"} <= apache
    assert "CVE-2014-0160" not in apache

    # NVD files this nginx CVE under f5:nginx; Vers says nginx:nginx.
    assert "CVE-2021-23017" in {r.cve_id for r in kb.cves_for_product("f5", "nginx")}
    assert "CVE-2021-23017" not in {r.cve_id for r in kb.cves_for_product("nginx", "nginx")}

    assert "CVE-2014-0160" in {r.cve_id for r in kb.cves_for_product("openssl", "openssl")}


def test_platform_only_product_is_not_a_candidate(session: Session, run_id: int) -> None:
    _load_all(session, run_id)
    kb = LocalKbSource(session)
    # In Heartbleed's AND configurations this hardware CPE is a non-vulnerable platform.
    assert kb.cves_for_product("siemens", "application_processing_engine") == []


def test_record_keeps_configuration_tree(session: Session, run_id: int) -> None:
    _load_all(session, run_id)
    record = LocalKbSource(session).get_cve("CVE-2014-0160")
    assert record is not None
    raw = load_raw_cve("CVE-2014-0160")
    assert len(record.configurations) == len(raw["configurations"])
    for conf, raw_conf in zip(record.configurations, raw["configurations"], strict=True):
        assert conf.operator == raw_conf.get("operator")
        assert [n.operator for n in conf.nodes] == [n["operator"] for n in raw_conf["nodes"]]
        for node, raw_node in zip(conf.nodes, raw_conf["nodes"], strict=True):
            assert [m.criteria for m in node.matches] == [
                m["criteria"] for m in raw_node["cpeMatch"]
            ]
    ranged = [
        m
        for c in record.configurations
        for n in c.nodes
        for m in n.matches
        if m.vendor == "openssl" and m.start_including == "1.0.1"
    ]
    assert ranged
    assert ranged[0].end_excluding == "1.0.1g"
    assert record.cisa_exploit_add is not None
    assert "CWE-125" in record.cwe_ids


def test_unknown_cve_returns_none(session: Session, run_id: int) -> None:
    assert LocalKbSource(session).get_cve("CVE-1999-0001") is None


def test_snapshot_id_changes_when_data_changes(session: Session, run_id: int) -> None:
    write_cve(session, load_raw_cve("CVE-2021-41773"), run_id, NOW)
    session.commit()
    first = LocalKbSource(session).snapshot_id
    write_cve(session, load_raw_cve("CVE-2021-42013"), run_id, NOW)
    session.commit()
    assert LocalKbSource(session).snapshot_id != first
