"""Write NVD CVE records into the knowledge base tables."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from darkwatch.contracts.common import cpe23_components
from darkwatch.kb.models import (
    KbConfigNode,
    KbCpeMatch,
    KbCve,
    KbCvss,
    KbReference,
    KbWeakness,
)
from darkwatch.kb.nvd_models import Cve, parse_cve


def canonical_json(raw: dict[str, Any]) -> str:
    return json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def raw_sha256(raw: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(raw).encode("utf-8")).hexdigest()


def _utc(value: datetime) -> datetime:
    """NVD timestamps have no offset; they are UTC."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _cvss_rows(cve: Cve) -> list[KbCvss]:
    rows = []
    for m in cve.metrics.all():
        rows.append(
            KbCvss(
                version=m.cvss_data.version,
                source=m.source,
                type=m.type,
                vector=m.cvss_data.vector_string,
                base_score=m.cvss_data.base_score,
                base_severity=m.cvss_data.base_severity or m.base_severity,
                exploitability_score=m.exploitability_score,
                impact_score=m.impact_score,
            )
        )
    return rows


def _node_rows(cve: Cve) -> list[KbConfigNode]:
    nodes = []
    for ci, config in enumerate(cve.configurations):
        for ni, node in enumerate(config.nodes):
            row = KbConfigNode(
                config_index=ci,
                config_operator=config.operator,
                config_negate=config.negate,
                node_index=ni,
                operator=node.operator,
                negate=node.negate,
            )
            for mi, match in enumerate(node.cpe_match):
                parts = cpe23_components(match.criteria)
                if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
                    raise ValueError(f"{cve.id}: malformed CPE {match.criteria!r}")
                row.matches.append(
                    KbCpeMatch(
                        cve_id=cve.id,
                        match_index=mi,
                        vulnerable=match.vulnerable,
                        criteria=match.criteria,
                        match_criteria_id=match.match_criteria_id,
                        part=parts[2],
                        vendor=parts[3],
                        product=parts[4],
                        version=parts[5],
                        update=parts[6],
                        target_sw=parts[10],
                        version_start_including=match.version_start_including,
                        version_start_excluding=match.version_start_excluding,
                        version_end_including=match.version_end_including,
                        version_end_excluding=match.version_end_excluding,
                    )
                )
            nodes.append(row)
    return nodes


_WRITE_LOCK = 0x4B42  # "KB"


def lock_for_writing(session: Session) -> None:
    """Wait for any other writer, until this transaction ends. Two that add the same CVE at
    once would otherwise fail. Readers are not affected.
    """
    session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _WRITE_LOCK})


def write_cve(session: Session, raw_cve: dict[str, Any], run_id: int, now: datetime) -> bool:
    """Insert or replace one CVE. Returns False if the stored record is identical."""
    cve = parse_cve(raw_cve)
    digest = raw_sha256(raw_cve)

    existing = session.get(KbCve, cve.id)
    if existing is not None and existing.raw_sha256 == digest:
        return False
    if existing is not None:
        session.delete(existing)
        session.flush()

    row = KbCve(
        cve_id=cve.id,
        source_identifier=cve.source_identifier,
        published=_utc(cve.published),
        last_modified=_utc(cve.last_modified),
        vuln_status=cve.vuln_status,
        description=cve.description_en(),
        cisa_exploit_add=cve.cisa_exploit_add,
        cisa_action_due=cve.cisa_action_due,
        cisa_required_action=cve.cisa_required_action,
        cisa_vulnerability_name=cve.cisa_vulnerability_name,
        raw=raw_cve,
        raw_sha256=digest,
        sync_run_id=run_id,
        synced_at=now,
        cvss=_cvss_rows(cve),
        weaknesses=[
            KbWeakness(cwe_id=d.value, source=w.source, type=w.type)
            for w in cve.weaknesses
            for d in w.description
            if d.lang == "en"
        ],
        references=[KbReference(url=r.url, source=r.source, tags=r.tags) for r in cve.references],
        nodes=_node_rows(cve),
    )
    session.add(row)
    return True
