"""VulnKnowledgeSource: the only way matching, CAVIE and scoring read NVD data.

Everything downstream depends on this interface, not on where the data comes
from. LocalKbSource reads the PostgreSQL knowledge base. A live-API source can
be added later without touching the matcher (option C in the EASM plan).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from darkwatch.kb.models import KbConfigNode, KbCpeMatch, KbCve
from darkwatch.kb.snapshot import kb_fingerprint


@dataclass(frozen=True)
class KbMatch:
    criteria: str
    match_criteria_id: str
    vulnerable: bool
    part: str
    vendor: str
    product: str
    version: str
    update: str
    target_sw: str
    start_including: str | None
    start_excluding: str | None
    end_including: str | None
    end_excluding: str | None


@dataclass(frozen=True)
class KbNode:
    index: int
    operator: str
    negate: bool
    matches: tuple[KbMatch, ...]


@dataclass(frozen=True)
class KbConfiguration:
    index: int
    operator: str | None
    negate: bool
    nodes: tuple[KbNode, ...]


@dataclass(frozen=True)
class KbCvssRecord:
    version: str
    source: str
    type: str
    vector: str
    base_score: float
    base_severity: str | None


@dataclass(frozen=True)
class KbReferenceRecord:
    url: str
    source: str | None
    tags: tuple[str, ...]


@dataclass(frozen=True)
class KbCveRecord:
    cve_id: str
    vuln_status: str
    published: datetime
    last_modified: datetime
    description: str
    configurations: tuple[KbConfiguration, ...]
    cvss: tuple[KbCvssRecord, ...]
    cwe_ids: tuple[str, ...]
    references: tuple[KbReferenceRecord, ...]
    cisa_exploit_add: date | None
    cisa_required_action: str | None


class VulnKnowledgeSource(Protocol):
    @property
    def snapshot_id(self) -> str: ...

    def cves_for_product(self, vendor: str, product: str) -> list[KbCveRecord]:
        """CVEs with at least one VULNERABLE criterion for exactly this vendor/product."""
        ...

    def get_cve(self, cve_id: str) -> KbCveRecord | None: ...


def _record(row: KbCve) -> KbCveRecord:
    configs: dict[int, list[KbConfigNode]] = {}
    for node in row.nodes:
        configs.setdefault(node.config_index, []).append(node)
    configurations = []
    for ci in sorted(configs):
        nodes = sorted(configs[ci], key=lambda n: n.node_index)
        configurations.append(
            KbConfiguration(
                index=ci,
                operator=nodes[0].config_operator,
                negate=nodes[0].config_negate,
                nodes=tuple(
                    KbNode(
                        index=n.node_index,
                        operator=n.operator,
                        negate=n.negate,
                        matches=tuple(
                            KbMatch(
                                criteria=m.criteria,
                                match_criteria_id=m.match_criteria_id,
                                vulnerable=m.vulnerable,
                                part=m.part,
                                vendor=m.vendor,
                                product=m.product,
                                version=m.version,
                                update=m.update,
                                target_sw=m.target_sw,
                                start_including=m.version_start_including,
                                start_excluding=m.version_start_excluding,
                                end_including=m.version_end_including,
                                end_excluding=m.version_end_excluding,
                            )
                            for m in n.matches
                        ),
                    )
                    for n in nodes
                ),
            )
        )
    return KbCveRecord(
        cve_id=row.cve_id,
        vuln_status=row.vuln_status,
        published=row.published,
        last_modified=row.last_modified,
        description=row.description,
        configurations=tuple(configurations),
        cvss=tuple(
            KbCvssRecord(c.version, c.source, c.type, c.vector, c.base_score, c.base_severity)
            for c in row.cvss
        ),
        cwe_ids=tuple(dict.fromkeys(w.cwe_id for w in row.weaknesses)),
        references=tuple(
            KbReferenceRecord(r.url, r.source, tuple(r.tags or ())) for r in row.references
        ),
        cisa_exploit_add=row.cisa_exploit_add,
        cisa_required_action=row.cisa_required_action,
    )


_LOAD = (
    selectinload(KbCve.nodes).selectinload(KbConfigNode.matches),
    selectinload(KbCve.cvss),
    selectinload(KbCve.weaknesses),
    selectinload(KbCve.references),
)


class LocalKbSource:
    """Reads the local PostgreSQL knowledge base."""

    def __init__(self, session: Session) -> None:
        self._session = session
        self._snapshot_id = kb_fingerprint(session)

    @property
    def snapshot_id(self) -> str:
        return self._snapshot_id

    def cves_for_product(self, vendor: str, product: str) -> list[KbCveRecord]:
        ids = (
            select(KbCpeMatch.cve_id)
            .where(
                KbCpeMatch.vendor == vendor,
                KbCpeMatch.product == product,
                KbCpeMatch.vulnerable.is_(True),
            )
            .distinct()
        )
        rows = self._session.scalars(
            select(KbCve).where(KbCve.cve_id.in_(ids)).options(*_LOAD).order_by(KbCve.cve_id)
        )
        return [_record(r) for r in rows]

    def get_cve(self, cve_id: str) -> KbCveRecord | None:
        row = self._session.scalar(select(KbCve).where(KbCve.cve_id == cve_id).options(*_LOAD))
        return _record(row) if row else None
