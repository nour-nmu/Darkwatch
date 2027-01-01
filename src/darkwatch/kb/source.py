"""VulnKnowledgeSource: the only way matching, CAVIE and scoring read NVD data.

Everything downstream depends on this interface, not on where the data comes
from. LocalKbSource reads the PostgreSQL knowledge base. A live-API source can
be added later without touching the matcher (option C in the EASM plan).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from darkwatch.contracts.common import cpe23_components
from darkwatch.kb.catalog import catalog_pairs
from darkwatch.kb.epss import Epss, EpssScores, current_day
from darkwatch.kb.models import KbConfigNode, KbCpeMatch, KbCve, KbEpss
from darkwatch.kb.nvd_models import parse_cve
from darkwatch.kb.runs import complete_until, data_as_of
from darkwatch.kb.setup import NeededSetup, setup_digests, stored_setups
from darkwatch.kb.snapshot import fingerprint, kb_fingerprint
from darkwatch.kb.store import raw_sha256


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
    setup: NeededSetup | None = None  # from the CVE Program, NVD does not have it


class VulnKnowledgeSource(Protocol):
    @property
    def snapshot_id(self) -> str: ...

    @property
    def as_of(self) -> datetime | None:
        """When the NVD data was read, if recorded."""
        ...

    @property
    def covered(self) -> frozenset[tuple[str, str]]:
        """Each NVD vendor:product whose CVEs were all read. Others are here by chance."""
        ...

    def cves_for_product(self, vendor: str, product: str) -> list[KbCveRecord]:
        """CVEs with at least one VULNERABLE criterion for exactly this vendor/product."""
        ...

    def get_cve(self, cve_id: str) -> KbCveRecord | None: ...

    def epss(self, cve_id: str) -> Epss | None:
        """The chance that attackers use it soon, if we have the scores."""
        ...


def _record(row: KbCve, setup: NeededSetup | None) -> KbCveRecord:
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
        setup=setup,
    )


_LOAD = (
    selectinload(KbCve.nodes).selectinload(KbConfigNode.matches),
    selectinload(KbCve.cvss),
    selectinload(KbCve.weaknesses),
    selectinload(KbCve.references),
)


class LocalKbSource:
    """Reads the local PostgreSQL knowledge base.

    Records are kept once read: matching, CAVIE, scoring and the report all ask
    for the same CVEs, and one assessment must see one state of the KB.
    """

    def __init__(self, session: Session, on_demand: Iterable[tuple[str, str]] = ()) -> None:
        """`on_demand`: products outside the catalog that were read for this assessment."""
        on_demand = frozenset(on_demand)
        self._session = session
        self._snapshot_id = kb_fingerprint(session)
        self.as_of = data_as_of(session, on_demand)
        self.covered = catalog_pairs(complete_until(session, snapshots=True)) | on_demand
        self._records: dict[str, KbCveRecord | None] = {}
        self._epss_day = current_day(session)
        self._setups = stored_setups(session)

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
        records = [_record(r, self._setups.get(r.cve_id)) for r in rows]
        self._records.update((r.cve_id, r) for r in records)
        return records

    def get_cve(self, cve_id: str) -> KbCveRecord | None:
        if cve_id not in self._records:
            row = self._session.scalar(select(KbCve).where(KbCve.cve_id == cve_id).options(*_LOAD))
            self._records[cve_id] = _record(row, self._setups.get(cve_id)) if row else None
        return self._records[cve_id]

    def epss(self, cve_id: str) -> Epss | None:
        if self._epss_day is None or (row := self._session.get(KbEpss, cve_id)) is None:
            return None
        return Epss(row.probability, row.percentile, self._epss_day)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def record_from_raw(raw: dict[str, Any]) -> KbCveRecord:
    """Build a KbCveRecord straight from an NVD CVE object (no database)."""
    cve = parse_cve(raw)
    configurations = []
    for ci, conf in enumerate(cve.configurations):
        nodes = []
        for ni, node in enumerate(conf.nodes):
            matches = []
            for m in node.cpe_match:
                p = cpe23_components(m.criteria)
                matches.append(
                    KbMatch(
                        criteria=m.criteria,
                        match_criteria_id=m.match_criteria_id,
                        vulnerable=m.vulnerable,
                        part=p[2],
                        vendor=p[3],
                        product=p[4],
                        version=p[5],
                        update=p[6],
                        target_sw=p[10],
                        start_including=m.version_start_including,
                        start_excluding=m.version_start_excluding,
                        end_including=m.version_end_including,
                        end_excluding=m.version_end_excluding,
                    )
                )
            nodes.append(KbNode(ni, node.operator, node.negate, tuple(matches)))
        configurations.append(KbConfiguration(ci, conf.operator, conf.negate, tuple(nodes)))
    return KbCveRecord(
        cve_id=cve.id,
        vuln_status=cve.vuln_status,
        published=_utc(cve.published),
        last_modified=_utc(cve.last_modified),
        description=cve.description_en(),
        configurations=tuple(configurations),
        cvss=tuple(
            KbCvssRecord(
                m.cvss_data.version,
                m.source,
                m.type,
                m.cvss_data.vector_string,
                m.cvss_data.base_score,
                m.cvss_data.base_severity or m.base_severity,
            )
            for m in cve.metrics.all()
        ),
        cwe_ids=tuple(
            dict.fromkeys(d.value for w in cve.weaknesses for d in w.description if d.lang == "en")
        ),
        references=tuple(KbReferenceRecord(r.url, r.source, tuple(r.tags)) for r in cve.references),
        cisa_exploit_add=cve.cisa_exploit_add,
        cisa_required_action=cve.cisa_required_action,
    )


class InMemoryKbSource:
    """Knowledge base held in memory, e.g. loaded from a snapshot file or test fixtures.

    Gives the same snapshot_id as the database it was exported from.
    """

    def __init__(
        self,
        raw_cves: list[dict[str, Any]],
        as_of: datetime | None = None,
        covered: Iterable[tuple[str, str]] = (),
        epss: EpssScores | None = None,
        setups: Mapping[str, NeededSetup] | None = None,
    ) -> None:
        self.as_of = as_of
        self._epss = epss
        self.covered = frozenset(covered)
        records = {r.cve_id: r for r in map(record_from_raw, raw_cves)}
        known = {cve_id: s for cve_id, s in (setups or {}).items() if cve_id in records}
        self._records = records | {i: replace(records[i], setup=s) for i, s in known.items()}
        self._snapshot_id = fingerprint(
            [*((c["id"], raw_sha256(c)) for c in raw_cves), *setup_digests(known)]
        )
        self._index: dict[tuple[str, str], set[str]] = {}
        for record in self._records.values():
            for conf in record.configurations:
                for node in conf.nodes:
                    for m in node.matches:
                        if m.vulnerable:
                            self._index.setdefault((m.vendor, m.product), set()).add(record.cve_id)

    @property
    def snapshot_id(self) -> str:
        return self._snapshot_id

    def cves_for_product(self, vendor: str, product: str) -> list[KbCveRecord]:
        return [self._records[i] for i in sorted(self._index.get((vendor, product), ()))]

    def get_cve(self, cve_id: str) -> KbCveRecord | None:
        return self._records.get(cve_id)

    def epss(self, cve_id: str) -> Epss | None:
        return self._epss.get(cve_id) if self._epss else None
