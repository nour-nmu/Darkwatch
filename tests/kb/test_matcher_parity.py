"""The baseline must give identical results from the database and from a snapshot."""

from __future__ import annotations

from pathlib import Path
from uuid import UUID

from sqlalchemy.orm import Session

from darkwatch.ingest import ScanContext, ingest_report
from darkwatch.kb import LocalKbSource
from darkwatch.kb.catalog import catalog_pairs
from darkwatch.kb.models import KbSyncRun
from darkwatch.kb.snapshot import export_snapshot, read_snapshot_records
from darkwatch.kb.source import InMemoryKbSource
from darkwatch.kb.store import write_cve
from darkwatch.matching.matcher import match_observations

from .conftest import ALL_FIXTURE_IDS, NOW, load_raw_cve, needs_db

SAMPLE = Path(__file__).resolve().parent.parent / "fixtures" / "vers" / "sample-output.json"
DEMO = UUID("00000000-0000-4000-8000-00000000d001")


@needs_db
def test_database_and_snapshot_agree(session: Session, run_id: int, tmp_path: Path) -> None:
    run = session.get_one(KbSyncRun, run_id)
    run.scope = {"products": ["nginx"]}
    for cve_id in ALL_FIXTURE_IDS:
        write_cve(session, load_raw_cve(cve_id), run_id, NOW)
    session.commit()

    exported = export_snapshot(session, tmp_path)
    manifest, records = read_snapshot_records(tmp_path)
    assert manifest == exported
    memory = InMemoryKbSource(records, covered=manifest.covered)
    database = LocalKbSource(session)
    assert memory.covered == database.covered == catalog_pairs(["nginx"])
    assert memory.snapshot_id == database.snapshot_id == manifest.snapshot_id

    observations = ingest_report(
        SAMPLE.read_bytes(), ScanContext(DEMO, DEMO, DEMO, "example.com")
    ).observations

    def summary(kb: InMemoryKbSource | LocalKbSource) -> list[tuple[str, str, str]]:
        run = match_observations(observations, kb, now=NOW)
        assert "Nginx" not in {c.technology for c in run.coverage}
        assert "Apache" in {c.technology for c in run.coverage}
        return sorted((c.observed_cpe23, c.cve_id, c.matched.criteria) for c in run.candidates)

    assert summary(memory) == summary(database)
    assert len(summary(memory)) == 3


@needs_db
def test_export_of_one_product(session: Session, run_id: int, tmp_path: Path) -> None:
    for cve_id in ALL_FIXTURE_IDS:
        write_cve(session, load_raw_cve(cve_id), run_id, NOW)
    session.commit()
    manifest = export_snapshot(session, tmp_path, [("f5", "nginx"), ("nginx", "nginx")])
    _, records = read_snapshot_records(tmp_path)
    assert [r["id"] for r in records] == ["CVE-2021-23017"]
    assert InMemoryKbSource(records).snapshot_id == manifest.snapshot_id
