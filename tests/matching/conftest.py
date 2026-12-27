"""Shared helpers for matcher tests: real NVD fixtures and the Vers sample report."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from darkwatch.ingest import IngestResult, ScanContext, ingest_report
from darkwatch.kb.catalog import MVP_CATALOG, catalog_pairs
from darkwatch.kb.source import InMemoryKbSource, KbConfiguration, KbCveRecord, record_from_raw

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
SAMPLE_REPORT = FIXTURES / "vers" / "sample-output.json"
DEMO = UUID("00000000-0000-4000-8000-00000000d001")


def raw_fixture(cve_id: str) -> dict[str, Any]:
    data = json.loads((FIXTURES / "nvd" / f"{cve_id}.json").read_text(encoding="utf-8"))
    cve: dict[str, Any] = data["vulnerabilities"][0]["cve"]
    return cve


def all_raw_fixtures() -> list[dict[str, Any]]:
    return [raw_fixture(p.stem) for p in sorted((FIXTURES / "nvd").glob("CVE-*.json"))]


def fixture_record(cve_id: str) -> KbCveRecord:
    return record_from_raw(raw_fixture(cve_id))


def kb_record(cve_id: str, configurations: tuple[KbConfiguration, ...]) -> KbCveRecord:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    return KbCveRecord(
        cve_id=cve_id,
        vuln_status="Analyzed",
        published=now,
        last_modified=now,
        description="synthetic",
        configurations=configurations,
        cvss=(),
        cwe_ids=(),
        references=(),
        cisa_exploit_add=None,
        cisa_required_action=None,
    )


@pytest.fixture(scope="session")
def sample_ingest() -> IngestResult:
    return ingest_report(SAMPLE_REPORT.read_bytes(), ScanContext(DEMO, DEMO, DEMO, "example.com"))


@pytest.fixture(scope="session")
def fixture_kb() -> InMemoryKbSource:
    return InMemoryKbSource(all_raw_fixtures(), covered=catalog_pairs(p.key for p in MVP_CATALOG))
