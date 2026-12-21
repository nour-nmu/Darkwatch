"""Small builders for valid contract objects. Tests override one field at a time."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)

ORG = UUID("00000000-0000-4000-8000-000000000001")
ASSET = UUID("00000000-0000-4000-8000-000000000002")
SCAN = UUID("00000000-0000-4000-8000-000000000003")


def load_vers_sample() -> dict[str, Any]:
    with (FIXTURES / "vers" / "sample-output.json").open(encoding="utf-8") as fh:
        data: dict[str, Any] = json.load(fh)
    return data


def observation_from_vers(tech: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """Test-only mapping of one Vers technology entry to observation fields.

    The real ingest (Phase 1) will live in darkwatch.ingest; this exists so the
    contract is tested against real Vers output from day one.
    """
    vtype = tech["version_type"]
    cpe = tech["cpe"]
    return {
        "observation_id": uuid4(),
        "organization_id": ORG,
        "asset_id": ASSET,
        "scan_id": SCAN,
        "technology": tech["technology"],
        "category": tech["category"],
        "version": None if vtype == "Unknown" else tech["version"],
        "version_type": vtype,
        "version_range": tech["range"] or None if vtype == "Range" else None,
        "version_confidence": tech["version_confidence"],
        "detection_confidence": tech["detection_confidence"],
        "conflict": tech["conflict"],
        "conflict_versions": tech["conflict_versions"],
        "cpe": {
            "ready": cpe["ready"],
            "reason": cpe["reason"],
            "cpe23": cpe["cpe23"] or None,
            "vendor": cpe["vendor"] or None,
            "product": cpe["product"] or None,
        },
        "evidence": tech["evidence"],
        "sources": tech["sources"],
        "source_tool_version": report["version"],
        "source_schema_version": report["schema_version"],
        "observed_at": report["finished_at"],
    }


def apache_observation(**overrides: Any) -> dict[str, Any]:
    report = load_vers_sample()
    tech = next(t for t in report["technologies"] if t["technology"] == "Apache")
    data = observation_from_vers(tech, report)
    data.update(overrides)
    return data


def candidate(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "candidate_id": uuid4(),
        "observation_id": uuid4(),
        "organization_id": ORG,
        "cve_id": "CVE-2021-41773",
        "observed_cpe23": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        "product_mapping": "curated",
        "matched": {
            "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            "match_criteria_id": uuid4(),
        },
        "path": {"configuration_index": 0, "node_index": 0},
        "kb_snapshot_id": "nvd-2026-12-20T00:00Z",
        "matcher_version": "0.1.0",
        "matched_at": NOW,
    }
    data.update(overrides)
    return data


def supporting(kind: str = "version_match") -> dict[str, str]:
    return {"role": "supporting", "kind": kind, "summary": "Version 2.4.49 is in range."}


def contradictory(kind: str = "configuration") -> dict[str, str]:
    return {"role": "contradictory", "kind": kind, "summary": "Module is not loaded."}


def missing(kind: str = "configuration") -> dict[str, str]:
    return {"role": "missing", "kind": kind, "summary": "Filesystem access config not visible."}


def evaluation(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "evaluation_id": uuid4(),
        "candidate_id": uuid4(),
        "organization_id": ORG,
        "cve_id": "CVE-2021-41773",
        "state": "likely_applicable",
        "evidence": [supporting(), missing()],
        "product_mapping": "curated",
        "rule_ids": ["generic.version_in_range.v1"],
        "rationale": "Version is in the affected range; the required config is not visible.",
        "engine_version": "0.1.0",
        "kb_snapshot_id": "nvd-2026-12-20T00:00Z",
        "evaluated_at": NOW,
    }
    data.update(overrides)
    return data


def finding(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "finding_id": uuid4(),
        "organization_id": ORG,
        "asset_id": ASSET,
        "scan_id": SCAN,
        "observation_id": uuid4(),
        "candidate_id": uuid4(),
        "evaluation_id": uuid4(),
        "cve_id": "CVE-2021-41773",
        "technology": "Apache",
        "version": "2.4.49",
        "applicability": "likely_applicable",
        "risk": {
            "score": 72.5,
            "band": "high",
            "formula_version": 1,
            "factors": [{"name": "cvss_base", "value": 7.5}],
        },
        "kb_snapshot_id": "nvd-2026-12-20T00:00Z",
        "generated_at": NOW,
    }
    data.update(overrides)
    return data
