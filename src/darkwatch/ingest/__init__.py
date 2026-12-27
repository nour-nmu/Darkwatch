"""Read Vers reports into Dark Watch contracts."""

from darkwatch.ingest.ingest import (
    IngestError,
    IngestResult,
    ScanContext,
    ScannerLead,
    ingest_report,
    parse_report,
)
from darkwatch.ingest.owner import KnownVersion, apply_known_versions

__all__ = [
    "IngestError",
    "IngestResult",
    "KnownVersion",
    "ScanContext",
    "ScannerLead",
    "apply_known_versions",
    "ingest_report",
    "parse_report",
]
