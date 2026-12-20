"""Command line: read a Vers report and print what ingest produced.

    python -m darkwatch.ingest report.json --host example.com
    darkwatch-ingest report.json --host example.com --json

Useful for checking a Vers run before the database exists. IDs default to
fixed demo values; pass real ones when you have them.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from uuid import UUID

from darkwatch.ingest.ingest import IngestError, IngestResult, ScanContext, ingest_report

_DEMO_ORG = UUID("00000000-0000-4000-8000-00000000d001")
_DEMO_ASSET = UUID("00000000-0000-4000-8000-00000000d002")
_DEMO_SCAN = UUID("00000000-0000-4000-8000-00000000d003")


def _summary(result: IngestResult) -> str:
    lines = [
        f"Vers {result.report.version} report for {result.report.host} "
        f"({result.report.mode} mode, finished {result.report.finished_at.isoformat()})",
        "",
        f"CVE-ready ({len(result.cve_ready)}):",
    ]
    for o in result.cve_ready:
        lines.append(f"  {o.technology} {o.version}  {o.cpe.cpe23}")
    lines += ["", f"Not matched, with reason ({len(result.coverage)}):"]
    for c in result.coverage:
        version = f" {c.version}" if c.version else ""
        detail = f"  ({c.detail})" if c.detail else ""
        lines.append(f"  {c.technology}{version}: {c.reason}{detail}")
    lines += ["", f"Scanner leads ({len(result.scanner_leads)}), not findings:"]
    for lead in result.scanner_leads:
        ids = ", ".join(lead.cve_ids + lead.other_ids) or "no ids"
        lines.append(f"  {lead.technology} {lead.version or '?'} via {lead.source}: {ids}")
    if result.warnings:
        lines += ["", "Warnings:"] + [f"  {w}" for w in result.warnings]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="darkwatch-ingest", description=__doc__)
    parser.add_argument("report", type=Path, help="Vers JSON report (-o out.json)")
    parser.add_argument("--host", required=True, help="host the scan was authorized for")
    parser.add_argument("--org", type=UUID, default=_DEMO_ORG)
    parser.add_argument("--asset", type=UUID, default=_DEMO_ASSET)
    parser.add_argument("--scan", type=UUID, default=_DEMO_SCAN)
    parser.add_argument("--json", action="store_true", help="print contracts as JSON")
    args = parser.parse_args(argv)

    ctx = ScanContext(args.org, args.asset, args.scan, args.host)
    try:
        result = ingest_report(args.report.read_bytes(), ctx)
    except (OSError, IngestError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        out = {
            "observations": [o.model_dump(mode="json") for o in result.observations],
            "coverage": [c.model_dump(mode="json") for c in result.coverage],
            "scanner_leads": [s.model_dump(mode="json") for s in result.scanner_leads],
            "warnings": result.warnings,
        }
        print(json.dumps(out, indent=2))
    else:
        print(_summary(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
