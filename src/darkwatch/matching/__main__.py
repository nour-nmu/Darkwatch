"""darkwatch-match: run the baseline matcher on a Vers report.

    darkwatch-match report.json --host example.com                # KB from the database
    darkwatch-match report.json --host example.com --snapshot DIR # KB from a snapshot file
    darkwatch-match report.json --host example.com --no-aliases   # naive: trust Vers's CPE
    darkwatch-match report.json --host example.com --json

Output is a list of CANDIDATE CVEs. A candidate is not a confirmed
vulnerability: CAVIE (Phase 4) decides how strongly the evidence supports each.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from darkwatch.config import load_dotenv
from darkwatch.ingest import IngestError, IngestResult, ScanContext, ingest_report
from darkwatch.kb.source import InMemoryKbSource, LocalKbSource, VulnKnowledgeSource
from darkwatch.matching.matcher import MatchRun, match_observations

# Fixed demo tenant/asset/scan ids for command-line runs (no database of tenants yet).
DEMO_ID = UUID("00000000-0000-4000-8000-00000000d001")


def demo_context(host: str) -> ScanContext:
    return ScanContext(DEMO_ID, DEMO_ID, DEMO_ID, host)


def read_report(path: Path, host: str) -> IngestResult:
    return ingest_report(path.read_bytes(), demo_context(host))


@contextmanager
def open_kb(snapshot: Path | None, database_url: str | None) -> Iterator[VulnKnowledgeSource]:
    """KB from a snapshot directory, else from the database. RuntimeError if neither works."""
    if snapshot:
        from darkwatch.kb.snapshot import read_snapshot_records

        try:
            manifest, records = read_snapshot_records(snapshot)
            as_of = manifest.data_as_of
            source = InMemoryKbSource(
                records,
                datetime.fromisoformat(as_of) if as_of else None,
                manifest.covered,
            )
        except (OSError, ValueError, TypeError) as exc:
            raise RuntimeError(f"cannot read the snapshot in {snapshot}: {exc}") from exc
        yield source
        return
    from darkwatch.kb.db import describe_error, freeze, make_engine, make_sessionmaker

    try:
        sessions = make_sessionmaker(make_engine(database_url))
    except RuntimeError as exc:
        raise RuntimeError(f"{exc} (or pass --snapshot DIR)") from exc
    try:
        with sessions() as session:
            freeze(session)
            yield LocalKbSource(session)
    except SQLAlchemyError as exc:
        raise RuntimeError(describe_error(exc)) from exc


def add_common_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("report", type=Path)
    parser.add_argument("--host", required=True)
    parser.add_argument("--snapshot", type=Path, help="KB snapshot directory instead of the DB")
    parser.add_argument("--database-url")


def add_asset_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--criticality", type=int, choices=(1, 2, 3), default=2)
    parser.add_argument("--internal", action="store_true", help="asset is not internet-facing")


def _summary(run: MatchRun, coverage_count: int) -> str:
    mode = "with product aliases" if run.use_aliases else "WITHOUT aliases (naive)"
    lines = [f"Baseline matcher, {mode}, knowledge base {run.kb_snapshot_id}", ""]
    for r in run.results:
        obs = r.observation
        nvd = ", ".join(f"{v}:{p}" for v, p in r.mapping.nvd_products) or "-"
        lines.append(
            f"{obs.technology} {obs.version}  ->  {len(r.candidates)} candidate CVEs  "
            f"[{r.mapping.confidence}: {nvd}]"
        )
        for c in r.candidates[:15]:
            cond = (
                f"  (+{len(c.platform_conditions)} platform conditions)"
                if c.platform_conditions
                else ""
            )
            lines.append(f"    {c.cve_id}  via {c.matched.criteria}{cond}")
        if len(r.candidates) > 15:
            lines.append(f"    ... {len(r.candidates) - 15} more")
        if r.undecidable_cves:
            lines.append(
                f"    could not compare versions for: {', '.join(r.undecidable_cves[:10])}"
            )
    lines += [
        "",
        f"Total: {len(run.candidates)} candidate CVEs. "
        f"{coverage_count} technologies not checked (see darkwatch-ingest for reasons).",
        "Candidates are not confirmed vulnerabilities.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="darkwatch-match", description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    add_common_arguments(parser)
    parser.add_argument("--no-aliases", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    load_dotenv()

    try:
        ingest = read_report(args.report, args.host)
    except (OSError, IngestError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        with open_kb(args.snapshot, args.database_url) as kb:
            run = match_observations(ingest.observations, kb, use_aliases=not args.no_aliases)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    not_checked = len(ingest.coverage) + len(run.coverage)
    if args.json:
        print(
            json.dumps(
                {
                    "kb_snapshot_id": run.kb_snapshot_id,
                    "use_aliases": run.use_aliases,
                    "candidates": [c.model_dump(mode="json") for c in run.candidates],
                    "coverage": [
                        c.model_dump(mode="json") for c in [*ingest.coverage, *run.coverage]
                    ],
                },
                indent=2,
            )
        )
    else:
        print(_summary(run, not_checked))
    return 0


if __name__ == "__main__":
    sys.exit(main())
