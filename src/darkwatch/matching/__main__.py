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
from pathlib import Path
from uuid import UUID

from darkwatch.config import load_dotenv
from darkwatch.ingest import IngestError, ScanContext, ingest_report
from darkwatch.kb.source import InMemoryKbSource, LocalKbSource, VulnKnowledgeSource
from darkwatch.matching.matcher import MatchRun, match_observations

_DEMO = UUID("00000000-0000-4000-8000-00000000d001")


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
    parser.add_argument("report", type=Path)
    parser.add_argument("--host", required=True)
    parser.add_argument("--snapshot", type=Path, help="KB snapshot directory instead of the DB")
    parser.add_argument("--database-url")
    parser.add_argument("--no-aliases", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    load_dotenv()

    try:
        ingest = ingest_report(
            args.report.read_bytes(), ScanContext(_DEMO, _DEMO, _DEMO, args.host)
        )
    except (OSError, IngestError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    def run_with(kb: VulnKnowledgeSource) -> MatchRun:
        return match_observations(ingest.observations, kb, use_aliases=not args.no_aliases)

    if args.snapshot:
        from darkwatch.kb.snapshot import read_snapshot_records

        _, records = read_snapshot_records(args.snapshot)
        run = run_with(InMemoryKbSource(records))
    else:
        from darkwatch.kb.db import make_engine, make_sessionmaker

        try:
            sessions = make_sessionmaker(make_engine(args.database_url))
        except RuntimeError as exc:
            print(f"error: {exc} (or pass --snapshot DIR)", file=sys.stderr)
            return 2
        with sessions() as session:
            run = run_with(LocalKbSource(session))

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
