"""darkwatch-assess: Vers report -> candidates -> CAVIE states -> findings.

    darkwatch-assess report.json --host example.com                 # KB from the database
    darkwatch-assess report.json --host example.com --snapshot DIR  # KB from a snapshot
    darkwatch-assess report.json --host example.com --json          # contracts as JSON

CAVIE assesses applicability from external evidence. No state means a
vulnerability is confirmed; strong evidence is not proof of exploitability.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from typing import get_args

from darkwatch.cavie.engine import AssessmentRun
from darkwatch.config import load_dotenv
from darkwatch.contracts import ApplicabilityState, VulnerabilityFinding
from darkwatch.contracts.finding import Level
from darkwatch.ingest import IngestError
from darkwatch.matching.__main__ import (
    add_common_arguments,
    open_kb,
    read_report,
)
from darkwatch.matching.matcher import MatchRun
from darkwatch.pipeline import run_pipeline

_ORDER = list(ApplicabilityState)


def _findings_table(findings: list[VulnerabilityFinding], limit: int = 15) -> list[str]:
    lines = ["", "Most important findings:"]
    for f in findings[:limit]:
        cvss = f"CVSS {f.cvss.base_score}" if f.cvss else "no CVSS"
        lines.append(
            f"    {f.priority.level:<10} {f.cve_id:<16} {f.technology} {f.version}  "
            f"[{f.applicability.label}; {cvss}]"
        )
    if len(findings) > limit:
        lines.append(f"    ... {len(findings) - limit} more")
    levels = Counter(f.priority.level for f in findings)
    lines.append("    Levels: " + ", ".join(f"{levels[x]} {x}" for x in get_args(Level)))
    return lines


def _summary(match: MatchRun, run: AssessmentRun, findings: list[VulnerabilityFinding]) -> str:
    lines = [f"CAVIE {run.engine_version}, knowledge base {run.kb_snapshot_id}", ""]
    by_candidate = {e.candidate_id: e for e in run.evaluations}
    for r in match.results:
        if not r.candidates:
            continue
        states = Counter(by_candidate[c.candidate_id].state for c in r.candidates)
        counts = ", ".join(f"{states[s]} {s.label}" for s in _ORDER if states[s])
        lines.append(f"{r.observation.technology} {r.observation.version}: {counts}")
        top = [
            by_candidate[c.candidate_id]
            for c in r.candidates
            if by_candidate[c.candidate_id].state
            in (ApplicabilityState.APPLICABLE_STRONG, ApplicabilityState.LIKELY_APPLICABLE)
        ]
        for e in top[:10]:
            lines.append(f"    {e.cve_id}  {e.state.label}")
        if len(top) > 10:
            lines.append(f"    ... {len(top) - 10} more")
    if run.abstentions:
        lines += ["", "Unknown (version not usable, no CVEs listed):"]
        lines += [f"    {a.technology}: {a.evidence[0].summary}" for a in run.abstentions]
    if findings:
        lines += _findings_table(findings)
    total = Counter(e.state for e in run.evaluations)
    lines += [
        "",
        "Total: " + ", ".join(f"{total[s]} {s.label}" for s in _ORDER) + ".",
        f"{sum(e.set_aside is not None for e in run.evaluations)} of them set aside.",
        f"{len(run.abstentions)} technologies abstained (Unknown).",
        "These are applicability assessments from external evidence, not confirmed "
        "vulnerabilities.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="darkwatch-assess", description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    add_common_arguments(parser)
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
            result = run_pipeline(ingest, kb)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    run, findings = result.assessment, result.findings
    if args.json:
        payload = {
            "engine_version": run.engine_version,
            "kb_snapshot_id": run.kb_snapshot_id,
            "evaluations": [e.model_dump(mode="json") for e in run.evaluations],
            "abstentions": [a.model_dump(mode="json") for a in run.abstentions],
            "findings": [f.model_dump(mode="json") for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(_summary(result.match, run, findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
