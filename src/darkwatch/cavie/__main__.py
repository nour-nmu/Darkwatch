"""darkwatch-assess: Vers report -> candidates -> CAVIE states -> scored findings.

    darkwatch-assess report.json --host example.com                 # KB from the database
    darkwatch-assess report.json --host example.com --snapshot DIR  # KB from a snapshot
    darkwatch-assess report.json --host example.com --json          # contracts as JSON
    darkwatch-assess report.json --host example.com --criticality 3 --internal

CAVIE assesses applicability from external evidence. No state means a
vulnerability is confirmed; strong evidence is not proof of exploitability.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from darkwatch.cavie.engine import AssessmentRun, assess_run
from darkwatch.config import load_dotenv
from darkwatch.contracts import ApplicabilityState, VulnerabilityFinding
from darkwatch.contracts.finding import RiskBand
from darkwatch.ingest import IngestError
from darkwatch.matching.__main__ import add_common_arguments, open_kb, read_report
from darkwatch.matching.matcher import MatchRun, match_observations
from darkwatch.scoring import AssetContext, build_findings

_ORDER = list(ApplicabilityState)


def _findings_table(findings: list[VulnerabilityFinding], limit: int = 15) -> list[str]:
    lines = ["", f"Top findings by priority (formula v{findings[0].risk.formula_version}):"]
    for f in findings[:limit]:
        cvss = f"CVSS {f.cvss.base_score}" if f.cvss else "CVSS n/a"
        kev = "  KEV" if any(x.name == "threat" and x.value == 1 for x in f.risk.factors) else ""
        lines.append(
            f"    {f.risk.score:5.1f} {f.risk.band:<13} {f.cve_id:<16} {f.technology} "
            f"{f.version}  [{f.applicability.label}; {cvss}]{kev}"
        )
    if len(findings) > limit:
        lines.append(f"    ... {len(findings) - limit} more")
    bands = Counter(f.risk.band for f in findings)
    order: tuple[RiskBand, ...] = ("critical", "high", "medium", "low", "informational")
    lines.append("    Bands: " + ", ".join(f"{bands[b]} {b}" for b in order))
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
    parser.add_argument("--criticality", type=int, choices=(1, 2, 3), default=2)
    parser.add_argument("--internal", action="store_true", help="asset is not internet-facing")
    args = parser.parse_args(argv)
    load_dotenv()

    try:
        ingest = read_report(args.report, args.host)
    except (OSError, IngestError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        with open_kb(args.snapshot, args.database_url) as kb:
            match = match_observations(ingest.observations, kb)
            run = assess_run(match, ingest, kb)
            asset = AssetContext(criticality=args.criticality, internet_facing=not args.internal)
            findings = build_findings(run, match, ingest, kb, asset=asset)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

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
        print(_summary(match, run, findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
