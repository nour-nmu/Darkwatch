"""darkwatch-assess: Vers report -> baseline candidates -> CAVIE applicability states.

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

from darkwatch.cavie.engine import AssessmentRun, assess_run
from darkwatch.config import load_dotenv
from darkwatch.contracts import ApplicabilityState
from darkwatch.ingest import IngestError
from darkwatch.matching.__main__ import add_common_arguments, open_kb, read_report
from darkwatch.matching.matcher import MatchRun, match_observations

_ORDER = list(ApplicabilityState)


def _summary(match: MatchRun, run: AssessmentRun) -> str:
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
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        payload = {
            "engine_version": run.engine_version,
            "kb_snapshot_id": run.kb_snapshot_id,
            "evaluations": [e.model_dump(mode="json") for e in run.evaluations],
            "abstentions": [a.model_dump(mode="json") for a in run.abstentions],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(_summary(match, run))
    return 0


if __name__ == "__main__":
    sys.exit(main())
