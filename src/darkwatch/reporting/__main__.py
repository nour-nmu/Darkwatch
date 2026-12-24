"""darkwatch-report: Vers report -> scored, explained JSON, HTML and PDF report.

    darkwatch-report report.json --host example.com --out reports/       # KB from the database
    darkwatch-report report.json --host example.com --snapshot DIR       # KB from a snapshot
    darkwatch-report report.json --host example.com --format html        # only HTML

Without --format it writes JSON and HTML, and a PDF when WeasyPrint is
installed. The report lists applicability assessments from external evidence,
not confirmed vulnerabilities.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from darkwatch.config import load_dotenv
from darkwatch.ingest import IngestError, ingest_report
from darkwatch.matching.__main__ import (
    add_asset_arguments,
    add_common_arguments,
    demo_context,
    open_kb,
)
from darkwatch.pipeline import run_pipeline
from darkwatch.reporting import PdfUnavailableError, build_report, render_html, render_pdf
from darkwatch.scoring import AssetContext

FORMATS = ("json", "html", "pdf")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="darkwatch-report", description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    add_common_arguments(parser)
    add_asset_arguments(parser)
    parser.add_argument("--out", type=Path, default=Path("reports"), help="output folder")
    parser.add_argument("--name", help="file name without extension (default: input file name)")
    parser.add_argument("--format", action="append", choices=FORMATS)
    parser.add_argument(
        "--detail", action="append", default=[], metavar="CVE", help="also explain this CVE in full"
    )
    args = parser.parse_args(argv)
    load_dotenv()

    wanted = args.format or FORMATS
    base = args.out / (args.name or args.report.stem)
    outputs = {kind: base.with_name(f"{base.name}.{kind}") for kind in wanted}
    asset = AssetContext(criticality=args.criticality, internet_facing=not args.internal)
    try:
        if any(path.exists() and path.samefile(args.report) for path in outputs.values()):
            raise RuntimeError(
                f"the report would overwrite the scan {args.report}; use another --out or --name"
            )
        context = demo_context(args.host)
        ingest = ingest_report(args.report.read_bytes(), context)
        with open_kb(args.snapshot, args.database_url) as kb:
            report = build_report(run_pipeline(ingest, kb, asset), kb, context)
    except (OSError, IngestError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    unknown = set(args.detail) - {i.evaluation.cve_id for i in report.items if i.finding}
    if unknown:
        print(f"no finding to detail for: {', '.join(sorted(unknown))}", file=sys.stderr)

    args.out.mkdir(parents=True, exist_ok=True)
    html = render_html(report, args.detail)
    if "json" in outputs:
        _write(outputs["json"], report.model_dump_json(indent=2).encode())
    if "html" in outputs:
        _write(outputs["html"], html.encode())
    if "pdf" in outputs:
        try:
            _write(outputs["pdf"], render_pdf(html))
        except PdfUnavailableError as exc:
            print(f"no PDF: {exc}", file=sys.stderr)
            if args.format:  # asked for explicitly
                return 3
    return 0


def _write(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    print(f"wrote {path}")


if __name__ == "__main__":
    sys.exit(main())
