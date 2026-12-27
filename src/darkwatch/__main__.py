"""darkwatch: start Dark Watch and scan websites from the command line.

    darkwatch scan shop.lab.local        scan a website and print the result
    darkwatch init                       create the tables and load the CVE data (first start)
    darkwatch web                        run the web API and the website
    darkwatch worker                     run the scan worker

`scan` uses the same queue, checks and pipeline as the website, so the worker and the
scanner must be running. A public website must be added and verified first; the
command prints how.
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

from alembic import command
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.config import load_dotenv
from darkwatch.contracts import AssessmentReport
from darkwatch.kb import cve_program_sync
from darkwatch.kb.__main__ import alembic_config
from darkwatch.kb.db import database_url, describe_error, make_engine, make_sessionmaker
from darkwatch.kb.models import KbCve
from darkwatch.kb.snapshot import import_snapshot
from darkwatch.platform import service
from darkwatch.platform.models import Scan, Website
from darkwatch.platform.scanner_client import ScannerClient, ScannerError
from darkwatch.platform.targets import InvalidTargetError, parse_target
from darkwatch.platform.worker import Worker, only_worker, worker_is_running
from darkwatch.reporting import render_html
from darkwatch.web.schemas import WebsiteOut

WORKER_GONE_S = 30.0  # longer than Docker needs to start it again


def _init(sessions: sessionmaker[Session], seed: Path) -> int:
    command.upgrade(alembic_config(database_url()), "head")
    with sessions() as session:
        service.ensure_organization(session)
        if not session.scalar(select(func.count()).select_from(KbCve)):
            print("loading the CVE data, this happens only once ...", flush=True)
            manifest = import_snapshot(session, seed)
            print(f"loaded {manifest.cve_count} CVEs")
        if added := cve_program_sync.load_files(session, seed.parent / "cve_program"):
            print(f"loaded {added} CVEs that NVD has not analysed, from the CVE Program")
    print("ready")
    return 0


def _web(host: str, port: int) -> int:
    import uvicorn

    from darkwatch.web.app import create_app

    uvicorn.run(create_app(), host=host, port=port, log_level="warning")
    return 0


def _worker() -> int:
    engine = make_engine()
    with only_worker(engine) as lock:
        if lock is None:
            print("error: another worker is already running", file=sys.stderr)
            return 1
        Worker(make_sessionmaker(engine), ScannerClient(), lock=lock).run_forever()
    return 0


def _worker_check() -> int:
    with make_sessionmaker(make_engine())() as session:
        return 0 if worker_is_running(session) else 1


def _find_or_add(session: Session, address: str, authorized: bool) -> Website:
    url = parse_target(address).url
    for website in service.list_websites(session, service.DEMO_ORGANIZATION):
        if website.url == url:
            return website
    lab = parse_target(address).kind == "lab"
    return service.add_website(
        session, service.DEMO_ORGANIZATION, address, authorized=authorized or lab
    )


def _follow(session: Session, scan: Scan) -> None:
    """Print the scan's log until it ends."""
    labels, shown, stage = dict(service.STAGES), 0, None
    worker_seen = time.monotonic()
    while True:
        session.refresh(scan)
        for entry in scan.log[shown:]:
            if entry["stage"] != stage:
                stage = entry["stage"]
                print(f"\n{labels.get(stage, stage)}")
            print(f"  {entry['text']}", flush=True)
        shown = len(scan.log)
        done = not service.is_active(scan)
        if worker_is_running(session):
            worker_seen = time.monotonic()
        elif not done and time.monotonic() - worker_seen > WORKER_GONE_S:
            raise ScannerError("The worker has stopped. Start it, then scan again.")
        session.rollback()  # do not hold a transaction while waiting
        if done:
            return
        time.sleep(0.5)


def _print_result(report: AssessmentReport, limit: int) -> None:
    exploited = {i.evaluation.cve_id for i in report.items if i.kev_added}
    if report.upgrades:
        print("\nWhat to fix first")
    for number, advice in enumerate(report.upgrades, 1):
        print(f"  {number}. {advice.technology} {advice.version}: {advice.findings} findings")
        for o in advice.options:
            print(f"       update to {o.version} or later: fixes {o.fixes} of {advice.findings}")
    findings = sorted(
        (i.finding for i in report.items if i.finding),
        key=lambda f: (f.cve_id in exploited, f.cvss.base_score if f.cvss else -1.0),
        reverse=True,
    )
    if findings:
        print("\nCVSS           CVE               Applies?                Technology")
    for f in findings[:limit]:
        cvss = f"{f.cvss.base_score:.1f} {(f.cvss.severity or '').lower()}" if f.cvss else "-"
        mark = "  known to be exploited" if f.cve_id in exploited else ""
        print(
            f"{cvss:<13}  {f.cve_id:<16}  {f.applicability.label:<22}  "
            f"{f.technology} {f.version}{mark}"
        )
    if len(findings) > limit:
        print(f"       ... {len(findings) - limit} more in the report")
    unchecked = sorted(report.technologies_not_checked)
    if findings or report.technologies_checked:
        print(f"\n{len(findings)} findings, {len(report.items) - len(findings)} CVEs ruled out.")
    else:
        print("\nNo CVE could be checked. This is not a clean result.")
    if report.scan.waf_detected:
        print("A firewall or CDN answers for this website, so the scan may have missed software.")
    if unchecked:
        print(f"Not checked, or not completely: {', '.join(unchecked)}")
    print("Findings are assessments from the outside, not proven vulnerabilities.")


def _verify(session: Session, website: Website) -> bool:
    try:
        return service.verify_website(session, website, ScannerClient())
    except ScannerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return False


def _scan(sessions: sessionmaker[Session], args: argparse.Namespace) -> int:
    with sessions() as session:
        website = _find_or_add(session, args.address, args.i_have_permission)
        if not service.is_ready(website) and not _verify(session, website):
            proof = WebsiteOut.of(website).verification
            print(
                f"Prove that you control {website.host}, then run this again. Either:\n"
                f"  - put this text in {proof.file_url}\n"
                f"  - or add a DNS TXT record {proof.dns_name}\n\n    {proof.token}"
            )
            return 1
        for stated in args.known:
            technology, _, version = stated.partition("=")
            service.set_known_version(session, website, technology.strip(), version)
        if not worker_is_running(session):
            print("error: the worker is not running", file=sys.stderr)
            return 1
        scan = service.queue_scan(session, website)
        print(f"Scanning {website.url}")
        _follow(session, scan)
        for warning in scan.warnings:
            print(f"warning: {warning}", file=sys.stderr)
        if scan.report is None:
            print(f"error: {scan.error}", file=sys.stderr)
            return 1
        report = AssessmentReport.model_validate(scan.report)
        _print_result(report, args.limit)
        if args.html:
            args.html.write_text(render_html(report), encoding="utf-8")
            print(f"wrote {args.html}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="darkwatch", description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_scan = sub.add_parser("scan", help="scan a website and print the result")
    p_scan.add_argument("address")
    p_scan.add_argument(
        "--i-have-permission",
        action="store_true",
        help="needed to add a public website: you are allowed to scan it",
    )
    p_scan.add_argument(
        "--known",
        action="append",
        default=[],
        metavar="TECHNOLOGY=VERSION",
        help='a version the website hides, for example "Apache Tomcat=9.0.65" (repeatable)',
    )
    p_scan.add_argument("--limit", type=int, default=15, help="findings to print (default 15)")
    p_scan.add_argument("--html", type=Path, help="also write the full report to this file")
    p_init = sub.add_parser("init", help="create the tables and load the CVE data")
    p_init.add_argument("--seed", type=Path, default=Path("data/kb"))
    p_web = sub.add_parser("web", help="run the web API and the website")
    p_web.add_argument("--host", default="127.0.0.1")
    p_web.add_argument("--port", type=int, default=8000)
    p_worker = sub.add_parser("worker", help="run the scan worker")
    p_worker.add_argument(
        "--check", action="store_true", help="only say, by the exit code, whether one is running"
    )
    args = parser.parse_args(argv)

    load_dotenv()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        if args.cmd == "web":
            return _web(args.host, args.port)
        if args.cmd == "worker":
            return _worker_check() if args.check else _worker()
        sessions = make_sessionmaker(make_engine())
        return _init(sessions, args.seed) if args.cmd == "init" else _scan(sessions, args)
    except SQLAlchemyError as exc:
        print(f"error: {describe_error(exc)}", file=sys.stderr)
    except (service.ConflictError, InvalidTargetError, ScannerError) as exc:
        print(f"error: {exc}", file=sys.stderr)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
