"""darkwatch-kb: manage the local vulnerability knowledge base.

    darkwatch-kb migrate                          create/upgrade the tables
    darkwatch-kb sync                             full sync of the MVP catalog from NVD
    darkwatch-kb sync --incremental               only CVEs modified since the last sync
    darkwatch-kb sync --product nginx --product php
    darkwatch-kb stats                            counts per product, last sync runs
    darkwatch-kb show CVE-2021-41773              one CVE as the matcher will see it
    darkwatch-kb export DIR                       frozen snapshot for evaluation
    darkwatch-kb import DIR                       load a snapshot into an empty database

Settings come from the environment or a git-ignored .env file in the current
folder (the environment wins):
  DARKWATCH_DATABASE_URL   database (or pass --database-url)
  NVD_API_KEY              optional; raises NVD's limit from 5 to 50 requests / 30 s
  NVD_API_KEY_FROM_PROXY=1 cloud sessions only: the key is a network secret that
                           the environment's proxy adds, so use the higher limit
This product uses the NVD API but is not endorsed or certified by the NVD.
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from darkwatch.config import load_dotenv, nvd_settings
from darkwatch.kb.catalog import MVP_CATALOG, get_product
from darkwatch.kb.db import database_url, describe_error, make_engine, make_sessionmaker
from darkwatch.kb.models import KbCpeMatch, KbCve, KbSyncRun
from darkwatch.kb.nvd_client import NvdClient, NvdError
from darkwatch.kb.snapshot import export_snapshot, import_snapshot, kb_fingerprint
from darkwatch.kb.source import LocalKbSource
from darkwatch.kb.sync import sync_products

MIGRATIONS = Path(__file__).resolve().parent.parent / "migrations"


def alembic_config(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


def _stats(session: Session) -> str:
    lines = [f"Knowledge base {kb_fingerprint(session)}"]
    total = session.scalar(select(func.count()).select_from(KbCve)) or 0
    lines.append(f"CVEs stored: {total}")
    lines.append("")
    lines.append("CVEs with a vulnerable criterion, per catalog product:")
    for p in MVP_CATALOG:
        parts = []
        for vendor, product in p.nvd_products:
            n = session.scalar(
                select(func.count(func.distinct(KbCpeMatch.cve_id))).where(
                    KbCpeMatch.vendor == vendor,
                    KbCpeMatch.product == product,
                    KbCpeMatch.vulnerable.is_(True),
                )
            )
            parts.append(f"{vendor}:{product}={n}")
        lines.append(f"  {p.display_name:<20} " + ", ".join(parts))
    lines.append("")
    lines.append("Last sync runs:")
    for run in session.scalars(select(KbSyncRun).order_by(KbSyncRun.id.desc()).limit(5)):
        lines.append(
            f"  #{run.id} {run.status:<9} {run.started_at:%Y-%m-%d %H:%M} UTC "
            f"seen={run.cves_seen} written={run.cves_written}"
            + (f" error={run.error}" if run.error else "")
        )
    return "\n".join(lines)


def _show(session: Session, cve_id: str) -> str:
    record = LocalKbSource(session).get_cve(cve_id)
    if record is None:
        return f"{cve_id} is not in the knowledge base"
    lines = [
        f"{record.cve_id}  [{record.vuln_status}]  last modified {record.last_modified:%Y-%m-%d}",
        record.description,
        "",
    ]
    for c in record.cvss:
        lines.append(f"CVSS {c.version} {c.type:<9} {c.base_score:>4} {c.vector}  ({c.source})")
    if record.cwe_ids:
        lines.append("CWE: " + ", ".join(record.cwe_ids))
    if record.cisa_exploit_add:
        lines.append(f"CISA KEV: added {record.cisa_exploit_add}")
    lines.append("")
    for conf in record.configurations:
        lines.append(f"Configuration {conf.index} (operator {conf.operator or 'OR'})")
        for node in conf.nodes:
            neg = " NOT" if node.negate else ""
            lines.append(f"  node {node.index}:{neg} {node.operator}")
            for m in node.matches:
                bounds = " ".join(
                    f"{label}{value}"
                    for label, value in (
                        (">=", m.start_including),
                        (">", m.start_excluding),
                        ("<=", m.end_including),
                        ("<", m.end_excluding),
                    )
                    if value
                )
                flag = "vulnerable" if m.vulnerable else "platform  "
                lines.append(f"    {flag} {m.criteria} {bounds}".rstrip())
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="darkwatch-kb", description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--database-url", help="default: $DARKWATCH_DATABASE_URL")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate")
    p_sync = sub.add_parser("sync")
    keys = [p.key for p in MVP_CATALOG]
    p_sync.add_argument(
        "--product", action="append", choices=keys, help="catalog key (default: all)"
    )
    p_sync.add_argument("--incremental", action="store_true")
    p_sync.add_argument(
        "--since", type=datetime.fromisoformat, help="ISO date, overrides --incremental"
    )
    sub.add_parser("stats")
    p_show = sub.add_parser("show")
    p_show.add_argument("cve_id")
    p_export = sub.add_parser("export")
    p_export.add_argument("directory", type=Path)
    p_export.add_argument(
        "--product", action="append", choices=keys, help="only this catalog product"
    )
    p_import = sub.add_parser("import")
    p_import.add_argument("directory", type=Path)
    args = parser.parse_args(argv)

    load_dotenv()
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)
    try:
        return _run(args, database_url(args.database_url))
    except SQLAlchemyError as exc:
        print(f"error: {describe_error(exc)}", file=sys.stderr)
    except (RuntimeError, NvdError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
    return 2


def _run(args: argparse.Namespace, url: str) -> int:
    if args.cmd == "migrate":
        command.upgrade(alembic_config(url), "head")
        print("knowledge base schema is up to date")
        return 0

    engine = make_engine(url)
    sessions = make_sessionmaker(engine)

    if args.cmd == "sync":
        products = [get_product(k) for k in args.product] if args.product else list(MVP_CATALOG)
        since = args.since
        if since is not None and since.tzinfo is None:
            since = since.replace(tzinfo=UTC)
        nvd = nvd_settings()
        print(nvd.describe(), file=sys.stderr)
        with NvdClient(api_key=nvd.api_key, key_added_by_proxy=nvd.key_added_by_proxy) as client:
            summary = sync_products(
                sessions, client, products, since=since, incremental=args.incremental
            )
        print(
            f"sync run #{summary.run_id} {summary.status}: "
            f"{summary.cves_seen} CVEs seen, {summary.cves_written} new or changed"
        )
        return 0

    with sessions() as session:
        if args.cmd == "stats":
            print(_stats(session))
        elif args.cmd == "show":
            print(_show(session, args.cve_id))
        elif args.cmd == "export":
            pairs = (
                [pair for key in args.product for pair in get_product(key).nvd_products]
                if args.product
                else None
            )
            m = export_snapshot(session, args.directory, pairs)
            print(f"snapshot {m.snapshot_id}: {m.cve_count} CVEs, sha256 {m.sha256}")
        elif args.cmd == "import":
            m = import_snapshot(session, args.directory)
            print(f"imported snapshot {m.snapshot_id}: {m.cve_count} CVEs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
