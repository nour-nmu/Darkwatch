"""Frozen knowledge base snapshots for reproducible evaluation.

The evaluation must run the baseline and CAVIE against the same NVD data.
NVD changes daily, so the KB is exported to a file whose name and id come
from its content:

    snapshot.jsonl.gz   one raw NVD CVE object per line, sorted by CVE id
    snapshot.json       manifest: snapshot_id, sha256, CVE count, sync runs

The same content always produces the same snapshot_id and the same bytes.
Importing a snapshot into an empty database restores that exact KB.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from darkwatch.kb.catalog import MVP_CATALOG
from darkwatch.kb.models import KbCpeMatch, KbCve, KbSyncRun
from darkwatch.kb.store import canonical_json, write_cve


@dataclass(frozen=True)
class SnapshotManifest:
    snapshot_id: str
    sha256: str
    cve_count: int
    created_at: str
    sync_run_ids: list[int]
    data_file: str
    data_as_of: str | None = None  # when NVD was read, not when the file was written

    def to_json(self) -> str:
        return json.dumps(self.__dict__, indent=2) + "\n"


def fingerprint(pairs: Iterable[tuple[str, str]]) -> str:
    """Content id from (cve_id, raw_sha256) pairs, in any order."""
    h = hashlib.sha256()
    for cve_id, digest in sorted(pairs):
        h.update(f"{cve_id}:{digest}\n".encode())
    return "nvd-" + h.hexdigest()[:16]


def kb_fingerprint(session: Session) -> str:
    """Content id of the live KB: changes whenever any CVE record changes."""
    rows = session.execute(select(KbCve.cve_id, KbCve.raw_sha256))
    return fingerprint((cve_id, digest) for cve_id, digest in rows)


def data_as_of(session: Session) -> datetime | None:
    """The date the whole KB is current to: the oldest of the products' last syncs."""
    synced: dict[str, datetime] = {}
    runs = select(KbSyncRun).where(KbSyncRun.status == "succeeded").order_by(KbSyncRun.id.desc())
    for run in session.scalars(runs):
        if "snapshot_id" in run.scope:  # everything not synced since is as old as the snapshot
            stamp = run.scope.get("data_as_of")
            if not stamp:
                return None
            return min([datetime.fromisoformat(stamp), *synced.values()])
        for key in run.scope.get("products", []):
            synced.setdefault(key, run.started_at)
        if len(synced) == len(MVP_CATALOG):
            break
    return min(synced.values(), default=None)


def read_snapshot_records(directory: Path) -> tuple[SnapshotManifest, list[dict[str, Any]]]:
    """Read and verify a snapshot without a database (for offline evaluation)."""
    manifest = read_manifest(directory)
    data = (directory / manifest.data_file).read_bytes()
    if hashlib.sha256(data).hexdigest() != manifest.sha256:
        raise ValueError("snapshot file does not match its manifest sha256")
    with gzip.open(io.BytesIO(data), "rt", encoding="utf-8") as fh:
        records = [json.loads(line) for line in fh]
    return manifest, records


def export_snapshot(
    session: Session, directory: Path, products: Iterable[tuple[str, str]] | None = None
) -> SnapshotManifest:
    """Freeze the KB, or only the CVEs that affect the given NVD vendor/product pairs."""
    directory.mkdir(parents=True, exist_ok=True)
    data_path = directory / "snapshot.jsonl.gz"

    chosen = select(KbCve.cve_id)
    if products is not None:
        chosen = (
            select(KbCpeMatch.cve_id)
            .where(tuple_(KbCpeMatch.vendor, KbCpeMatch.product).in_(list(products)))
            .where(KbCpeMatch.vulnerable.is_(True))
        )
    rows = select(KbCve).where(KbCve.cve_id.in_(chosen)).subquery()

    buffer = io.BytesIO()
    count = 0
    # mtime=0 and fixed filename make the gzip bytes deterministic.
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as gz:
        for (raw,) in session.execute(select(rows.c.raw).order_by(rows.c.cve_id)):
            gz.write(canonical_json(raw).encode("utf-8") + b"\n")
            count += 1
    data = buffer.getvalue()
    data_path.write_bytes(data)

    as_of = data_as_of(session)
    runs = sorted(session.scalars(select(rows.c.sync_run_id).distinct()).all())
    manifest = SnapshotManifest(
        snapshot_id=fingerprint(
            (cve_id, digest)
            for cve_id, digest in session.execute(select(rows.c.cve_id, rows.c.raw_sha256))
        ),
        sha256=hashlib.sha256(data).hexdigest(),
        cve_count=count,
        created_at=datetime.now(UTC).isoformat(),
        sync_run_ids=list(runs),
        data_file=data_path.name,
        data_as_of=as_of.isoformat() if as_of else None,
    )
    (directory / "snapshot.json").write_text(manifest.to_json(), encoding="utf-8")
    return manifest


def read_manifest(directory: Path) -> SnapshotManifest:
    data = json.loads((directory / "snapshot.json").read_text(encoding="utf-8"))
    return SnapshotManifest(**data)


def import_snapshot(session: Session, directory: Path) -> SnapshotManifest:
    """Load a snapshot into an EMPTY knowledge base and check its integrity."""
    manifest = read_manifest(directory)
    data = (directory / manifest.data_file).read_bytes()
    if hashlib.sha256(data).hexdigest() != manifest.sha256:
        raise ValueError("snapshot file does not match its manifest sha256")
    if session.scalar(select(func.count()).select_from(KbCve)):
        raise ValueError("knowledge base is not empty; import into a fresh database")

    now = datetime.now(UTC)
    run = KbSyncRun(
        source=f"snapshot:{manifest.snapshot_id}",
        started_at=now,
        finished_at=now,
        status="succeeded",
        scope={
            "snapshot_id": manifest.snapshot_id,
            "sha256": manifest.sha256,
            "data_as_of": manifest.data_as_of,
        },
        cves_seen=manifest.cve_count,
        cves_written=0,
    )
    session.add(run)
    session.flush()

    written = 0
    with gzip.open(io.BytesIO(data), "rt", encoding="utf-8") as fh:
        for line in fh:
            raw: dict[str, Any] = json.loads(line)
            write_cve(session, raw, run.id, now)
            written += 1
    run.cves_written = written
    session.flush()

    if written != manifest.cve_count:
        raise ValueError(f"snapshot has {written} records, manifest says {manifest.cve_count}")
    if kb_fingerprint(session) != manifest.snapshot_id:
        raise ValueError("imported KB does not reproduce the snapshot id")
    session.commit()
    return manifest
