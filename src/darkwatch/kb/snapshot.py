"""Frozen knowledge base snapshots for reproducible evaluation.

The evaluation must run the baseline and CAVIE against the same NVD data.
NVD changes daily, so the KB is exported to a file whose name and id come
from its content:

    snapshot.jsonl.gz   one raw NVD CVE object per line, sorted by CVE id
    snapshot.json       manifest: snapshot_id, sha256, CVE count, sync runs
    epss.csv.gz         the EPSS scores of these CVEs, if there were any. They change every
                        day, so they are not part of the snapshot_id
    setups.jsonl.gz     the setups that publishers state for these CVEs, if there are any. They
                        change what CAVIE says, so they are part of the snapshot_id

The same content always produces the same snapshot_id and the same bytes.
Importing a snapshot into an empty database restores that exact KB.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from darkwatch.kb import epss, setup
from darkwatch.kb.catalog import MVP_CATALOG, catalog_pairs, get_product
from darkwatch.kb.models import KbCpeMatch, KbCve, KbSyncRun
from darkwatch.kb.runs import complete_until, has_every_name, oldest
from darkwatch.kb.store import canonical_json, lock_for_writing, write_cve


@dataclass(frozen=True)
class SnapshotManifest:
    snapshot_id: str
    sha256: str
    cve_count: int
    created_at: str
    sync_run_ids: list[int]
    data_file: str
    data_as_of: str | None = None  # when NVD was read, not when the file was written
    # Catalog products whose CVEs are all in here. CVEs of others can be here by chance.
    products: list[str] = field(default_factory=list)
    match_strings: list[str] | None = None  # the NVD names these products had then

    @property
    def covered(self) -> frozenset[tuple[str, str]]:
        return catalog_pairs(p for p in self.products if has_every_name(p, self.match_strings))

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
    setups = setup.setup_digests(setup.stored_setups(session))
    return fingerprint([*((cve_id, digest) for cve_id, digest in rows), *setups])


def read_snapshot_records(directory: Path) -> tuple[SnapshotManifest, list[dict[str, Any]]]:
    """Read and verify a snapshot without a database (for offline evaluation)."""
    manifest = read_manifest(directory)
    data = (directory / manifest.data_file).read_bytes()
    if hashlib.sha256(data).hexdigest() != manifest.sha256:
        raise ValueError("snapshot file does not match its manifest sha256")
    with gzip.open(io.BytesIO(data), "rt", encoding="utf-8") as fh:
        records = [json.loads(line) for line in fh]
    return manifest, records


def read_snapshot_epss(directory: Path) -> epss.EpssScores | None:
    path = directory / epss.FILE_NAME
    return epss.read_scores(path.read_bytes()) if path.exists() else None


def read_snapshot_setups(directory: Path) -> dict[str, setup.NeededSetup]:
    path = directory / setup.FILE_NAME
    return setup.read_setups(path.read_bytes()) if path.exists() else {}


def export_snapshot(
    session: Session, directory: Path, products: Iterable[tuple[str, str]] | None = None
) -> SnapshotManifest:
    """Freeze the KB, or only the CVEs that affect the given NVD vendor/product pairs."""
    directory.mkdir(parents=True, exist_ok=True)
    data_path = directory / "snapshot.jsonl.gz"

    chosen = select(KbCve.cve_id)
    until = complete_until(session, snapshots=True)
    covered = [p.key for p in MVP_CATALOG if p.key in until]
    if products is not None:
        pairs = set(products)
        chosen = (
            select(KbCpeMatch.cve_id)
            .where(tuple_(KbCpeMatch.vendor, KbCpeMatch.product).in_(pairs))
            .where(KbCpeMatch.vulnerable.is_(True))
        )
        covered = [key for key in covered if pairs.issuperset(get_product(key).nvd_products)]
    # One query, so a sync that commits meanwhile cannot change half of the snapshot.
    rows = session.execute(
        select(KbCve.cve_id, KbCve.raw, KbCve.raw_sha256, KbCve.sync_run_id)
        .where(KbCve.cve_id.in_(chosen))
        .order_by(KbCve.cve_id)
    )

    buffer = io.BytesIO()
    digests: list[tuple[str, str]] = []
    runs: set[int] = set()
    # mtime=0 and fixed filename make the gzip bytes deterministic.
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as gz:
        for cve_id, raw, digest, run_id in rows:
            gz.write(canonical_json(raw).encode("utf-8") + b"\n")
            digests.append((cve_id, digest))
            runs.add(run_id)
    data = buffer.getvalue()
    data_path.write_bytes(data)

    exported = {cve_id for cve_id, _ in digests}
    setups = {i: s for i, s in setup.stored_setups(session).items() if i in exported}
    if setups:
        (directory / setup.FILE_NAME).write_bytes(setup.write_setups(setups))

    as_of = oldest(until[key] for key in covered)
    manifest = SnapshotManifest(
        snapshot_id=fingerprint([*digests, *setup.setup_digests(setups)]),
        sha256=hashlib.sha256(data).hexdigest(),
        cve_count=len(digests),
        created_at=datetime.now(UTC).isoformat(),
        sync_run_ids=sorted(runs),
        data_file=data_path.name,
        data_as_of=as_of.isoformat() if as_of else None,
        products=covered,
        match_strings=[m for key in covered for m in get_product(key).match_strings()],
    )
    (directory / "snapshot.json").write_text(manifest.to_json(), encoding="utf-8")
    if scores := epss.stored_scores(session):
        data = epss.write_scores(scores, exported)
        (directory / epss.FILE_NAME).write_bytes(data)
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
    lock_for_writing(session)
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
            "products": manifest.products,
            "match_strings": manifest.match_strings,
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
    setup.store_setups(session, read_snapshot_setups(directory))

    if written != manifest.cve_count:
        raise ValueError(f"snapshot has {written} records, manifest says {manifest.cve_count}")
    if kb_fingerprint(session) != manifest.snapshot_id:
        raise ValueError("imported KB does not reproduce the snapshot id")
    session.commit()
    return manifest
