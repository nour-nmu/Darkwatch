"""The setup a CVE needs, in the words of its publisher.

CVE Program records have an optional field for it ("configurations"), which NVD does not pass
on. It is the best statement there is about what a server must look like to be affected:
written by the people who know the flaw, and about one CVE, not guessed from its description.
"""

from __future__ import annotations

import gzip
import io
import json
import re
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from darkwatch.kb.models import KbCve, KbSetup
from darkwatch.kb.store import lock_for_writing

FILE_NAME = "setups.jsonl.gz"
MAX_CHARS = 1500

# A whole statement that says "no setup needed". Anything that goes on with a condition is not.
_NONE_NEEDED = re.compile(
    r"(there (is|are) )?no (special|specific|additional|particular|non-default) "
    r"(configurations?|settings?|setup)( (is|are))? (required|needed|necessary)"
    r"( (to be|for)( (affected|vulnerable|exposed|exposure))?"
    r"( (by|to) (this (issue|vulnerability)|CVE-[0-9-]+))?)?\.?",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class NeededSetup:
    publisher: str
    text: str

    @property
    def none_needed(self) -> bool:
        return _NONE_NEEDED.fullmatch(self.text) is not None


def needed_setup(record: dict[str, Any]) -> NeededSetup | None:
    """What the publisher states in a CVE Program record, if anything."""
    meta = record.get("cveMetadata") or {}
    if meta.get("state") != "PUBLISHED":
        return None
    stated = (record.get("containers") or {}).get("cna", {}).get("configurations") or []
    texts = (
        " ".join(str(s.get("value") or "").split())
        for s in stated
        if str(s.get("lang") or "en").lower().startswith("en")
    )
    text = " ".join(dict.fromkeys(filter(None, texts)))
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS].rsplit(" ", 1)[0] + " …"
    if not any(c.isalpha() for c in text) or text.strip(" .").upper() in {"N/A", "NA", "NONE"}:
        return None
    return NeededSetup(str(meta.get("assignerShortName") or "unknown"), text)


def write_setups(setups: dict[str, NeededSetup]) -> bytes:
    """The same setups give the same bytes."""
    lines = (
        json.dumps({"id": cve_id, "publisher": s.publisher, "text": s.text}, ensure_ascii=False)
        for cve_id, s in sorted(setups.items())
    )
    return gzip.compress("".join(f"{line}\n" for line in lines).encode(), mtime=0)


def read_setups(data: bytes) -> dict[str, NeededSetup]:
    with gzip.open(io.BytesIO(data), "rt", encoding="utf-8") as lines:
        rows = map(json.loads, lines)
        return {row["id"]: NeededSetup(row["publisher"], row["text"]) for row in rows}


def stored_setups(session: Session) -> dict[str, NeededSetup]:
    """Those of the CVEs in the knowledge base. The others wait for their product."""
    rows = session.execute(
        select(KbSetup.cve_id, KbSetup.publisher, KbSetup.text).join(
            KbCve, KbCve.cve_id == KbSetup.cve_id
        )
    )
    return {cve_id: NeededSetup(publisher, text) for cve_id, publisher, text in rows}


def store_setups(
    session: Session, setups: dict[str, NeededSetup], replaces: Collection[str] | None = None
) -> None:
    """Store them instead of those of the CVEs in `replaces`, or of all CVEs. Does not commit."""
    lock_for_writing(session)
    old = delete(KbSetup)
    session.execute(old if replaces is None else old.where(KbSetup.cve_id.in_(replaces)))
    session.add_all(
        KbSetup(cve_id=cve_id, publisher=s.publisher, text=s.text) for cve_id, s in setups.items()
    )
    session.flush()


def setup_digests(setups: dict[str, NeededSetup]) -> Iterable[tuple[str, str]]:
    """Their part of the snapshot id. Without any setup, the id is that of the NVD data alone."""
    return ((f"{cve_id} setup", f"{s.publisher}: {s.text}") for cve_id, s in setups.items())
