"""The whole path from "Scan now" to a stored report, with a fake scanner and a fake NVD."""

from __future__ import annotations

import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import Engine, select, text, update
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.__main__ import _follow, main
from darkwatch.contracts import AssessmentReport
from darkwatch.ingest import ScanContext, ingest_report
from darkwatch.kb.catalog import MVP_CATALOG, catalog_pairs
from darkwatch.kb.models import KbSyncRun
from darkwatch.kb.nvd_client import NvdClient, RateLimiter
from darkwatch.kb.on_demand import fetch_missing_products
from darkwatch.kb.snapshot import canonical_json
from darkwatch.kb.source import LocalKbSource
from darkwatch.platform import service
from darkwatch.platform.models import Scan, Website
from darkwatch.platform.scanner_client import ScannerClient, ScannerError
from darkwatch.platform.worker import Worker, only_worker, worker_is_running
from tests.kb.conftest import load_raw_cve, needs_db
from tests.matching.conftest import SAMPLE_REPORT

from .conftest import LAB

pytestmark = needs_db

ORG = service.DEMO_ORGANIZATION


def vers_report(host: str) -> dict[str, Any]:
    """Apache from Vers's sample report, and Bootstrap, which is outside the catalog."""
    report: dict[str, Any] = json.loads(SAMPLE_REPORT.read_text(encoding="utf-8"))
    by_name = {t["technology"]: t for t in report["technologies"]}
    bootstrap = json.loads(
        json.dumps(by_name["jQuery"])
        .replace("jquery:jquery", "getbootstrap:bootstrap")
        .replace('"vendor": "jquery"', '"vendor": "getbootstrap"')
        .replace('"product": "jquery"', '"product": "bootstrap"')
        .replace("jQuery", "Bootstrap")
    )
    report["host"] = host
    report["technologies"] = report["cve_ready"] = [by_name["Apache"], bootstrap]
    report["vulnerabilities"] = []
    return report


def fake_scanner(
    result: dict[str, Any] | None = None,
    *,
    proof: str | None = None,
    checked: bool = True,
    calls: list[str] | None = None,
) -> ScannerClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request.url.path)
        if request.url.path == "/ownership":
            return httpx.Response(200, json={"method": proof, "checked": checked})
        events = [{"type": "stage", "text": "WhatWeb"}, {"type": "alive"}]
        if result:
            events.append({"type": "result", "warnings": [], "error": "", **result})
        return httpx.Response(200, text="".join(json.dumps(e) + "\n" for e in events))

    return ScannerClient(transport=httpx.MockTransport(handler))


def bootstrap_cve() -> dict[str, Any]:
    """A real record moved to another product, so the fake NVD has a Bootstrap CVE."""
    raw = canonical_json(load_raw_cve("CVE-2021-41773"))
    raw = raw.replace("CVE-2021-41773", "CVE-2099-0001").replace(
        "apache:http_server:2.4.49", "getbootstrap:bootstrap:*"
    )
    cve: dict[str, Any] = json.loads(raw)
    return cve


def fake_nvd(requests: list[str], status: int = 200) -> Callable[[], NvdClient]:
    def handler(request: httpx.Request) -> httpx.Response:
        match = request.url.params.get("virtualMatchString", "")
        requests.append(match)
        cves = [{"cve": bootstrap_cve()}] if match.endswith("getbootstrap:bootstrap") else []
        body = {
            "resultsPerPage": len(cves),
            "startIndex": 0,
            "totalResults": len(cves),
            "timestamp": "2026-12-25T12:00:00.000",
            "vulnerabilities": cves,
        }
        return httpx.Response(status, json=body)

    return lambda: NvdClient(
        transport=httpx.MockTransport(handler),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        max_attempts=1,
    )


def run(
    sessions: sessionmaker[Session],
    scanner: ScannerClient,
    nvd: Callable[[], NvdClient] | None = None,
    address: str = LAB,
    prepare: Callable[[Website], None] = lambda w: None,
) -> Scan:
    with sessions() as session:
        website = service.add_website(session, ORG, address, authorized=True)
        prepare(website)
        session.commit()
        scan_id = service.queue_scan(session, website).id
    assert Worker(sessions, scanner, nvd or fake_nvd([])).run_next()
    with sessions() as session:
        scan = service.get_scan(session, ORG, scan_id)
        _ = scan.report, scan.log, scan.technologies, scan.website  # load the deferred columns
        return scan


def test_a_scan_produces_a_report(sessions: sessionmaker[Session]) -> None:
    requests: list[str] = []
    scan = run(sessions, fake_scanner({"report": vers_report(LAB)}), fake_nvd(requests))

    assert (scan.status, scan.error, scan.stage) == ("done", None, "score")
    report = AssessmentReport.model_validate(scan.report)
    assert report.scan_id == scan.id
    # Bootstrap is outside the catalog, and Apache was never loaded: both came live from NVD.
    assert requests == ["cpe:2.3:a:apache:http_server", "cpe:2.3:a:getbootstrap:bootstrap"]
    assert {i.technology for i in report.items} == {"Bootstrap"}
    assert "Bootstrap" not in {c.technology for c in report.coverage}
    # NVD had nothing for Apache, and that must be visible.
    assert "Apache" in {c.technology for c in report.coverage}
    assert scan.summary is not None
    assert scan.summary["matched"] == len(report.items)
    assert scan.summary["checked"] == 1
    assert sum(scan.summary["bands"].values()) == scan.summary["findings"]
    assert sum(scan.summary["cvss"].values()) == scan.summary["findings"]
    assert "WhatWeb" in [e["text"] for e in scan.log]
    assert {t["technology"] for t in scan.technologies or []} == {"Apache", "Bootstrap"}


def test_live_data_is_kept_for_the_next_scan(sessions: sessionmaker[Session]) -> None:
    requests: list[str] = []
    scanner = fake_scanner({"report": vers_report(LAB)})
    run(sessions, scanner, fake_nvd(requests))
    with sessions() as session:
        website = service.list_websites(session, ORG)[0]
        service.queue_scan(session, website)
    Worker(sessions, scanner, fake_nvd(requests)).run_next()
    assert len(requests) == 2  # one per product, none for the second scan


def test_a_failed_nvd_lookup_is_shown_and_not_a_clean_result(
    sessions: sessionmaker[Session],
) -> None:
    scan = run(sessions, fake_scanner({"report": vers_report(LAB)}), fake_nvd([], status=503))
    assert scan.status == "done"
    assert any("Bootstrap" in w and "failed" in w for w in scan.warnings)
    report = AssessmentReport.model_validate(scan.report)
    assert {c.technology: c.reason for c in report.coverage}["Bootstrap"] == "not_in_knowledge_base"


@pytest.mark.parametrize(
    ("result", "message"),
    [
        ({"report": None, "error": "Vers failed: boom"}, "Vers failed: boom"),
        (None, "stopped before"),
        ({"report": {"tool": "other"}}, "not a Vers"),
    ],
)
def test_a_failed_scan_says_why(
    sessions: sessionmaker[Session], result: dict[str, Any] | None, message: str
) -> None:
    scan = run(sessions, fake_scanner(result))
    assert scan.status == "failed"
    assert message in (scan.error or "")
    assert scan.report is None
    assert scan.finished_at is not None


def test_a_report_about_another_host_is_refused(sessions: sessionmaker[Session]) -> None:
    scan = run(sessions, fake_scanner({"report": vers_report("other.example")}))
    assert scan.status == "failed"
    assert "does not match the authorized host" in (scan.error or "")


def test_old_cve_data_is_reported(sessions: sessionmaker[Session]) -> None:
    _record_sync(sessions, {p.key: timedelta(days=8) for p in MVP_CATALOG})
    scan = run(sessions, fake_scanner({"report": vers_report(LAB)}))
    assert any("newer CVEs are missing" in w for w in scan.warnings)


def test_cve_data_of_unknown_age_is_reported(sessions: sessionmaker[Session]) -> None:
    with sessions() as session:
        row = KbSyncRun(source="snapshot", started_at=datetime.now(UTC), status="succeeded")
        row.scope = {"snapshot_id": "nvd-x", "data_as_of": None, "products": ["php"]}
        row.cves_seen = row.cves_written = 0
        session.add(row)
        session.commit()
    scan = run(sessions, fake_scanner({"report": vers_report(LAB)}))
    assert any("age of the CVE data is not known" in w for w in scan.warnings)


def test_recent_cve_data_needs_no_warning(sessions: sessionmaker[Session]) -> None:
    _record_sync(sessions, {p.key: timedelta(days=2) for p in MVP_CATALOG})
    scan = run(sessions, fake_scanner({"report": vers_report(LAB)}))
    assert not any("newer CVEs are missing" in w for w in scan.warnings)


# --- keeping the CVE data current ---------------------------------------------------


def _record_sync(sessions: sessionmaker[Session], ages: dict[str, timedelta]) -> None:
    now = datetime.now(UTC)
    with sessions() as session:
        for key, age in ages.items():
            run = KbSyncRun(source="test", started_at=now - age, status="succeeded")
            run.scope, run.cves_seen, run.cves_written = {"products": [key]}, 0, 0
            session.add(run)
        session.commit()


def test_a_new_nvd_name_of_a_looked_up_product_is_read(
    sessions: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The product counts as checked only when all the names it has now were read."""
    ingest = ingest_report(json.dumps(vers_report(LAB)), ScanContext(ORG, uuid4(), uuid4(), LAB))
    first, renamed, added = ("getbootstrap", "bootstrap"), ("a", "bootstrap"), ("b", "bootstrap")

    def look_up(*others: tuple[str, str], status: int = 200) -> tuple[list[str], LocalKbSource]:
        requests: list[str] = []
        monkeypatch.setattr("darkwatch.matching.normalize.product_aliases", lambda: {first: others})
        result = fetch_missing_products(sessions, fake_nvd(requests, status), ingest.observations)
        with sessions() as session:
            kb = LocalKbSource(session, on_demand=result.available)
        return [r for r in requests if "bootstrap" in r], kb

    _record_sync(sessions, {p.key: timedelta(hours=1) for p in MVP_CATALOG})
    assert look_up(renamed)[1].covered >= {first, renamed}
    assert look_up(renamed)[0] == []  # nothing new
    assert added not in look_up(added, status=503)[1].covered
    requests, kb = look_up(added)  # as many names as before, but another one
    assert requests == ["cpe:2.3:a:getbootstrap:bootstrap", "cpe:2.3:a:b:bootstrap"]
    assert kb.covered >= {first, added}


def test_the_oldest_product_is_refreshed_first(sessions: sessionmaker[Session]) -> None:
    ages = {p.key: timedelta(hours=1) for p in MVP_CATALOG}
    _record_sync(sessions, ages | {"php": timedelta(days=2), "openssl": timedelta(days=3)})
    requests: list[str] = []
    worker = Worker(sessions, fake_scanner(), fake_nvd(requests))
    assert [worker.refresh_next() for _ in range(3)] == [True, True, False]
    assert requests == ["cpe:2.3:a:openssl:openssl", "cpe:2.3:a:php:php"]


def test_products_without_data_are_read(sessions: sessionmaker[Session]) -> None:
    worker = Worker(sessions, fake_scanner(), fake_nvd([]))
    while worker.refresh_next():
        pass
    with sessions() as session:
        assert LocalKbSource(session).covered == catalog_pairs(p.key for p in MVP_CATALOG)


def test_a_failed_refresh_waits_and_lets_the_others_go_on(
    sessions: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1000.0]
    monkeypatch.setattr("darkwatch.platform.worker.time.monotonic", lambda: clock[0])
    requests: list[str] = []
    worker = Worker(sessions, fake_scanner(), fake_nvd(requests, status=503))
    assert [worker.refresh_next() for _ in range(8)] == [True] * 7 + [False]
    assert len(requests) == len(set(requests)) == 7
    clock[0] += 3601
    assert worker.refresh_next()


# --- permission -------------------------------------------------------------------


def _verified(days_ago: int) -> Callable[[Website], None]:
    def prepare(website: Website) -> None:
        website.verified_at = datetime.now(UTC) - timedelta(days=days_ago)

    return prepare


def test_a_public_website_needs_verification_first(sessions: sessionmaker[Session]) -> None:
    with sessions() as session:
        website = service.add_website(session, ORG, "example.com", authorized=True)
        assert website.verified_at is None
        with pytest.raises(service.ConflictError, match="Verify"):
            service.queue_scan(session, website)
        assert not service.verify_website(session, website, fake_scanner(proof=None))
        assert service.verify_website(session, website, fake_scanner(proof="dns"))
        assert website.verified_by == "dns"
        service.queue_scan(session, website)


def test_nothing_is_added_without_permission(sessions: sessionmaker[Session]) -> None:
    with sessions() as session:
        with pytest.raises(service.ConflictError, match="allowed"):
            service.add_website(session, ORG, LAB, authorized=False)
        assert service.list_websites(session, ORG) == []


def test_an_old_proof_is_checked_again_before_scanning(sessions: sessionmaker[Session]) -> None:
    calls: list[str] = []
    scanner = fake_scanner({"report": vers_report("example.com")}, proof=None, calls=calls)
    scan = run(sessions, scanner, address="example.com", prepare=_verified(8))
    assert scan.status == "failed"
    assert "Verify the website again" in (scan.error or "")
    assert calls == ["/ownership"]  # nothing was scanned
    assert scan.website.verified_at is None


def test_a_proof_that_cannot_be_checked_is_not_lost(sessions: sessionmaker[Session]) -> None:
    calls: list[str] = []
    scanner = fake_scanner(checked=False, calls=calls)
    scan = run(sessions, scanner, address="example.com", prepare=_verified(8))
    assert scan.status == "failed"
    assert "could not be checked" in (scan.error or "")
    assert calls == ["/ownership"]  # nothing was scanned
    assert scan.website.verified_at is not None


def test_a_recent_proof_is_enough(sessions: sessionmaker[Session]) -> None:
    calls: list[str] = []
    scanner = fake_scanner({"report": vers_report("example.com")}, calls=calls)
    scan = run(sessions, scanner, address="example.com", prepare=_verified(1))
    assert scan.status == "done"
    assert calls == ["/scan"]


def test_another_organization_sees_nothing(sessions: sessionmaker[Session]) -> None:
    scan = run(sessions, fake_scanner({"report": vers_report(LAB)}))
    other = uuid4()
    with sessions() as session:
        assert service.list_websites(session, other) == []
        with pytest.raises(service.NotFoundError):
            service.get_scan(session, other, scan.id)
        with pytest.raises(service.NotFoundError):
            service.get_website(session, other, scan.website_id)


# --- the queue --------------------------------------------------------------------


def test_one_active_scan_per_website(sessions: sessionmaker[Session]) -> None:
    with sessions() as session:
        website = service.add_website(session, ORG, LAB, authorized=True)
        service.queue_scan(session, website)
        with pytest.raises(service.ConflictError, match="already in progress"):
            service.queue_scan(session, website)


def test_an_interrupted_scan_is_failed_and_not_repeated(sessions: sessionmaker[Session]) -> None:
    with sessions() as session:
        website = service.add_website(session, ORG, LAB, authorized=True)
        service.queue_scan(session, website)
        session.execute(update(Scan).values(status="running"))
        session.commit()
        with pytest.raises(service.ConflictError, match="running"):
            service.delete_website(session, website)
    worker = Worker(sessions, fake_scanner())
    worker.fail_interrupted()
    assert not worker.run_next()
    with sessions() as session:
        scan = session.scalars(select(Scan)).one()
        assert (scan.status, "interrupted" in (scan.error or "")) == ("failed", True)
        service.delete_website(session, scan.website)
        assert session.scalars(select(Scan)).all() == []


def test_deleting_a_website_as_its_scan_starts(sessions: sessionmaker[Session]) -> None:
    """The delete waits for the worker's claim, or the worker finds nothing. Neither crashes."""
    with sessions() as session, sessions() as claim, ThreadPoolExecutor() as pool:
        website = service.add_website(session, ORG, LAB, authorized=True)
        scan_id = service.queue_scan(session, website).id
        claim.scalars(select(Scan).with_for_update()).one().status = "running"
        claim.flush()
        delete = pool.submit(service.delete_website, session, website)
        with pytest.raises(TimeoutError):
            delete.result(timeout=0.5)
        claim.commit()
        with pytest.raises(service.ConflictError, match="running"):
            delete.result(timeout=10)
        assert claim.get(Scan, scan_id) is not None


def test_the_worker_skips_a_scan_that_is_deleted_as_it_takes_it(
    sessions: sessionmaker[Session],
) -> None:
    with sessions() as session, ThreadPoolExecutor() as pool:
        website = service.add_website(session, ORG, LAB, authorized=True)
        service.queue_scan(session, website)
        session.delete(website)
        session.flush()
        worker = pool.submit(Worker(sessions, fake_scanner()).run_next)
        with pytest.raises(TimeoutError):
            worker.result(timeout=0.5)
        session.commit()
        assert worker.result(timeout=10) is False


def test_the_worker_stops_when_it_loses_its_lock(
    engine: Engine, sessions: sessionmaker[Session]
) -> None:
    with pytest.raises(OperationalError), only_worker(engine) as lock:  # noqa: PT012
        assert lock is not None
        pid = lock.scalar(text("SELECT pg_backend_pid()"))
        lock.rollback()
        with engine.begin() as other:
            other.execute(text("SELECT pg_terminate_backend(:pid)"), {"pid": pid})
        Worker(sessions, fake_scanner(), lock=lock).run_forever()


def test_a_scan_stops_when_the_lock_is_lost(
    engine: Engine, sessions: sessionmaker[Session]
) -> None:
    def scanner(request: httpx.Request) -> httpx.Response:
        with engine.begin() as other:
            other.execute(text("SELECT pg_terminate_backend(:pid)"), {"pid": pid})
        events = [{"type": "stage", "text": "WhatWeb"}, {"type": "result", "error": "too late"}]
        return httpx.Response(200, text="".join(json.dumps(e) + "\n" for e in events))

    with sessions() as session:
        service.queue_scan(session, service.add_website(session, ORG, LAB, authorized=True))
    client = ScannerClient(transport=httpx.MockTransport(scanner))
    with pytest.raises(SQLAlchemyError), only_worker(engine) as lock:  # noqa: PT012
        assert lock is not None
        pid = lock.scalar(text("SELECT pg_backend_pid()"))
        lock.rollback()
        Worker(sessions, client, lock=lock).run_forever()
    with sessions() as session:
        scan = session.scalars(select(Scan)).one()
        assert (scan.status, "too late" in (scan.error or "")) == ("failed", False)


def test_one_unreadable_nvd_record_does_not_fail_the_scan(
    sessions: sessionmaker[Session],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1}
        body |= {"vulnerabilities": [{"cve": {"id": "CVE-2099-0001"}}]}
        return httpx.Response(200, json=body | {"timestamp": "2026-12-25T12:00:00.000"})

    def nvd() -> NvdClient:
        return NvdClient(transport=httpx.MockTransport(handler), rate_limiter=RateLimiter(1000))

    scan = run(sessions, fake_scanner({"report": vers_report(LAB)}), nvd)
    assert scan.status == "done"
    assert any("Bootstrap: the NVD lookup failed" in w for w in scan.warnings)
    report = AssessmentReport.model_validate(scan.report)
    assert "Bootstrap" in {c.technology for c in report.coverage}


def test_the_command_line_does_not_wait_for_a_worker_that_is_gone(
    sessions: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("darkwatch.__main__.WORKER_GONE_S", 0)
    with sessions() as session:
        website = service.add_website(session, ORG, LAB, authorized=True)
        scan = service.queue_scan(session, website)
        with pytest.raises(ScannerError, match="worker has stopped"):
            _follow(session, scan)


def test_the_command_line_explains_the_proof_when_it_cannot_be_checked(
    sessions: sessionmaker[Session],
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("darkwatch.__main__.make_engine", lambda: engine)
    monkeypatch.setattr("darkwatch.__main__.ScannerClient", lambda: fake_scanner(checked=False))
    assert main(["scan", "example.com", "--i-have-permission"]) == 1
    out, err = capsys.readouterr()
    assert "could not be checked" in err
    assert "darkwatch-verify-" in out


def test_only_one_worker_can_run(engine: Engine, sessions: sessionmaker[Session]) -> None:
    with sessions() as session:
        assert not worker_is_running(session)
        with only_worker(engine) as first, only_worker(engine) as second:
            assert first is not None
            assert second is None
            assert worker_is_running(session)
        assert not worker_is_running(session)


def test_an_approved_domain_needs_no_code(
    sessions: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(service.APPROVED_ENV, "example.com, ")
    scanner = fake_scanner({"report": vers_report("lms.example.com")})
    scan = run(sessions, scanner, address="lms.example.com")
    assert scan.status == "done"
    assert "approved" in scan.log[0]["text"]

    with sessions() as session:
        with pytest.raises(service.ConflictError):  # the permission tick is always needed
            service.add_website(session, ORG, "example.com", authorized=False)
        for other in ("notexample.com", "example.com.evil.org"):
            website = service.add_website(session, ORG, other, authorized=True)
            with pytest.raises(service.ConflictError):
                service.queue_scan(session, website)


def test_a_domain_taken_off_the_list_needs_the_code_again(
    sessions: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(service.APPROVED_ENV, "example.com")
    with sessions() as session:
        website = service.add_website(session, ORG, "example.com", authorized=True)
        assert service.is_ready(website)
        monkeypatch.setenv(service.APPROVED_ENV, "")
        assert not service.is_ready(website)


def test_a_stated_version_is_checked_without_contacting_the_website(
    sessions: sessionmaker[Session],
) -> None:
    calls: list[str] = []
    hidden = vers_report(LAB)
    for tech in hidden["technologies"]:
        tech |= {"version": "Unknown", "version_type": "Unknown", "version_confidence": "none"}
        tech["cpe"] |= {"ready": False, "cpe23": "", "reason": "no_version"}
    hidden["cve_ready"] = []
    scanner = fake_scanner({"report": hidden, "warnings": ["from the scanner"]}, calls=calls)
    first = run(sessions, scanner)
    assert first.summary is not None
    assert first.summary["matched"] == 0
    assert len(calls) == 1

    with sessions() as session:
        scan = service.get_scan(session, ORG, first.id)
        service.set_known_version(session, scan.website, "Bootstrap", " 3.4.1 ")
        second_id = service.queue_recheck(session, scan).id
    Worker(sessions, scanner, fake_nvd([])).run_next()
    assert len(calls) == 1  # nothing was sent

    with sessions() as session:
        second = service.get_scan(session, ORG, second_id)
        assert (second.status, second.error) == ("done", None)
        assert second.summary is not None
        assert second.summary["matched"] == 1
        assert second.warnings == ["from the scanner"]
        changes = service.changes(session, second)
        assert changes is not None
        assert changes.new_cves == ["CVE-2099-0001"]
        assert changes.versions == [("Bootstrap", None, "3.4.1")]
        first_again = service.get_scan(session, ORG, first.id)
        assert service.changes(session, first_again) is None  # nothing before it


@pytest.mark.parametrize(("name", "version"), [("Bootstrap", "newest"), ("Not a product", "1.0")])
def test_an_unusable_stated_version_is_refused(
    sessions: sessionmaker[Session], name: str, version: str
) -> None:
    with sessions() as session:
        website = service.add_website(session, ORG, LAB, authorized=True)
        with pytest.raises(service.ConflictError):
            service.set_known_version(session, website, name, version)
        assert website.known_versions == {}


def test_old_catalog_data_is_read_again(sessions: sessionmaker[Session]) -> None:
    requests: list[str] = []
    scanner = fake_scanner({"report": vers_report(LAB)})
    run(sessions, scanner, fake_nvd(requests))
    with sessions() as session:
        old = datetime.now(UTC) - timedelta(days=8)
        session.execute(update(KbSyncRun).values(started_at=old))
        service.queue_scan(session, service.list_websites(session, ORG)[0])
    Worker(sessions, scanner, fake_nvd(requests)).run_next()
    assert requests.count("cpe:2.3:a:apache:http_server") == 2
