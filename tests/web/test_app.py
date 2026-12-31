from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.platform.worker import Worker
from darkwatch.web.app import create_app
from tests.kb.conftest import needs_db
from tests.platform.conftest import LAB, empty_kb, engine, lab, sessions
from tests.platform.test_worker import fake_nvd, fake_scanner, vers_report

__all__ = ["empty_kb", "engine", "lab", "sessions"]

pytestmark = needs_db


@pytest.fixture
def client(sessions: sessionmaker[Session], tmp_path: Path) -> Iterator[TestClient]:
    (tmp_path / "index.html").write_text("<title>Dark Watch</title>", encoding="utf-8")
    scanner = fake_scanner({"report": vers_report(LAB)})
    app = create_app(sessions, scanner, tmp_path)
    with TestClient(app, base_url="http://localhost:8000") as c:
        yield c


def _add(client: TestClient, url: str = LAB) -> str:
    response = client.post("/api/websites", json={"url": url, "authorized": True})
    assert response.status_code == 201, response.text
    website_id: str = response.json()["id"]
    return website_id


def test_add_scan_and_read_the_report(client: TestClient, sessions: sessionmaker[Session]) -> None:
    website_id = _add(client)
    scan = client.post(f"/api/websites/{website_id}/scans").json()
    assert scan["status"] == "queued"
    assert client.get(f"/api/scans/{scan['id']}/report").status_code == 404

    Worker(sessions, fake_scanner({"report": vers_report(LAB)}), fake_nvd([])).run_next()

    detail = client.get(f"/api/scans/{scan['id']}").json()
    assert detail["status"] == "done"
    assert detail["url"] == f"http://{LAB}"
    assert len(detail["technologies"]) == 2
    report = client.get(f"/api/scans/{scan['id']}/report").json()
    assert report["contract"] == "AssessmentReport"
    page = client.get(f"/api/scans/{scan['id']}/report.html")
    assert "CVE-2099-0001" in page.text
    download = client.get(f"/api/scans/{scan['id']}/report.json")
    assert "attachment" in download.headers["content-disposition"]
    assert len(download.json()["technologies"]) == 2
    assert download.json()["scan_notes"] == detail["warnings"]
    [website] = client.get("/api/websites").json()
    assert website["scans"][0]["summary"]["matched"] == 1

    assert client.get(f"/api/scans/{scan['id']}/changes").json() is None
    stated = {"technology": "Tomcat", "version": "9.0.1"}
    second = client.put(f"/api/scans/{scan['id']}/versions", json=stated)
    assert second.status_code == 202
    assert client.post(f"/api/scans/{scan['id']}/recheck").status_code == 409  # one at a time
    Worker(sessions, fake_scanner(), fake_nvd([])).run_next()
    detail = client.get(f"/api/scans/{second.json()['id']}").json()
    assert detail["known_versions"] == {"Tomcat": "9.0.1"}
    changes = client.get(f"/api/scans/{second.json()['id']}/changes").json()
    assert changes["versions"] == [{"technology": "Tomcat", "before": None, "now": "9.0.1"}]

    assert client.delete(f"/api/websites/{website_id}").status_code == 204
    assert client.get(f"/api/scans/{scan['id']}").status_code == 404


def test_patched_cves_are_not_listed_again(
    client: TestClient, sessions: sessionmaker[Session]
) -> None:
    website_id = _add(client)

    def scan() -> str:
        scan_id: str = client.post(f"/api/websites/{website_id}/scans").json()["id"]
        Worker(sessions, fake_scanner({"report": vers_report(LAB)}), fake_nvd([])).run_next()
        return scan_id

    def mark(scan_id: str, how: str, *cves: str) -> int:
        body = {"technology": "Bootstrap", "cve_ids": cves, "mark": how}
        return client.put(f"/api/scans/{scan_id}/patched", json=body).status_code

    def counts() -> tuple[int, int]:
        summary = client.get("/api/websites").json()[0]["scans"][0]["summary"]
        assert sum(summary["levels"].values()) == summary["findings"]
        return summary["findings"], summary["patched"]

    first = scan()
    assert counts() == (1, 0)
    assert mark(first, "patched", "CVE-1999-9999") == 409  # not a finding of this scan
    assert mark(first, "patched", "CVE-2099-0001") == 204
    assert mark(first, "patched", "CVE-2099-0001") == 204  # twice is no problem
    assert counts() == (0, 1)
    assert "Nothing is open" in client.get(f"/api/scans/{first}/report.html").text

    second = scan()  # the same version, so the same CVE again
    assert counts() == (0, 1)
    assert client.get(f"/api/scans/{second}/changes").json()["new_cves"] == []
    with sessions() as session:  # the sample scan of Vers is older than this test
        session.execute(text("UPDATE patched_cve SET marked_at = '2000-01-01T00:00:00Z'"))
        session.commit()

    def noted() -> list[bool]:
        return [p["seen_again"] for p in client.get(f"/api/scans/{second}").json()["patched"]]

    assert noted() == [True]
    assert mark(second, "quiet", "CVE-2099-0001") == 204
    assert noted() == [False]

    assert mark(second, "open", "CVE-2099-0001") == 204
    assert noted() == []
    assert counts() == (1, 0)


def test_a_result_of_earlier_rules_asks_for_a_new_check(
    client: TestClient, sessions: sessionmaker[Session]
) -> None:
    website_id = _add(client)
    scan_id = client.post(f"/api/websites/{website_id}/scans").json()["id"]
    Worker(sessions, fake_scanner({"report": vers_report(LAB)}), fake_nvd([])).run_next()
    with sessions() as session:
        old = """UPDATE scan SET report = jsonb_set(report, '{contract_version}', '"1.0"')"""
        session.execute(text(old))
        session.commit()
    assert client.get(f"/api/scans/{scan_id}").json()["patched"] == []
    report = client.get(f"/api/scans/{scan_id}/report")
    assert (report.status_code, "Check CVEs again" in report.json()["detail"]) == (409, True)
    again = client.post(f"/api/scans/{scan_id}/recheck").json()["id"]
    Worker(sessions, fake_scanner(), fake_nvd([])).run_next()
    assert client.get(f"/api/scans/{again}/report").status_code == 200


def test_errors_are_readable(client: TestClient) -> None:
    refused = client.post("/api/websites", json={"url": "http://10.0.0.1", "authorized": True})
    assert (refused.status_code, "Private" in refused.json()["detail"]) == (422, True)
    assert client.post("/api/websites", json={"url": "example.com"}).status_code == 409
    website_id = _add(client, "example.com")
    assert client.post(f"/api/websites/{website_id}/scans").status_code == 409
    not_found = client.post(f"/api/websites/{website_id}/verify")
    assert (not_found.status_code, "not found" in not_found.json()["detail"]) == (409, True)


def test_other_websites_cannot_use_the_api(client: TestClient) -> None:
    website_id = _add(client)
    scans = f"/api/websites/{website_id}/scans"
    assert client.post(scans, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post(scans, headers={"Origin": "null"}).status_code == 403
    # DNS rebinding: a foreign name that points at this computer
    assert client.get("/api/websites", headers={"Host": "evil.example"}).status_code == 400
    assert client.post(scans, headers={"Origin": "http://localhost:8000"}).status_code == 202


def test_meta_status_and_page(client: TestClient) -> None:
    meta = client.get("/api/meta").json()
    assert meta["lab_targets"] == [{"key": LAB, "label": "old nginx"}]
    assert len(meta["states"]) == 5
    assert "MySQL" in meta["technologies"]
    status = client.get("/api/status").json()
    assert status == {"worker": False, "scanner": True, "cves": 0, "kb_as_of": None}
    page = client.get("/")
    assert "Dark Watch" in page.text
    assert "default-src 'self'" in page.headers["content-security-policy"]
