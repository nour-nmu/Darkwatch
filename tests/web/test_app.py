from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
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
