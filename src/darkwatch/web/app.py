"""The web API, and the built website as static files.

There is no login yet, so the app must only be reachable from this computer:
docker-compose publishes it on 127.0.0.1, the Host header must be a local name, and
requests that change something are refused when another website's page sends them.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker
from starlette.middleware.trustedhost import TrustedHostMiddleware

from darkwatch.contracts import ApplicabilityState, AssessmentReport
from darkwatch.ingest.owner import known_technologies
from darkwatch.kb.db import make_engine, make_sessionmaker
from darkwatch.kb.models import KbCve
from darkwatch.kb.runs import data_as_of
from darkwatch.platform import service
from darkwatch.platform.models import Scan, Website
from darkwatch.platform.scanner_client import ScannerClient, ScannerError
from darkwatch.platform.targets import InvalidTargetError, lab_targets
from darkwatch.platform.worker import worker_is_running
from darkwatch.reporting import PdfUnavailableError, render_html, render_pdf
from darkwatch.reporting.render import COVERAGE_REASONS, LEVEL_LABELS
from darkwatch.web.schemas import (
    ChangesOut,
    Choice,
    KnownVersion,
    MarkCves,
    Meta,
    NewWebsite,
    PatchedOut,
    ScanDetail,
    ScanOut,
    Status,
    WebsiteOut,
)

LOCAL_HOSTS = ["localhost", "127.0.0.1"]
_CSP = (
    "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


def current_organization() -> UUID:
    """The tenant of this request. Login will replace this one function."""
    return service.DEMO_ORGANIZATION


def get_session(request: Request) -> Iterator[Session]:
    with request.app.state.sessions() as session:
        yield session


def get_scanner(request: Request) -> ScannerClient:
    scanner: ScannerClient = request.app.state.scanner
    return scanner


Db = Annotated[Session, Depends(get_session)]
Org = Annotated[UUID, Depends(current_organization)]
Scanner = Annotated[ScannerClient, Depends(get_scanner)]


def own_website(website_id: UUID, session: Db, org: Org) -> Website:
    return service.get_website(session, org, website_id)


def own_scan(scan_id: UUID, session: Db, org: Org) -> Scan:
    return service.get_scan(session, org, scan_id)


OwnWebsite = Annotated[Website, Depends(own_website)]
OwnScan = Annotated[Scan, Depends(own_scan)]

api = APIRouter(prefix="/api")


@api.get("/meta")
def meta() -> Meta:
    return Meta(
        stages=[Choice(key=key, label=label) for key, label in service.STAGES],
        states=[Choice(key=state.value, label=state.label) for state in ApplicabilityState],
        levels=[Choice(key=key, label=label) for key, label in LEVEL_LABELS.items()],
        coverage_reasons=COVERAGE_REASONS,
        lab_targets=[Choice(key=name, label=text) for name, text in lab_targets().items()],
        technologies=sorted(known_technologies(), key=str.casefold),
    )


@api.get("/status")
def status(session: Db, scanner: Scanner) -> Status:
    return Status(
        cves=session.scalar(select(func.count()).select_from(KbCve)) or 0,
        kb_as_of=data_as_of(session),
        worker=worker_is_running(session),
        scanner=scanner.is_up(),
    )


@api.get("/websites")
def websites(session: Db, org: Org) -> list[WebsiteOut]:
    return [WebsiteOut.of(w) for w in service.list_websites(session, org)]


@api.post("/websites", status_code=201)
def add_website(new: NewWebsite, session: Db, org: Org) -> WebsiteOut:
    return WebsiteOut.of(service.add_website(session, org, new.url, authorized=new.authorized))


@api.get("/websites/{website_id}")
def website(website: OwnWebsite) -> WebsiteOut:
    return WebsiteOut.of(website)


@api.delete("/websites/{website_id}", status_code=204)
def delete_website(website: OwnWebsite, session: Db) -> None:
    service.delete_website(session, website)


@api.post("/websites/{website_id}/verify")
def verify_website(website: OwnWebsite, session: Db, scanner: Scanner) -> WebsiteOut:
    if not service.verify_website(session, website, scanner):
        raise service.ConflictError(
            "The code was not found in the file or in the DNS record. "
            "A new DNS record can take some minutes to appear."
        )
    return WebsiteOut.of(website)


@api.post("/websites/{website_id}/scans", status_code=202)
def start_scan(website: OwnWebsite, session: Db) -> ScanOut:
    return ScanOut.of(service.queue_scan(session, website))


@api.get("/scans/{scan_id}")
def scan(scan: OwnScan) -> ScanDetail:
    return ScanDetail.of(
        scan,
        url=scan.website.url,
        known_versions=scan.website.known_versions,
        patched=[PatchedOut.of(p) for p in service.patched_cves(scan)],
    )


@api.put("/scans/{scan_id}/patched", status_code=204)
def mark_cves(marked: MarkCves, scan: OwnScan, session: Db) -> None:
    """Move findings to the list of patched ones, or back. It counts for the whole website."""
    service.mark_cves(session, scan, marked.technology, marked.cve_ids, marked.mark)


@api.put("/scans/{scan_id}/versions", status_code=202)
def state_version(stated: KnownVersion, scan: OwnScan, session: Db) -> ScanOut:
    """Store a version the owner states, and assess the scan again with it."""
    service.set_known_version(session, scan.website, stated.technology, stated.version)
    return ScanOut.of(service.queue_recheck(session, scan))


@api.post("/scans/{scan_id}/recheck", status_code=202)
def recheck(scan: OwnScan, session: Db) -> ScanOut:
    return ScanOut.of(service.queue_recheck(session, scan))


@api.get("/scans/{scan_id}/changes")
def scan_changes(scan: OwnScan, session: Db) -> ChangesOut | None:
    found = service.changes(session, scan)
    return ChangesOut.of(found) if found else None


def stored_report(scan: OwnScan) -> AssessmentReport:
    return service.read_report(scan)


Report = Annotated[AssessmentReport, Depends(stored_report)]


@api.get("/scans/{scan_id}/report", response_model=AssessmentReport)
def report(report: Report) -> Response:
    # Already validated: as a plain return value it would be validated once more.
    return Response(report.model_dump_json(), media_type="application/json")


@api.get("/scans/{scan_id}/report.{kind}", response_class=Response)
def report_file(kind: Literal["html", "pdf", "json"], report: Report, scan: OwnScan) -> Response:
    name = re.sub(r"[^a-z0-9.-]", "-", scan.website.host)
    headers = {"Content-Disposition": f'attachment; filename="darkwatch-{name}.{kind}"'}
    if kind == "json":
        # With what the scan saw and could not do, so that the file alone explains a result.
        seen = {"technologies": scan.technologies or [], "scan_notes": scan.warnings}
        text = json.dumps(report.model_dump(mode="json") | seen, indent=2, ensure_ascii=False)
        return Response(text, media_type="application/json", headers=headers)
    html = render_html(report)
    if kind == "html":
        return HTMLResponse(html)  # opens in the browser
    try:
        return Response(render_pdf(html), media_type="application/pdf", headers=headers)
    except PdfUnavailableError as exc:
        raise HTTPException(501, str(exc)) from exc


def create_app(
    sessions: sessionmaker[Session] | None = None,
    scanner: ScannerClient | None = None,
    static: Path | None = None,
) -> FastAPI:
    app = FastAPI(
        title="Dark Watch",
        version="0.1.0",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
    )
    app.state.sessions = sessions or make_sessionmaker(make_engine())
    app.state.scanner = scanner or ScannerClient()
    app.include_router(api)

    @app.middleware("http")
    async def protect(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        origin = request.headers.get("origin")
        if (
            request.method not in ("GET", "HEAD")
            and origin is not None
            and urlsplit(origin).netloc != request.headers.get("host")
        ):
            return JSONResponse({"detail": "request from another website"}, 403)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not request.url.path.startswith("/api/"):  # the report page brings its own policy
            response.headers["Content-Security-Policy"] = _CSP
        return response

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=LOCAL_HOSTS)

    def _error(status: int) -> Callable[[Request, Exception], JSONResponse]:
        return lambda _, exc: JSONResponse({"detail": str(exc)}, status)

    app.add_exception_handler(service.NotFoundError, _error(404))
    app.add_exception_handler(service.ConflictError, _error(409))
    app.add_exception_handler(InvalidTargetError, _error(422))
    app.add_exception_handler(ScannerError, _error(503))

    folder = static or Path(os.environ.get("DARKWATCH_STATIC", "frontend/dist"))
    if folder.is_dir():
        app.mount("/", StaticFiles(directory=folder, html=True), name="website")
    return app
