"""Platform tables. Every tenant row carries organization_id and every query filters on it."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, ForeignKey, Index, String, Text, UniqueConstraint, Uuid, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from darkwatch.kb.models import Base, JsonType

ACTIVE = ("queued", "running")


class Organization(Base):
    __tablename__ = "organization"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(200))


class Website(Base):
    """A website (an Asset in the ERD) with its ownership proof and permission to scan."""

    __tablename__ = "website"
    __table_args__ = (UniqueConstraint("organization_id", "url"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organization.id"))
    url: Mapped[str] = mapped_column(Text)
    host: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(10))  # public | lab
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    authorized_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    verify_token: Mapped[str] = mapped_column(String(64))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_by: Mapped[str | None] = mapped_column(String(10))  # file | dns | lab

    known_versions: Mapped[dict[str, str]] = mapped_column(JsonType, default=dict)
    """Technology -> version, as the owner stated it. Used where a scan reads none."""

    patched: Mapped[list[PatchedCve]] = relationship(
        cascade="all, delete-orphan", order_by="(PatchedCve.technology, PatchedCve.cve_id)"
    )
    scans: Mapped[list[Scan]] = relationship(
        back_populates="website", cascade="all, delete-orphan", order_by="Scan.queued_at.desc()"
    )


class PatchedCve(Base):
    """A CVE that a member marked as already patched on a website.

    It belongs to the website, not to a scan, so later scans do not list it again.
    """

    __tablename__ = "patched_cve"

    website_id: Mapped[UUID] = mapped_column(
        ForeignKey("website.id", ondelete="CASCADE"), primary_key=True
    )
    technology: Mapped[str] = mapped_column(String(200), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organization.id"))
    marked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    note_hidden: Mapped[bool] = mapped_column(default=False)
    """The user does not want to be told that a later scan still finds it."""


class Scan(Base):
    """One scan and, while it is queued or running, the job itself."""

    __tablename__ = "scan"
    __table_args__ = (
        Index(
            "uq_scan_one_active_per_website",
            "website_id",
            unique=True,
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
        Index("ix_scan_website_queued_at", "website_id", "queued_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organization.id"))
    website_id: Mapped[UUID] = mapped_column(ForeignKey("website.id", ondelete="CASCADE"))

    reuses_scan_id: Mapped[UUID | None] = mapped_column(Uuid)
    """Set when nothing was sent to the website: the detection of that scan is used again."""

    status: Mapped[str] = mapped_column(String(10))  # queued | running | done | failed
    stage: Mapped[str | None] = mapped_column(String(20))  # see service.STAGES
    # Large columns are deferred: a list of scans does not load them.
    log: Mapped[list[dict[str, Any]]] = mapped_column(JsonType, default=list, deferred=True)
    warnings: Mapped[list[str]] = mapped_column(JsonType, default=list)
    scanner_warnings: Mapped[list[str]] = mapped_column(JsonType, default=list, deferred=True)
    """The part of `warnings` that belongs to `vers_report`, for a scan that uses it again."""
    error: Mapped[str | None] = mapped_column(Text)

    queued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    technologies: Mapped[list[dict[str, Any]] | None] = mapped_column(JsonType, deferred=True)
    vers_report: Mapped[dict[str, Any] | None] = mapped_column(JsonType, deferred=True)
    report: Mapped[dict[str, Any] | None] = mapped_column(JsonType, deferred=True)
    summary: Mapped[dict[str, Any] | None] = mapped_column(JsonType)

    website: Mapped[Website] = relationship(back_populates="scans")
