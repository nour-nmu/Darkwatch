"""Knowledge base tables (global, read-only to tenant code; no organization column).

One CVE row per NVD record, plus normalized child tables for what matching,
CAVIE, scoring and reporting need. The full NVD JSON is kept in `kb_cve.raw`
so a frozen snapshot can be exported and re-loaded byte for byte.

Configuration trees keep the operator and negate flag of both the
configuration and each node, because the matcher must evaluate AND/OR/NOT
exactly as NVD publishes them (see the ERD note in the EASM plan, change 13).
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

JsonType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


class KbSyncRun(Base):
    """One run of the NVD sync job. Every CVE row points at the run that wrote it."""

    __tablename__ = "kb_sync_run"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(50))  # e.g. "nvd-cve-api-2.0"
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20))  # running | succeeded | failed
    scope: Mapped[dict[str, Any]] = mapped_column(JsonType)  # products, since, ...
    cves_seen: Mapped[int] = mapped_column(Integer, default=0)
    cves_written: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)


class KbCve(Base):
    __tablename__ = "kb_cve"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    source_identifier: Mapped[str | None] = mapped_column(String(200))
    published: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_modified: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    vuln_status: Mapped[str] = mapped_column(String(50))
    description: Mapped[str] = mapped_column(Text, default="")

    # CISA Known Exploited Vulnerabilities fields, as published inside the NVD record.
    cisa_exploit_add: Mapped[date | None] = mapped_column(Date)
    cisa_action_due: Mapped[date | None] = mapped_column(Date)
    cisa_required_action: Mapped[str | None] = mapped_column(Text)
    cisa_vulnerability_name: Mapped[str | None] = mapped_column(Text)

    raw: Mapped[dict[str, Any]] = mapped_column(JsonType)
    raw_sha256: Mapped[str] = mapped_column(String(64))
    sync_run_id: Mapped[int] = mapped_column(ForeignKey("kb_sync_run.id"))
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    cvss: Mapped[list[KbCvss]] = relationship(
        back_populates="cve", cascade="all, delete-orphan", order_by="KbCvss.id"
    )
    weaknesses: Mapped[list[KbWeakness]] = relationship(
        back_populates="cve", cascade="all, delete-orphan", order_by="KbWeakness.id"
    )
    references: Mapped[list[KbReference]] = relationship(
        back_populates="cve", cascade="all, delete-orphan", order_by="KbReference.id"
    )
    nodes: Mapped[list[KbConfigNode]] = relationship(
        back_populates="cve",
        cascade="all, delete-orphan",
        order_by="(KbConfigNode.config_index, KbConfigNode.node_index)",
    )


class KbCvss(Base):
    __tablename__ = "kb_cvss"
    __table_args__ = (
        UniqueConstraint("cve_id", "source", "type", "version", "vector", name="uq_kb_cvss"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("kb_cve.cve_id", ondelete="CASCADE"), index=True)
    version: Mapped[str] = mapped_column(String(8))  # 2.0 | 3.0 | 3.1 | 4.0
    source: Mapped[str] = mapped_column(String(200))
    type: Mapped[str] = mapped_column(String(10))  # Primary | Secondary
    vector: Mapped[str] = mapped_column(String(300))
    base_score: Mapped[float] = mapped_column(Float)
    base_severity: Mapped[str | None] = mapped_column(String(20))
    exploitability_score: Mapped[float | None] = mapped_column(Float)
    impact_score: Mapped[float | None] = mapped_column(Float)

    cve: Mapped[KbCve] = relationship(back_populates="cvss")


class KbWeakness(Base):
    __tablename__ = "kb_weakness"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("kb_cve.cve_id", ondelete="CASCADE"), index=True)
    cwe_id: Mapped[str] = mapped_column(String(50))  # CWE-79, NVD-CWE-Other, ...
    source: Mapped[str] = mapped_column(String(200))
    type: Mapped[str] = mapped_column(String(10))

    cve: Mapped[KbCve] = relationship(back_populates="weaknesses")


class KbReference(Base):
    __tablename__ = "kb_reference"
    # By hash, because a link can be longer than an index entry may be.
    __table_args__ = (Index("uq_kb_reference", "cve_id", text("md5(url)"), unique=True),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("kb_cve.cve_id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(Text)
    source: Mapped[str | None] = mapped_column(String(200))
    tags: Mapped[list[str]] = mapped_column(JsonType, default=list)

    cve: Mapped[KbCve] = relationship(back_populates="references")


class KbEpss(Base):
    """The EPSS score of every CVE there is, also those not in kb_cve, on one day."""

    __tablename__ = "kb_epss"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    probability: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)


class KbSetup(Base):
    """The setup a CVE needs, as its publisher states it. Also for CVEs not in kb_cve."""

    __tablename__ = "kb_setup"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    publisher: Mapped[str] = mapped_column(Text)
    text: Mapped[str] = mapped_column(Text)


class KbConfigNode(Base):
    """One node of one NVD configuration. Configuration-level fields are repeated per node."""

    __tablename__ = "kb_config_node"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("kb_cve.cve_id", ondelete="CASCADE"), index=True)
    config_index: Mapped[int] = mapped_column(Integer)
    config_operator: Mapped[str | None] = mapped_column(String(3))  # AND | OR | None
    config_negate: Mapped[bool] = mapped_column(Boolean, default=False)
    node_index: Mapped[int] = mapped_column(Integer)
    operator: Mapped[str] = mapped_column(String(3))  # AND | OR
    negate: Mapped[bool] = mapped_column(Boolean, default=False)

    cve: Mapped[KbCve] = relationship(back_populates="nodes")
    matches: Mapped[list[KbCpeMatch]] = relationship(
        back_populates="node", cascade="all, delete-orphan", order_by="KbCpeMatch.match_index"
    )


class KbCpeMatch(Base):
    __tablename__ = "kb_cpe_match"
    __table_args__ = (Index("ix_kb_cpe_match_vendor_product", "vendor", "product"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("kb_config_node.id", ondelete="CASCADE"))
    cve_id: Mapped[str] = mapped_column(String(32), index=True)  # denormalized for lookups
    match_index: Mapped[int] = mapped_column(Integer)
    vulnerable: Mapped[bool] = mapped_column(Boolean)
    criteria: Mapped[str] = mapped_column(Text)
    match_criteria_id: Mapped[str] = mapped_column(String(36))

    # Parsed from `criteria` for indexed lookups; raw CPE escaping is kept.
    part: Mapped[str] = mapped_column(String(1))
    vendor: Mapped[str] = mapped_column(String(200))
    product: Mapped[str] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(200))
    update: Mapped[str] = mapped_column(String(200))
    target_sw: Mapped[str] = mapped_column(String(200))

    version_start_including: Mapped[str | None] = mapped_column(String(100))
    version_start_excluding: Mapped[str | None] = mapped_column(String(100))
    version_end_including: Mapped[str | None] = mapped_column(String(100))
    version_end_excluding: Mapped[str | None] = mapped_column(String(100))

    node: Mapped[KbConfigNode] = relationship(back_populates="matches")
