"""The priority of a finding (decided by Nour, 2026-12-31; see docs/scoring.md).

    level   the level of the CVSS score, never raised or lowered by us
    order   known to be exploited, then the level, then how well the evidence supports the
            CVE, then the EPSS forecast, then the CVSS score

Version 3 did not use EPSS. Versions 1 and 2 were a formula with a score of 0 to 100. Its weights
were never tested, and it rated CVEs with CVSS 9.8 as Medium. What CAVIE found out decides whether
a CVE is listed and how sure we are, not how serious it is.
"""

from __future__ import annotations

from darkwatch.contracts import ApplicabilityState, CvssScore, Priority, VulnerabilityFinding
from darkwatch.contracts.finding import Level
from darkwatch.kb.source import KbCveRecord, KbCvssRecord

PRIORITY_RULES = 4

_NEWEST_FIRST = ("4.0", "3.1", "3.0", "2.0")
_STATES = tuple(ApplicabilityState)  # strongest evidence first

_PLACES: dict[Level, int] = {"critical": 0, "high": 1, "medium": 3, "low": 5, "none": 6}


def _place(level: Level, new: bool) -> int:
    """A CVE without a score is not harmless, it is unknown. A new one comes right after High."""
    return _PLACES.get(level, 2 if new else 4)


def cvss_level(version: str, score: float) -> Level:
    """The rating scale of each CVSS version. Version 2.0 has no Critical."""
    if score >= 9 and version != "2.0":
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low" if score > 0 or version == "2.0" else "none"


def select_cvss(metrics: tuple[KbCvssRecord, ...]) -> list[KbCvssRecord]:
    """The score to use per CVSS version, newest version first.

    Within a version, NVD's own score (Primary) goes first, then the highest one.
    """
    ranked = sorted(metrics, key=lambda m: (m.type != "Primary", -m.base_score))
    by_version = {m.version: m for m in reversed(ranked)}
    return [by_version[v] for v in _NEWEST_FIRST if v in by_version]


def _contract(m: KbCvssRecord) -> CvssScore:
    return CvssScore(
        version=m.version,  # type: ignore[arg-type]  # one of _NEWEST_FIRST
        vector=m.vector,
        base_score=m.base_score,
        severity=(m.base_severity or "").upper() or None,  # type: ignore[arg-type]
        source=m.source,
        source_type="Primary" if m.type == "Primary" else "Secondary",
    )


def cvss_scores(record: KbCveRecord | None) -> tuple[CvssScore | None, CvssScore | None]:
    """The score that counts, and an older one if it gives another level."""
    scores = select_cvss(record.cvss) if record else []
    if not scores:
        return None, None
    used = scores[0]
    level = cvss_level(used.version, used.base_score)
    other = next((m for m in scores[1:] if cvss_level(m.version, m.base_score) != level), None)
    return _contract(used), _contract(other) if other else None


def prioritize(cvss: CvssScore | None, record: KbCveRecord | None, *, new: bool) -> Priority:
    level: Level = cvss_level(cvss.version, cvss.base_score) if cvss else "not scored"
    if cvss:
        because = f"CVSS {cvss.version} rates it {cvss.base_score}, which is {level}."
    elif new:
        because = "Nobody has scored it yet. It is new, so it comes right after the high ones."
    else:
        because = "Nobody has scored it."
    if record and record.cisa_exploit_add:
        because += " Attackers are known to use it, so it comes first."
    return Priority(level=level, because=because, rules_version=PRIORITY_RULES)


def priority_order(
    finding: VulnerabilityFinding, *, exploited: bool, new: bool
) -> tuple[bool, int, int, float, float, str]:
    """Sort key, most important first."""
    return (
        not exploited,
        _place(finding.priority.level, new),
        _STATES.index(finding.applicability),
        -(finding.epss.probability if finding.epss else 0.0),
        -(finding.cvss.base_score if finding.cvss else 0.0),
        finding.cve_id,
    )
