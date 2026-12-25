"""Priority score, formula v2 (risk scoring design, section 6.3).

    Priority = 100 x A x (0.55 S + 0.25 T + 0.10 C + 0.10 X)

    S  severity       NVD CVSS base score / 10
    T  threat         1 if the CVE is in CISA KEV (as recorded in the NVD record), else 0
                      (EPSS is not adopted yet)
    C  criticality    (asset criticality - 1) / 2, criticality 1..3, default 2
    X  exposure       1 if the asset is internet-facing, else 0.5
    A  applicability  Strong 1.0, Likely 0.85, Potentially 0.6, Unknown 0.6, Not applicable 0

v2 changed one input: a CVSS 2.0 score is used only if NVD lists no newer one.

Applicability multiplies the score, so a CVE that does not apply never ranks,
whatever its CVSS. The inner part is a weighted sum so every factor's share of
the final score can be printed. The CVSS rating is always reported on its own
and is never replaced by the priority score.

STATUS: weights, multipliers and bands are a proposal to be tuned against
labelled cases during the evaluation. Changing any of them must bump
FORMULA_VERSION so old scores stay explainable.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from darkwatch.contracts import ApplicabilityState, CvssScore, RiskFactor, RiskScore
from darkwatch.contracts.finding import RiskBand
from darkwatch.kb.source import KbCveRecord, KbCvssRecord

FORMULA_VERSION = 2

_S = ApplicabilityState


@dataclass(frozen=True)
class AssetContext:
    """Tenant-configured values for the asset. Defaults until the tenant sets them."""

    criticality: int = 2  # 1 low, 2 normal, 3 high
    internet_facing: bool = True  # anything Vers reached from outside

    def __post_init__(self) -> None:
        if self.criticality not in (1, 2, 3):
            raise ValueError("asset criticality must be 1, 2 or 3")


@dataclass(frozen=True)
class RiskPolicy:
    w_severity: float = 0.55
    w_threat: float = 0.25
    w_criticality: float = 0.10
    w_exposure: float = 0.10
    applicability: dict[ApplicabilityState, float] = field(
        default_factory=lambda: {
            _S.APPLICABLE_STRONG: 1.0,
            _S.LIKELY_APPLICABLE: 0.85,
            _S.POTENTIALLY_APPLICABLE: 0.6,
            _S.UNKNOWN: 0.6,
            _S.NOT_APPLICABLE: 0.0,
        }
    )
    # Used only when NVD has not scored the CVE yet; flagged in the factor note.
    unscored_severity: float = 0.5
    # Lower bounds, checked from the top.
    bands: tuple[tuple[float, RiskBand], ...] = (
        (80.0, "critical"),
        (60.0, "high"),
        (40.0, "medium"),
        (20.0, "low"),
        (0.0, "informational"),
    )

    def __post_init__(self) -> None:
        total = self.w_severity + self.w_threat + self.w_criticality + self.w_exposure
        if abs(total - 1.0) > 1e-9:
            raise ValueError(f"weights must sum to 1, got {total}")

    def band(self, score: float) -> RiskBand:
        return next(name for low, name in self.bands if score >= low)


# Within one source, the newest widely used version.
_VERSION_PREFERENCE = ("3.1", "4.0", "3.0", "2.0")


def select_cvss(metrics: tuple[KbCvssRecord, ...]) -> KbCvssRecord | None:
    """Pick the CVSS score to report: NVD's own (Primary) first, then by CVSS version.

    CVSS 2.0 comes last whoever scored it. Its scale differs, and for old CVEs that were
    rescored (e.g. CVE-2012-1823, in KEV) NVD lists the newer score as Secondary.
    """
    usable = [m for m in metrics if m.version in _VERSION_PREFERENCE]
    if not usable:
        return None
    return min(
        usable,
        key=lambda m: (
            m.version == "2.0",
            m.type != "Primary",
            _VERSION_PREFERENCE.index(m.version),
        ),
    )


def cvss_contract(m: KbCvssRecord) -> CvssScore:
    severity = (m.base_severity or "").upper() or None
    return CvssScore(
        version=m.version,  # type: ignore[arg-type]  # filtered by select_cvss
        vector=m.vector,
        base_score=m.base_score,
        severity=severity,  # type: ignore[arg-type]
        source=m.source,
        source_type="Primary" if m.type == "Primary" else "Secondary",
    )


def score(
    state: ApplicabilityState,
    record: KbCveRecord | None,
    asset: AssetContext,
    policy: RiskPolicy | None = None,
) -> RiskScore:
    p = policy or RiskPolicy()
    cvss = select_cvss(record.cvss) if record else None
    if cvss is not None:
        s, s_note = (
            cvss.base_score / 10,
            f"CVSS {cvss.version} base {cvss.base_score} ({cvss.source})",
        )
    else:
        s, s_note = p.unscored_severity, "not scored by NVD yet; neutral value used"
    kev = record.cisa_exploit_add if record else None
    t, t_note = (1.0, f"in CISA KEV since {kev.isoformat()}") if kev else (0.0, "not in CISA KEV")
    c = (asset.criticality - 1) / 2
    x = 1.0 if asset.internet_facing else 0.5
    a = p.applicability[state]

    inner = [
        ("severity", s, p.w_severity, s_note),
        ("threat", t, p.w_threat, t_note),
        ("criticality", c, p.w_criticality, f"asset criticality {asset.criticality} of 3"),
        ("exposure", x, p.w_exposure, "internet-facing" if asset.internet_facing else "internal"),
    ]
    factors = [
        RiskFactor(
            name=name,
            value=round(value, 4),
            weight=weight,
            contribution=round(100 * a * weight * value, 2),
            note=note,
        )
        for name, value, weight, note in inner
    ]
    total = round(100 * a * sum(w * v for _, v, w, _ in inner), 1)
    factors.append(
        RiskFactor(
            name="applicability",
            value=a,
            note=f"multiplier for '{state.label}'",
        )
    )
    return RiskScore(
        score=total,
        band=p.band(total),
        formula_version=FORMULA_VERSION,
        factors=tuple(factors),
    )
