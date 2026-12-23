"""Data contracts shared by every Dark Watch module.

Pipeline: TechnologyObservation -> CandidateMatch -> ApplicabilityEvaluation
-> VulnerabilityFinding. Technologies that cannot be matched produce a
CoverageEntry instead of a CandidateMatch; a known product without a usable
version also gets one TechnologyAbstention (state Unknown, decision D2).
"""

from darkwatch.contracts.applicability import (
    ApplicabilityEvaluation,
    ApplicabilityState,
    EvidenceItem,
    TechnologyAbstention,
)
from darkwatch.contracts.candidate import (
    CandidateMatch,
    ConfigurationPath,
    MatchedCriterion,
    PlatformCondition,
    VersionBounds,
)
from darkwatch.contracts.common import CONTRACTS_VERSION
from darkwatch.contracts.finding import (
    CvssScore,
    Remediation,
    RiskFactor,
    RiskScore,
    VulnerabilityFinding,
)
from darkwatch.contracts.observation import (
    CoverageEntry,
    CpeReadiness,
    ObservedEvidence,
    TechnologyObservation,
)
from darkwatch.contracts.report import AssessmentReport, ReportItem, ReportScan

ALL_CONTRACTS = (
    TechnologyObservation,
    CoverageEntry,
    CandidateMatch,
    ApplicabilityEvaluation,
    TechnologyAbstention,
    VulnerabilityFinding,
    AssessmentReport,
)

__all__ = [
    "ALL_CONTRACTS",
    "CONTRACTS_VERSION",
    "ApplicabilityEvaluation",
    "ApplicabilityState",
    "AssessmentReport",
    "CandidateMatch",
    "ConfigurationPath",
    "CoverageEntry",
    "CpeReadiness",
    "CvssScore",
    "EvidenceItem",
    "MatchedCriterion",
    "ObservedEvidence",
    "PlatformCondition",
    "Remediation",
    "ReportItem",
    "ReportScan",
    "RiskFactor",
    "RiskScore",
    "TechnologyAbstention",
    "TechnologyObservation",
    "VersionBounds",
    "VulnerabilityFinding",
]
