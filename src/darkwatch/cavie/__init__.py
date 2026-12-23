"""CAVIE: Context-Aware Vulnerability Intelligence Engine (v1, rule-based).

Takes the baseline's CandidateMatch records and assigns each one of the five
applicability states from labelled evidence. See docs/cavie.md.
"""

from darkwatch.cavie.engine import AssessmentRun, abstain, assess_candidate, assess_run
from darkwatch.cavie.rules import RuleSet, RuleSetError, default_rule_set, parse_rule_set

__all__ = [
    "AssessmentRun",
    "RuleSet",
    "RuleSetError",
    "abstain",
    "assess_candidate",
    "assess_run",
    "default_rule_set",
    "parse_rule_set",
]
