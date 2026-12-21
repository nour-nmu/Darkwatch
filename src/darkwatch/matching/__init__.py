"""Product normalization, version comparison and the baseline CVE matcher."""

from darkwatch.matching.matcher import MATCHER_VERSION, MatchRun, match_observations
from darkwatch.matching.normalize import MappedProduct, ProductNormalizer
from darkwatch.matching.version import UncomparableVersionError, Version, compare

__all__ = [
    "MATCHER_VERSION",
    "MappedProduct",
    "MatchRun",
    "ProductNormalizer",
    "UncomparableVersionError",
    "Version",
    "compare",
    "match_observations",
]
