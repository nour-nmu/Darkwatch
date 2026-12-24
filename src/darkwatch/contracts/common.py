"""Shared building blocks for all Dark Watch data contracts.

Every contract is an immutable Pydantic model that rejects unknown fields, so a
typo or an unexpected key from another module fails loudly instead of being
dropped silently.
"""

from __future__ import annotations

import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints

CONTRACTS_VERSION = "1.0"


class Contract(BaseModel):
    """Base class: frozen, strict about extra keys, validated on assignment."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        str_strip_whitespace=True,
        validate_default=True,
    )


NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]

CveId = Annotated[str, StringConstraints(pattern=r"^CVE-\d{4}-\d{4,}$")]

# CPE 2.3 formatted string: "cpe:2.3:" followed by 11 components
# (part, vendor, product, version, update, edition, language, sw_edition,
# target_sw, target_hw, other). Colons inside a component are escaped as "\:".
_CPE_COMPONENT = r"(?:\\.|[^:\\])+"
CPE23_PATTERN = rf"^cpe:2\.3:[aoh](?::{_CPE_COMPONENT}){{10}}$"
Cpe23 = Annotated[str, StringConstraints(pattern=CPE23_PATTERN)]

_CPE_SPLIT = re.compile(r"(?<!\\):")


def cpe23_components(cpe: str) -> list[str]:
    """Split a CPE 2.3 string into its 13 raw components (escapes kept)."""
    return _CPE_SPLIT.split(cpe)


# Components that narrow a criterion to one build: edition, sw_edition, target_sw,
# target_hw, other. (Version and update are compared; language is irrelevant here.)
_QUALIFIER_FIELDS = (7, 9, 10, 11, 12)


def cpe23_qualifiers(cpe: str) -> tuple[str, ...]:
    """Edition and target values set in a CPE, e.g. ("win32",). Empty if it covers every build."""
    parts = cpe23_components(cpe)
    return tuple(cpe23_unescape(parts[i]) for i in _QUALIFIER_FIELDS if parts[i] not in ("*", "-"))


def cpe23_unescape(component: str) -> str:
    """Remove CPE 2.3 backslash escaping from a single component."""
    return re.sub(r"\\(.)", r"\1", component)


# Confidence levels as emitted by Vers 3.0.
ConfidenceLevel = Literal["high", "medium", "low", "none"]

# How sure we are that an observed product is the NVD product we matched:
# curated = team-reviewed alias, vers_map = Vers's own CPE guess, none = no mapping.
ProductMapping = Literal["curated", "vers_map", "none"]
