"""What may be added as a website: a public http(s) address or a named lab target.

This is the first check, for clear messages. It cannot stop a name that later
resolves to a private address; the scanner container's firewall does that.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Literal
from urllib.parse import urlsplit

LAB_ENV = "DARKWATCH_LAB_TARGETS"

_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
_PATH = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@%/-]*")
_PRIVATE_SUFFIXES = ("localhost", "local", "internal", "lan", "home", "test", "invalid", "arpa")


class InvalidTargetError(ValueError):
    """The address cannot be added. The message is shown to the user."""


@dataclass(frozen=True)
class Target:
    url: str
    host: str
    kind: Literal["public", "lab"]


def lab_targets() -> dict[str, str]:
    """The bundled lab websites, name to description. Set by the deployment, never by a user.

    The variable looks like "shop.lab.local=nginx 1.18.0; php.lab.local=PHP 7.4.3".
    """
    entries = (e.partition("=") for e in os.environ.get(LAB_ENV, "").split(";"))
    return {name.strip().lower(): text.strip() for name, _, text in entries if name.strip()}


def parse_target(text: str) -> Target:
    """Normalize what the user typed. Raises InvalidTargetError."""
    text = text.strip()
    if "://" not in text:
        name = re.split(r"[/:?#]", text, maxsplit=1)[0].lower()
        text = f"{'http' if name in lab_targets() else 'https'}://{text}"
    try:
        parts = urlsplit(text)
        host, port = (parts.hostname or "").rstrip("."), parts.port
    except ValueError as exc:
        raise InvalidTargetError("This is not a valid website address.") from exc
    if parts.scheme not in ("http", "https"):
        raise InvalidTargetError("Use an http:// or https:// address.")
    if parts.username is not None or parts.password is not None:
        raise InvalidTargetError("Remove the user name and password from the address.")
    if not _PATH.fullmatch(parts.path):
        raise InvalidTargetError("The path has characters that cannot be scanned.")

    kind: Literal["public", "lab"] = "lab" if host in lab_targets() else "public"
    if kind == "public":
        host = _public_host(host)
    default = {"http": 80, "https": 443}[parts.scheme]
    netloc = host if port in (None, default) else f"{host}:{port}"
    return Target(f"{parts.scheme}://{netloc}{parts.path.rstrip('/')}", host, kind)


def _public_host(host: str) -> str:
    try:
        address = ip_address(host)
    except ValueError:
        pass
    else:
        if address.version == 6 or not address.is_global:
            raise InvalidTargetError("Private, local and IPv6 addresses cannot be scanned.")
        return str(address)
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidTargetError("This is not a valid website address.") from exc
    labels = host.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        raise InvalidTargetError("This is not a valid website address.")
    if len(labels) < 2 or labels[-1] in _PRIVATE_SUFFIXES or labels[-1].isdigit():
        raise InvalidTargetError("Only public websites and the bundled lab targets can be added.")
    return host
