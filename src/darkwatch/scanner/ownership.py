"""Check that the user controls a website: a token in a file on it or in its DNS.

Runs in the scanner, because it connects to an address the user typed and the
scanner is the only container whose firewall blocks private addresses.
"""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
import httpx

FILE_PATH = "/.well-known/darkwatch-verification.txt"
DNS_LABEL = "_darkwatch"
_MAX_BYTES = 1000

Method = Literal["file", "dns"]


class ProofUnavailableError(Exception):
    """The website or its DNS did not give a usable answer, so the proof may still be there."""


def _file_has_token(url: str, token: str, transport: httpx.BaseTransport | None) -> bool:
    parts = urlsplit(url)
    address = f"{parts.scheme}://{parts.netloc}{FILE_PATH}"
    try:
        # Redirects are not followed: another host's file proves nothing about this one.
        with (
            httpx.Client(timeout=10, follow_redirects=False, transport=transport) as client,
            client.stream("GET", address) as response,
        ):
            if response.status_code in (403, 408, 429) or response.status_code >= 500:
                raise ProofUnavailableError
            if response.status_code != 200:
                return False
            body = b""
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > _MAX_BYTES:
                    return False
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise ProofUnavailableError from exc
    return body.decode("utf-8", errors="replace").strip() == token


def _dns_has_token(host: str, token: str) -> bool:
    try:
        answers = dns.resolver.resolve(f"{DNS_LABEL}.{host}", "TXT", lifetime=10)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False
    except (dns.exception.DNSException, OSError) as exc:
        raise ProofUnavailableError from exc
    return any(b"".join(record.strings).decode(errors="replace") == token for record in answers)


def find_proof(
    url: str, token: str, *, transport: httpx.BaseTransport | None = None
) -> Method | None:
    """None: the proof is not there. Raises ProofUnavailableError if that is not certain."""
    unavailable: ProofUnavailableError | None = None
    try:
        if _file_has_token(url, token, transport):
            return "file"
    except ProofUnavailableError as exc:
        unavailable = exc
    if _dns_has_token(urlsplit(url).hostname or "", token):
        return "dns"
    if unavailable:
        raise unavailable
    return None
