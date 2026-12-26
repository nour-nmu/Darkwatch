from __future__ import annotations

import pytest

from darkwatch.platform.targets import InvalidTargetError, parse_target


@pytest.mark.parametrize(
    ("typed", "url", "kind"),
    [
        ("example.com", "https://example.com", "public"),
        ("  HTTP://Example.com:80/ ", "http://example.com", "public"),
        ("https://example.com:8443/app/?q=1#x", "https://example.com:8443/app", "public"),
        ("example.com:8080", "https://example.com:8080", "public"),
        ("https://bücher.example", "https://xn--bcher-kva.example", "public"),
        ("http://93.184.216.34", "http://93.184.216.34", "public"),
        ("shop.lab.local", "http://shop.lab.local", "lab"),
        ("http://shop.lab.local/", "http://shop.lab.local", "lab"),
    ],
)
def test_addresses_are_normalized(typed: str, url: str, kind: str) -> None:
    target = parse_target(typed)
    assert (target.url, target.kind) == (url, kind)


@pytest.mark.parametrize(
    "typed",
    [
        "",
        "localhost",
        "http://127.0.0.1",
        "http://10.0.0.5",
        "http://192.168.1.1",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/",
        "http://2130706433",
        "http://0x7f.1",
        "http://postgres:5432",
        "http://other.lab.local",
        "http://host.docker.internal",
        "ftp://example.com",
        "http://user:pw@example.com",
        "http://exa mple.com",
        "http://example.com:99999",
        "http://example.com/a b",
        "http://example.com/;`id`",
    ],
)
def test_private_and_malformed_addresses_are_refused(typed: str) -> None:
    with pytest.raises(InvalidTargetError):
        parse_target(typed)
