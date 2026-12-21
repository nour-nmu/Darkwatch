"""Settings from the environment and an optional local .env file.

`.env` is git-ignored. Values already set in the real environment win, so a
shell `export`/`$env:` or a CI secret always overrides the file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def load_dotenv(path: Path | None = None) -> list[str]:
    """Load KEY=VALUE lines from .env into os.environ without overriding.

    Returns the names that were set (never the values). Supports comments,
    blank lines, `export KEY=...` and single or double quotes.
    """
    path = path or Path.cwd() / ".env"
    if not path.is_file():
        return []
    loaded = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.removeprefix("export ").strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if not key.isidentifier() or key in os.environ:
            continue
        os.environ[key] = value
        loaded.append(key)
    return loaded


@dataclass(frozen=True)
class NvdSettings:
    api_key: str | None
    key_added_by_proxy: bool

    @property
    def keyed(self) -> bool:
        """True when requests carry an API key, so the higher rate limit applies."""
        return bool(self.api_key) or self.key_added_by_proxy

    def describe(self) -> str:
        if self.api_key:
            return "NVD API key: yes (NVD_API_KEY), up to 50 requests / 30 s"
        if self.key_added_by_proxy:
            return "NVD API key: added by the cloud environment proxy, up to 50 requests / 30 s"
        return "NVD API key: none, limited to 5 requests / 30 s"


def nvd_settings() -> NvdSettings:
    key = os.environ.get("NVD_API_KEY", "").strip() or None
    via_proxy = os.environ.get("NVD_API_KEY_FROM_PROXY", "").strip().lower() in {"1", "true", "yes"}
    return NvdSettings(api_key=key, key_added_by_proxy=via_proxy and key is None)
