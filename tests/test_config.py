from __future__ import annotations

import os
from pathlib import Path

import pytest

from darkwatch.config import load_dotenv, nvd_settings
from darkwatch.kb.nvd_client import NvdClient


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("NVD_API_KEY", "NVD_API_KEY_FROM_PROXY", "DW_TEST_A", "DW_TEST_B", "DW_TEST_C"):
        monkeypatch.delenv(name, raising=False)


def test_dotenv_loads_without_overriding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = tmp_path / ".env"
    env.write_text(
        "# comment\n"
        "\n"
        "DW_TEST_A=from-file\n"
        "export DW_TEST_B='quoted value'\n"
        "DW_TEST_C=plain # trailing comment\n"
        "not a line\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("DW_TEST_A", "from-shell")
    loaded = load_dotenv(env)
    assert os.environ["DW_TEST_A"] == "from-shell"
    assert os.environ["DW_TEST_B"] == "quoted value"
    assert os.environ["DW_TEST_C"] == "plain"
    assert loaded == ["DW_TEST_B", "DW_TEST_C"]


def test_missing_dotenv_is_fine(tmp_path: Path) -> None:
    assert load_dotenv(tmp_path / ".env") == []


def test_nvd_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    assert not nvd_settings().keyed
    assert "5 requests" in nvd_settings().describe()

    monkeypatch.setenv("NVD_API_KEY_FROM_PROXY", "1")
    s = nvd_settings()
    assert s.keyed
    assert s.api_key is None
    assert "proxy" in s.describe()

    monkeypatch.setenv("NVD_API_KEY", "abc")
    s = nvd_settings()
    assert s.api_key == "abc"
    assert not s.key_added_by_proxy
    assert "abc" not in s.describe()


def test_client_rate_limit_follows_key() -> None:
    assert NvdClient()._limiter.limit == 5
    assert NvdClient(api_key="k")._limiter.limit == 45
    assert NvdClient(key_added_by_proxy=True)._limiter.limit == 45
