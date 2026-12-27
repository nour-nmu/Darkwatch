"""Normalizer, matcher and CLI on the real Vers sample and real NVD fixtures."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path

import pytest

from darkwatch.contracts import TechnologyObservation
from darkwatch.ingest import IngestResult
from darkwatch.kb.catalog import catalog_pairs
from darkwatch.kb.snapshot import SnapshotManifest
from darkwatch.kb.source import InMemoryKbSource
from darkwatch.matching.__main__ import main
from darkwatch.matching.matcher import MATCHER_VERSION, match_observations
from darkwatch.matching.normalize import ProductNormalizer, product_aliases

from .conftest import SAMPLE_REPORT, all_raw_fixtures


def _by_tech(ingest: IngestResult, name: str) -> TechnologyObservation:
    return next(o for o in ingest.observations if o.technology == name)


def _candidates(run: object) -> dict[str, list[str]]:
    return {r.observation.technology: [c.cve_id for c in r.candidates] for r in run.results}  # type: ignore[attr-defined]


# --- normalizer -------------------------------------------------------------


def test_curated_alias_expands_nginx(sample_ingest: IngestResult) -> None:
    mapped = ProductNormalizer().map(_by_tech(sample_ingest, "Nginx"))
    assert mapped.confidence == "curated"
    assert ("f5", "nginx") in mapped.nvd_products
    assert ("nginx", "nginx") in mapped.nvd_products


def test_aliases_off_trusts_vers(sample_ingest: IngestResult) -> None:
    mapped = ProductNormalizer().map(_by_tech(sample_ingest, "Nginx"), use_aliases=False)
    assert mapped.confidence == "vers_map"
    assert mapped.nvd_products == (("nginx", "nginx"),)


def test_unknown_product_falls_back_to_vers(sample_ingest: IngestResult) -> None:
    obs = _by_tech(sample_ingest, "Apache")
    other = obs.model_copy(
        update={
            "technology": "Tomcat",
            "cpe": obs.cpe.model_copy(update={"vendor": "apache", "product": "tomcat"}),
        }
    )
    mapped = ProductNormalizer().map(other)
    assert (mapped.confidence, mapped.nvd_products) == ("vers_map", (("apache", "tomcat"),))


def test_no_vendor_is_none(sample_ingest: IngestResult) -> None:
    obs = _by_tech(sample_ingest, "Apache")
    other = obs.model_copy(
        update={
            "technology": "Mystery",
            "cpe": obs.cpe.model_copy(update={"vendor": None, "product": None}),
        }
    )
    assert ProductNormalizer().map(other).confidence == "none"


# --- matcher ----------------------------------------------------------------


def test_matcher_with_aliases(sample_ingest: IngestResult, fixture_kb: InMemoryKbSource) -> None:
    run = match_observations(sample_ingest.observations, fixture_kb)
    found = _candidates(run)
    assert found["Apache"] == ["CVE-2021-41773", "CVE-2021-42013"]
    assert found["Nginx"] == ["CVE-2021-23017"]
    assert found["PHP"] == []  # CVE-2019-11043 is PHP 7.x only
    assert found["OpenSSL"] == []  # 1.1.1k is outside Heartbleed's 1.0.1-1.0.1f
    for c in run.candidates:
        assert c.kb_snapshot_id == fixture_kb.snapshot_id
        assert c.matcher_version == MATCHER_VERSION
        assert c.product_mapping == "curated"


def test_matcher_without_aliases_misses_nginx(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    run = match_observations(sample_ingest.observations, fixture_kb, use_aliases=False)
    found = _candidates(run)
    assert found["Nginx"] == []  # NVD files it under f5:nginx
    assert found["Apache"] == ["CVE-2021-41773", "CVE-2021-42013"]
    assert {c.product_mapping for c in run.candidates} == {"vers_map"}


def test_only_usable_versions_are_matched(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    run = match_observations(sample_ingest.observations, fixture_kb)
    matched = {r.observation.technology for r in run.results}
    ready = {o.technology for o in sample_ingest.observations if o.cpe.ready}
    assert matched == ready | {"Drupal"}  # Drupal is only known as a range


def as_range(obs: TechnologyObservation, text: str) -> TechnologyObservation:
    """The same observation, as Vers reports it when only a range is known."""
    return TechnologyObservation.model_validate(
        obs.model_dump()
        | {"version": text, "version_range": text, "version_type": "Range"}
        | {"version_confidence": "low"}
        | {
            "cpe": obs.cpe.model_dump()
            | {"ready": False, "reason": "range_not_exact", "cpe23": None}
        }
    )


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("1.17.0 - 1.18.0", True),  # NVD: nginx 0.6.18 up to, not including, 1.20.1
        ("1.18.0 - 1.20.1", False),  # the last version is fixed
        ("0.6.17 - 1.18.0", False),  # the first version is not affected yet
        ("1.17.x - 1.18.0", False),  # not comparable
    ],
)
def test_range_matches_only_as_a_whole(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource, text: str, found: bool
) -> None:
    obs = as_range(_by_tech(sample_ingest, "Nginx"), text)
    run = match_observations([obs], fixture_kb)
    assert ("CVE-2021-23017" in {c.cve_id for c in run.candidates}) is found
    for c in run.candidates:
        assert c.observed_cpe23.split(":")[5] == "*"  # no version is invented


def test_uncomparable_version_goes_to_coverage(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    obs = _by_tech(sample_ingest, "Apache").model_copy(update={"version": "2.4.x"})
    run = match_observations([obs], fixture_kb)
    assert run.candidates == []
    assert [c.reason for c in run.coverage] == ["unsafe_version_for_cpe"]


def test_fixed_version_has_no_candidates(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    obs = _by_tech(sample_ingest, "Apache").model_copy(update={"version": "2.4.51"})
    assert match_observations([obs], fixture_kb).candidates == []


def test_candidate_records_matched_criterion(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    run = match_observations([_by_tech(sample_ingest, "Nginx")], fixture_kb)
    (c,) = run.candidates
    assert c.matched.criteria == "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"
    assert c.matched.bounds.start_including == "0.6.18"
    assert c.matched.bounds.end_excluding == "1.20.1"
    assert c.platform_conditions == ()


def test_a_product_the_kb_does_not_cover_is_not_checked(sample_ingest: IngestResult) -> None:
    """A few CVEs can be there by chance, because they also name a product that is covered."""
    kb = InMemoryKbSource(all_raw_fixtures(), covered=catalog_pairs(["nginx"]))
    openssl, nginx = _by_tech(sample_ingest, "OpenSSL"), _by_tech(sample_ingest, "Nginx")
    assert kb.cves_for_product("openssl", "openssl")
    run = match_observations([openssl, nginx], kb)
    assert [(c.technology, c.reason) for c in run.coverage] == [
        ("OpenSSL", "not_in_knowledge_base")
    ]


# --- CLI --------------------------------------------------------------------


def _write_snapshot(directory: Path, kb: InMemoryKbSource) -> None:
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as gz:
        for raw in all_raw_fixtures():
            gz.write(json.dumps(raw).encode() + b"\n")
    data = buffer.getvalue()
    (directory / "snapshot.jsonl.gz").write_bytes(data)
    manifest = SnapshotManifest(
        snapshot_id=kb.snapshot_id,
        sha256=hashlib.sha256(data).hexdigest(),
        cve_count=5,
        created_at="2026-12-21T00:00:00+00:00",
        sync_run_ids=[1],
        data_file="snapshot.jsonl.gz",
    )
    (directory / "snapshot.json").write_text(manifest.to_json(), encoding="utf-8")


def test_cli_with_snapshot(
    tmp_path: Path, fixture_kb: InMemoryKbSource, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_snapshot(tmp_path, fixture_kb)
    args = [str(SAMPLE_REPORT), "--host", "example.com", "--snapshot", str(tmp_path)]
    assert main(args) == 0
    text = capsys.readouterr().out
    assert "CVE-2021-23017" in text
    assert "Candidates are not confirmed vulnerabilities." in text

    assert main([*args, "--json", "--no-aliases"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["kb_snapshot_id"] == fixture_kb.snapshot_id
    assert data["use_aliases"] is False
    assert sorted(c["cve_id"] for c in data["candidates"]) == ["CVE-2021-41773", "CVE-2021-42013"]


def test_cli_rejects_tampered_snapshot(
    tmp_path: Path, fixture_kb: InMemoryKbSource, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_snapshot(tmp_path, fixture_kb)
    (tmp_path / "snapshot.jsonl.gz").write_bytes(b"tampered")
    args = [str(SAMPLE_REPORT), "--host", "example.com"]
    assert main([*args, "--snapshot", str(tmp_path)]) == 2
    assert "sha256" in capsys.readouterr().err


def test_cli_unreachable_database_is_one_line(capsys: pytest.CaptureFixture[str]) -> None:
    url = "postgresql+psycopg://user:hunter2@127.0.0.1:1/none"
    assert main([str(SAMPLE_REPORT), "--host", "example.com", "--database-url", url]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: cannot reach the database")
    assert "hunter2" not in err


def test_cli_missing_report(tmp_path: Path) -> None:
    assert main([str(tmp_path / "nope.json"), "--host", "x", "--snapshot", str(tmp_path)]) == 2


def test_other_nvd_names_of_a_product_are_used() -> None:
    aliases = product_aliases()
    assert ("angular", "angular") in aliases["google", "angular"]
    assert ("ruby-lang", "ruby") in aliases["ruby", "ruby"]
    # A name belongs to one product only, or CVEs would be counted for the wrong one.
    names = [pair for others in aliases.values() for pair in others]
    assert len(names) == len(set(names))
    assert not set(names) & aliases.keys()
