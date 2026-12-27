"""Which publisher's names the build script accepts for an NVD product."""

import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).parents[2] / "scripts" / "build_cve_program.py"
spec = importlib.util.spec_from_file_location("build_cve_program", SCRIPT)
assert spec
assert spec.loader
build = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = build
spec.loader.exec_module(build)

NGINX = "f5:nginx_open_source"
COLDFUSION = "adobe:coldfusion"
WANTED = {NGINX: {"Nginx"}, COLDFUSION: {"Adobe ColdFusion"}}


def _cves(pair: str, *keys: tuple[str, str], count: int = 3) -> list[object]:
    return [build.Cve("2026-01-01", set(keys), {pair})] * count


def test_the_makers_own_names_are_learned() -> None:
    editions = ("adobe", "coldfusion2023"), ("adobe", "coldfusion2025")
    learned = build.learn(_cves(COLDFUSION, *editions), WANTED)
    assert all(learned[key] == (COLDFUSION,) for key in editions)


def test_an_appliance_that_contains_the_product_is_not_the_product() -> None:
    appliance = ("siemens", "industrialedgehub")
    assert appliance not in build.learn(_cves(NGINX, appliance), WANTED)


def test_a_sibling_beside_the_exact_name_learns_nothing() -> None:
    exact, sibling = ("f5", "nginxopensource"), ("f5", "nginxplus")
    learned = build.learn(_cves(NGINX, exact, sibling), WANTED)
    assert learned[exact] == (NGINX,)
    assert sibling not in learned


def test_a_name_that_is_often_filed_elsewhere_is_not_learned() -> None:
    name = ("adobe", "coldfusionbuilder")
    cves = [*_cves(COLDFUSION, name), *_cves("adobe:coldfusion_builder", name)]
    assert name not in build.learn(cves, WANTED)
