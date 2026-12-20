# Dark Watch

Backend for Dark Watch, an AI-powered dark web monitoring and external attack
surface management (EASM) platform. This repository holds the vulnerability
intelligence pipeline first:

Vers fingerprints → CPE → local NVD-synced knowledge base → candidate CVEs →
CAVIE applicability → risk score → report with remediation.

Vers (the fingerprinting tool) lives in its own repository and is called as an
external tool.

## Status

| Phase | Content | State |
| --- | --- | --- |
| 0 | Project setup and data contracts | In review |
| 1 | Reading Vers output, coverage list, Vers runner | In review |
| 2 | Local CVE knowledge base synced from NVD | Not started |
| 3 | Product mapping, version comparator, baseline matcher | Not started |
| 4 | CAVIE v1 applicability rules | Not started |
| 5 | Risk score | Not started |
| 6 | JSON/PDF report with remediation, first milestone demo | Not started |

## Layout

```
src/darkwatch/contracts/   data contracts shared by every module (Pydantic v2)
src/darkwatch/ingest/      Vers report -> observations, coverage list, scanner leads
src/darkwatch/scanner/     runs Vers safely against authorized targets (no DB access)
lab/                       intentionally vulnerable lab targets, localhost only
schemas/                   JSON Schemas exported from the contracts
docs/contracts.md          what each contract means and which rules it enforces
docs/vers-runner.md        how Vers is run and how its reports are read
tests/                     pytest suite; tests/fixtures/vers holds Vers sample output
scripts/export_schemas.py  regenerates schemas/ (CI checks it is up to date)
```

## Development

Requires Python 3.12+.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest                               # tests
VERS_REPO=../vers pytest tests/integration   # real Vers script with its fake tools
darkwatch-ingest tests/fixtures/vers/sample-output.json --host example.com
ruff check . && ruff format --check . # lint
mypy src scripts                     # types
python scripts/export_schemas.py     # after changing a contract
```

Local PostgreSQL (used from Phase 2):

```bash
cp .env.example .env    # then set POSTGRES_PASSWORD
docker compose up -d
```

## Ground rules

- Defensive use only. Scans run only against verified, explicitly authorized
  assets. No exploitation.
- A candidate CVE is not a confirmed vulnerability. CAVIE uses exactly five
  applicability states and never says "confirmed".
- Versions and fixed versions are never invented.
