# Dark Watch

Backend for Dark Watch, an AI-powered dark web monitoring and external attack
surface management (EASM) platform. This repository holds the vulnerability
intelligence pipeline first:

Vers fingerprints → CPE → local NVD-synced knowledge base → candidate CVEs →
CAVIE applicability → risk score → report with remediation.

Vers (the fingerprinting tool) lives in its own repository and is called as an
external tool.

## Run it

With Docker Desktop and Git on Windows:

```powershell
.\start.cmd
```

It opens http://localhost:8000. Add a practice website, press **Scan now**, and watch it go
from technologies to CVEs, applicability, score and report. `scan.cmd shop.lab.local` does the
same from the command line. Details, other systems and limits: [docs/web-app.md](docs/web-app.md).

## Status

| Phase | Content | State |
| --- | --- | --- |
| 0 | Project setup and data contracts | Done |
| 1 | Reading Vers output, coverage list, Vers runner | Done |
| 2 | Local CVE knowledge base synced from NVD | Done |
| 3 | Product mapping, version comparator, baseline matcher | Done |
| 4 | CAVIE v1 applicability rules | Done |
| 5 | Risk score | Done |
| 6 | JSON/PDF report with remediation, first milestone demo | In review |
| 7 | Website and command line for the whole workflow, in Docker | In review |

## Layout

```
src/darkwatch/contracts/   data contracts shared by every module (Pydantic v2)
src/darkwatch/ingest/      Vers report -> observations, coverage list, scanner leads
src/darkwatch/scanner/     runs Vers safely against authorized targets (no DB access)
src/darkwatch/kb/          local NVD knowledge base: sync, snapshots, VulnKnowledgeSource
src/darkwatch/matching/    product aliases, version comparator, baseline CVE matcher
src/darkwatch/cavie/       CAVIE v1: evidence rules, rules.yaml decision table, D2 abstentions
src/darkwatch/scoring/     risk formula and VulnerabilityFinding assembly
src/darkwatch/pipeline.py    match -> assess -> score, as one call
src/darkwatch/reporting/   AssessmentReport -> JSON, HTML and PDF
src/darkwatch/platform/    websites, ownership, scan queue and the worker
src/darkwatch/web/         the web API
frontend/                  the website (React, TypeScript)
docker/                    images of the app and the scanner
data/kb/                   CVE snapshot that a new installation starts with
vers.ref                   the Vers commit this version was tested with
src/darkwatch/migrations/  Alembic migrations
lab/                       intentionally vulnerable practice websites
demo/                      recorded lab scans and a small frozen KB, for an offline demo
schemas/                   JSON Schemas exported from the contracts
docs/web-app.md            the website: start, use, parts and limits
docs/contracts.md          what each contract means and which rules it enforces
docs/vers-runner.md        how Vers is run and how its reports are read
docs/knowledge-base.md     the NVD knowledge base, sync and snapshots
docs/matching.md           product mapping, version rules and the baseline matcher
docs/cavie.md              CAVIE v1 rules, decision table and results
docs/scoring.md            risk formula, remediation rules and results
docs/reporting.md          the report, its sections and the PDF option
docs/demo.md               the milestone demo, step by step
tests/                     pytest suite; tests/fixtures/vers holds Vers sample output
scripts/export_schemas.py  regenerates schemas/ (CI checks it is up to date)
```

## Report from a recorded scan

No database, scan or internet needed after installation:

```bash
darkwatch-report demo/scans/t2-nginx-1.18.0.json --host 127.0.0.1 --snapshot demo/kb --detail CVE-2021-23017
```

Open `reports/t2-nginx-1.18.0.html`. The guided version is in
[docs/demo.md](docs/demo.md).

## Windows

To run the product, use `start.cmd` above. To develop on Windows, follow
[docs/windows-setup.md](docs/windows-setup.md).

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

Local PostgreSQL and the knowledge base:

```bash
cp .env.example .env    # then set POSTGRES_PASSWORD (and optionally NVD_API_KEY)
docker compose up -d postgres
export DARKWATCH_DATABASE_URL=postgresql+psycopg://darkwatch:PASSWORD@127.0.0.1:5432/darkwatch
darkwatch-kb migrate && darkwatch-kb sync && darkwatch-kb stats
darkwatch-match tests/fixtures/vers/sample-output.json --host example.com   # candidate CVEs
darkwatch-assess tests/fixtures/vers/sample-output.json --host example.com  # CAVIE states + scored findings
```

Database tests run when `DARKWATCH_TEST_DATABASE_URL` points to a disposable
PostgreSQL database (CI provides one); otherwise they are skipped.

## Ground rules

- Defensive use only. Scans run only against verified, explicitly authorized
  assets. No exploitation.
- A candidate CVE is not a confirmed vulnerability. CAVIE uses exactly five
  applicability states and never says "confirmed".
- Versions and fixed versions are never invented.

This product uses the NVD API but is not endorsed or certified by the NVD.
