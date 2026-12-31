# Dark Watch

Backend for Dark Watch, an AI-powered dark web monitoring and external attack
surface management (EASM) platform. This repository holds the vulnerability
intelligence pipeline first:

Vers fingerprints → CPE → local NVD-synced knowledge base → candidate CVEs →
CAVIE applicability → priority → report with remediation.

Vers (the fingerprinting tool) lives in its own repository and is called as an
external tool.

## Install and start it (Windows)

You need two programs. Python, PostgreSQL and Vers are not needed: they run inside Docker.

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and
   [Git](https://git-scm.com/download/win).
2. Open Docker Desktop and wait until it says that it is running. It must be running whenever you
   use Dark Watch.
3. Open PowerShell in the folder where you want the project, and run:

   ```powershell
   git clone https://github.com/nour-nmu/darkwatch.git
   cd darkwatch
   .\start.cmd
   ```

The first start needs internet and takes several minutes, because it downloads and builds about
3 GB. It creates the settings file `.env` with random passwords for your computer, downloads
Vers, and opens http://localhost:8000. Use `git clone`, not "Download ZIP": the start script needs
Git to get the right version.

On Linux or macOS, install Docker, Git and
[PowerShell](https://learn.microsoft.com/powershell/scripting/install/installing-powershell),
and run `pwsh scripts/start.ps1` instead of `start.cmd`. It is tested on Linux, not on macOS.

## Use it

1. Open http://localhost:8000 and go to **Websites**.
2. Add a practice website, such as `shop.lab.local`, and press **Scan now**. It goes from
   technologies to CVEs, applicability, priority and report.
3. Open the results. You can download the report as PDF or the data as JSON. If a website hides a
   version that you know, enter it with **I know the version**.

**To add a website that you have consent for,** put its domain in the file `.env` in the project
folder, and run `start.cmd` again:

```
DARKWATCH_APPROVED_DOMAINS=example.com
```

Subdomains are included. Separate several domains with a comma. Only add a domain if its owner
agreed to the scan, best in writing: a scan sends real requests to the website. For any other
website, Dark Watch asks for a code on the website that proves you own it.

## Every day

| You want to | Do this |
| --- | --- |
| Open Dark Watch again | Open Docker Desktop, wait a minute, and go to http://localhost:8000. You do not need `start.cmd` |
| Stop it | `.\stop.cmd`. Your websites and scans are kept |
| Start it after `stop.cmd` | `.\start.cmd`, or press Start next to `darkwatch` in Docker Desktop |
| Get the newest version | `git pull`, then `.\start.cmd` |
| Use a changed `.env` | `.\start.cmd` |
| Try your own code changes | `.\start.cmd -Rebuild` |
| Scan from the command line | `.\scan.cmd shop.lab.local` |
| Delete all websites and scans | `docker compose down -v`. This cannot be undone |

- **Everyone has their own data.** Websites, scans and `.env` stay on your computer and are not
  shared through GitHub. To show a teammate a result, send the PDF report. Never commit `.env`.
- **Optional:** a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) makes
  CVE lookups faster. Add it to `.env` as `NVD_API_KEY=...`.
- **There is no login,** so Dark Watch is only reachable from your own computer. Do not publish it.

If something goes wrong, see the table at the end of [docs/web-app.md](docs/web-app.md). That page
also explains the results, the parts and the limits.

## Status

| Phase | Content | State |
| --- | --- | --- |
| 0 | Project setup and data contracts | Done |
| 1 | Reading Vers output, coverage list, Vers runner | Done |
| 2 | Local CVE knowledge base synced from NVD | Done |
| 3 | Product mapping, version comparator, baseline matcher | Done |
| 4 | CAVIE v1 applicability rules | Done |
| 5 | Priority of the findings | Done |
| 6 | JSON/PDF report with remediation, first milestone demo | Done |
| 7 | Website and command line for the whole workflow, in Docker | Done |

## Layout

```
src/darkwatch/contracts/   data contracts shared by every module (Pydantic v2)
src/darkwatch/ingest/      Vers report -> observations, coverage list, scanner leads
src/darkwatch/scanner/     runs Vers safely against authorized targets (no DB access)
src/darkwatch/kb/          local NVD knowledge base: sync, snapshots, VulnKnowledgeSource
src/darkwatch/matching/    product aliases, version comparator, baseline CVE matcher
src/darkwatch/cavie/       CAVIE v1: evidence rules, rules.yaml decision table, D2 abstentions
src/darkwatch/scoring/     level, order and VulnerabilityFinding assembly
src/darkwatch/pipeline.py    match -> assess -> prioritize, as one call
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
docs/scoring.md            level and order of the findings, remediation rules, results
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

To run the product, see "Install and start it" above. To develop on Windows, follow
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
darkwatch-assess tests/fixtures/vers/sample-output.json --host example.com  # CAVIE states + findings
```

Database tests run when `DARKWATCH_TEST_DATABASE_URL` points to a disposable
PostgreSQL database (CI provides one); otherwise they are skipped.

## Ground rules

- Defensive use only. Scans run only against verified, explicitly authorized
  assets. No exploitation.
- A candidate CVE is not a confirmed vulnerability. CAVIE uses exactly five
  applicability states and never says "confirmed".
- Versions and fixed versions are never invented.

This product uses the NVD API but is not endorsed or certified by the NVD. Attack forecasts are
the EPSS scores of FIRST (https://www.first.org/epss).
