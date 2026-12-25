# Developing Dark Watch on Windows

To only run Dark Watch, use `start.cmd` ([web-app.md](web-app.md)). This page is for running
the tests and the single tools without the website.

What works today:

| Part | Native Windows | Notes |
| --- | --- | --- |
| Tests (`pytest`) | Yes | DB tests run only if you point them at a test database |
| Reading a Vers report (`darkwatch-ingest`) | Yes | |
| NVD knowledge base (`darkwatch-kb`) | Yes | needs PostgreSQL |
| Running Vers itself (scanner) | **No, use Docker or WSL** | Vers is a Bash tool that calls Linux scanners |
| CVE matching, CAVIE, scores, JSON and HTML reports | Yes | works without a database using `demo\kb` |
| PDF reports | Print the HTML page to PDF | direct PDF output needs the Pango library; easiest in WSL |

All commands below are for **PowerShell**.

## 1. Install the tools (once)

- **Python 3.12 or newer** from https://www.python.org/downloads/. Tick
  "Add python.exe to PATH" in the installer. Check with `py --version`.
- **Git** from https://git-scm.com/download/win.
- **PostgreSQL**, either option:
  - **A. Docker Desktop** (https://www.docker.com/products/docker-desktop/).
    The repo's `docker-compose.yml` starts PostgreSQL 16 for you.
  - **B. PostgreSQL 16 installer** (https://www.postgresql.org/download/windows/).
    Remember the password you set for the `postgres` user.

Tip: OneDrive syncs every file in a virtual environment (thousands of
files). It works, but it's faster to keep the code outside OneDrive, for
example in `C:\dev`.

## 2. Get the code and install it

```powershell
cd "C:\Users\noure\OneDrive\Desktop\Dark web monitoring"   # or C:\dev
git clone https://github.com/nour-nmu/Darkwatch.git
cd Darkwatch

py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
# If PowerShell says scripts are disabled, run this once, then activate again:
#   Set-ExecutionPolicy -Scope CurrentUser RemoteSigned

python -m pip install --upgrade pip
pip install -e ".[dev]"
```

If a pull request isn't merged yet and you want to try it, run
`git fetch origin` and then `git checkout <branch name>` before `pip install`.

## 3. Quick check without a database

```powershell
pytest
darkwatch-ingest tests\fixtures\vers\sample-output.json --host example.com
```

`pytest` should end with "passed" and some "skipped". The skipped tests are
the ones that need a database or WSL. `darkwatch-ingest` prints the 7
CVE-ready technologies and the reason each other technology can't be matched.

Make a report from a recorded scan of a lab nginx server and open it:

```powershell
darkwatch-report demo\scans\t2-nginx-1.18.0.json --host 127.0.0.1 --snapshot demo\kb --detail CVE-2021-23017
start reports\t2-nginx-1.18.0.html
```

It says that no PDF was written; press Ctrl+P in the browser and choose "Save
as PDF". The full demo is in [demo.md](demo.md).

## 4. Settings file

```powershell
copy .env.example .env
notepad .env
```

Fill in:

```
POSTGRES_PASSWORD=pick-a-password
DARKWATCH_DATABASE_URL=postgresql+psycopg://darkwatch:pick-a-password@127.0.0.1:5432/darkwatch
NVD_API_KEY=your-nvd-key        # optional
```

If you chose option B (the installer), use the `postgres` user and its
password instead:
`postgresql+psycopg://postgres:YOUR-PASSWORD@127.0.0.1:5432/darkwatch`

`.env` is git-ignored, so the password and key stay on your PC.
`darkwatch-kb` reads it automatically when you run it from the repo folder.

## 5. Start PostgreSQL and create the databases

**Option A, Docker Desktop** (start Docker Desktop first):

```powershell
docker compose up -d postgres
docker compose exec postgres createdb -U darkwatch darkwatch_test
```

**Option B, installer:**

```powershell
& "C:\Program Files\PostgreSQL\16\bin\createdb.exe" -U postgres darkwatch
& "C:\Program Files\PostgreSQL\16\bin\createdb.exe" -U postgres darkwatch_test
```

## 6. Build the knowledge base from NVD

```powershell
darkwatch-kb migrate
darkwatch-kb sync          # about 1 minute; prints whether your API key is used
darkwatch-kb stats
darkwatch-kb show CVE-2021-23017
```

`stats` should show about 3,000 CVEs across the 7 catalog products.
`darkwatch-kb sync --incremental` later fetches only what changed.

## 7. Run the database tests too (optional)

**Warning:** the tests delete everything in the test database, so always
use `darkwatch_test`, never `darkwatch`.

```powershell
$env:DARKWATCH_TEST_DATABASE_URL = "postgresql+psycopg://darkwatch:pick-a-password@127.0.0.1:5432/darkwatch_test"
pytest
```

## 8. Running Vers (needs WSL)

Vers is a Bash script that drives Linux tools (httpx, WhatWeb, nuclei and
others), so it can't run on native Windows. The Dark Watch runner refuses with
a clear message there. To scan the lab targets:

```powershell
wsl --install -d Ubuntu      # once, then restart
```

Then inside Ubuntu, install the Vers tools as described in the Vers README,
clone both repos there, and follow the same steps with Linux commands
(`python3 -m venv .venv`, `source .venv/bin/activate`). Docker Desktop's
lab targets (`lab/docker-compose.lab.yml`) are reachable from WSL on
`127.0.0.1:8081` and `127.0.0.1:8082`.

## If something goes wrong

| Symptom | Fix |
| --- | --- |
| `py` not found | reinstall Python with "Add to PATH" ticked, or use `python` |
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `no database configured` | `.env` missing or you are not in the repo folder |
| `connection refused` on 5432 | PostgreSQL isn't running: start Docker Desktop / the service |
| `password authentication failed` | the password in `DARKWATCH_DATABASE_URL` doesn't match |
| Sync is slow or gets HTTP 403 | no API key; it retries by itself. Add `NVD_API_KEY` to `.env` |
