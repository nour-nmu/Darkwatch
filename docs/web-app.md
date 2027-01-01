# The website

Add a website, press **Scan now**, and watch the whole workflow: permission, technologies,
CVE data, version matching, CAVIE applicability, priority and report.

## Start it on Windows

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/) (running) and
[Git](https://git-scm.com/download/win). Nothing else: Python, PostgreSQL and WSL packages
are not needed.

```powershell
git clone https://github.com/nour-nmu/darkwatch.git
cd darkwatch
.\start.cmd
```

The first start downloads and builds everything, which takes several minutes. It opens
http://localhost:8000. Later starts take seconds and need no internet.

| Command | What it does |
| --- | --- |
| `start.cmd` | start, and build again if you pulled new code |
| `start.cmd -Rebuild` | build again after you edited the code |
| `scan.cmd shop.lab.local` | the same scan from the command line |
| `stop.cmd` | stop; websites and scans are kept |
| `docker compose down -v` | stop and **delete** all websites, scans and CVE data |

On Linux or macOS, run `pwsh scripts/start.ps1`. Without PowerShell: clone Vers into `.vers`
at the commit in `vers.ref`, set `POSTGRES_PASSWORD` and `DARKWATCH_SCANNER_TOKEN` in `.env`,
and run `docker compose up -d --build --wait`.

## Practice websites

They are part of the Docker setup, have no published port and no internet access, and need
no proof of ownership. Their versions are known, so a scan can be checked:

| Address | Software | CVEs matched by version on 2026-12-25 |
| --- | --- | --- |
| `shop.lab.local` | nginx 1.18.0, jQuery 3.4.1, Bootstrap 3.3.7, jQuery UI 1.12.1 | 39 |
| `apache.lab.local` | Apache 2.4.49 | 87 |
| `php.lab.local` | Apache 2.4.38, PHP 7.4.3 | 141 |

The numbers change when NVD publishes new CVEs. They are counts, not a measure of accuracy.

## Scan a real website

Type the address, confirm that you own the website or have written permission to scan it, and
press **Add website**. The scan sends real traffic to it.

- **Every website needs a code, unless you approved its domain.** No domain is approved by
  default. If an owner agreed in writing, add the domain to `.env` and run `start.cmd`. Its
  subdomains are included, and a comma separates several domains:
  `DARKWATCH_APPROVED_DOMAINS=example.com,example.org`
- **The code:** put it in the file
  `/.well-known/darkwatch-verification.txt` on the website, or in a DNS TXT record named
  `_darkwatch.<host>`, and press **Check the code**. The proof is checked again when it is
  older than 7 days, and covers exactly that host, not its subdomains.

## Read the results

- **What to do first** starts the page. It lists the 5 most urgent updates and what each one
  fixes. Every version it names comes from the CVE records, and is checked against all
  CVEs of the product, because an update can be affected by other ones.
- **Findings** has every CVE that may apply, most important first: the ones attackers are known
  to use, then by level. The level is the CVSS level (`docs/scoring.md`).
- **Already patched:** press it next to a finding, or **We already did this** next to an update.
  The CVE moves to its own list for this website, is no longer counted, and later scans do not
  list it again. If a later scan still finds it, there is only a small note, which **Don't show
  this again** removes. **Move back** undoes it.
- **Left out** has the CVEs that were ruled out or are very unlikely here, with the reason.
- **Type the version:** some software shows its version to nobody. Next to such a technology
  you can enter the version, or add software that the scan cannot see, such as MySQL. Dark
  Watch checks it at once without contacting the website. It counts as the owner's word: it is
  marked as such, has medium confidence, and never replaces an exact version that was seen.
- **Check CVEs again** repeats the assessment with today's CVE data and the stored
  technologies. Nothing is sent to the website.
- **Since the last scan** names new findings, findings that are gone, and changed versions. A
  finding can also go because the website now hides a version, so it does not prove a fix.

From the command line: `scan.cmd shop.lab.local --known "MySQL=8.0.30"`.

## How it works

```
browser -> app -> PostgreSQL <- worker -> scanner -> website
                                  |
                                  +-> NVD API (daily refresh, and products outside the catalog)
                                  +-> CVE Program (one file for each day since the last scan)
                                  +-> EPSS scores (one file a day)
```

| Part | Code | Job |
| --- | --- | --- |
| app | `darkwatch/web`, `frontend/` | web API and the React website |
| worker | `darkwatch/platform/worker.py` | takes queued scans, one at a time, and runs the pipeline |
| scanner | `darkwatch/scanner/service.py`, `docker/scanner/` | runs Vers; no database access |
| PostgreSQL | `platform/models.py`, `kb/models.py` | websites, scans, CVE data, and the scan queue |

- **CVE data from NVD:** the first start loads `data/kb`, a snapshot of 3,015 CVEs for the 7
  catalog products. After that the worker reads each of them again from NVD once a day, one
  product at a time between scans, so a queued scan waits for one product at most. If NVD cannot
  be reached, the worker keeps the data it has and tries again an hour later (its log says why).
  Scans warn when the data is more than 7 days old. Other products that Vers can name are looked
  up at NVD during the scan, at most 25 per scan, and kept for 7 days. If that fails, the
  technology is listed under **Not checked**. An `NVD_API_KEY` in `.env` makes lookups faster.
- **CVE data from the CVE Program:** NVD publishes many recent CVEs without saying which
  product they affect. For those, `data/cve_program` holds the product and versions that the
  publisher of the CVE stated. NVD's own analysis replaces it as soon as there is one, and the
  evidence of each finding says which of the two was used. See `docs/knowledge-base.md`.
- **Attack forecasts:** the first scan of a day reads the EPSS scores of all CVEs, about 3 MB. If
  that fails, the scan goes on with the scores it has, and warns when they are more than 7 days
  old. See `docs/knowledge-base.md`.
- **The scanner's firewall:** it cannot connect to private networks, this computer or cloud
  metadata addresses, whatever a page or DNS name points to. It then gives up root. If the
  firewall cannot be set, the scanner does not start.
- **The look:** from the team's Figma design. Every colour, font and size is in `frontend/src/theme.css`; the
  fonts (DM Sans, Space Mono, both OFL) are bundled, so nothing is loaded from other websites.
- **The API types** in the website are generated. After changing the API run
  `python scripts/export_openapi.py > frontend/openapi.json` and `npm run types`.

For work on the website: `cd frontend`, `npm ci`, `npm run dev`. It forwards `/api` to the
running app.

## Limits

- No login and one organization, so it is published on `localhost` only. Do not expose it.
- CVEs depend on the version. If a website hides all its versions, the results say that no CVE
  could be checked. That is not a clean result.
- A website that answers with error 502, 503 or 504 is down. Dark Watch tries once more after five
  seconds, then stops and says so, without a result. Earlier results stay as they are.
- A version that a website does not print is worked out from what it sends. Public files are
  compared with every release of 27 products (Moodle, WordPress, Joomla, Drupal, Redmine, Matomo,
  MediaWiki, Nextcloud and others), and the functions in packed scripts with every npm release of
  99 libraries (React, Vue.js, Axios, Lodash and others). The answer can be a range of releases
  that look alike. Then only CVEs that affect the whole range are listed.
- These comparisons know the releases of the day they were made (December 2026). A newer
  release, or a build made between two releases, can look like the one beside it, so confirm the
  version with the site's administrator. Vers's README says how to refresh them.
- A server that hides everything, such as Apache or PHP without a version, stays unknown. No tool
  can read it from outside.
- A website that redirects to another host (often `example.com` to `www.example.com`) is not
  followed there, because permission covers one host. The results name the other address: add it
  as its own website.
- The scanner opens the page in a headless browser and compares it with a public list of about
  7,800 technologies. It stays on the website's host, sends only GET and HEAD requests, and
  clicks nothing.
- Measured on 12 packed test websites with random library versions, which were not used to set the
  method up: 211 of 242 answers contained the real version at the first try and 2 were wrong.
  After two general fixes it is 221, with 2 wrong and 19 without an answer. Half of the answers
  name at most 3 releases.
- Measured on servers with known versions: on 21 products that the scanner had never seen, 7 of 21
  versions were right at the first try and 1 was wrong. After general fixes, 17 of 19 were
  right on these and similar products, but they are no longer unseen. Expect the first number
  on a product that is not in our lists. How often a CVE applies has not been measured.
- Everything is judged from outside, by version. A finding is not a proven vulnerability, and
  CAVIE's accuracy has not been measured.
- Dark Watch cannot check from outside that something was patched when the version number stays
  the same. It takes the word of the person who marks it, and, without a login, does not record
  who that was.
- `testssl.sh`, `Wappy`, `nmap` and the CMS scanners are not part of the scanner image.
- Removing the Docker volume removes all results. There are no backups.

## Updating what the images are built from

Base images, Python packages and the scanner's tools and lists are fixed, so they stay the same
in a rebuild. Ubuntu packages, which include WhatWeb, are the newest of that Ubuntu release.
Update them on purpose, for example for each release:

- Python packages: run the command in the first lines of `docker/requirements.txt`. Also run it
  after changing the dependencies in `pyproject.toml`.
- Retire.js knows only the JavaScript libraries on its list. Set `RETIRE_DATA_COMMIT` in
  `docker/scanner/Dockerfile` to the newest commit of `RetireJS/retire.js`.
- Base images: replace the `sha256` after the image name in both Dockerfiles.

## If something goes wrong

| Message | Fix |
| --- | --- |
| Docker is not running | open Docker Desktop and wait until it says it is running |
| `port is already allocated` | another program uses the port: set `DARKWATCH_PORT` or `POSTGRES_PORT` in `.env` |
| `Pool overlaps with other one` | set another `LAB_SUBNET` in `.env`, for example `172.31.251.0/24` |
| `password authentication failed` | the database was made with another password. `start.cmd` repairs this and keeps the data; without it, run `docker compose exec postgres sh /set-password.sh` |
| Vers could not be downloaded | sign in to GitHub in Git, or check the internet connection |
| Red dot at "Scanner" | `docker compose logs scanner` |
