# Phase 2: local vulnerability knowledge base

CVE data lives in our own PostgreSQL tables, synced from the NVD CVE API 2.0.
Matching, CAVIE and scoring never call NVD during an assessment. They read the
local knowledge base (KB) through one interface, `VulnKnowledgeSource`.

The project instructions prefer this design for three reasons:

- **Reproducibility:** the evaluation must give the baseline and CAVIE the
  same data. A frozen snapshot file guarantees that.
- **Rate limits:** NVD allows 5 requests per 30 s (50 with a key). Rescanning
  every tenant on a schedule would not fit within that.
- **Our own matching:** CAVIE needs the full configuration trees (AND/OR/NOT,
  version bounds, platform conditions), not only a list of CVE IDs.

This product uses the NVD API but is not endorsed or certified by the NVD.

## Tables

Global tables have no organization column and are read-only for tenant code.

| Table | Contents |
| --- | --- |
| `kb_sync_run` | one row per sync or snapshot import: scope, status, counts, error |
| `kb_cve` | one row per CVE: dates, status, English description, CISA KEV fields, **full raw NVD JSON** and its SHA-256 |
| `kb_cvss` | every CVSS metric (v2, v3.0, v3.1, v4.0), Primary and Secondary, with vector and base score |
| `kb_weakness` | CWE IDs |
| `kb_reference` | reference URLs with NVD tags (e.g. `Patch`, `Vendor Advisory`, used for remediation in Phase 6) |
| `kb_epss` | the EPSS score of every CVE there is, on the newest day read |
| `kb_setup` | the setup a CVE needs, in the words of its publisher |
| `kb_config_node` | configuration trees: the operator and negate flag of the configuration and of each node |
| `kb_cpe_match` | each CPE criterion: vulnerable flag, `matchCriteriaId`, parsed part/vendor/product/version, the four version bounds; indexed on (vendor, product) |

Vendor and product keep NVD's CPE escaping, e.g. `joomla\!`.

The schema is managed with Alembic (`src/darkwatch/migrations`). A test fails
if a model changes without a matching migration.

## NVD API key

| | Without a key | With a free key |
| --- | --- | --- |
| NVD limit | 5 requests per rolling 30 s | 50 requests per rolling 30 s |
| Our client | 5 / 30 s | 45 / 30 s (a little under the limit) |

Each request returns up to 2,000 CVEs, so the 7-product catalog takes about 13
requests either way. The key matters for bigger catalogs, frequent incremental
runs and full re-syncs. Request one at
https://nvd.nist.gov/developers/request-an-api-key. It arrives by email and
must be activated from the link in that email.

Where it goes (never in git, never in chat):

- **Your machine:** put `NVD_API_KEY=...` in `.env` in the repo folder
  (copy `.env.example`). `.env` is git-ignored, and `darkwatch-kb` loads it
  automatically. A variable set in the shell wins over the file.
- **Claude cloud sessions:** add a *network secret* in the cloud environment's
  settings with host `services.nvd.nist.gov`, header `apiKey`, and the key as
  value. The environment's proxy adds the header itself, and the session never
  sees the key. Also set the non-secret variable `NVD_API_KEY_FROM_PROXY=1`,
  so the client uses the higher rate limit.
- **CI:** not needed. The tests never call NVD.

`darkwatch-kb sync` prints which mode it is using, without the key.

## The setup a CVE needs

CVE Program records have an optional field in which the publisher writes what must be set up or
enabled for the CVE to matter ("configurations"). NVD does not pass it on, so it is read from the
CVE Program for **every** CVE, also those that NVD has analysed (`kb/setup.py`).

- `data/cve_program/setups.jsonl.gz` has those of all CVEs up to the day in `until.txt`: 2,078. The
  daily file of changes keeps them current. About half are for network devices.
- CAVIE uses them as evidence (CAVIE-COND-04 in `docs/cavie.md`), and the findings show them as
  **Needed setup**.
- A snapshot holds those of its CVEs, and they are part of its id, because they can change a
  result. Snapshots without any keep the id they had.

## EPSS: the attack forecast

EPSS (Exploit Prediction Scoring System) is a machine learning model of FIRST. For every CVE it
gives the probability that attackers try to use it in the next 30 days, anywhere in the world. A
new file appears every day, free to use. FIRST asks to be named as the source, so the
website and the reports do that.

- **Source:** the official archive, `github.com/empiricalsec/epss_scores`. No key is needed.
- **When:** the first scan of a day (`kb/epss.py`). All scores are replaced together.
- **Snapshots:** `epss.csv.gz` next to the CVEs holds the scores of those CVEs. It is not part of
  the snapshot id, because the scores change daily and the CVEs do not. Importing a snapshot into
  the database does not load it: the next scan reads the scores of all CVEs.
- **What it is not:** it does not say how bad a CVE is, or whether it applies to the scanned website.
  A low score is no proof either: CVE-2024-38474 is known to be exploited and has 5%.

## Sync

```bash
export DARKWATCH_DATABASE_URL=postgresql+psycopg://darkwatch:PASSWORD@127.0.0.1:5432/darkwatch
darkwatch-kb migrate
darkwatch-kb sync                 # full sync of the MVP catalog
darkwatch-kb sync --incremental   # only CVEs modified since the last good run (1-day overlap)
darkwatch-kb stats
darkwatch-kb show CVE-2021-23017
```

- The client queries NVD with `virtualMatchString=cpe:2.3:a:<vendor>:<product>`
  for each catalog entry, 2,000 results per page, and stops with an error if
  `totalResults` changes during pagination or a page is empty before the end.
- It retries on network errors, HTTP 403/429 (NVD's rate-limit answers) and
  5xx, with exponential backoff. Other errors stop the run.
- Writes are idempotent. A record with the same SHA-256 is skipped, and a
  changed record replaces its old rows completely.
- Nothing is stored twice. The CVE id is the primary key, for both sources together. NVD repeats
  a link for every publisher that names it, and sometimes a score: each is stored once per CVE,
  a link with the tags of all its copies. The database refuses a copy as well.
- A full sync also re-reads stored CVEs that NVD no longer lists for a product.
  NVD removes the products of a rejected CVE, so the normal query never returns it
  again. `--incremental` does not check this; run a full sync now and then.
- `--incremental` continues from the point up to which the data is complete, and
  reports show that date. A `--since` run that starts later than that point leaves
  a gap, so it does not move the date; the next `--incremental` run fills the gap.
- The web app's worker runs a full sync of each catalog product once a day (`docs/web-app.md`).
  New CVEs arrive by themselves, so you never have to run `darkwatch-kb sync` for normal use.
  It is safe while the worker runs: two writers take turns.
- For an evaluation, use a snapshot. The live database changes daily, so the same scan can give
  other numbers on another day.
- A product counts as checked only after a complete sync or a snapshot that covers it. Until
  then, reports list it under **Not checked**.
- Every run is recorded. A failed run is marked `failed` with its error, keeps
  what it already committed, and can safely be re-run.
- The API key goes in the `apiKey` header. It never appears in URLs or logs.

**First real sync (2026-12-20, no API key):** 3,015 CVEs in about 50
seconds. An incremental run right after took 32 seconds and found 0 changes.

| Product | NVD vendor:product (CVEs with a vulnerable criterion) |
| --- | --- |
| Apache HTTP Server | apache:http_server 351 |
| nginx | nginx:nginx 2, f5:nginx 41, f5:nginx_open_source 39 |
| PHP | php:php 740 |
| Joomla! | joomla:joomla\\! 340, joomla:joomla 81 |
| WordPress | wordpress:wordpress 357 |
| jQuery | jquery:jquery 11 |
| OpenSSL | openssl:openssl 322 |

## CVEs that NVD has not analysed

NVD publishes many recent CVEs without product data, so a match on NVD alone never finds
them. The publisher's own CVE record (github.com/CVEProject/cvelistV5) usually names the
product and the versions. `kb/cve_program.py` rewrites such a record in NVD's form:

- **NVD wins.** Once NVD has analysed a CVE, its record replaces ours at the next lookup of
  the product. These records have the status `Not analysed by NVD`, and CAVIE lists that as
  missing evidence.
- **Only exact statements are used.** A version text that cannot be read exactly is left out,
  and so is "all versions".
- **Product names** are translated by `data/cve_program/products.tsv`. It was learned from
  the CVEs that both sides describe: a publisher's name counts as an NVD product when at
  least 80% of its CVEs are filed there and it is the maker's own name for the product. An
  appliance that contains nginx does not count, because its maker states the appliance's
  versions.

| Check on 2026-12-27 | Result |
| --- | --- |
| Product names, learned from older CVEs and tested on those of the last year | 3,253 right, 35 wrong, 1,490 not translated |
| Affected versions compared with NVD's, for 4,493 CVEs since 2025 | precision 0.91, recall 0.92 |
| CVEs added for the products Vers can name | 3,237 |

Many of the differences are old releases without support, which only the publisher calls
affected.

`data/cve_program` holds the records up to the day in `until.txt`. After that a scan reads the
CVE Program's daily file of changes, for at most 120 days. To build the files again (about 10
minutes, for example after Vers learns new products):

```bash
python scripts/build_cve_program.py --vers ../vers --day 2026-12-26
```

Rebuilt files also reach a database that is in use: `darkwatch init` loads them once, keeps
records that changed later, and the next scan reads the daily changes since that day again.

For an evaluation that must use NVD data only, use a snapshot from a database where
`darkwatch init` did not run.

## The product catalog (open decision D4)

`src/darkwatch/kb/catalog.py` lists the 7 proposed MVP products and **every**
NVD vendor:product each one is filed under. The first sync turned up a
finding that matters for the research.

**NVD names and Vers names don't always agree.** Vers emits
`cpe:2.3:a:nginx:nginx:1.18.0`, but NVD files almost every nginx CVE under
`f5:nginx` or `f5:nginx_open_source`. Only 2 CVEs use `nginx:nginx`. A naive
matcher that used Vers's CPE as-is would miss CVE-2021-23017 and almost every
other nginx CVE. Joomla! is similar: Vers says `joomla:joomla`, while most
NVD records use `joomla:joomla\!`.

This is the product normalization (alias-to-CPE) problem that the project
instructions list as part of the CAVIE contribution. Phase 3 builds the alias
table. The evaluation chapter should report how many candidates each system
finds with and without it.

NGINX Plus (`f5:nginx_plus`) is left out on purpose, because a banner can't
tell Plus from open source.

## Snapshots for evaluation

```bash
darkwatch-kb export snapshots/2026-03-14   # writes snapshot.jsonl.gz + snapshot.json
darkwatch-kb import snapshots/2026-03-14   # into a fresh, migrated database
```

- The snapshot ID comes from the content (`nvd-` plus a hash of every CVE ID
  and record hash). The same data always gives the same ID and the same file
  bytes.
- The manifest lists the catalog products it covers in `products`. A few CVEs of other
  products are always there too, because NVD names several products in one CVE. A product
  that is not listed is reported as not checked. A snapshot without the list covers nothing.
- The manifest records `data_as_of`, the date NVD was read: the oldest successful
  sync among the exported products. Reports print this date.
- Import checks the file's SHA-256 against the manifest, refuses a non-empty
  database, and checks that the loaded KB reproduces the snapshot ID.
- Checked on the real data: export, then import into an empty database, gave
  back the same ID (`nvd-83c78434b9f848b2`, 3,015 CVEs, about 2.5 MB
  gzipped).

The EASM plan freezes the evaluation KB on 14 Mar 2027. The snapshot from that
day should be committed or archived along with the ground truth.

## VulnKnowledgeSource

```python
class VulnKnowledgeSource(Protocol):
    snapshot_id: str
    as_of: datetime | None  # when NVD was read
    covered: frozenset[tuple[str, str]]  # the products whose CVEs were all read

    def cves_for_product(self, vendor: str, product: str) -> list[KbCveRecord]: ...
    def get_cve(self, cve_id: str) -> KbCveRecord | None: ...
```

`cves_for_product` returns CVEs with at least one **vulnerable** criterion for
exactly that vendor and product. A product that only appears as a
non-vulnerable platform in an AND configuration is not a candidate. Each
`KbCveRecord` carries the full configuration tree, CVSS metrics, CWE IDs,
references and KEV fields. `LocalKbSource` is the PostgreSQL implementation.
A live-API implementation could be added later without changing any caller.

## Tests

The DB tests need PostgreSQL. CI starts one, and locally you set
`DARKWATCH_TEST_DATABASE_URL` to a disposable database. They use real NVD
records saved in `tests/fixtures/nvd/`:

| Fixture | Why it's there |
| --- | --- |
| CVE-2021-41773, CVE-2021-42013 | Apache 2.4.49 / 2.4.50 path traversal: single version and range |
| CVE-2021-23017 | nginx filed under `f5:nginx` |
| CVE-2014-0160 | Heartbleed: OpenSSL version range, AND configurations with non-vulnerable platform criteria, CISA KEV |
| CVE-2019-11043 | PHP-FPM, several ranges |

The NVD client is tested against a mock transport: pagination, results
changing mid-sync, retries, non-retryable errors, the API key staying out of
the URL, 120-day window splitting, and the rate limiter.

## Known limits

- NVD has delays and gaps. The CVE Program's records fill many of them, but not those whose
  publisher names no product, or no version that can be read exactly. Reports print the KB
  snapshot ID and date.
- CVSS v4.0 and v3.x can both be present. Choosing which one to use for
  scoring is a Phase 5 decision.
- The sync covers the catalog products only, not all of NVD (about 300,000
  CVEs). That is enough for the MVP. A full mirror would need the API key and
  a few hours for the first run.
