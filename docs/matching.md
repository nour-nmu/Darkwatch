# Product mapping and the baseline matcher (Phase 3)

```
TechnologyObservation (cpe.ready) ──normalize──▶ NVD vendor:product names
        ──KB lookup──▶ CVE records ──evaluate configurations──▶ CandidateMatch
```

The matcher is the **evaluation baseline**: plain version-to-CVE matching with
no applicability judgement. CAVIE (Phase 4) takes exactly these candidates as
input, so both systems always see the same observations and the same knowledge
base snapshot. Every candidate records `kb_snapshot_id` and `matcher_version`.

A candidate is **not** a confirmed vulnerability.

## 1. Product normalization (`matching/normalize.py`)

Vers writes a CPE vendor:product, but NVD does not always use the same name.
From the real knowledge base (3,015 CVEs, synced 2026-12-20):

| Product | Vers writes | NVD uses |
| --- | --- | --- |
| nginx | `nginx:nginx` | `f5:nginx`, `f5:nginx_open_source` (only 2 CVEs under `nginx:nginx`) |
| Joomla | `joomla:joomla` | `joomla:joomla\!` and `joomla:joomla` |

Lookup order:

1. Vers's CPE vendor:product is a catalog alias → every NVD name of that
   product. `product_mapping = "curated"`.
2. Vers's technology name is a catalog name → same, `"curated"`.
3. Otherwise Vers's own CPE vendor:product, with the other names NVD uses for the same
   product (`data/product-aliases.tsv`) → `"vers_map"`.
4. No vendor/product → not matched; recorded on the coverage list as
   `unmapped_product`.

Every candidate records the matcher version. `baseline-1.4` matches the other names NVD uses for a
product and version ranges, and lists the NVD version `-` as undecidable. Do not mix its results
with those of an earlier version in an evaluation.

A product that maps to a name but has no records in the knowledge base, because
only the catalog products are synced, goes on the coverage list as
`not_in_knowledge_base`. Zero candidates for it would otherwise look like a clean
result. A synced product that was checked and has no matching CVE is not on that
list.

The alias data is the MVP catalog in `kb/catalog.py` (open decision D4). It
moves to the Product / Product Alias tables once the catalog is agreed.

`use_aliases=False` (`--no-aliases`) gives the naive variant that trusts Vers's
CPE as-is, so the evaluation can measure what normalization adds.

## 2. Version comparison (`matching/version.py`)

NVD defines no version ordering, and `packaging.version` rejects common NVD
versions such as `1.1.1k`. The rules are in the module docstring; in short:

- numbers compare numerically: `2.4.9 < 2.4.10`; trailing zeros are ignored;
- pre-release words come before the release: `dev < alpha < beta < milestone <
  pre < rc < release` (`9.5.0-rc1 < 9.5.0`, `2.0b10 < 2.0`);
- a single trailing letter is an OpenSSL-style letter release and comes after:
  `1.0.1 < 1.0.1a < 1.0.1g`. Single letters a/b/m count as pre-release only
  when a number follows (`1.0a1`);
- `*`, `-`, `2.4.x`, empty or digit-free strings are **not comparable**. The
  matcher never turns "cannot compare" into a match or a non-match: the
  observation goes on the coverage list (`unsafe_version_for_cpe`), or the CVE
  is listed as undecidable. That includes the NVD version `-` ("no version named").

Property tests (hypothesis) check that the ordering is reflexive,
antisymmetric and transitive.

## 3. Configuration evaluation (`matching/evaluator.py`)

NVD configurations are trees: configurations of nodes of CPE criteria, joined
by AND/OR, optionally negated. For one observed product and version:

- only `vulnerable: true` criteria with part `a` and a mapped vendor:product
  are considered;
- exact versions use equality; `*` versions use the four bounds
  (`versionStart/End Including/Excluding`); a criterion with a named update
  (`8.1.2` + `alpha1`) needs that suffix on the observed version;
- a hit inside a negated node or configuration is not a candidate (counted as
  `skipped_negated`);
- everything else in an AND node or AND configuration becomes a
  **platform condition** on the candidate (for example "only on Windows").
  The baseline does not decide them; CAVIE looks for evidence about them;
- when several criteria hit, the one with the fewest conditions is shown, and a
  version range is preferred over an unbounded `*`. If every hit has a condition,
  the others are kept in `alternatives`, because NVD joins configurations with OR.

### Known baseline weakness: unbounded `*` criteria

Some NVD criteria say `*` with no bounds, meaning "every version". Older
records use this loosely. On the real knowledge base, Joomla 4.2.0 gets 23 such
candidates, including 2006–2008 CVEs that cannot plausibly affect it. The
baseline keeps them, because that is what plain matching does; the candidate
shows the empty bounds, so CAVIE can treat them as weak evidence. This is a
concrete false-positive source for the evaluation chapter.

## 4. Results on the real knowledge base

`darkwatch-match` on `tests/fixtures/vers/sample-output.json`, knowledge base
`nvd-0e65f786157585f9` (7 products, 3,015 CVEs, synced 2026-12-23):

| Technology | With aliases | Without aliases |
| --- | --- | --- |
| Apache 2.4.49 | 87 | 87 |
| nginx 1.18.0 | 31 | 0 |
| PHP 8.1.2 | 45 | 45 |
| Joomla 4.2.0 | 113 | 18 |
| WordPress 6.4.2 | 5 | 5 |
| OpenSSL 1.1.1k | 49 | 49 |
| **Total** | **330** | **204** |

These are candidate counts, not true vulnerabilities; precision and recall
need the ground truth defined in the evaluation plan.

## Usage

```bash
darkwatch-match report.json --host example.com                 # KB from DARKWATCH_DATABASE_URL
darkwatch-match report.json --host example.com --snapshot DIR  # KB from a snapshot, no database
darkwatch-match report.json --host example.com --no-aliases    # naive baseline
darkwatch-match report.json --host example.com --json          # CandidateMatch + coverage JSON
```

The database and a snapshot exported from it give identical candidates
(`tests/kb/test_matcher_parity.py`).
