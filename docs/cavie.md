# CAVIE v1: evidence-based applicability (Phase 4)

```
CandidateMatch + TechnologyObservation + NVD record + scanner leads
        ──evidence rules──▶ labelled evidence + facts
        ──decision table (rules.yaml)──▶ ApplicabilityEvaluation (one of 5 states)

TechnologyObservation with a known product but no usable version
        ──D2──▶ TechnologyAbstention (Unknown, once per technology)
```

CAVIE is **rule-based and evidence-based**. It is not a trained model and
makes no predictions. It never confirms a vulnerability: every state describes
how well the external evidence supports applicability. "Applicable with strong
evidence" is not proof that exploitation is possible.

The decision table follows section 6.5 of the approved EASM plan and section
6.2 of the risk scoring design: **a version match alone is never strong
evidence**. The curated conditions are an **assistant proposal** for the team to
review. Decision D2 is a **team decision** (Nour, 2026-12-21).

> `cavie-1.0` (Phase 4) did not follow the plan: it rated a version match with
> high confidence as "strong", and possible backports as "likely". `cavie-1.1`
> corrects this. Do not use results produced by `cavie-1.0`.

## Inputs

CAVIE reads exactly what the baseline produced (same observations, same KB
snapshot), so the two systems can be compared fairly in the evaluation.

## Evidence rules (`cavie/engine.py`)

| Rule | Evidence kind | Role | Fact |
| --- | --- | --- | --- |
| CAVIE-VER-01 | version_match | supporting: version inside a specific NVD range or exact version | `version_in_range` |
| CAVIE-VER-02 | version_match | missing: NVD says `*` with no bounds ("every version") | `version_unbounded` |
| CAVIE-VER-03 | version_match | supporting if Vers's version confidence is high, else missing | `version_confidence_{high,medium,low}` |
| CAVIE-PROD-01 | product_identity | supporting if the alias is curated, missing if it is Vers's guess | `product_curated` / `product_unreviewed` |
| CAVIE-PLAT-01 | platform_condition | see below | `platform_condition_open` / `platform_mismatch` |
| CAVIE-COND-01 | configuration / platform_condition | curated condition for this CVE: supporting, contradictory or missing (see below) | `conditions_met` / `condition_open` / `platform_mismatch` |
| CAVIE-BACKPORT-01 | vendor_backport | missing: the banner names a Linux distribution (fixes may be backported) | `backport_possible` |
| CAVIE-LEAD-01 | scanner_lead | supporting: a scanner run by Vers reported the same CVE | `scanner_lead` |
| CAVIE-KB-01 | nvd_status | contradictory: NVD rejected the record | `kb_rejected` |

**Platform conditions.** NVD sometimes says a CVE applies only together with
another product, usually an operating system (an AND configuration). CAVIE
compares OS conditions with OS hints in the observation's own evidence
(`(Ubuntu)`, `(Win64)`, ...). It is deliberately conservative:

- every condition is an OS condition and all contradict the observation →
  contradictory → **Not applicable**;
- every condition matches the observation → supporting;
- anything else (no OS hint, a non-OS condition such as a database, a mix) →
  missing, because conditions from an OR node are alternatives and one we
  cannot see may still hold.

**Curated conditions.** `cavie/conditions.yaml` lists, per CVE, what must be
true for it to apply (for example "nginx is configured with a resolver" for
CVE-2021-23017), with the exact words from the NVD description as the basis.
OS conditions are compared with the observation. Everything else, such as
modules and server directives, cannot be seen from outside without
exploitation, so it is recorded as missing evidence.

The word lists are in `rules.yaml` (`os_families`, `distribution_markers`).

## Decision table (`cavie/rules.yaml`)

First matching row wins.

| # | State | Condition |
| --- | --- | --- |
| 1 | Not applicable | `kb_rejected` or `platform_mismatch` |
| 2 | Applicable with strong evidence | `version_in_range` + `version_confidence_high` + `product_curated` + `conditions_met`, and nothing open (`condition_open`, `platform_condition_open`, `backport_possible`) |
| 3 | Likely applicable | `version_in_range` + `version_confidence_high`, and nothing open |
| 4 | Potentially applicable | `version_in_range` or `version_unbounded` or `scanner_lead` |
| 5 | Unknown | default |

The rule set is validated when it loads: unknown fact names, unknown states, a
missing default row or a default other than Unknown are errors. The contract
validators add a second safety net (for example, strong evidence can never be
produced without supporting evidence or with contradictory evidence).

## D2: abstain once with Unknown

When the product is identified (curated alias or Vers's CPE) but the version
is not usable (`no_version`, `major_only`, `range_not_exact`,
`low_version_confidence`, `conflicting_versions`, or a version the comparator
cannot order), CAVIE emits one `TechnologyAbstention` with state Unknown and no
CVE list. In the evaluation these count as **abstentions**, not as correct
negatives. Products that cannot be identified at all stay on the coverage list.

## Results on the real knowledge base

`darkwatch-assess` on `tests/fixtures/vers/sample-output.json`, KB
`nvd-83c78434b9f848b2` (7 products, 3,015 CVEs), same 331 candidates as the
baseline:

| Technology | Strong | Likely | Potentially | Not applicable |
| --- | --- | --- | --- | --- |
| Apache 2.4.49 (banner `(Ubuntu)`) | 0 | 0 | 85 | 3 |
| nginx 1.18.0 | 0 | 28 | 3 | 0 |
| PHP 8.1.2 (medium confidence) | 0 | 0 | 45 | 0 |
| Joomla 4.2.0 | 0 | 90 | 23 | 0 |
| WordPress 6.4.2 | 0 | 4 | 1 | 0 |
| OpenSSL 1.1.1k | 0 | 49 | 0 | 0 |
| **Total** | **0** | **171** | **157** | **3** |

Abstentions (Unknown): Drupal (range 9.5.0–9.5.11), Tailwind CSS, Cloudflare.

Examples:

- The 3 Apache "Not applicable" results (CVE-2022-28330, CVE-2024-40898,
  CVE-2024-43394) are Windows-only in NVD, and the banner says Ubuntu. The
  baseline reports them; CAVIE does not.
- Joomla's 23 "Potentially applicable" results are the unbounded `*` criteria
  noted in `docs/matching.md`, including 2006–2008 CVEs.
- Apache is capped at "Potentially" because the Ubuntu banner means fixes may
  have been backported.
- nginx CVE-2021-23017 is "Potentially applicable", with the `resolver`
  directive named as missing evidence. This is the plan's worked example.

"Strong" is empty on purpose. It needs a curated rule whose conditions are all
visible from outside, and most conditions are not.

These numbers describe CAVIE's output, not its accuracy. Precision, recall,
F1, false-positive rate and abstention rate need the ground truth set defined
before the evaluation runs.

## Limitations (v1)

- **Curated conditions cover 10 CVEs.** Other CVEs that depend on a module or
  setting can still be rated "Likely" when the version evidence is strong.
- OS hints come only from the observation's own evidence strings.
- The decision table is hand-written. Weights and thresholds are judgement
  calls to review with the team, and later to check against the evaluation.

## Usage

```bash
darkwatch-assess report.json --host example.com                 # KB from the database
darkwatch-assess report.json --host example.com --snapshot DIR  # KB from a snapshot
darkwatch-assess report.json --host example.com --json          # ApplicabilityEvaluation + TechnologyAbstention JSON
```
