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
>
> `cavie-1.2` came out of a full review. It no longer treats a general banner as
> proof of a specific system, it sees Windows-only editions, and it names
> optional modules as missing evidence. Results from `cavie-1.1` rate some CVEs
> too high.
>
> `cavie-1.3` matches OS and distribution names as whole words, recognises more
> of them (`deb11u5`, `el7`, `amzn`, openSUSE), and says so when a banner names
> the module a CVE needs. It did not change any result.
>
> `cavie-1.4` lets a version read from a banner (medium confidence) reach
> "Likely" when nothing else is open. Before, no CVE in the recorded real scans
> got above "Potentially". This is a **team decision** (Nour, 2026-12-24). It
> also adds curated Windows conditions for 9 CVEs whose NVD description names
> Windows but whose configuration does not (assistant proposal).
>
> `cavie-1.5` no longer rules a CVE out because NVD names Windows on a single version while
> it lists the product without an OS elsewhere (CVE-2006-4154). It also reads distribution
> names only from banners and from versions that the owner entered, so a WordPress theme named
> `alpine` is not a distribution package.
>
> `cavie-1.6` recognises far more setups that a description names, sets two kinds of CVEs
> aside, and does not assume a silent fix for a CVE published in the last 12 months (**team
> decisions**, Nour, 2026-12-31; the word lists and the numbers of days are assistant
> proposals). Before, all 8 "Likely" nginx CVEs needed a setup that CAVIE did not mention.
>
> `cavie-1.7` reads one more statement of the people who score CVEs: CVSS 4.0 has a value for
> "the attack works only under special conditions". Where nothing else says what a CVE needs,
> that value makes it "Potentially" (assistant proposal, following the team decision for
> special setups). In the sample scan this lowers 17 of 116 "Likely" CVEs. The two recorded lab
> scans do not change.
>
> `cavie-1.8` uses what the publisher of a CVE says about the setup it needs. That statement
> counts more than the words of the description and the CVSS 4.0 score. The sample and the two
> recorded lab scans keep their states. PostgreSQL 15.2 shows the difference: 32 of its 40 CVEs
> go from "Likely" to "Potentially", each with the needed setup.
>
> Each CVE that COND-01, COND-02 or COND-04 knows a setup for carries it as `needed_setup`, with
> its source: the publisher, or the description of the CVE. The website and the report show it as
> **Needed setup**.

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
| CAVIE-COND-02 | configuration | missing: no curated entry, but the description names what the CVE needs: a module, HTTP/2 or HTTP/3, a directive, CGI or Lua scripts, a back-end server, React Server Components, a PHP or OpenSSL function, or a setup in words such as "when ... is enabled". If a banner names that module, this is added as supporting evidence, but its configuration stays missing | `condition_open` |
| CAVIE-COND-03 | configuration | missing: no rule above names what the CVE needs, but its CVSS 4.0 score has Attack Requirements: Present (`AT:P`), so the attack works only under special conditions | `condition_open` |
| CAVIE-COND-04 | configuration | no curated entry, but the publisher states the needed setup: missing. If the publisher says that none is needed: supporting, and COND-02 and COND-03 are skipped | `condition_open` if a setup is needed |
| CAVIE-BACKPORT-01 | vendor_backport | missing: the banner, or the version the owner entered, names a Linux distribution (fixes may be backported). For a CVE published in the last 365 days it is only noted, because the fix may not be in the package yet | `backport_possible` |
| CAVIE-LEAD-01 | scanner_lead | supporting: a scanner run by Vers reported the same CVE | `scanner_lead` |
| CAVIE-KB-01 | nvd_status | contradictory: NVD rejected the record | `kb_rejected` |

**Platform conditions.** NVD limits some CVEs to a platform in one of two ways:
another product in an AND configuration, or an edition inside the matched
criterion itself (`...:2.2.2:*:win32:...`). CAVIE compares both with the OS named
in the server banner (`(Ubuntu)`, `(Win64)`, ...). It is deliberately
conservative:

- every way NVD lists for the CVE to apply names an OS that contradicts the
  banner → contradictory → **Not applicable**. NVD configurations are
  alternatives, so one that still fits keeps the CVE open;
- every condition matches the banner → supporting;
- anything else (no OS in the banner, a non-OS condition such as a database, a
  mix, an edition that NVD names only for some versions) → missing.

What a banner says is taken literally. `(Unix)` rules out Windows, but does not
show whether the system is Linux or macOS. `(Fedora)` does not support a CVE that
NVD lists for Ubuntu. OS words are read only from response headers and service
banners, never from script names or certificate issuers.

**Curated conditions.** `cavie/conditions.yaml` lists, per CVE, what must be
true for it to apply (for example "nginx is configured with a resolver" for
CVE-2021-23017), with the exact words from the NVD description as the basis.
OS conditions are compared with the observation. Everything else, such as
modules and server directives, cannot be seen from outside without
exploitation, so it is recorded as missing evidence.

The word lists are in `rules.yaml` (`os_families`,
`distributions`, `optional_features`, `other_roles`).

## Set aside

Some CVEs are not contradicted, but have no place in a list that a person must work through.
They stay "Potentially applicable" in the data, with the reason in `set_aside`, get no finding,
and the report lists them under "Left out of the list":

- **For another job of the product.** nginx was found on a website, and the CVE is about its
  mail proxy (`other_roles`).
- **Old and without a version.** NVD names no version at all, and the CVE is more than ten years
  old. If NVD gives the version as "-", there is no candidate, and the report lists the CVE in
  `old_without_version`.

Never set aside: a CVE that is known to be exploited, or that a scanner reported for this
website. Ages are counted from the date of the CVE data.

## Decision table (`cavie/rules.yaml`)

First matching row wins.

| # | State | Condition |
| --- | --- | --- |
| 1 | Not applicable | `kb_rejected` or `platform_mismatch` |
| 2 | Applicable with strong evidence | `version_in_range` + `version_confidence_high` + `product_curated` + `conditions_met`, and nothing open (`condition_open`, `platform_condition_open`, `backport_possible`) |
| 3 | Likely applicable | `version_in_range` + `version_confidence_high` or `version_confidence_medium`, and nothing open |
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

**A version range is an exception** (Nour, 2026-12-26). If only a range is known, for example
"5.0.1 - 5.0.2", the CVEs whose NVD criterion covers every version in it are matched and
assessed like any other: it does not matter which of the versions is installed. Vers reports a
range with low confidence, so the decision table gives at most "Potentially applicable". CVEs
that affect only a part of the range are not listed, so the technology also stays on the
coverage list. If no CVE covers the whole range, CAVIE abstains as before.

## Results on the real knowledge base

`darkwatch-assess` on `tests/fixtures/vers/sample-output.json`, KB
`nvd-0e65f786157585f9` (7 products, 3,015 CVEs, synced 2026-12-23), same 330
candidates as the baseline:

| Technology | Strong | Likely | Potentially | of them set aside | Not applicable |
| --- | --- | --- | --- | --- | --- |
| Apache 2.4.49 (banner `(Ubuntu)`) | 0 | 2 | 79 | 0 | 6 |
| nginx 1.18.0 | 0 | 0 | 31 | 4 | 0 |
| PHP 8.1.2 (medium confidence) | 0 | 12 | 33 | 1 | 0 |
| Joomla 4.2.0 | 0 | 77 | 36 | 23 | 0 |
| WordPress 6.4.2 | 0 | 3 | 2 | 1 | 0 |
| OpenSSL 1.1.1k | 0 | 5 | 44 | 0 | 0 |
| **Total** | **0** | **99** | **225** | **29** | **6** |

The sample report is mocked. The recorded real scans (`demo/scans`, KB in
`demo/kb`) give:

| Scan | Strong | Likely | Potentially | of them set aside | Not applicable |
| --- | --- | --- | --- | --- | --- |
| Apache 2.4.49 (banner `(Unix)`) | 0 | 6 | 75 | 0 | 6 |
| nginx 1.18.0 | 0 | 0 | 31 | 4 | 0 |

`cavie-1.5` gave 24 / 57 / 6 and 8 / 23 / 0. For Apache, 10 more CVEs are old and have no
version at all ("-").

Abstentions (Unknown): Drupal (range 9.5.0–9.5.11), Tailwind CSS, Cloudflare.

Examples:

- The 6 Apache "Not applicable" results are Windows-only, and the banner says
  Ubuntu. NVD's configuration says so for 3 (CVE-2022-28330, CVE-2024-40898,
  CVE-2024-43394) and only the description for the other 3 (CVE-2024-38472,
  CVE-2025-59775, CVE-2026-59685). The baseline reports them; CAVIE does not.
- 23 of Joomla's 36 "Potentially applicable" results are the unbounded `*` criteria
  noted in `docs/matching.md`, all from 2006 to 2015. They are set aside.
- Most Apache CVEs are "Potentially" because the Ubuntu banner means fixes may
  have been backported. The 2 "Likely" ones are new.
- 20 nginx CVEs moved from "Likely" to "Potentially" in `cavie-1.2`, because
  they need a module or HTTP/2 that cannot be seen from outside.
- nginx CVE-2021-23017 is "Potentially applicable", with the `resolver`
  directive named as missing evidence. This is the plan's worked example.

"Strong" is empty on purpose. It needs a curated rule whose conditions are all
visible from outside, and most conditions are not.

These numbers describe CAVIE's output, not its accuracy. Precision, recall,
F1, false-positive rate and abstention rate need the ground truth set defined
before the evaluation runs.

## Limitations (v1)

- **"Likely" can be too high when the need for a module is not in NVD's words.**
  For example, NVD describes CVE-2022-22719 only as "a carefully crafted request
  body", without naming the module. It is "Likely" for Apache 2.4.49.
- **What the evaluation must say about set-aside CVEs.** They are not reported to the user, so
  count them as "not reported by CAVIE", never as correct on their own.
- **Each technology is judged on its own banner.** In the sample, Apache's banner
  says Ubuntu, so its CVEs stay "Potentially". PHP on the same host does not name
  a distribution, so 12 of its CVEs are "Likely", although Ubuntu may have
  backported those fixes too. Sharing that hint across one host is **open for the
  team**.
- "Strong" still needs high version confidence, which a banner does not give.
- **Curated conditions cover 34 CVEs.** CAVIE-COND-02 catches others only when the
  description uses words on its list. A CVE that needs a setting described
  in other words can still be rated "Likely".
- CAVIE-COND-02 reads words, not meaning: it also fires when the text mentions a
  module that is not a requirement. It can only lower a state to "Potentially", and the level
  stays the CVSS level.
- CAVIE-COND-03 knows that there are conditions, not which ones. Few CVEs have a CVSS 4.0
  score: 122 of the 3,015 in the snapshot. Publishers also use the value differently, so a CVE
  without it can still need a special setup.
- A needed setup that comes from the description is found by word rules. It can be incomplete or,
  for some CVEs, wrong, so the description is always shown with it.
- CAVIE-COND-04 reads only a plain "no special configuration is required" as "none needed".
  Any other statement counts as a setup to check, also one such as "all installations are
  affected". The finding shows the words, so a reader can judge.
- Few CVEs have a stated setup: 89 of about 8,100 in the knowledge base on 2027-01-01, mostly for
  PostgreSQL, Elastic products, PHP and XWiki, and none for nginx or Apache httpd. Publishers
  use it more each year.
- OS hints come only from the observation's own evidence strings.
- The decision table is hand-written. Weights and thresholds are judgement
  calls to review with the team, and later to check against the evaluation.

## Could a trained model read the descriptions?

Tried on 2026-12-31, and **not used**. No ready-made model was found that names the setup a CVE
needs. So a first model was trained (word and word pair weights, logistic regression) on CVE Program
records with a CVSS 4.0 score, 16.5% of them with `AT:P`. It was trained on 17,615 CVEs
published before July 2026 and tested on 25,255 later ones:

| | Precision | Recall | F1 |
| --- | --- | --- | --- |
| Our word rules (COND-02) | 0.42 | 0.11 | 0.17 |
| The model | 0.47 | 0.43 | 0.45 |

The model finds more, but it is wrong in more than half of its hits and cannot say **what** the
CVE needs. The labels are also uneven, because each publisher scores differently. That is not
good enough to decide anything in a report.

The next step to try (proposal): a large language model that reads a description once and returns
the needed setup with the exact words it comes from. Code checks that these words are in the
text, and the answer may only become missing evidence. It needs a few hundred CVEs labelled by the
team first, and is kept only if it beats the word rules on them.

## Usage

```bash
darkwatch-assess report.json --host example.com                 # KB from the database
darkwatch-assess report.json --host example.com --snapshot DIR  # KB from a snapshot
darkwatch-assess report.json --host example.com --json          # ApplicabilityEvaluation + TechnologyAbstention JSON
```
