# Priority and findings

```
ApplicabilityEvaluation + NVD record
        ──CVSS──▶ level        how serious the CVE is
        ──KEV, level, state, EPSS──▶ order   what to look at first
        ──+ NVD remediation──▶ VulnerabilityFinding
```

**Decided by Nour on 2026-12-31** (`scoring/priority.py`, rules v4). It replaces our own score
of 0 to 100.

## Why there is no score of our own any more

Formulas v1 and v2 multiplied CVSS, KEV, server importance and exposure with weights that were
a proposal and were never tested. On the recorded Apache 2.4.49 scan, all 21 CVEs that CVSS
rates 9.0 or higher came out as Medium or Low. Two of the inputs, the importance of the server
and whether it is on the internet, were default values and not something the scan had found.

Now each question has its own answer, and none of them hides another:

| Question | Answer | From |
| --- | --- | --- |
| How serious is it? | Level: Critical, High, Medium, Low | CVSS |
| Does it apply here? | One of the five applicability states | CAVIE |
| Do attackers use it? | Known to be exploited, with the date | CISA KEV, through NVD |
| Will they use it soon? | Attack forecast, 0 to 100% for the next 30 days | EPSS, a model of FIRST |

## Level

The level is the rating that the CVSS standard gives the base score. **It is never raised or
lowered**, also not when CAVIE is only at "Potentially applicable".

- **Which score:** the newest CVSS version the CVE has: 4.0, then 3.1, 3.0, 2.0. Within one
  version NVD's own score (Primary) goes first, then the highest one.
- **Each version on its own scale.** CVSS 2.0 has no Critical: 7.0 to 10 is High.
- If an older version gives another level, the finding shows that score too.
- **No score yet:** the level is "Not rated yet".

The newest version is not always the highest. In the knowledge base of 2026-12-23 (3,015 CVEs),
14 CVEs of PHP and Joomla are Critical in CVSS 3.1 and lower in the CVSS 4.0 score of their own
vendor, for example CVE-2026-48899: 9.8 and 5.3. Another 14 go from High to Critical.
**To review with the team.**

## Order

1. CVEs that are known to be exploited (CISA KEV)
2. the level. A CVE without a score comes right after High if it was published in the last
   365 days, otherwise after Medium
3. the applicability state: strong, likely, potentially
4. the attack forecast (EPSS), highest first
5. the CVSS score

The age is counted from the date of the CVE data, so the same data gives the same order.

**Why EPSS is only step 4** (assistant proposal; Nour asked for EPSS on 2026-12-31). Steps 1 to 3
are Nour's decision, and EPSS does not change them. It sorts CVEs that were equal before: Apache
2.4.49 has 63 Critical and High CVEs, and only 17 of them have a forecast of 10% or more. It is
not used for the level, because a likely attack is not the same as a serious one. Known-exploited
CVEs stay first, because EPSS can miss them.

**Not used:** the importance of a server can help to choose between servers when there is a page to set it.

## Findings (`scoring/findings.py`)

- One finding per evaluation, except **Not applicable** and those CAVIE **set aside**
  (`docs/cavie.md`). Both stay in the output with the reason, and the report shows them.
- **Remediation comes only from NVD**:
  - an upgrade step only when the matched criterion has a
    `versionEndExcluding` bound, worded as "NVD lists versions before X as
    affected". The next release is not assumed to be the fixed release;
  - up to 5 references tagged *Vendor Advisory* (first) or *Patch*,
    deduplicated.
  - Nothing is derived or guessed. With no bound and no tagged reference, the
    finding has no remediation steps.

## Results

Made with `cavie-1.7`. The first two are the recorded real scans in `demo/scans`. The sample is
`tests/fixtures/vers/sample-output.json` with the KB `nvd-0e65f786157585f9`.

| Scan | Findings | Critical | High | Medium | Low |
| --- | --- | --- | --- | --- | --- |
| Apache 2.4.49 | 81 | 21 | 42 | 17 | 1 |
| nginx 1.18.0 | 27 | 8 | 13 | 6 | 0 |
| Sample (6 technologies) | 295 | 47 | 120 | 124 | 4 |

On Apache 2.4.49 the first four are the known-exploited ones, with CVE-2021-41773 on top. With
the old formula it was fifth, as Medium.

## Usage

```bash
darkwatch-assess report.json --host example.com           # summary + most important findings
darkwatch-assess report.json --host example.com --json    # includes "findings"
```
