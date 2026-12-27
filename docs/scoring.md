# Risk score and findings (Phase 5)

```
ApplicabilityEvaluation + NVD record + asset context
        ──formula v2──▶ RiskScore (0–100, band, factor breakdown)
        ──+ CVSS + NVD remediation──▶ VulnerabilityFinding
```

Source: the risk scoring design, section 6.3. **Status: proposal.** Weights,
applicability multipliers and bands are a starting point. The evaluation must
tune and justify them against labelled cases. Any change bumps
`FORMULA_VERSION` so old scores stay explainable.

## Formula v2 (`scoring/risk.py`)

    Priority = 100 × A × (0.55 S + 0.25 T + 0.10 C + 0.10 X)

| Factor | Definition | Range |
| --- | --- | --- |
| S, severity | NVD CVSS base score ÷ 10 | 0–1 |
| T, threat | 1 if the CVE is in CISA KEV, else 0 | 0 or 1 |
| C, criticality | (asset criticality − 1) ÷ 2; criticality 1–3, default 2 | 0, 0.5, 1 |
| X, exposure | 1 if internet-facing (default), else 0.5 | 0.5 or 1 |
| A, applicability | Strong 1.0, Likely 0.85, Potentially 0.6, Unknown 0.6, Not applicable 0 | 0–1 |

Bands: Critical ≥ 80, High 60–79.9, Medium 40–59.9, Low 20–39.9,
Informational < 20.

Each finding carries every factor with its value, weight, note and
**contribution in points**, so the report can explain the score.
Contributions add up to the score, give or take rounding.

Why A multiplies: a CVE that does not apply must not rank at all, whatever its
CVSS. The CVSS rating is always reported on its own and is never replaced by
the priority score.

### Data sources and choices

- **CVSS**: the NVD record's Primary score first, then by version
  (3.1, 4.0, 3.0). CVSS 2.0 is used only when no newer score exists, even if the
  2.0 score is the Primary one. It is used as published; it is not recomputed.
  *Changed in formula v2 (2026-12-24)*; weights and bands are the same as in v1.
  On the MVP knowledge base v1 used an old 2.0 score for 15 CVEs that also had a
  newer one, including CVE-2012-1823 (in KEV): 7.5 instead of 9.8.
- **KEV**: taken from the CISA fields that NVD includes in each CVE record
  (`cisaExploitAdd`), so no extra feed or network access is needed. KEV
  freshness follows the NVD sync.
- **EPSS**: not adopted yet (needs a new approved source), so T is 0 when a
  CVE is not in KEV.
- **Unscored CVEs** (NVD has not analysed them yet): S uses a neutral 0.5, and
  the factor note says so. *Judgement call:* the other option is S = 0, which
  would hide new CVEs.
- **Asset context**: criticality and exposure are tenant settings. Until
  tenants exist, the CLI uses `--criticality` (default 2) and `--internal`.

## Findings (`scoring/findings.py`)

- One finding per evaluation, except **Not applicable**, which gets no
  finding. Those stay in the assessment output with their contradictory
  evidence, so the report can show why they were excluded.
- Sorted by priority, highest first.
- **Remediation comes only from NVD**:
  - an upgrade step only when the matched criterion has a
    `versionEndExcluding` bound, worded as "NVD lists versions before X as
    affected". The next release is not assumed to be the fixed release;
  - up to 5 references tagged *Vendor Advisory* (first) or *Patch*,
    deduplicated.
  - Nothing is derived or guessed. With no bound and no tagged reference, the
    finding has no remediation steps.

## Results on the real knowledge base

`darkwatch-assess tests/fixtures/vers/sample-output.json`, KB
`nvd-0e65f786157585f9`, default asset (criticality 2, internet-facing):
324 findings (330 candidates minus 6 Not applicable).

| Band | Findings |
| --- | --- |
| Critical | 0 |
| High | 4 |
| Medium | 160 |
| Low | 160 |
| Informational | 0 |

(Computed with `cavie-1.5` and formula v2. `cavie-1.4` gives the same numbers, earlier rule sets do not.)

**To review during tuning.** Apache CVE-2021-41773 (CVSS 9.8, in KEV) scores
56.3, *Medium*, because its applicability is only "Potentially" (× 0.6). That
follows the formula, but a known-exploited CVE on an exactly matching version
may deserve a higher band. Since `cavie-1.4`, four Apache CVEs with the same CVSS
that are *not* known to be exploited rank above it (58.6), because they are
"Likely". Options are a higher "Potentially" multiplier or a
minimum band for KEV entries. CVSS and KEV are always shown next to the score.

## Usage

```bash
darkwatch-assess report.json --host example.com                      # summary + top findings
darkwatch-assess report.json --host example.com --criticality 3      # high-criticality asset
darkwatch-assess report.json --host example.com --internal           # not internet-facing
darkwatch-assess report.json --host example.com --json               # includes "findings"
```
