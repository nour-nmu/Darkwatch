# Data contracts v1

Every module in the vulnerability pipeline passes data through these five
contracts. They are defined once in `src/darkwatch/contracts/` (Pydantic v2)
and exported as JSON Schema to `schemas/` for the web team and other modules.

```
Vers report ──ingest──▶ TechnologyObservation ──┬─(cpe.ready)──▶ CandidateMatch ──CAVIE──▶ ApplicabilityEvaluation ──score──▶ VulnerabilityFinding
                                                └─(not ready)──▶ CoverageEntry
```

All contracts are immutable, reject unknown fields, and carry a
`contract` name and `contract_version` so stored records stay readable when a
v2 is introduced.

## TechnologyObservation

One technology on one asset in one scan, as Vers reported it.

- `organization_id`, `asset_id`, `scan_id` come from the scan job, never from
  the Vers report.
- `version` is `None` when Vers says `Unknown`. A version is never filled in.
- `cpe.ready` mirrors Vers's conservative CPE check. When it is true, the
  CPE's version component must equal the observed version exactly, the version
  type must be `Exact`, there must be no version conflict, version confidence
  must be high or medium, and at least one evidence item must be attached.

## CoverageEntry

Why a technology was not matched against CVEs. Reasons are Vers's own
(`no_version`, `major_only`, `range_not_exact`, `low_version_confidence`,
`conflicting_versions`, `no_cpe_mapping`, `not_application_cpe`,
`unsafe_version_for_cpe`) plus three of ours (`unmapped_product`,
`ingest_rejected`, and `not_in_knowledge_base` when the product is known but the
knowledge base holds no data for it). `observation_id` is empty only for `ingest_rejected`,
where the Vers entry was too malformed to become an observation. The report
shows this list so "no CVEs found" is never
confused with "not checked".

## CandidateMatch

A candidate CVE: the observed version, or every version of an observed range,
falls inside a vulnerable NVD match criterion. For a range, the version in
`observed_cpe23` is `*`. It is **not** a confirmed vulnerability and carries no
verdict. It records the exact NVD criterion (`matchCriteriaId`, version bounds),
where it sits in the configuration tree, any AND-ed platform conditions, the other
criteria that also matched when all of them have conditions, and the
knowledge base snapshot used. The evaluation baseline is the set of
CandidateMatch records with no applicability step.

`product_mapping` says how the observed product was tied to NVD names:
`curated` (reviewed catalog alias) or `vers_map` (Vers's own CPE, unreviewed).
`none` is rejected: an unmapped product cannot produce a candidate. Only
`curated` may later support "Applicable with strong evidence".

## ApplicabilityEvaluation (CAVIE output)

One of exactly five states, with labelled evidence:

| Value | Label |
| --- | --- |
| `applicable_strong_evidence` | Applicable with strong evidence |
| `likely_applicable` | Likely applicable |
| `potentially_applicable` | Potentially applicable |
| `not_applicable` | Not applicable |
| `unknown` | Unknown |

Each evidence item is `supporting`, `contradictory` or `missing`.

## TechnologyAbstention (CAVIE output, decision D2)

Decision D2 (Nour, 2026-12-21): when the product is identified but its version
is not usable (no version, major only, a range, low confidence, conflicting or
uncomparable versions), CAVIE abstains **once per technology** with state
Unknown instead of listing every CVE of the product as "Potentially
applicable". The record names the missing evidence and the NVD products the
technology maps to. The evaluation counts these as abstentions, never as
correct negatives. Unidentified products stay on the coverage list only.

## VulnerabilityFinding

A candidate plus its CAVIE state, the NVD CVSS score (if NVD has one), a risk
score with its factor breakdown and formula version, and remediation taken
only from NVD: a reference URL tagged Patch or Vendor Advisory, or an upgrade
past an NVD `versionEndExcluding` bound.

## Rules enforced, and their status

"Project rule" means it comes from the project instructions. "Proposal" means
it was suggested by Claude and needs the team's agreement; it can be relaxed
by changing one validator and its test.

| # | Rule | Where | Status |
| --- | --- | --- | --- |
| 1 | Only the five states exist; no "confirmed" state | `ApplicabilityState` | Project rule |
| 2 | Strong evidence needs at least one supporting item | `ApplicabilityEvaluation` | Project rule (fixes the draft schema bug) |
| 3 | Strong evidence is not allowed with any contradictory item | `ApplicabilityEvaluation` | Proposal |
| 4 | Strong evidence needs a curated product mapping | `ApplicabilityEvaluation` | Proposal (EASM plan 6.2) |
| 5 | Likely applicable needs at least one supporting item | `ApplicabilityEvaluation` | Proposal |
| 6 | Not applicable needs at least one contradictory item | `ApplicabilityEvaluation` | Proposal |
| 7 | Unknown must name at least one missing item | `ApplicabilityEvaluation` | Proposal |
| 8 | Rationale may not use "confirm/confirmed/confirmation" | `ApplicabilityEvaluation` | Project rule (wording) |
| 9 | Versions are never invented; Unknown means `None` | `TechnologyObservation` | Project rule |
| 10 | An abstention is always Unknown, names missing evidence and needs an identified product | `TechnologyAbstention` | Team decision (D2) |
| 11 | CPE-ready implies the CPE carries the observed version unchanged | `TechnologyObservation` | Project rule |
| 12 | Upgrade advice only from an NVD `versionEndExcluding` bound | `Remediation` | Project rule (no invented fixed versions) |
| 13 | Every risk score carries factors and a formula version | `RiskScore` | Proposal (from the risk scoring design) |
| 14 | A report item's candidate, evaluation and finding must belong together; ruled-out CVEs have no finding | `ReportItem` | Proposal |

## Open decisions these contracts do not settle

- **NVD access:** local synced knowledge base (recommended) or live API. The
  contracts only record `kb_snapshot_id`; either source can fill it.
- **Risk formula and bands:** implemented in Phase 5 (`docs/scoring.md`), still a
  proposal for the team to review.
