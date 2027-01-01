# Reports

`darkwatch-report` runs the whole pipeline on one Vers report and writes the
result as JSON, HTML and PDF.

```bash
darkwatch-report scan.json --host example.com                     # synced database
darkwatch-report scan.json --host 127.0.0.1 --snapshot demo/kb    # frozen snapshot, no database
```

| Option | Meaning |
| --- | --- |
| `--format json\|html\|pdf` | repeat to choose; default is all three |
| `--detail CVE-…` | also explain this CVE in full; repeatable |
| `--out DIR`, `--name NAME` | where to write; default `reports/<scan name>` |

The command stops if a report would overwrite the scan it reads (same folder and
name). Use another `--out` or `--name`.

Exit codes: 0 written, 2 bad input, 3 a PDF was asked for by name but
WeasyPrint is not available.

## What is in it

The JSON file is the record: an `AssessmentReport`
(`schemas/AssessmentReport.v2.schema.json`). HTML and PDF are views of it.

| Section | Content |
| --- | --- |
| Summary | how many CVEs may apply, how many are known to be exploited |
| What to do first | the 5 most urgent updates: what each one fixes, and what it leaves |
| The result in numbers | counts per technology, level and applicability state |
| Most important findings | the first 10, with the attack forecast, the needed setup if it is known, evidence for, evidence against, what is not known and fix references |
| Ruled out | CVEs that matched by version but do not apply, with the reason |
| Already patched | what a member marked as patched on the website. Not counted as open |
| Left out of the list | CVEs that CAVIE set aside, with the reason (`docs/cavie.md`) |
| Unknown | technologies CAVIE abstained on (decision D2) |
| Checked, no match | technologies that were looked up and have no matching CVE in the knowledge base |
| Not checked | detected technologies that could not be looked up, with the reason. This includes products the knowledge base does not cover |
| Reported by scanners, not matched | CVE IDs that Retire.js or WPScan reported but the knowledge base did not match. Leads to review, never findings |
| All findings | every CVE that may apply, most important first |

CVEs whose NVD version could not be compared with the observed one are listed too.
The report prints when the data was read from NVD, not when the snapshot was
exported.

If nothing could be compared, the summary says that no CVE could be checked, not that none
matched. The report also says when a firewall or CDN answered, because it can hide software.

Ruled-out, Unknown and unchecked items are always shown, so a short list of
findings cannot be mistaken for a clean result.

## PDF

PDF output uses WeasyPrint: `pip install -e ".[pdf]"` plus the Pango system
library. Without it the command still writes JSON and HTML and says so; the
HTML has print styles, so a browser's "Save as PDF" works too.

## Safety

Banners and technology names come from the scanned server, so they are treated
as hostile: everything is HTML-escaped, the page has no scripts and a
Content-Security-Policy that blocks them, and PDF rendering cannot fetch any
URL. Reports list weaknesses of real systems: `reports/` and `scans/` are
git-ignored and should be shared with care.

## Choices to review

- 10 findings in detail (`DETAILED_FINDINGS`) and 5 updates (`FIRST_STEPS`).
- The commands use the standard library's `argparse`. The EASM plan proposed
  Typer; `argparse` did the job without another dependency.
