# Phase 1: running Vers and reading its output

Two parts with a hard boundary between them:

| Part | Module | Runs where | Database access |
| --- | --- | --- | --- |
| Vers runner | `darkwatch.scanner.vers_runner` | scanner worker (own container with Vers and its tools) | none |
| Ingest | `darkwatch.ingest` | EASM worker | yes (from Phase 2) |

The runner hands raw report bytes to ingest, and ingest treats them as
untrusted input. This way, a compromised tool or a hostile response from a
scanned target can't write to the database directly.

## Vers runner

`run_vers(target_url, mode, authorization, config)` runs one scan and returns
the report bytes, the exit code, the duration and the last 20 KB of output.

It refuses to start (`ScanRefusedError`, nothing runs) when:

- the asset's ownership is not verified,
- the target URL's host is not exactly the authorized host (a subdomain doesn't
  count either; see the open question on subdomain authorization),
- the URL has credentials, a non-http(s) scheme, or characters Vers itself
  would reject,
- the requested mode is not in the authorization (`deep` needs its own explicit
  permission).

The argument list is fixed:

| Flag | When |
| --- | --- |
| `--url --mode --output --artifacts-dir --timeout` | always |
| `--no-nmap` | unless the authorization allows nmap |
| `--skip-cms` | when the authorization disallows CMS scanners |
| `--i-have-permission` | only in deep mode, which needs explicit authorization |
| `--include-discovered`, `--force-intrusive`, `--force-nmap` | never |

Other safeguards:

- No shell. stdin is `/dev/null`, so Vers's interactive prompts take their safe
  "no" default.
- The environment is minimal: `PATH`, a temporary `HOME` (or `tool_home`, where
  nuclei templates live), locale, and the WPScan
  token if one is configured. The token goes in an environment variable, not
  on the command line, where other users could see it, and it is redacted from
  captured output. Nothing else from the worker's environment, such as cloud
  credentials, reaches Vers.
- A wall-clock timeout kills every process of the scan's session. Killing the
  process group alone is not enough: GNU `timeout`, which Vers uses, starts each
  tool in a new group. On macOS only the process group is killed.
- Redirects to another host are not followed. Vers enforces this and warns, and
  `darkwatch-scan` shows the warning.
- Each run uses a fresh temporary directory, which is deleted afterwards.
- Reports larger than 20 MB are discarded.

## Ingest

`ingest_report(raw_bytes, ScanContext)` returns:

- `observations`: one `TechnologyObservation` per technology,
- `coverage`: one `CoverageEntry` per technology that can't be CVE-matched,
  with Vers's reason,
- `scanner_leads`: Retire.js / WPScan vulnerability IDs, split into CVE IDs and
  other IDs. CAVIE uses them later as possible supporting evidence; they are
  never findings,
- `warnings`: for example, when Vers's own `cve_ready` list disagrees with the
  technologies marked `cpe.ready`.

The whole report is rejected (`IngestError`) when it is not valid JSON, is
larger than 20 MB, is not a Vers schema 1.0 report, or its `host` differs
from the host the job was authorized for.

When a single technology entry is bad, only that entry is rejected. It becomes
an `ingest_rejected` coverage entry and the rest of the report is kept. This
covers malformed fields, duplicate technology names (the first one is kept),
reasons Vers didn't use before, and a CPE whose version differs from the
observed version.

Versions are copied exactly as observed. `Unknown` becomes `None`, and a
`Range` keeps its span in `version_range` and is never CPE-ready.

## Command line

```bash
darkwatch-ingest path/to/report.json --host example.com         # readable summary
darkwatch-ingest path/to/report.json --host example.com --json  # contracts as JSON
```

## Lab targets

`lab/docker-compose.lab.yml` starts T1 (httpd 2.4.49) and T2 (nginx 1.18.0)
on `127.0.0.1:8081` and `127.0.0.1:8082`. These images are intentionally
vulnerable, so they are bound to localhost only. Don't expose them anywhere
else.

## Tests

- `tests/ingest`, `tests/scanner`: unit tests. The runner tests use a fake Vers
  script to check the exact arguments, the clean environment, timeouts and
  refusals.
- `tests/integration`: runs the **real** Vers script with Vers's own fake
  tools (no network traffic) through runner and ingest. It is opt-in:
  `VERS_REPO=../vers pytest tests/integration`.

## Known limits

- Vers artifacts such as `findings.jsonl` are deleted with the temporary
  directory. Only the report is kept for now.
- Vers needs bash 4+ and its tools inside the scanner container. Building that
  image is part of the scanner worker setup, which isn't done yet.
- `darkwatch-scan` has run with the real scanners against a local nginx, but not
  yet against the lab containers, because this development environment has no
  Docker.
