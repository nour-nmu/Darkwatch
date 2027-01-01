# Demo data

Everything needed to produce a report without a database, a scan or internet.

| Path | What it is |
| --- | --- |
| `scans/t1-httpd-2.4.49.json` | Vers scan of a lab Apache httpd 2.4.49 |
| `scans/t2-nginx-1.18.0.json` | Vers scan of a lab nginx 1.18.0 |
| `scans/t5-nginx-version-hidden.json` | the same nginx with `server_tokens off` |
| `kb/` | frozen NVD data for Apache httpd and nginx (430 CVEs, read 2026-12-23) |

The scans are real Vers 3.0.0 output, recorded on 2026-12-21 against servers
built from source and running on 127.0.0.1. No outside system was scanned.

The KB comes from `darkwatch-kb export demo/kb --product apache_http_server
--product nginx`. This product uses the NVD API but is not endorsed or
certified by the NVD. `kb/epss.csv.gz` holds the EPSS scores of these CVEs on 31 December 2026,
from FIRST (https://www.first.org/epss).

How to run it: [docs/demo.md](../docs/demo.md).
