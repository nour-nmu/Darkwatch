# Milestone demo (about 10 minutes)

Shows the full path from a scan to a report on lab servers. It runs offline,
without PostgreSQL. Commands are the same on Windows (use `\` in paths).

**Say this first:** the scans are real Vers output, recorded on 21 December
2026 against servers we built and ran on 127.0.0.1. They are replayed here; the
scan itself is not live. See "Live scan" below to change that.

## 1. nginx 1.18.0: matching is not the same as applying (4 min)

```bash
darkwatch-report demo/scans/t2-nginx-1.18.0.json --host 127.0.0.1 --snapshot demo/kb
```

Open `reports/t2-nginx-1.18.0.html`.

- The report starts with what to do: update to 1.30.7 or later, which fixes all 27.
- 31 CVEs match the version. All need something that cannot be seen from outside, so they are
  *Potentially applicable*. 4 of them are about the mail proxy of nginx. This nginx serves a
  website, so they are left out of the list, with the reason.
- Go to **CVE-2021-23017**, one of the ten explained findings. The version is inside the
  NVD range, but the CVE needs the `resolver` directive, which cannot be seen
  from outside. The report lists it as missing evidence instead of guessing.
- The level is the CVSS level. Weak evidence never lowers it.
- The attack forecast is the EPSS score of FIRST. It decides the order of CVEs with the same level
  and applicability, for example among the Critical ones: 91%, 72%, 25%.
- CVE-2019-20372 is absent: it was fixed in 1.17.7, before this version.

## 2. Apache httpd 2.4.49: ruling out and prioritizing (3 min)

```bash
darkwatch-report demo/scans/t1-httpd-2.4.49.json --host 127.0.0.1 --snapshot demo/kb
```

- 87 CVEs match by version. 6 are **ruled out** because they affect only Windows
  and the banner says Unix. 6 are *Likely* and 75 *Potentially applicable*.
- CVE-2021-41773 is on CISA's Known Exploited list, so it comes first, as Critical. It depends
  on a setting that cannot be seen from outside, so it is only *Potentially* applicable. The
  report says both.

## 3. Hidden version: an honest Unknown (2 min)

```bash
darkwatch-report demo/scans/t5-nginx-version-hidden.json --host 127.0.0.1 --snapshot demo/kb
```

The same nginx with `server_tokens off`. There is no version, so there is one
Unknown and no CVE list. Dark Watch never invents a version.

## Questions to expect

- **Why is nothing "strong"?** Vers gives a version from a banner medium
  confidence, and a version alone is never strong evidence.
- **Is this AI?** No. CAVIE is a set of written evidence rules (`docs/cavie.md`). The attack
  forecast does come from a machine learning model, EPSS, but FIRST trained it, not we.
- **How accurate is it?** Not measured yet. That is the evaluation phase.

## Live scan (Linux or WSL, with Docker and the Vers tools)

```bash
docker compose -f lab/docker-compose.lab.yml up -d
darkwatch-scan http://127.0.0.1:8082 --vers ../vers/vers --out scans/t2.json
darkwatch-report scans/t2.json --host 127.0.0.1 --snapshot demo/kb
docker compose -f lab/docker-compose.lab.yml down
```

`darkwatch-scan` accepts only loopback addresses. It was run on 2026-12-23
with real httpx, WhatWeb, Retire.js and nuclei against a stock nginx 1.24.0
serving jQuery 3.6.1: both versions were read correctly in 16 seconds. On
2026-12-24 it was run against the two lab containers above in Docker Desktop, from
a scanner container. Both versions were read correctly (17 and 4 seconds), and the
results were the same as with the recorded scans (rule set `cavie-1.3`). Rehearse
it before the milestone and keep the recorded scans as the fallback.

If the scanners are not on your `PATH`, add `--tools DIR`. nuclei finds its
templates in `~/nuclei-templates`; use `--tool-home DIR` if they are elsewhere.
