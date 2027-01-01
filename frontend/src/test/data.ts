import { act } from "@testing-library/react";
import { vi } from "vitest";
import type {
  Finding,
  Meta,
  Report,
  ReportItem,
  ScanDetail,
  ScanSummary,
  Status,
  Technology,
  Website,
} from "../api/client";

const AT = "2026-01-02T03:04:05Z";

/** Answers for GET /api/<path>. A path without an answer behaves as if the app is down. */
export function serve(answers: Record<string, unknown>) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      const path = url.replace("/api", "");
      if (!(path in answers)) throw new TypeError("Failed to fetch");
      return Response.json(answers[path]);
    }),
  );
}

/** With fake timers: let time pass and the page catch up. */
export const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

export const meta: Meta = {
  stages: [],
  states: [{ key: "potentially_applicable", label: "Potentially applicable" }],
  levels: [],
  coverage_reasons: { no_version: "No version was found." },
  lab_targets: [],
  technologies: [],
};

export const status: Status = { worker: true, scanner: true, cves: 5000, kb_as_of: AT };

export const summary = (changes: Partial<ScanSummary> = {}): ScanSummary => ({
  technologies: 1,
  checked: 1,
  matched: 0,
  findings: 0,
  ruled_out: 0,
  known_exploited: 0,
  levels: {},
  not_checked: 0,
  ...changes,
});

export const technology = (changes: Partial<Technology> = {}): Technology => ({
  observation_id: "o1",
  organization_id: "org",
  asset_id: "asset",
  scan_id: "s1",
  technology: "Nginx",
  version: "1.18.0",
  version_type: "Exact",
  version_confidence: "high",
  detection_confidence: "high",
  cpe: { ready: true, reason: "exact_version_with_cpe_mapping" },
  source_tool_version: "1",
  source_schema_version: "1.0",
  observed_at: AT,
  ...changes,
});

export const scan = (changes: Partial<ScanDetail> = {}): ScanDetail => ({
  id: "s1",
  website_id: "w1",
  status: "done",
  stage: null,
  error: null,
  queued_at: AT,
  started_at: AT,
  finished_at: AT,
  summary: summary(),
  url: "http://shop.example",
  log: [],
  warnings: [],
  technologies: [technology()],
  known_versions: {},
  patched: [],
  ...changes,
});

export const website = (scans: Website["scans"]): Website => ({
  id: "w1",
  url: "http://shop.example",
  host: "shop.example",
  kind: "public",
  created_at: AT,
  verified_at: AT,
  ready: true,
  verified_by: null,
  verification: { token: "t", file_url: "f", dns_name: "d" },
  scans,
});

export const report = (changes: Partial<Report> = {}): Report => ({
  report_id: "r1",
  organization_id: "org",
  asset_id: "asset",
  scan_id: "s1",
  generated_at: AT,
  scan: {
    target: "http://shop.example",
    host: "shop.example",
    mode: "active",
    finished_at: AT,
    vers_version: "1",
    technologies_seen: 1,
  },
  kb_snapshot_id: "kb",
  kb_as_of: AT,
  matcher_version: "1",
  engine_version: "1",
  priority_rules_version: 4,
  items: [],
  abstentions: [],
  coverage: [],
  ...changes,
});

export const gap = (changes: Partial<Report["coverage"][number]> = {}): Report["coverage"][number] => ({
  observation_id: "o1",
  organization_id: "org",
  scan_id: "s1",
  technology: "Nginx",
  reason: "no_version",
  recorded_at: AT,
  ...changes,
});

/** CVSS 7.5, "Potentially applicable". */
export function item(cve: string): ReportItem {
  const finding: Finding = {
    finding_id: `f-${cve}`,
    organization_id: "org",
    asset_id: "asset",
    scan_id: "s1",
    observation_id: "o1",
    candidate_id: `c-${cve}`,
    evaluation_id: `e-${cve}`,
    cve_id: cve,
    technology: "Nginx",
    version: "1.18.0",
    applicability: "potentially_applicable",
    cvss: {
      version: "3.1",
      vector: "v",
      base_score: 7.5,
      severity: "HIGH",
      source: "nvd",
      source_type: "Primary",
    },
    epss: { probability: 0.42, percentile: 0.97, day: "2026-12-31" },
    priority: { level: "high", because: "CVSS 3.1 rates it 7.5, which is high.", rules_version: 4 },
    kb_snapshot_id: "kb",
    generated_at: AT,
  };
  return {
    technology: "Nginx",
    version: "1.18.0",
    description: `About ${cve}`,
    candidate: {
      candidate_id: `c-${cve}`,
      observation_id: "o1",
      organization_id: "org",
      cve_id: cve,
      observed_cpe23: "cpe",
      product_mapping: "curated",
      matched: { criteria: "cpe", match_criteria_id: "m" },
      path: { configuration_index: 0, node_index: 0 },
      kb_snapshot_id: "kb",
      matcher_version: "1",
      matched_at: AT,
    },
    evaluation: {
      evaluation_id: `e-${cve}`,
      candidate_id: `c-${cve}`,
      organization_id: "org",
      cve_id: cve,
      state: "potentially_applicable",
      evidence: [],
      product_mapping: "curated",
      rule_ids: [],
      rationale: "",
      engine_version: "1",
      kb_snapshot_id: "kb",
      evaluated_at: AT,
    },
    finding,
  };
}
