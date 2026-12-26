import type { Finding, Scan } from "./api/client";

export const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export const when = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

export const day = (iso: string) => new Date(iso).toLocaleDateString(undefined, { dateStyle: "medium" });

export const isActive = (scan: Pick<Scan, "status">) =>
  scan.status === "queued" || scan.status === "running";

export const duration = (scan: Scan) =>
  scan.started_at && scan.finished_at
    ? `${Math.max(1, Math.round((Date.parse(scan.finished_at) - Date.parse(scan.started_at)) / 1000))} s`
    : "";

/** The CVSS severity words, most serious first. */
export const SEVERITIES = ["critical", "high", "medium", "low", "none", "not scored"];

/**
 * NVD's own word for the CVSS score. CVSS 2.0 records have no "critical" and sometimes no
 * word at all; then only the number is shown.
 */
export const cvssSeverity = (finding: Finding) => finding.cvss?.severity?.toLowerCase() ?? "none";

export const withoutScheme = (url: string) => url.replace(/^https?:\/\//, "");
