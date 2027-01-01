import type { ReportItem, Scan } from "./api/client";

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

/** The levels of the CVSS scores, most serious first. */
export const LEVELS = ["critical", "high", "medium", "low", "none", "not scored"];

export const levelName = (level: string) => (level === "not scored" ? "not rated yet" : level);

/** An EPSS probability in words. It is never 0 or 1. */
export const chance = (probability: number) => {
  if (probability < 0.01) return "under 1%";
  return probability >= 0.995 ? "over 99%" : `${Math.round(probability * 100)}%`;
};

/** For example { critical: 4, high: 11 }. */
export const countLevels = (items: ReportItem[]): Record<string, number> => {
  const counts: Record<string, number> = {};
  for (const { finding } of items) {
    if (finding) counts[finding.priority.level] = (counts[finding.priority.level] ?? 0) + 1;
  }
  return counts;
};

export const withoutScheme = (url: string) => url.replace(/^https?:\/\//, "");
