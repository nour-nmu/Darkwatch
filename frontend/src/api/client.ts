import type { components } from "./schema";

type Schemas = components["schemas"];
export type Meta = Schemas["Meta"];
export type Status = Schemas["Status"];
export type Website = Schemas["WebsiteOut"];
export type Scan = Schemas["ScanOut"];
export type ScanSummary = Schemas["ScanSummary"];
export type ScanDetail = Schemas["ScanDetail"];
export type Report = Schemas["AssessmentReport"];
export type ReportItem = Schemas["ReportItem"];
export type Finding = Schemas["VulnerabilityFinding"];
export type Changes = Schemas["ChangesOut"];
export type Upgrade = Schemas["UpgradeAdvice"];
export type Patched = Schemas["PatchedOut"];
export type Mark = Schemas["MarkCves"]["mark"];
export type Technology = Schemas["TechnologyObservation"];

/** A message from the API that can be shown to the user as it is. */
export class ApiError extends Error {}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError("Dark Watch is not answering. Check that it is still running.");
  }
  if (!response.ok) {
    const detail: unknown = (await response.json().catch(() => null))?.detail;
    throw new ApiError(
      typeof detail === "string" ? detail : `Something went wrong (${response.status}).`,
    );
  }
  return response.status === 204 ? (undefined as T) : ((await response.json()) as T);
}

export const api = {
  meta: () => request<Meta>("GET", "/meta"),
  status: () => request<Status>("GET", "/status"),
  websites: () => request<Website[]>("GET", "/websites"),
  addWebsite: (url: string, authorized: boolean) =>
    request<Website>("POST", "/websites", { url, authorized }),
  deleteWebsite: (id: string) => request<void>("DELETE", `/websites/${id}`),
  verify: (id: string) => request<Website>("POST", `/websites/${id}/verify`),
  startScan: (websiteId: string) => request<Scan>("POST", `/websites/${websiteId}/scans`),
  scan: (id: string) => request<ScanDetail>("GET", `/scans/${id}`),
  changes: (scanId: string) => request<Changes | null>("GET", `/scans/${scanId}/changes`),
  recheck: (scanId: string) => request<Scan>("POST", `/scans/${scanId}/recheck`),
  /** Store a version the owner knows (null forgets it) and assess the scan again with it. */
  stateVersion: (scanId: string, technology: string, version: string | null) =>
    request<Scan>("PUT", `/scans/${scanId}/versions`, { technology, version }),
  /** Move findings to "Already patched", stop the note about them, or open them again. */
  markCves: (scanId: string, technology: string, cve_ids: string[], mark: Mark) =>
    request<void>("PUT", `/scans/${scanId}/patched`, { technology, cve_ids, mark }),
  report: (id: string) => request<Report>("GET", `/scans/${id}/report`),
  reportFile: (id: string, kind: "html" | "pdf" | "json") => `/api/scans/${id}/report.${kind}`,
};
