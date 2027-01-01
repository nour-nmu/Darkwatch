import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import type { Report, ScanDetail } from "../api/client";
import { gap, item, meta, pass, report, scan, serve, summary, technology } from "../test/data";
import { Results } from "./Results";

const PATH = "/scans/s1/report";

beforeEach(() => {
  vi.useFakeTimers();
});

async function show(results: Report, of: ScanDetail = scan()) {
  serve({ [PATH]: results });
  render(<Results scan={of} meta={meta} onChange={() => {}} />);
  await pass(0);
}

const openTab = (name: RegExp) => {
  const tab = screen.getByRole("button", { name });
  fireEvent.click(tab);
  return tab;
};

test("findings are listed", async () => {
  await show(
    report({ items: [item("CVE-2021-0001"), item("CVE-2021-0002")] }),
    scan({ summary: summary({ matched: 2, findings: 2, levels: { high: 2 } }) }),
  );
  expect(screen.getByRole("button", { name: "Findings 2" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "CVE-2021-0001" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "CVE-2021-0002" })).toBeTruthy();
});

test("the level is the one of the CVSS score, and the page says why", async () => {
  await show(report({ items: [item("CVE-2021-0001")] }));
  expect(screen.getByText("7.5 high")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "CVE-2021-0001" }));
  expect(screen.getByText("CVSS 3.1 rates it 7.5, which is high.")).toBeTruthy();
  expect(screen.getByText("Attack forecast: 42%")).toBeTruthy();
});

test("the setup a CVE needs is shown with its source", async () => {
  const plain = item("CVE-2021-0001");
  const needed_setup = { publisher: "f5", needs: ["resolver is set"] };
  await show(report({ items: [{ ...plain, evaluation: { ...plain.evaluation, needed_setup } }] }));
  fireEvent.click(screen.getByRole("button", { name: "CVE-2021-0001" }));
  const line = screen.getByText("Needed setup:").parentElement;
  expect(line?.textContent).toContain("Needed setup: resolver is set");
  expect(line?.textContent).toContain("Source: f5, who published the CVE.");
});

test("what is marked as patched is not a finding and can be moved back", async () => {
  const patched = { technology: "Nginx", cve_id: "CVE-2021-0002", marked_at: "2026-01-01T00:00:00Z", seen_again: true };
  const items = [item("CVE-2021-0001"), { ...item("CVE-2021-0002"), patched_at: patched.marked_at }];
  await show(report({ items }), scan({ patched: [patched] }));
  expect(screen.getByRole("button", { name: "Findings 1" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "CVE-2021-0002" })).toBeNull();
  openTab(/^Already patched \d/);
  expect(screen.getByText(/A later scan still finds 1 of these CVEs/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Move back" }));
  expect(fetch).toHaveBeenLastCalledWith(
    "/api/scans/s1/patched",
    expect.objectContaining({
      method: "PUT",
      body: JSON.stringify({ technology: "Nginx", cve_ids: ["CVE-2021-0002"], mark: "open" }),
    }),
  );
});

test("the page starts with what to update, and an update can be marked as done", async () => {
  const items = [item("CVE-2021-0001"), item("CVE-2021-0002")];
  const options = [{ version: "1.20.1", fixes: ["CVE-2021-0001"], known_cves_left: 0 }];
  await show(report({ items, upgrades: [{ technology: "Nginx", version: "1.18.0", options }] }));
  expect(screen.getByText(/We found 2 possible vulnerabilities in 1 technology/)).toBeTruthy();
  expect(screen.getByText(/fixes 1 of 2/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "We already did this" }));
  expect(fetch).toHaveBeenLastCalledWith(
    "/api/scans/s1/patched",
    expect.objectContaining({ body: expect.stringContaining('"mark":"patched"') }),
  );
});

test("a CVE that was set aside is left out with its reason", async () => {
  const aside = item("CVE-2006-0001");
  aside.finding = null;
  aside.evaluation.set_aside = "NVD names no version for it.";
  await show(report({ items: [aside] }));
  expect(screen.getByRole("button", { name: "Findings 0" })).toBeTruthy();
  openTab(/^Left out/);
  expect(screen.getByText("NVD names no version for it.")).toBeTruthy();
});

test("a failed report request is tried again until the report is there", async () => {
  serve({});
  render(<Results scan={scan()} meta={meta} onChange={() => {}} />);
  await pass(0);
  expect(screen.getByRole("alert").textContent).toContain("not answering");

  serve({ [PATH]: report({ items: [item("CVE-2021-0001")] }) });
  await pass(3000);
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByRole("button", { name: "CVE-2021-0001" })).toBeTruthy();

  await pass(60_000);
  expect(fetch).toHaveBeenCalledTimes(1);
});

test("CVEs named by a scanner are shown as leads, not as findings", async () => {
  await show(
    report({
      unmatched_leads: [
        { technology: "jQuery", version: "3.4.1", source: "retire.js", ids: ["CVE-2020-1", "CVE-2020-2"] },
      ],
    }),
  );
  expect(screen.getByRole("button", { name: "Findings 0" })).toBeTruthy();
  expect(openTab(/^Not checked/).textContent).toBe("Not checked 1");
  expect(screen.getByText("CVE-2020-1, CVE-2020-2")).toBeTruthy();
  expect(screen.getByText("retire.js")).toBeTruthy();
  expect(screen.getByText(/leads to review, not findings/)).toBeTruthy();
  expect(screen.queryByText("Everything was checked")).toBeNull();
});

test("versions that could not be compared are shown and do not look clean", async () => {
  await show(
    report({ not_compared: [{ technology: "Nginx", version: "1.18.0", cve_ids: ["CVE-2020-3"] }] }),
  );
  expect(openTab(/^Not checked/).textContent).toBe("Not checked 1");
  expect(screen.getByText("CVE-2020-3")).toBeTruthy();
  expect(screen.queryByText("Everything was checked")).toBeNull();

  openTab(/^Technologies/);
  expect(screen.getByText("1 CVE could not be compared")).toBeTruthy();
  expect(screen.queryByText("Checked, no known CVEs")).toBeNull();
});

test("the count of the tab covers everything in it", async () => {
  await show(
    report({
      coverage: [gap({ technology: "PHP" })],
      not_compared: [{ technology: "Nginx", version: "1.18.0", cve_ids: ["CVE-2020-3"] }],
      unmatched_leads: [{ technology: "jQuery", source: "retire.js", ids: ["CVE-2020-1"] }],
    }),
  );
  expect(openTab(/^Not checked/).textContent).toBe("Not checked 3");
  expect(screen.getByText("No version was found.")).toBeTruthy();
});

test("everything was checked only when nothing is left open", async () => {
  await show(report({ checked_without_match: [{ technology: "Nginx", version: "1.18.0" }] }));
  openTab(/^Not checked/);
  expect(screen.getByText("Everything was checked")).toBeTruthy();
});

test("a scan where nothing could be checked does not look clean", async () => {
  await show(
    report({ coverage: [gap()] }),
    scan({ summary: summary({ checked: 0 }), technologies: [technology({ version: null })] }),
  );
  expect(screen.getByRole("heading", { name: "No CVE could be checked" })).toBeTruthy();
  expect(screen.getByText(/does not mean that the website is safe/)).toBeTruthy();
  // No row of zeros, which would look like good news.
  expect(screen.queryByText("Known to be exploited")).toBeNull();
  openTab(/^Findings/);
  expect(screen.getByText(/this is not a clean result/)).toBeTruthy();
});

test("a scan that found no technology does not look clean", async () => {
  await show(
    report(),
    scan({ summary: summary({ technologies: 0, checked: 0 }), technologies: [] }),
  );
  openTab(/^Not checked/);
  expect(screen.getByText("Nothing was checked")).toBeTruthy();
  expect(screen.queryByText("Everything was checked")).toBeNull();
});
