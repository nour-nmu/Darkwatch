import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { meta, scan, serve, summary, website } from "../test/data";
import { WebsitesPage } from "./WebsitesPage";

test("scans where nothing could be checked do not look clean", async () => {
  const unchecked = summary({ checked: 0 });
  serve({
    "/websites": [
      website([scan({ id: "s2", summary: unchecked }), scan({ id: "s1", summary: unchecked })]),
    ],
  });
  render(<WebsitesPage meta={meta} />);
  expect(await screen.findByText("No CVE could be checked, open for details")).toBeTruthy();
  expect(screen.getByText("nothing could be checked")).toBeTruthy();
  expect(screen.queryByText(/No findings|0 findings|No CVE matched/)).toBeNull();
});

test("findings and known exploited CVEs of the last scan are listed", async () => {
  const found = summary({ matched: 3, findings: 3, known_exploited: 1, levels: { critical: 1, high: 2 } });
  serve({ "/websites": [website([scan({ summary: found })])] });
  render(<WebsitesPage meta={meta} />);
  expect(await screen.findByText("1 critical")).toBeTruthy();
  expect(screen.getByText("2 high")).toBeTruthy();
  expect(screen.getByText("1 known to be exploited")).toBeTruthy();
});

test("a scan without findings says when it was not complete", async () => {
  serve({ "/websites": [website([scan({ summary: summary({ not_checked: 1 }) })])] });
  render(<WebsitesPage meta={meta} />);
  expect(await screen.findByText("No CVE matched, but not everything was checked")).toBeTruthy();
});
