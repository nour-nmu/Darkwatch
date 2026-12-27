import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { scan, serve, summary, website } from "../test/data";
import { OverviewPage } from "./OverviewPage";

test.each([
  [{ checked: 0 }, "1 website not checked", "Nothing could be checked"],
  [{ not_checked: 1 }, "1 website not fully checked", "No findings, not fully checked"],
  [{}, "to review", "No findings"],
])("zero findings say how much was checked: %o", async (changes, note, outcome) => {
  serve({ "/websites": [website([scan({ summary: summary(changes) })])] });
  render(<OverviewPage />);
  expect(await screen.findByText(note)).toBeTruthy();
  expect(screen.getByText(outcome)).toBeTruthy();
});
