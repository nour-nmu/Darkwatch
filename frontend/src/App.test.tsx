import { render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { App } from "./App";
import { meta, pass, serve, status } from "./test/data";

const up = { "/meta": meta, "/status": status, "/websites": [] };

test("the header does not keep a green status when the app is down, and recovers", async () => {
  vi.useFakeTimers();
  serve(up);
  render(<App />);
  await pass(0);
  expect(screen.getByText("Worker ready")).toBeTruthy();

  serve({});
  await pass(10_000);
  expect(screen.queryByText(/Worker ready|Ready to scan/)).toBeNull();
  expect(screen.getByRole("alert").textContent).toContain("Dark Watch is not answering");

  serve(up);
  await pass(10_000);
  expect(screen.getByText("Worker ready")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

test("an app that is down from the start is reported once", async () => {
  vi.useFakeTimers();
  serve({});
  render(<App />);
  await pass(0);
  expect(screen.getAllByRole("alert")).toHaveLength(1);
});
