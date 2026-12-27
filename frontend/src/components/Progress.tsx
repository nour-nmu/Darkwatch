import type { Meta, ScanDetail } from "../api/client";
import { TechnologyTable } from "./Technologies";

type State = "done" | "now" | "failed" | "next";

export function Progress({ scan, stages }: { scan: ScanDetail; stages: Meta["stages"] }) {
  const current = stages.findIndex((s) => s.key === scan.stage);
  const state = (index: number): State => {
    if (index < current) return "done";
    if (index > current) return "next";
    return scan.status === "failed" ? "failed" : "now";
  };
  return (
    <>
      <ol className="stages panel" aria-live="polite">
        {stages.map((stage, index) => {
          const notes = scan.log.filter((entry) => entry.stage === stage.key);
          return (
            <li key={stage.key} data-state={state(index)}>
              <h2>{stage.label}</h2>
              <ul>
                {notes.map((entry) => (
                  <li key={entry.at}>{entry.text}</li>
                ))}
              </ul>
            </li>
          );
        })}
      </ol>
      {scan.status === "queued" && <p className="muted">Waiting for the worker.</p>}
      {scan.technologies && scan.technologies.length > 0 && (
        <section className="found">
          <h2>Technologies found</h2>
          <TechnologyTable technologies={scan.technologies} />
        </section>
      )}
    </>
  );
}
