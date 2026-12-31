import type { ReactNode } from "react";
import { api, type Mark, type Patched, type ReportItem } from "../api/client";
import { count, day, levelName } from "../format";
import { useAction } from "../hooks";
import { Level, Problem } from "./ui";

/** What a button needs to mark CVEs. `onDone` loads the page's data again. */
export interface Marking {
  scanId: string;
  onDone: () => void;
}

export function MarkButton({
  marking,
  technology,
  cves,
  mark,
  children,
}: {
  marking: Marking;
  technology: string;
  cves: string[];
  mark: Mark;
  children: ReactNode;
}) {
  const { busy, error, run } = useAction();
  return (
    <>
      <button
        className="link"
        disabled={busy}
        onClick={() =>
          run(async () => {
            await api.markCves(marking.scanId, technology, cves, mark);
            marking.onDone();
          })
        }
      >
        {children}
      </button>
      <Problem>{error}</Problem>
    </>
  );
}

/** Everything that was marked as patched on this website, also what this scan no longer finds. */
export function PatchedList({
  patched,
  items,
  marking,
}: {
  patched: Patched[];
  items: ReportItem[];
  marking: Marking;
}) {
  const item = new Map(items.map((i) => [`${i.technology} ${i.evaluation.cve_id}`, i]));
  return (
    <>
      <p className="muted">
        Marked as patched by a member. These CVEs are not counted, and later scans do not list them
        again. Dark Watch cannot check a patch from outside when the version number stays the same.
      </p>
      {[...Map.groupBy(patched, (p) => p.technology)].map(([technology, group]) => {
        const cves = group.map((p) => p.cve_id);
        const seen = group.filter((p) => p.seen_again).map((p) => p.cve_id);
        return (
          <section className="stack" key={technology}>
            <div>
              <h2>{technology}</h2>
              <MarkButton marking={marking} technology={technology} cves={cves} mark="open">
                {`Move ${group.length > 1 ? `all ${group.length}` : "it"} back to the findings`}
              </MarkButton>
            </div>
            {seen.length > 0 && (
              <p className="notice panel">
                <span>
                  A later scan still finds {count(seen.length, "of these CVEs", "of these CVEs")},
                  because the version it reads is still an affected one. If the patch did not change
                  the version number, that is normal.
                </span>
                <span>
                  <MarkButton marking={marking} technology={technology} cves={seen} mark="quiet">
                    Don't show this again
                  </MarkButton>
                </span>
              </p>
            )}
            <div className="scroll panel">
              <table>
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Level</th>
                    <th>Marked on</th>
                    <th>Last scan</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {group.map((p) => {
                    const level = item.get(`${technology} ${p.cve_id}`)?.finding?.priority.level;
                    return (
                      <tr key={p.cve_id}>
                        <td className="cve">{p.cve_id}</td>
                        <td>{level && <Level level={level}>{levelName(level)}</Level>}</td>
                        <td>{day(p.marked_at)}</td>
                        <td>{level ? "Version still affected" : "Not found any more"}</td>
                        <td>
                          <MarkButton marking={marking} technology={technology} cves={[p.cve_id]} mark="open">
                            Move back
                          </MarkButton>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        );
      })}
    </>
  );
}
