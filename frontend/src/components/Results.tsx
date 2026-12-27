import { useCallback, useState } from "react";
import { api, type Meta, type Report, type ScanDetail, type Technology } from "../api/client";
import { count } from "../format";
import { useLoaded } from "../hooks";
import { Findings } from "./Findings";
import { TechnologyTable } from "./Technologies";
import { Empty, Problem, SeverityCounts } from "./ui";

export function Results({ scan, meta }: { scan: ScanDetail; meta: Meta }) {
  const load = useCallback(() => api.report(scan.id), [scan.id]);
  const { data: report, error } = useLoaded(load, (data) => (data ? null : 3000));
  const [chosenTab, setTab] = useState<string>();
  if (!report) return <Problem>{error}</Problem>;

  const findings = report.items.filter((i) => i.finding);
  const ruledOut = report.items.filter((i) => !i.finding);
  const technologies = scan.technologies ?? [];
  const unchecked =
    report.coverage.length +
    (report.not_compared ?? []).length +
    (report.unmatched_leads ?? []).length;
  // Zeros would look like good news when no version could be read at all.
  const nothingChecked =
    findings.length === 0 &&
    (scan.summary?.checked ??
      report.items.length + (report.checked_without_match ?? []).length) === 0;
  const tab = chosenTab ?? (nothingChecked ? "technologies" : "findings");
  const tabs = [
    ["findings", "Findings", findings.length],
    ["technologies", "Technologies", technologies.length],
    ["ruled-out", "Ruled out", ruledOut.length],
    ["unchecked", "Not checked", unchecked],
  ] as const;

  return (
    <>
      {nothingChecked ? (
        <section className="notice panel">
          <h2>No CVE could be checked</h2>
          <p>
            {technologies.length === 0
              ? "The website does not show which software it uses."
              : technologies.some((t) => t.version)
                ? `The CVE data for the versions that were found is missing. "Not checked" and the notes say why.`
                : `${count(technologies.length, "technology", "technologies")} found, but none with a version. CVEs depend on the version, so there was nothing to compare.`}{" "}
            This does not mean that the website is safe.
          </p>
        </section>
      ) : (
        <Summary scan={scan} />
      )}
      {report.scan.waf_detected && (
        <p className="notice panel">
          A web application firewall or CDN answers for this website. It can hide software from the
          scan or block it, so these results may be incomplete.
        </p>
      )}
      {scan.warnings.length > 0 && (
        <details className="warnings">
          <summary>{count(scan.warnings.length, "note")} from the scan</summary>
          <ul>
            {scan.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </details>
      )}
      <nav className="tabs">
        {tabs.map(([key, label, n]) => (
          <button key={key} aria-pressed={tab === key} onClick={() => setTab(key)}>
            {label} <span>{n}</span>
          </button>
        ))}
      </nav>
      {tab === "findings" &&
        (findings.length > 0 ? (
          <Findings items={findings} meta={meta} />
        ) : (
          <Empty title="No findings">
            {nothingChecked
              ? "No CVE could be checked, so this is not a clean result."
              : ruledOut.length > 0
                ? `Every CVE that matched by version was ruled out. Look at "Not checked" before you treat this as a clean result.`
                : `No CVE in our data matched a version we could read. Look at "Not checked" before you treat this as a clean result.`}
          </Empty>
        ))}
      {tab === "technologies" &&
        (technologies.length > 0 ? (
          <TechnologyTable technologies={technologies} result={checkResult(report)} />
        ) : (
          <Empty title="Nothing identified">
            The website did not show which software it uses. That is not a clean result.
          </Empty>
        ))}
      {tab === "ruled-out" &&
        (ruledOut.length > 0 ? (
          <div className="scroll panel">
            <table>
              <thead>
                <tr>
                  <th>CVE</th>
                  <th>Technology</th>
                  <th>Why it does not apply</th>
                </tr>
              </thead>
              <tbody>
                {ruledOut.map((i) => (
                  <tr key={i.evaluation.evaluation_id}>
                    <td className="cve">{i.evaluation.cve_id}</td>
                    <td>
                      {i.technology} {i.version}
                    </td>
                    <td>
                      {i.evaluation.evidence
                        .filter((e) => e.role === "contradictory")
                        .map((e) => e.summary)
                        .join(" ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty title="Nothing was ruled out">
            {findings.length > 0
              ? "For every CVE that matched by version, nothing seen from outside argues against it."
              : "No CVE matched by version, so there was nothing to rule out."}
          </Empty>
        ))}
      {tab === "unchecked" && (
        <Unchecked report={report} meta={meta} foundNothing={technologies.length === 0} />
      )}
    </>
  );
}

function Unchecked({
  report,
  meta,
  foundNothing,
}: {
  report: Report;
  meta: Meta;
  foundNothing: boolean;
}) {
  const { coverage, not_compared: notCompared = [], unmatched_leads: leads = [] } = report;
  return (
    <>
      {coverage.length > 0 && (
        <div className="scroll panel">
          <table>
            <thead>
              <tr>
                <th>Technology</th>
                <th>Why it was not checked, or not completely</th>
              </tr>
            </thead>
            <tbody>
              {coverage.map((c, index) => (
                <tr key={index}>
                  <td>
                    {c.technology} {c.version}
                  </td>
                  <td>{meta.coverage_reasons[c.reason] ?? c.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {notCompared.length > 0 && (
        <>
          <div>
            <h2>Versions that could not be compared</h2>
            <p className="muted">
              The version could not be compared with what NVD lists for these CVEs, so it is not
              known whether they match.
            </p>
          </div>
          <div className="scroll panel">
            <table>
              <thead>
                <tr>
                  <th>Technology</th>
                  <th>CVEs</th>
                </tr>
              </thead>
              <tbody>
                {notCompared.map((u, index) => (
                  <tr key={index}>
                    <td>
                      {u.technology} {u.version}
                    </td>
                    <td>{u.cve_ids.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      {leads.length > 0 && (
        <>
          <div>
            <h2>Reported by scanners, not matched</h2>
            <p className="muted">
              A scanning tool named these ids, but they did not match our NVD data for a product we
              check. They are leads to review, not findings, and have no score.
            </p>
          </div>
          <div className="scroll panel">
            <table>
              <thead>
                <tr>
                  <th>Technology</th>
                  <th>Reported by</th>
                  <th>Ids</th>
                </tr>
              </thead>
              <tbody>
                {leads.map((l, index) => (
                  <tr key={index}>
                    <td>
                      {l.technology} {l.version}
                    </td>
                    <td>{l.source}</td>
                    <td>{l.ids.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      {foundNothing && coverage.length === 0 ? (
        <Empty title="Nothing was checked">
          No technology was found, so there was nothing to compare. That is not a clean result.
        </Empty>
      ) : (
        coverage.length + notCompared.length + leads.length === 0 && (
          <Empty title="Everything was checked">
            Every technology that was found was compared with the CVE data.
          </Empty>
        )
      )}
    </>
  );
}

function Summary({ scan }: { scan: ScanDetail }) {
  const summary = scan.summary;
  if (!summary) return null;
  return (
    <section className="summary panel">
      <dl>
        <div>
          <dt>Matched by version</dt>
          <dd>{summary.matched}</dd>
        </div>
        <div>
          <dt>Ruled out</dt>
          <dd>{summary.ruled_out}</dd>
        </div>
        <div>
          <dt>Findings</dt>
          <dd>{summary.findings}</dd>
        </div>
        <div>
          <dt>Known to be exploited</dt>
          <dd>{summary.known_exploited}</dd>
        </div>
      </dl>
      <div>
        <h2>CVSS severity of the findings</h2>
        <SeverityCounts counts={summary.cvss} />
        <p className="muted">
          Assessed from the outside, by version. A finding is not proof that the website is
          vulnerable, and how often our assessment is right has not been measured yet.
        </p>
      </div>
    </section>
  );
}

/** What the CVE check said about one technology, in a few words. */
function checkResult(report: Report): (technology: Technology) => string {
  const matched = new Map<string, number>();
  for (const { candidate } of report.items) {
    matched.set(candidate.observation_id, (matched.get(candidate.observation_id) ?? 0) + 1);
  }
  const unchecked = new Set(report.coverage.map((c) => c.observation_id));
  return ({ observation_id, technology, version }) => {
    const n = matched.get(observation_id);
    const undecided = report.not_compared?.find(
      (u) => u.technology === technology && u.version === version,
    );
    const incomplete = unchecked.has(observation_id) || undecided;
    if (n) return `${count(n, "CVE")} matched${incomplete ? ", incomplete" : ""}`;
    if (unchecked.has(observation_id)) return "Not checked";
    return undecided
      ? `${count(undecided.cve_ids.length, "CVE")} could not be compared`
      : "No matching CVE";
  };
}
