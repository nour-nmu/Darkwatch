import { useCallback, useState } from "react";
import { api, type Meta, type Report, type ScanDetail, type ScanSummary, type Technology } from "../api/client";
import { count, countLevels } from "../format";
import { useLoaded } from "../hooks";
import { Findings } from "./Findings";
import { ChangesNote, FixFirst } from "./FixFirst";
import { type Marking, PatchedList } from "./Patched";
import { type Stating, TechnologyTable, VersionForm } from "./Technologies";
import { Empty, Figure, LevelRing, Panel, Problem } from "./ui";

export function Results({
  scan,
  meta,
  onChange,
}: {
  scan: ScanDetail;
  meta: Meta;
  /** Something was marked: the numbers of the scan are different now. */
  onChange: () => void;
}) {
  const load = useCallback(() => api.report(scan.id), [scan.id]);
  const { data: report, error, reload } = useLoaded(load, (data) => (data ? null : 3000));
  const loadChanges = useCallback(() => api.changes(scan.id), [scan.id]);
  const { data: changes } = useLoaded(loadChanges);
  const [chosenTab, setTab] = useState<string>();
  if (!report) return <Problem>{error}</Problem>;

  const findings = report.items.filter((i) => i.finding && !i.patched_at);
  const ruledOut = report.items.filter((i) => i.evaluation.state === "not_applicable");
  const setAside = report.items.filter((i) => i.evaluation.set_aside);
  const oldCves = (report.old_without_version ?? []).flatMap((u) =>
    u.cve_ids.map((cve) => ({ cve, technology: `${u.technology} ${u.version}` })),
  );
  const upgrades = report.upgrades ?? [];
  const technologies = scan.technologies ?? [];
  const unchecked =
    report.coverage.length +
    (report.not_compared ?? []).length +
    (report.unmatched_leads ?? []).length;
  // Zeros would look like good news when no version could be read at all.
  const nothingChecked =
    findings.length + scan.patched.length === 0 &&
    (scan.summary?.checked ??
      report.items.length + (report.checked_without_match ?? []).length) === 0;
  const stating: Stating = {
    scanId: scan.id,
    known: scan.known_versions,
    technologies: meta.technologies,
  };
  const marking: Marking = {
    scanId: scan.id,
    onDone: () => {
      reload();
      onChange();
    },
  };
  const elsewhere = redirectedTo(scan.warnings);
  const tab = chosenTab ?? (nothingChecked ? "technologies" : "findings");
  const tabs = [
    ["findings", "Findings", findings.length],
    ["technologies", "Technologies", technologies.length],
    ["patched", "Already patched", scan.patched.length],
    ["left-out", "Left out", ruledOut.length + setAside.length + oldCves.length],
    ["unchecked", "Not checked", unchecked],
  ] as const;

  return (
    <>
      {nothingChecked && (
        <section className="notice panel">
          <h2>No CVE could be checked</h2>
          <p>
            {technologies.length === 0
              ? "The website does not show which software it uses."
              : technologies.some((t) => t.version ?? t.version_range)
                ? `The CVE data for the versions that were found is missing. "Not checked" and the notes say why.`
                : `${count(technologies.length, "technology", "technologies")} found, but none with a version. CVEs depend on the version, so there was nothing to compare.`}{" "}
            This does not mean that the website is safe. If you know a version, enter it below and
            Dark Watch checks its CVEs.
          </p>
        </section>
      )}
      {report.scan.waf_detected && (
        <p className="notice panel">
          A web application firewall or CDN answers for this website. It can hide software from the
          scan or block it, so these results may be incomplete.
        </p>
      )}
      {elsewhere && (
        <section className="notice panel">
          <h2>This address sends visitors to another one</h2>
          <p>
            The website itself is at <strong>{elsewhere}</strong>. That is another host, so it was not
            scanned, and these results are incomplete. If you have permission for it too, add that
            address as a website and scan it.
          </p>
        </section>
      )}
      {!nothingChecked && (
        <div className="split">
          {upgrades.length > 0 && (
            <FixFirst upgrades={upgrades} findings={findings} marking={marking} />
          )}
          <Panel title="Level of the findings (CVSS)">
            <LevelRing counts={countLevels(findings)} />
            <p className="muted">
              Assessed from the outside, by version. A finding is not proof that the website is
              vulnerable, and how often our assessment is right has not been measured yet.
            </p>
          </Panel>
        </div>
      )}
      {!nothingChecked && scan.summary && <Figures summary={scan.summary} />}
      {changes && <ChangesNote changes={changes} />}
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
          <Findings items={findings} meta={meta} fresh={new Set(changes?.new_cves)} marking={marking} />
        ) : (
          <Empty title="No findings">
            {nothingChecked
              ? "No CVE could be checked, so this is not a clean result."
              : scan.patched.length > 0
                ? "Everything that was found is marked as already patched."
                : report.items.length > 0
                  ? `Every CVE that matched by version was left out, see "Left out". Look at "Not checked" before you treat this as a clean result.`
                  : `No CVE in our data matched a version we could read. Look at "Not checked" before you treat this as a clean result.`}
          </Empty>
        ))}
      {tab === "technologies" && (
        <>
          {technologies.length > 0 ? (
            <TechnologyTable
              technologies={technologies}
              result={checkResult(report)}
              stating={stating}
            />
          ) : (
            <Empty title="Nothing identified">
              The website did not show which software it uses. That is not a clean result.
            </Empty>
          )}
          <Panel title="Add software the scan cannot see">
            <p className="muted">
              A database or a server behind a proxy, for example. Its CVEs are checked from the
              version you enter, and nothing is sent to the website.
            </p>
            <VersionForm stating={stating} />
          </Panel>
        </>
      )}
      {tab === "patched" &&
        (scan.patched.length > 0 ? (
          <PatchedList patched={scan.patched} items={report.items} marking={marking} />
        ) : (
          <Empty title="Nothing is marked as patched">
            If a finding is already fixed, press "Already patched" next to it. It moves here, and
            later scans of this website do not list it again.
          </Empty>
        ))}
      {tab === "left-out" && (
        <>
          {ruledOut.length > 0 ? (
            <LeftOut
              title="Ruled out"
              note="These CVEs match the version, but the evidence contradicts them."
              rows={ruledOut.map((i) => [
                i.evaluation.cve_id,
                `${i.technology} ${i.version}`,
                i.evaluation.evidence
                  .filter((e) => e.role === "contradictory")
                  .map((e) => e.summary)
                  .join(" "),
              ])}
            />
          ) : (
            <Empty title="Nothing was ruled out">
              {findings.length > 0
                ? "For every CVE that matched by version, nothing seen from outside argues against it."
                : "No CVE matched by version, so there was nothing to rule out."}
            </Empty>
          )}
          {setAside.length + oldCves.length > 0 && (
            <LeftOut
              title="Very unlikely here"
              note="Nothing contradicts these CVEs, but they are not worth a place in the list."
              rows={[
                ...setAside.map((i) => [
                  i.evaluation.cve_id,
                  `${i.technology} ${i.version}`,
                  i.evaluation.set_aside ?? "",
                ]),
                ...oldCves.map(({ cve, technology }) => [
                  cve,
                  technology,
                  "More than ten years old, and NVD names no version for it.",
                ]),
              ]}
            />
          )}
        </>
      )}
      {tab === "unchecked" && (
        <Unchecked report={report} meta={meta} foundNothing={technologies.length === 0} />
      )}
    </>
  );
}

function LeftOut({ title, note, rows }: { title: string; note: string; rows: string[][] }) {
  return (
    <>
      <div>
        <h2>{title}</h2>
        <p className="muted">{note}</p>
      </div>
      <div className="scroll panel">
        <table>
          <thead>
            <tr>
              <th>CVE</th>
              <th>Technology</th>
              <th>Why</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([cve, technology, why]) => (
              <tr key={`${technology} ${cve}`}>
                <td className="cve">{cve}</td>
                <td>{technology}</td>
                <td>{why}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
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
              check. They are leads to review, not findings, and have no level.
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

/** The address on another host that the website redirects to, which Vers names in a warning. */
function redirectedTo(warnings: string[]): string | undefined {
  const address = warnings
    .map((w) => /^Target redirects to another host: (\S+)/.exec(w)?.[1])
    .find(Boolean);
  return address && URL.canParse(address) ? new URL(address).origin : undefined;
}

function Figures({ summary }: { summary: ScanSummary }) {
  return (
    <div className="figures">
      <Figure label="Findings" value={summary.findings} icon="shield" note="to review" />
      <Figure
        label="Known to be exploited"
        value={summary.known_exploited}
        icon="target"
        note="somewhere, by CISA"
      />
      <Figure label="Matched by version" value={summary.matched} icon="grid" note="CVEs" />
      <Figure label="Ruled out" value={summary.ruled_out} icon="chart" note="by evidence" />
    </div>
  );
}

const SHORT_REASONS: Record<string, string> = {
  no_version: "Could not be checked",
  major_only: "Not checked: needs a full version",
  range_not_exact: "No CVE affects the whole range",
  no_cpe_mapping: "Not in NVD under a known name",
  unmapped_product: "Not in NVD under a known name",
};

/** What the CVE check said about one technology, in a few words. */
function checkResult(report: Report): (technology: Technology) => string {
  const matched = new Map<string, number>();
  for (const { candidate } of report.items) {
    matched.set(candidate.observation_id, (matched.get(candidate.observation_id) ?? 0) + 1);
  }
  const reasons = new Map(report.coverage.map((c) => [c.observation_id, c.reason]));
  return ({ observation_id, technology, version }) => {
    const n = matched.get(observation_id);
    const undecided = report.not_compared?.find(
      (u) => u.technology === technology && u.version === version,
    );
    const reason = reasons.get(observation_id);
    const incomplete = reason || undecided;
    if (n) return `${count(n, "CVE")} matched${incomplete ? ", incomplete" : ""}`;
    if (reason) return SHORT_REASONS[reason] ?? "Not checked";
    return undecided
      ? `${count(undecided.cve_ids.length, "CVE")} could not be compared`
      : "Checked, no known CVEs";
  };
}
