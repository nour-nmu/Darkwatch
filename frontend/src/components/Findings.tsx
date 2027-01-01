import { useMemo, useState } from "react";
import type { Finding, Meta, ReportItem } from "../api/client";
import { chance, day, levelName } from "../format";
import { type Marking, MarkButton } from "./Patched";
import { Empty, Level } from "./ui";

const PAGE = 50;

const cvss = (item: ReportItem) => item.finding?.cvss?.base_score ?? -1;

const forecast = (item: ReportItem) => item.finding?.epss?.probability ?? -1;

/** The order on the page. The engine's own order has the most important ones first. */
const ORDERS: Record<string, [string, ((a: ReportItem, b: ReportItem) => number)?]> = {
  important: ["Most important first"],
  cvss: ["Highest CVSS first", (a, b) => cvss(b) - cvss(a)],
  attacks: ["Highest attack forecast first", (a, b) => forecast(b) - forecast(a)],
  newest: ["Newest first", (a, b) => (b.published ?? "").localeCompare(a.published ?? "")],
};

export function Findings({
  items,
  meta,
  fresh,
  marking,
}: {
  items: ReportItem[];
  meta: Meta;
  fresh: ReadonlySet<string>;
  marking: Marking;
}) {
  const [technology, setTechnology] = useState("");
  const [state, setState] = useState("");
  const [order, setOrder] = useState("important");
  const [search, setSearch] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const [open, setOpen] = useState<string>();

  const technologies = useMemo(() => [...new Set(items.map((i) => i.technology))].sort(), [items]);
  const shown = useMemo(() => {
    const text = search.trim().toLowerCase();
    const matching = items.filter(
      (i) =>
        (!technology || i.technology === technology) &&
        (!state || i.evaluation.state === state) &&
        (!text || `${i.evaluation.cve_id} ${i.description}`.toLowerCase().includes(text)),
    );
    return matching.toSorted(ORDERS[order]?.[1] ?? (() => 0));
  }, [items, technology, state, order, search]);
  const states = meta.states.filter((s) => items.some((i) => i.evaluation.state === s.key));

  return (
    <>
      <div className="filters">
        <input
          type="search"
          aria-label="Search findings"
          placeholder="CVE or word in the description"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          aria-label="Technology"
          value={technology}
          onChange={(e) => setTechnology(e.target.value)}
        >
          <option value="">All technologies</option>
          {technologies.map((t) => (
            <option key={t}>{t}</option>
          ))}
        </select>
        <select aria-label="Applicability" value={state} onChange={(e) => setState(e.target.value)}>
          <option value="">Any applicability</option>
          {states.map((s) => (
            <option key={s.key} value={s.key}>
              {s.label}
            </option>
          ))}
        </select>
        <select aria-label="Order" value={order} onChange={(e) => setOrder(e.target.value)}>
          {Object.entries(ORDERS).map(([key, [label]]) => (
            <option key={key} value={key}>
              {label}
            </option>
          ))}
        </select>
      </div>
      {shown.length === 0 ? (
        <Empty title="No finding matches these filters" />
      ) : (
        <div className="scroll panel">
          <table className="findings">
            <thead>
              <tr>
                <th>CVE</th>
                <th>Level (CVSS)</th>
                <th>Applies?</th>
                <th></th>
              </tr>
            </thead>
            {shown.slice(0, limit).map((item) => {
              const id = item.evaluation.evaluation_id;
              return (
                <Row
                  key={id}
                  item={item}
                  stateLabel={
                    meta.states.find((s) => s.key === item.evaluation.state)?.label ??
                    item.evaluation.state
                  }
                  fresh={fresh.has(item.evaluation.cve_id)}
                  marking={marking}
                  open={open === id}
                  onToggle={() => setOpen(open === id ? undefined : id)}
                />
              );
            })}
          </table>
        </div>
      )}
      {shown.length > limit && (
        <button className="button" onClick={() => setLimit(limit + PAGE)}>
          Show {Math.min(PAGE, shown.length - limit)} more of {shown.length}
        </button>
      )}
    </>
  );
}

function Row({
  item,
  stateLabel,
  fresh,
  marking,
  open,
  onToggle,
}: {
  item: ReportItem;
  stateLabel: string;
  fresh: boolean;
  marking: Marking;
  open: boolean;
  onToggle: () => void;
}) {
  const finding = item.finding;
  if (!finding) return null;
  return (
    <tbody data-open={open}>
      <tr>
        <td>
          <button className="cve" aria-expanded={open} onClick={onToggle}>
            {finding.cve_id}
          </button>
          <div className="muted">
            {item.technology} {item.version}
            {item.kev_added && <strong className="kev">Known to be exploited</strong>}
            {fresh && <strong className="fresh">New</strong>}
          </div>
          {finding.epss && (
            <div className="muted">Attack forecast: {chance(finding.epss.probability)}</div>
          )}
        </td>
        <td>
          <Level level={finding.priority.level}>
            {finding.cvss?.base_score.toFixed(1)} {levelName(finding.priority.level)}
          </Level>
        </td>
        <td>{stateLabel}</td>
        <td>
          <MarkButton
            marking={marking}
            technology={item.technology}
            cves={[finding.cve_id]}
            mark="patched"
          >
            Already patched
          </MarkButton>
        </td>
      </tr>
      {open && (
        <tr>
          <td colSpan={4}>
            <Detail item={item} finding={finding} />
          </td>
        </tr>
      )}
    </tbody>
  );
}

const ROLES = [
  ["supporting", "Evidence for"],
  ["contradictory", "Evidence against"],
  ["missing", "Not known from outside"],
] as const;

function Detail({ item, finding }: { item: ReportItem; finding: Finding }) {
  const fixes = finding.remediation ?? [];
  const setup = item.evaluation.needed_setup;
  return (
    <div className="detail">
      <p>{item.description}</p>
      {item.kev_added && (
        <p>
          On CISA's list of vulnerabilities used in real attacks since {day(item.kev_added)}. That
          means attacks somewhere, not on this website.
        </p>
      )}
      {finding.epss && (
        <p>
          Attack forecast: <strong>{chance(finding.epss.probability)}</strong> chance that attackers
          try to use it somewhere in the next 30 days. This is the{" "}
          <a href="https://www.first.org/epss/" target="_blank" rel="noreferrer">
            EPSS
          </a>{" "}
          forecast of {day(finding.epss.day)}, and knows nothing about this website.
        </p>
      )}
      {setup && (
        <p>
          <strong>Needed setup:</strong> {setup.needs.join("; ")}
          <br />
          This CVE applies if your server is set up like this. Source:{" "}
          {setup.publisher ? `${setup.publisher}, who published the CVE` : "the description of the CVE"}.
        </p>
      )}
      <div className="columns">
        {ROLES.map(([role, title]) => {
          const evidence = item.evaluation.evidence.filter((e) => e.role === role);
          return evidence.length > 0 ? (
            <section key={role} data-role={role}>
              <h3>{title}</h3>
              <ul>
                {evidence.map((e) => (
                  <li key={e.summary}>{e.summary}</li>
                ))}
              </ul>
            </section>
          ) : null;
        })}
        <section>
          <h3>Why this level</h3>
          <p>{finding.priority.because}</p>
          {finding.older_cvss && (
            <p>
              The older CVSS {finding.older_cvss.version} score is{" "}
              {finding.older_cvss.base_score.toFixed(1)}.
            </p>
          )}
          {item.published && <p>Published on {day(item.published)}.</p>}
        </section>
        <section>
          <h3>How to fix it</h3>
          {fixes.length > 0 ? (
            <ul className="fixes">
              {fixes.map((fix) => (
                <li key={fix.url ?? fix.note}>
                  {fix.url ? (
                    <a href={fix.url} target="_blank" rel="noreferrer">
                      {fix.kind === "patch" ? "Patch" : "Vendor advisory"}: {new URL(fix.url).host}
                    </a>
                  ) : (
                    fix.note
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <p>The CVE record gives no patch, advisory or fixed version for this CVE.</p>
          )}
          <p>
            <a
              href={`https://nvd.nist.gov/vuln/detail/${finding.cve_id}`}
              target="_blank"
              rel="noreferrer"
            >
              {finding.cve_id} at NVD
            </a>
          </p>
        </section>
      </div>
    </div>
  );
}
