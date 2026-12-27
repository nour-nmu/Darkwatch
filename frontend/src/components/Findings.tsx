import { useMemo, useState } from "react";
import type { Finding, Meta, ReportItem } from "../api/client";
import { cvssSeverity, day } from "../format";
import { Empty, Level } from "./ui";

const PAGE = 50;

const cvss = (item: ReportItem) => item.finding?.cvss?.base_score ?? -1;
const exploited = (item: ReportItem) => Number(item.kev_added != null);

/** The order on the page. "priority" is the engine's own order. */
const ORDERS: Record<string, [string, ((a: ReportItem, b: ReportItem) => number)?]> = {
  exploited: ["Exploited first, then CVSS", (a, b) => exploited(b) - exploited(a) || cvss(b) - cvss(a)],
  cvss: ["Highest CVSS first", (a, b) => cvss(b) - cvss(a)],
  priority: ["Highest priority first"],
};

export function Findings({
  items,
  meta,
  fresh,
}: {
  items: ReportItem[];
  meta: Meta;
  fresh: ReadonlySet<string>;
}) {
  const [technology, setTechnology] = useState("");
  const [state, setState] = useState("");
  const [order, setOrder] = useState("exploited");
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
                <th>CVSS severity</th>
                <th>Applies?</th>
                <th>Our priority (provisional)</th>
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
  open,
  onToggle,
}: {
  item: ReportItem;
  stateLabel: string;
  fresh: boolean;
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
        </td>
        <td>
          {finding.cvss ? (
            <Level level={cvssSeverity(finding)}>
              {finding.cvss.base_score.toFixed(1)} {finding.cvss.severity?.toLowerCase()}
            </Level>
          ) : (
            <span className="muted">Not scored yet</span>
          )}
        </td>
        <td>{stateLabel}</td>
        <td>
          <Level level={finding.risk.band}>
            {finding.risk.score.toFixed(0)} {finding.risk.band}
          </Level>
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
  return (
    <div className="detail">
      <p>{item.description}</p>
      {item.kev_added && (
        <p>
          On CISA's list of vulnerabilities used in real attacks since {day(item.kev_added)}. That
          means attacks somewhere, not on this website.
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
          <h3>How the priority was calculated</h3>
          <table className="factors">
            <tbody>
              {finding.risk.factors.map((f) => (
                <tr key={f.name}>
                  <th scope="row">{f.name}</th>
                  <td>{f.note}</td>
                  <td>{f.contribution != null ? `+${f.contribution.toFixed(1)}` : `× ${f.value}, included above`}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted">
            The formula is still under review. Criticality and exposure are default settings, not
            something the scan found.
          </p>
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
