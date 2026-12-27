import type { Changes, Upgrade } from "../api/client";
import { count, when } from "../format";
import { Level } from "./ui";

const severity = (score: number) =>
  score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";

/** The updates that remove the most findings, most urgent technology first. */
export function FixFirst({ upgrades }: { upgrades: Upgrade[] }) {
  return (
    <section className="fix-first panel">
      <h2>What to fix first</h2>
      <ol>
        {upgrades.map((u) => (
          <li key={u.technology}>
            <div>
              <strong>
                {u.technology} {u.version}
              </strong>
              <div className="fix-facts">
                <span className="muted">{count(u.findings, "finding")}</span>
                {u.highest_cvss != null && (
                  <Level level={severity(u.highest_cvss)}>highest CVSS {u.highest_cvss.toFixed(1)}</Level>
                )}
                {u.known_exploited > 0 && (
                  <strong className="kev">{u.known_exploited} known to be exploited</strong>
                )}
              </div>
            </div>
            <Advice upgrade={u} />
          </li>
        ))}
      </ol>
      <p className="muted">
        Worked out from the affected versions in the CVE records. Check with the vendor which release
        is still supported before you update.
      </p>
    </section>
  );
}

function Advice({ upgrade }: { upgrade: Upgrade }) {
  const options = upgrade.options ?? [];
  if (options.length === 0) {
    return <p>The CVE records name no fixed version. Open the findings for the vendor's advice.</p>;
  }
  return (
    <ul>
      {options.map((o) => (
        <li key={o.version}>
          Update to <strong>{o.version}</strong> or later: fixes{" "}
          {o.fixes === upgrade.findings ? `all ${o.fixes}` : `${o.fixes} of ${upgrade.findings}`}
          <span className="muted">
            {o.known_cves_left > 0
              ? `, ${count(o.known_cves_left, "known CVE")} left in that version`
              : ", no known CVE left"}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function ChangesNote({ changes }: { changes: Changes }) {
  const { new_cves, gone_cves, versions } = changes;
  const parts = [
    new_cves.length > 0 && `${count(new_cves.length, "new finding")}`,
    gone_cves.length > 0 && `${count(gone_cves.length, "finding")} gone`,
    ...versions.map((v) =>
      v.before && v.now
        ? `${v.technology} ${v.before} is now ${v.now}`
        : v.now
          ? `${v.technology} is now known to be ${v.now}`
          : v.before
            ? `${v.technology} ${v.before} is no longer visible`
            : null,
    ),
  ].filter(Boolean);
  return (
    <p className="changes">
      <strong>Since {when(changes.since)}:</strong> {parts.length > 0 ? parts.join(", ") : "nothing changed"}.
    </p>
  );
}
