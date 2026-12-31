import { useState } from "react";
import type { Changes, ReportItem, Upgrade } from "../api/client";
import { count, countLevels, when } from "../format";
import { type Marking, MarkButton } from "./Patched";
import { LevelCounts, Panel } from "./ui";

const FIRST = 5;

const exploited = (items: ReportItem[]) => items.filter((i) => i.kev_added != null).length;

/** The updates to start with. `findings` and `upgrades` have the most important ones first. */
export function FixFirst({
  upgrades,
  findings,
  marking,
}: {
  upgrades: Upgrade[];
  findings: ReportItem[];
  marking: Marking;
}) {
  const [all, setAll] = useState(false);
  return (
    <Panel title="What to do first" className="fix-first">
      <p>
        We found {count(findings.length, "possible vulnerability", "possible vulnerabilities")} in{" "}
        {count(upgrades.length, "technology", "technologies")}.{" "}
        {upgrades.length > 1 ? "Start with the first update in this list." : "Start with this update."}
      </p>
      <ol>
        {upgrades.slice(0, all ? undefined : FIRST).map((u) => (
          <Step
            key={`${u.technology} ${u.version}`}
            upgrade={u}
            findings={findings.filter((i) => i.technology === u.technology && i.version === u.version)}
            marking={marking}
          />
        ))}
      </ol>
      {!all && upgrades.length > FIRST && (
        <button className="link" onClick={() => setAll(true)}>
          Show {upgrades.length - FIRST} more
        </button>
      )}
      <p className="muted">
        Worked out from the affected versions in the CVE records. Check with the vendor which release
        is still supported. Software from a Linux distribution can have the fix although its version
        number stays the same: then install the updates of the distribution.
      </p>
    </Panel>
  );
}

function Step({
  upgrade,
  findings,
  marking,
}: {
  upgrade: Upgrade;
  findings: ReportItem[];
  marking: Marking;
}) {
  const options = upgrade.options ?? [];
  const known = exploited(findings);
  return (
    <li>
      <div>
        <strong>
          Update {upgrade.technology} {upgrade.version}
        </strong>
        <div className="fix-facts">
          {known > 0 && <strong className="kev">{known} known to be exploited</strong>}
          <LevelCounts counts={countLevels(findings)} />
        </div>
      </div>
      {options.length === 0 ? (
        <p>The CVE records name no fixed version. Open the findings for the vendor's advice.</p>
      ) : (
        <ul>
          {options.map(({ version, fixes, known_cves_left: left }) => (
            <li key={version}>
              To <strong>{version}</strong> or later: fixes{" "}
              {fixes.length === findings.length ? `all ${fixes.length}` : `${fixes.length} of ${findings.length}`}
              <span className="muted">
                {left > 0 ? `, but ${count(left, "known CVE")} may affect that version too` : ", no known CVE left"}
              </span>{" "}
              <MarkButton marking={marking} technology={upgrade.technology} cves={fixes} mark="patched">
                We already did this
              </MarkButton>
            </li>
          ))}
        </ul>
      )}
    </li>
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
