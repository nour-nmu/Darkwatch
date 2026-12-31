import { type FormEvent, useState } from "react";
import { api, type Technology } from "../api/client";
import { openScan, useAction } from "../hooks";
import { Problem } from "./ui";

const OWNER = "owner_statement";

/** What the page needs so the owner can state a version. */
export interface Stating {
  scanId: string;
  /** Technology -> version, as stated for this website. */
  known: Record<string, string>;
  /** Every technology a version can be stated for. */
  technologies: string[];
}

/** Versions are shown as they were observed or stated: an unknown one is never filled in. */
export function TechnologyTable({
  technologies,
  result,
  stating,
}: {
  technologies: Technology[];
  result?: (technology: Technology) => string;
  stating?: Stating;
}) {
  return (
    <div className="scroll panel">
      <table>
        <thead>
          <tr>
            <th>Technology</th>
            <th>Version</th>
            <th>Seen in</th>
            {result && <th>CVE check</th>}
          </tr>
        </thead>
        <tbody>
          {technologies.map((t) => {
            const evidence = t.evidence?.find((e) => e.type !== OWNER);
            const stated = t.evidence?.some((e) => e.type === OWNER);
            return (
              <tr key={t.observation_id}>
                <td>
                  {t.technology}
                  <div className="muted">{t.category}</div>
                </td>
                <td>
                  <span className="version">{t.version_range ?? t.version ?? "Version hidden, we could not check it"}</span>
                  {stating && t.cpe.product && (stated || !t.cpe.ready) && (
                    <StateVersion technology={t} stating={stating} stated={stated ?? false} />
                  )}
                </td>
                <td className="evidence">
                  {evidence ? (
                    <>
                      <code>{evidence.value || evidence.type}</code>
                      <div className="muted">{evidence.location || evidence.url}</div>
                    </>
                  ) : (
                    <span className="muted">Entered by you</span>
                  )}
                </td>
                {result && <td>{result(t)}</td>}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function StateVersion({
  technology,
  stating,
  stated,
}: {
  technology: Technology;
  stating: Stating;
  stated: boolean;
}) {
  const [open, setOpen] = useState(false);
  const entered = technology.evidence?.find((e) => e.type === OWNER)?.value;
  // The name a version is stored under can be another name of the same product.
  const name =
    stating.technologies.find((n) => n === technology.technology) ??
    Object.keys(stating.known).find((n) => stating.known[n] === entered);
  const { busy, error, run } = useAction();
  if (!name) return null;
  if (!open) {
    return (
      <div className="muted">
        {stated && `You entered ${entered}. `}
        <button className="link" onClick={() => setOpen(true)}>
          {stated ? "Change" : "Type the version"}
        </button>
        {stated && " "}
        {stated && (
          <button
            className="link"
            disabled={busy}
            onClick={() =>
              run(async () => openScan((await api.stateVersion(stating.scanId, name, null)).id))
            }
          >
            Remove
          </button>
        )}
        <Problem>{error}</Problem>
      </div>
    );
  }
  return <VersionForm stating={stating} name={name} onCancel={() => setOpen(false)} />;
}

/** One form for a listed technology (`name`) and for one the scan cannot see. */
export function VersionForm({
  stating,
  name,
  onCancel,
}: {
  stating: Stating;
  name?: string;
  onCancel?: () => void;
}) {
  const [technology, setTechnology] = useState(name ?? "");
  const [version, setVersion] = useState("");
  const { busy, error, run } = useAction();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void run(async () => openScan((await api.stateVersion(stating.scanId, technology, version)).id));
  };
  return (
    <form className="state-version" onSubmit={submit}>
      {!name && (
        <>
          <input
            list="technologies"
            aria-label="Technology"
            placeholder="For example MySQL"
            value={technology}
            onChange={(e) => setTechnology(e.target.value)}
            required
          />
          <datalist id="technologies">
            {stating.technologies.map((t) => (
              <option key={t} value={t} />
            ))}
          </datalist>
        </>
      )}
      <input
        aria-label={name ? `Version of ${name}` : "Version"}
        placeholder="Version"
        value={version}
        onChange={(e) => setVersion(e.target.value)}
        autoFocus={name !== undefined}
        required
      />
      <button className="button" disabled={busy}>
        Check CVEs
      </button>
      {onCancel && (
        <button type="button" className="link" onClick={onCancel}>
          Cancel
        </button>
      )}
      <Problem>{error}</Problem>
    </form>
  );
}
