import type { Technology } from "../api/client";

/** Versions are shown as they were observed: an unknown one is never filled in. */
export function TechnologyTable({
  technologies,
  result,
}: {
  technologies: Technology[];
  result?: (technology: Technology) => string;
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
            const evidence = t.evidence?.[0];
            return (
              <tr key={t.observation_id}>
                <td>
                  {t.technology}
                  <div className="muted">{t.category}</div>
                </td>
                <td className="version">{t.version_range ?? t.version ?? "Not visible"}</td>
                <td className="evidence">
                  {evidence && (
                    <>
                      <code>{evidence.value || evidence.type}</code>
                      <div className="muted">{evidence.location || evidence.url}</div>
                    </>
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
