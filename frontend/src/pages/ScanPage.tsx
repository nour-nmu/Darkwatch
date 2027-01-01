import { useCallback } from "react";
import { api, type Meta, type ScanDetail } from "../api/client";
import { Progress } from "../components/Progress";
import { Results } from "../components/Results";
import { PageHeading, Problem } from "../components/ui";
import { duration, isActive, when, withoutScheme } from "../format";
import { openScan, useAction, useLoaded } from "../hooks";

export function ScanPage({ id, meta }: { id: string; meta: Meta }) {
  const load = useCallback(() => api.scan(id), [id]);
  const { data: scan, error, reload } = useLoaded(load, (s) => (!s || isActive(s) ? 1000 : null));
  return (
    <>
      <a className="button small back" href="#/websites">
        ← All websites
      </a>
      <Problem>{error}</Problem>
      {scan && (
        <>
          <Heading scan={scan} />
          {scan.status === "failed" && <Problem>{scan.error}</Problem>}
          {scan.status === "done" ? (
            <Results scan={scan} meta={meta} onChange={reload} />
          ) : (
            <Progress scan={scan} stages={meta.stages} />
          )}
        </>
      )}
    </>
  );
}

function Heading({ scan }: { scan: ScanDetail }) {
  const { busy, error, run } = useAction();
  const again = () =>
    run(async () => {
      openScan((await api.startScan(scan.website_id)).id);
    });
  const took = duration(scan);
  return (
    <>
      <PageHeading
        title={withoutScheme(scan.url)}
        actions={
          !isActive(scan) && (
            <>
              {scan.status === "done" && (
                <>
                  <a className="button" href={api.reportFile(scan.id, "html")} target="_blank">
                    Open report
                  </a>
                  <a className="button" href={api.reportFile(scan.id, "pdf")}>
                    PDF
                  </a>
                  <a className="button" href={api.reportFile(scan.id, "json")}>
                    JSON
                  </a>
                </>
              )}
              {scan.status === "done" && (
                <button
                  className="button"
                  title="Compare the same technologies with today's CVE data. Nothing is sent to the website."
                  onClick={() => run(async () => openScan((await api.recheck(scan.id)).id))}
                  disabled={busy}
                >
                  Check CVEs again
                </button>
              )}
              <button className="button primary" onClick={again} disabled={busy}>
                Scan again
              </button>
            </>
          )
        }
      >
        {when(scan.queued_at)}
        {took && `, took ${took}`}
      </PageHeading>
      <Problem>{error}</Problem>
    </>
  );
}
