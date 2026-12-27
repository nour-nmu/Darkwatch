import { useState } from "react";
import { api, type Meta, type ScanSummary, type Website } from "../api/client";
import { AddWebsite } from "../components/AddWebsite";
import { Empty, PageHeading, Problem, SeverityCounts } from "../components/ui";
import { Verify } from "../components/Verify";
import { count, isActive, when, withoutScheme } from "../format";
import { openScan, useAction, useLoaded } from "../hooks";

export function WebsitesPage({ meta }: { meta: Meta }) {
  const { data, error, reload } = useLoaded(api.websites, (websites) =>
    !websites || websites.some((w) => w.scans.some(isActive)) ? 2000 : null,
  );
  return (
    <>
      <PageHeading title="Websites">
        Add a website you are allowed to scan, then press Scan now.
      </PageHeading>
      <AddWebsite labTargets={meta.lab_targets} added={data ?? []} onAdded={reload} />
      <Problem>{error}</Problem>
      {data?.length === 0 && (
        <Empty title="No websites yet">
          Add one above. To try Dark Watch right away, choose a practice website.
        </Empty>
      )}
      <ul className="websites">
        {data?.map((website) => (
          <WebsiteCard key={website.id} website={website} meta={meta} onChange={reload} />
        ))}
      </ul>
    </>
  );
}

function WebsiteCard({
  website,
  meta,
  onChange,
}: {
  website: Website;
  meta: Meta;
  onChange: () => void;
}) {
  const { busy, error, run } = useAction();
  const [confirmDelete, setConfirmDelete] = useState(false);
  const active = website.scans.find(isActive);
  const [last, ...older] = website.scans.filter((s) => !isActive(s));

  const scanNow = () =>
    run(async () => {
      openScan((await api.startScan(website.id)).id);
    });
  const remove = () =>
    run(async () => {
      await api.deleteWebsite(website.id);
      onChange();
    });

  return (
    <li className="panel website">
      <div className="website-main">
        <div>
          <h2>{withoutScheme(website.url)}</h2>
          <p className="muted">
            {website.kind === "lab"
              ? `Practice website: ${meta.lab_targets.find((l) => l.key === website.host)?.label}`
              : "Public website"}
            {website.kind === "public" &&
              (website.verified_at
                ? ", ownership verified"
                : website.ready
                  ? ", approved by its owner"
                  : ", waiting for proof of ownership")}
          </p>
        </div>
        {active ? (
          <a className="button" href={`#/scans/${active.id}`}>
            Scanning, open
          </a>
        ) : (
          <button
            className="button primary"
            onClick={scanNow}
            disabled={busy || !website.ready}
          >
            Scan now
          </button>
        )}
      </div>

      {last && (
        <a className="last-scan" href={`#/scans/${last.id}`}>
          <span>{when(last.queued_at)}</span>
          {last.summary ? (
            <>
              {last.summary.findings > 0 ? (
                <SeverityCounts counts={last.summary.cvss} />
              ) : (
                <span>{withoutFindings(last.summary)}</span>
              )}
              {last.summary.known_exploited > 0 && (
                <strong className="kev">{last.summary.known_exploited} known to be exploited</strong>
              )}
              <span className="muted">{count(last.summary.technologies, "technology", "technologies")}</span>
            </>
          ) : (
            <span className="failed">Failed: {last.error}</span>
          )}
        </a>
      )}

      {!website.ready && <Verify website={website} onVerified={onChange} />}
      <Problem>{error}</Problem>

      <div className="website-more">
        {older.length > 0 && (
          <details>
            <summary>{count(older.length, "earlier scan")}</summary>
            <ul>
              {older.map((scan) => (
                <li key={scan.id}>
                  <a href={`#/scans/${scan.id}`}>{when(scan.queued_at)}</a>{" "}
                  <span className="muted">
                    {!scan.summary
                      ? "failed"
                      : scan.summary.checked === 0 && scan.summary.findings === 0
                        ? "nothing could be checked"
                        : count(scan.summary.findings, "finding")}
                  </span>
                </li>
              ))}
            </ul>
          </details>
        )}
        {confirmDelete ? (
          <span className="confirm">
            Delete this website with all its scans?
            <button className="link danger" onClick={remove} disabled={busy}>
              Delete
            </button>
            <button className="link" onClick={() => setConfirmDelete(false)}>
              Keep
            </button>
          </span>
        ) : (
          <button className="link" onClick={() => setConfirmDelete(true)}>
            Delete website
          </button>
        )}
      </div>
    </li>
  );
}

/** Zero findings mean something only if a technology was compared with the CVE data. */
function withoutFindings({ checked, matched, not_checked }: ScanSummary): string {
  if (checked === 0) return "No CVE could be checked, open for details";
  const result = matched > 0 ? "No findings" : "No CVE matched";
  return not_checked > 0 ? `${result}, but not everything was checked` : result;
}
