import { api, type Scan, type ScanSummary, type Website } from "../api/client";
import { Globe } from "../components/Globe";
import { Figure, Icon, PageHeading, Panel, Problem, SeverityCounts, SeverityRing } from "../components/ui";
import { count, isActive, SEVERITIES, when, withoutScheme } from "../format";
import { useLoaded } from "../hooks";

const MARKS = 7;
const RECENT = 5;

interface Result {
  website: Website;
  scan: Scan;
  summary: ScanSummary;
}

/** What the last finished scan of every website says, together. */
export function OverviewPage() {
  const { data: websites, error } = useLoaded(api.websites, (all) =>
    !all || all.some((w) => w.scans.some(isActive)) ? 3000 : null,
  );
  if (!websites) return <Problem>{error}</Problem>;

  const latest: Result[] = websites.flatMap((website) => {
    const scan = website.scans.find((s) => s.summary);
    return scan?.summary ? [{ website, scan, summary: scan.summary }] : [];
  });
  const total = (of: (summary: ScanSummary) => number) =>
    latest.reduce((sum, { summary }) => sum + of(summary), 0);
  const severities = Object.fromEntries(
    SEVERITIES.map((s) => [s, total(({ cvss }) => cvss[s] ?? 0)]),
  );
  // Without this a website that hides every version would look like a safe one.
  const unchecked = latest.filter(({ summary }) => summary.checked === 0 && summary.findings === 0);
  const incomplete = latest.filter(({ summary }) => summary.not_checked > 0);
  const recent = websites
    .flatMap((website) => website.scans.map((scan) => ({ website, scan })))
    .sort((a, b) => b.scan.queued_at.localeCompare(a.scan.queued_at))
    .slice(0, RECENT);

  return (
    <>
      <PageHeading
        title="Overview"
        actions={
          <a className="button primary" href="#/websites">
            <Icon name="target" />
            {websites.length > 0 ? "Scan a website" : "Add a website"}
          </a>
        }
      >
        What the last scan of each website found.
      </PageHeading>
      <div className="figures">
        <Figure label="Websites" value={websites.length} icon="globe" note={`${latest.length} scanned`} />
        <Figure
          label="Findings"
          value={total((s) => s.findings)}
          icon="shield"
          note={
            unchecked.length > 0
              ? `${count(unchecked.length, "website")} not checked`
              : incomplete.length > 0
                ? `${count(incomplete.length, "website")} not fully checked`
                : "to review"
          }
        />
        <Figure
          label="Critical and high"
          value={(severities.critical ?? 0) + (severities.high ?? 0)}
          icon="chart"
          note="by CVSS"
        />
        <Figure
          label="Known to be exploited"
          value={total((s) => s.known_exploited)}
          icon="target"
          note="somewhere, by CISA"
        />
      </div>
      <div className="split">
        <Panel title="Your websites" extra={count(websites.length, "website")} className="radar">
          <Globe
            marks={latest.slice(0, MARKS).map(({ website, scan }) => ({
              label: withoutScheme(website.url),
              href: `#/scans/${scan.id}`,
            }))}
          />
          <p className="muted">
            {latest.length > 0
              ? "Each mark is a scanned website and opens its last result. Its position has no meaning."
              : "Scanned websites appear here as marks. Add one to begin."}
          </p>
        </Panel>
        <div className="stack">
          <Panel title="Findings by severity">
            <SeverityRing counts={severities} />
          </Panel>
          <Panel title="Recent scans" extra={<a href="#/websites">View all</a>}>
            {recent.length === 0 ? (
              <p className="muted">No scan yet.</p>
            ) : (
              <ul className="recent">
                {recent.map(({ website, scan }) => (
                  <li key={scan.id}>
                    <a href={`#/scans/${scan.id}`}>{withoutScheme(website.url)}</a>
                    <span className="muted">{when(scan.queued_at)}</span>
                    <Outcome scan={scan} />
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      </div>
    </>
  );
}

function Outcome({ scan }: { scan: Scan }) {
  if (isActive(scan)) return <span>Scanning</span>;
  if (!scan.summary) return <span className="failed">Failed</span>;
  if (scan.summary.findings > 0) return <SeverityCounts counts={scan.summary.cvss} />;
  return <span className="muted">{withoutFindings(scan.summary)}</span>;
}

function withoutFindings({ checked, not_checked }: ScanSummary): string {
  if (checked === 0) return "Nothing could be checked";
  return not_checked > 0 ? "No findings, not fully checked" : "No findings";
}
