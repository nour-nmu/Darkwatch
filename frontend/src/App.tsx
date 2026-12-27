import { api } from "./api/client";
import { Eye, Problem } from "./components/ui";
import { day } from "./format";
import { useLoaded, useRoute } from "./hooks";
import { ScanPage } from "./pages/ScanPage";
import { WebsitesPage } from "./pages/WebsitesPage";

export function App() {
  const route = useRoute();
  const meta = useLoaded(api.meta, (data) => (data ? null : 3000));
  const status = useLoaded(api.status, () => 10_000);
  const scanId = /^\/scans\/([0-9a-f-]+)$/.exec(route)?.[1];

  return (
    <>
      <header className="top">
        <a className="brand" href="#/">
          <Eye />
          Dark Watch
        </a>
        {/* After a failed request, the old data says nothing about now. */}
        {status.error ? (
          meta.data && <Problem>{status.error}</Problem>
        ) : (
          status.data && (
            <ul className="services" aria-label="System status">
              <li data-up={status.data.worker}>Worker {status.data.worker ? "ready" : "offline"}</li>
              <li data-up={status.data.scanner}>
                Scanner {status.data.scanner ? "ready" : "offline"}
              </li>
              <li data-up={status.data.cves > 0}>
                {status.data.cves.toLocaleString()} CVEs
                {status.data.kb_as_of && `, NVD data from ${day(status.data.kb_as_of)}`}
              </li>
            </ul>
          )
        )}
      </header>
      <main>
        {!meta.data ? (
          <Problem>{meta.error}</Problem>
        ) : scanId ? (
          <ScanPage key={scanId} id={scanId} meta={meta.data} />
        ) : (
          <WebsitesPage meta={meta.data} />
        )}
      </main>
      <footer>
        Dark Watch scans only websites you are allowed to scan and never exploits anything. This
        product uses the NVD API but is not endorsed or certified by the NVD.
      </footer>
    </>
  );
}
