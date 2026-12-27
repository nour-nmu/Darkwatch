import { api } from "./api/client";
import { Shell } from "./components/Shell";
import { Problem } from "./components/ui";
import { useLoaded, useRoute } from "./hooks";
import { OverviewPage } from "./pages/OverviewPage";
import { ScanPage } from "./pages/ScanPage";
import { WebsitesPage } from "./pages/WebsitesPage";

export function App() {
  const route = useRoute();
  const meta = useLoaded(api.meta, (data) => (data ? null : 3000));
  const status = useLoaded(api.status, () => 10_000);
  const scanId = /^\/scans\/([0-9a-f-]+)$/.exec(route)?.[1];

  return (
    // After a failed request, the old status says nothing about now.
    <Shell route={route} status={status.error ? undefined : status.data}>
      {meta.data && <Problem>{status.error}</Problem>}
      {!meta.data ? (
        <Problem>{meta.error}</Problem>
      ) : scanId ? (
        <ScanPage key={scanId} id={scanId} meta={meta.data} />
      ) : route === "/websites" ? (
        <WebsitesPage meta={meta.data} />
      ) : (
        <OverviewPage />
      )}
    </Shell>
  );
}
