import { type ReactNode, useEffect, useState } from "react";
import type { Status } from "../api/client";
import { day } from "../format";
import { Icon, type IconName } from "./ui";

const PAGES: [path: string, label: string, icon: IconName][] = [
  ["/", "Overview", "grid"],
  ["/websites", "Websites", "globe"],
];

/** The frame of every page: navigation at the side, the place and the system status on top. */
export function Shell({
  route,
  status,
  children,
}: {
  route: string;
  status: Status | undefined;
  children: ReactNode;
}) {
  const [menu, setMenu] = useState(false);
  useEffect(() => setMenu(false), [route]);
  const here = route === "/" ? "/" : "/websites"; // a scan belongs to a website
  const ready = status?.worker && status.scanner;

  return (
    <>
      <aside className="side" data-open={menu}>
        <a className="brand" href="#/">
          <Icon name="target" />
          DARKWATCH
        </a>
        <nav aria-label="Main">
          {PAGES.map(([path, label, icon]) => (
            <a key={path} href={`#${path}`} aria-current={here === path ? "page" : undefined}>
              <Icon name={icon} />
              {label}
            </a>
          ))}
        </nav>
        {status && (
          <section className="services">
            <h2>System</h2>
            <ul>
              <li data-up={status.worker}>Worker {status.worker ? "ready" : "offline"}</li>
              <li data-up={status.scanner}>Scanner {status.scanner ? "ready" : "offline"}</li>
              <li data-up={status.cves > 0}>{status.cves.toLocaleString()} CVEs stored</li>
            </ul>
            {status.kb_as_of && <p>NVD data from {day(status.kb_as_of)}</p>}
          </section>
        )}
      </aside>
      <header className="top">
        <button
          className="button menu"
          aria-label="Menu"
          aria-expanded={menu}
          onClick={() => setMenu(!menu)}
        >
          ☰
        </button>
        <span className="place">
          {here === "/" ? "Overview" : "Websites"}
          {route.startsWith("/scans/") && (
            <>
              <i>/</i>Scan
            </>
          )}
        </span>
        {status && (
          <span className="ready" data-up={ready}>
            {ready ? "Ready to scan" : "Scanner offline"}
          </span>
        )}
      </header>
      <div className="page">
        <main>{children}</main>
        <footer>
          Dark Watch scans only websites you are allowed to scan and never exploits anything. This
          product uses the NVD API but is not endorsed or certified by the NVD. Attack
          forecasts are the EPSS scores of FIRST.
        </footer>
      </div>
    </>
  );
}
