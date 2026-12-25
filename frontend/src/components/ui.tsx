import type { ReactNode } from "react";
import { SEVERITIES } from "../format";

/** `level` is a severity or priority word; its colour is --level-<word> in theme.css. */
export function Level({ level, children }: { level: string; children: ReactNode }) {
  return (
    <span className="level" data-level={level}>
      {children}
    </span>
  );
}

/** How many findings have each CVSS severity. */
export function SeverityCounts({ counts }: { counts: Record<string, number> }) {
  return (
    <span className="levels">
      {SEVERITIES.filter((s) => counts[s]).map((s) => (
        <Level key={s} level={s}>
          {counts[s]} {s}
        </Level>
      ))}
    </span>
  );
}

export function Problem({ children }: { children: ReactNode }) {
  return children ? (
    <p className="problem" role="alert">
      {children}
    </p>
  ) : null;
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children && <p>{children}</p>}
    </div>
  );
}

export function Eye() {
  return (
    <svg className="eye" viewBox="0 0 32 32" aria-hidden="true">
      <path d="M3 16s4.900-8.500 13-8.500S29 16 29 16s-4.900 8.500-13 8.500S3 16 3 16Z" />
      <circle cx="16" cy="16" r="4" />
    </svg>
  );
}
