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

/** Line drawings from the design. */
const ICONS = {
  target: "M20 12a8 8 0 1 1-16 0 8 8 0 0 1 16 0Zm-5 0a3 3 0 1 1-6 0 3 3 0 0 1 6 0ZM12 1v4m0 14v4M1 12h4m14 0h4",
  grid: "M3 3h7v7H3ZM14 3h7v7h-7ZM3 14h7v7H3ZM14 14h7v7h-7Z",
  globe: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM3 12h18M12 3c5.300 4 5.300 14 0 18M12 3c-5.300 4-5.300 14 0 18",
  shield: "m12 2 9 4v6c0 5-9 10-9 10S3 17 3 12V6Zm-4 10 3 3 5-6",
  chart: "M3 3v18h18M7 16l4-5 4 2 6-8",
} as const;
export type IconName = keyof typeof ICONS;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
      <path d={ICONS[name]} />
    </svg>
  );
}

export function PageHeading({
  title,
  actions,
  children,
}: {
  title: string;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="heading">
      <div>
        <p className="eyebrow">Darkwatch // Vulnerability intelligence</p>
        <h1>{title}</h1>
        {children && <p className="muted">{children}</p>}
      </div>
      {actions && <div className="actions">{actions}</div>}
    </div>
  );
}

export function Panel({
  title,
  extra,
  className = "",
  children,
}: {
  title: string;
  extra?: ReactNode;
  className?: string;
  children: ReactNode;
}) {
  return (
    <section className={`panel ${className}`}>
      <header>
        <h2>{title}</h2>
        {extra && <span>{extra}</span>}
      </header>
      <div className="panel-body">{children}</div>
    </section>
  );
}

/** One number in a card. */
export function Figure({
  label,
  value,
  note,
  icon,
}: {
  label: string;
  value: number;
  note: string;
  icon: IconName;
}) {
  return (
    <div className="figure">
      <p>
        {label}
        <Icon name={icon} />
      </p>
      <strong>{value.toLocaleString()}</strong> <span className="muted">{note}</span>
    </div>
  );
}

/** The findings as a ring with one part per CVSS severity, and the same numbers as a list. */
export function SeverityRing({ counts }: { counts: Record<string, number> }) {
  const parts = SEVERITIES.map((level) => ({ level, n: counts[level] ?? 0 }));
  const total = parts.reduce((sum, { n }) => sum + n, 0);
  let before = 0;
  return (
    <div className="ring">
      <svg viewBox="0 0 120 120" aria-hidden="true">
        <circle cx="60" cy="60" r="50" pathLength="100" />
        {parts.map(({ level, n }) => {
          if (n === 0) return null;
          const share = (100 * n) / total;
          const start = before;
          before += share;
          return (
            <circle
              key={level}
              cx="60"
              cy="60"
              r="50"
              pathLength="100"
              data-level={level}
              strokeDasharray={`${share} ${100 - share}`}
              strokeDashoffset={-start}
            />
          );
        })}
        <text x="60" y="60">
          {total}
        </text>
      </svg>
      <dl>
        {parts
          .filter(({ level, n }) => n > 0 || !["none", "not scored"].includes(level))
          .map(({ level, n }) => (
            <div key={level}>
              <dt data-level={level}>{level}</dt>
              <dd>{n}</dd>
            </div>
          ))}
      </dl>
    </div>
  );
}
