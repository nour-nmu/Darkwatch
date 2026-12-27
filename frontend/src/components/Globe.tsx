import { useEffect, useRef, useState } from "react";

const SIZE = 900;
const CENTER = SIZE / 2;
const RADIUS = 255;
const DOTS = 11_500;
const GOLDEN_ANGLE = 2.399963;

export interface Mark {
  label: string;
  href: string;
}

/** Where mark `i` stands, turning slowly with the globe. It says nothing about a place on Earth. */
function markPosition(i: number, angle: number) {
  const a = i * 1.7 + angle * 0.3;
  const distance = RADIUS * (i % 2 ? 1.4 : 1.08);
  return { x: CENTER + Math.cos(a) * distance, y: CENTER + Math.sin(a) * distance };
}

/** The turning globe of the design. Each mark is a link. It stands still for reduced motion. */
export function Globe({ marks }: { marks: Mark[] }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const links = useRef<(HTMLAnchorElement | null)[]>([]);
  const angle = useRef(0);
  const [paused, setPaused] = useState(
    () => window.matchMedia("(prefers-reduced-motion: reduce)").matches,
  );

  useEffect(() => {
    const context = canvas.current?.getContext("2d");
    if (!context) return;
    const accent = getComputedStyle(document.documentElement).getPropertyValue("--accent");
    let frame = 0;
    const draw = () => {
      drawGlobe(context, accent, angle.current);
      links.current.slice(0, marks.length).forEach((link, i) => {
        const { x, y } = markPosition(i, angle.current);
        if (link) Object.assign(link.style, { left: `${(x / SIZE) * 100}%`, top: `${(y / SIZE) * 100}%` });
      });
      if (paused) return;
      angle.current += 0.002;
      frame = requestAnimationFrame(draw);
    };
    draw();
    return () => cancelAnimationFrame(frame);
  }, [paused, marks.length]);

  return (
    <div className="globe">
      <canvas ref={canvas} width={SIZE} height={SIZE} aria-hidden="true" />
      {marks.map((mark, i) => (
        <a
          key={mark.href}
          ref={(link) => {
            links.current[i] = link;
          }}
          href={mark.href}
          aria-label={mark.label}
        >
          <span>{mark.label}</span>
        </a>
      ))}
      <button className="button small" onClick={() => setPaused(!paused)}>
        {paused ? "Turn" : "Pause"}
      </button>
    </div>
  );
}

function drawGlobe(context: CanvasRenderingContext2D, accent: string, angle: number) {
  const ring = (radius: number, from = 0, to = 2 * Math.PI) => {
    context.beginPath();
    context.arc(CENTER, CENTER, radius, from, to);
    context.stroke();
  };
  context.clearRect(0, 0, SIZE, SIZE);
  context.strokeStyle = context.fillStyle = accent;

  context.lineWidth = 0.8;
  context.globalAlpha = 0.18;
  for (const scale of [1.2, 1.48, 1.72]) ring(RADIUS * scale);
  context.beginPath();
  context.ellipse(CENTER, CENTER, RADIUS * 1.48, RADIUS * 0.46, angle * 0.4 - 0.45, 0, 2 * Math.PI);
  context.stroke();
  context.lineWidth = 2;
  context.globalAlpha = 0.6;
  ring(RADIUS * 1.2, angle * 3, angle * 3 + 0.8);

  // Dots at even distances on a sphere. "Land" is a pattern, not a map.
  for (let i = 0; i < DOTS; i++) {
    const y = 1 - (i / (DOTS - 1)) * 2;
    const width = Math.sqrt(1 - y * y);
    const x = Math.cos(i * GOLDEN_ANGLE) * width;
    const z = Math.sin(i * GOLDEN_ANGLE) * width;
    const depth = z * Math.cos(angle) - x * Math.sin(angle);
    if (depth < -0.12) continue;
    const longitude = Math.atan2(z, x);
    const latitude = Math.asin(y);
    const land =
      Math.sin(longitude * 3 + latitude * 2) +
        Math.cos(latitude * 7 - longitude * 2) +
        Math.sin(longitude * 7 + latitude * 4) >
      0.65;
    if (!land && i % 5 !== 0) continue;
    context.globalAlpha = land ? 0.35 + depth * 0.6 : 0.1;
    const across = x * Math.cos(angle) + z * Math.sin(angle);
    context.fillRect(CENTER + across * RADIUS - 1, CENTER - y * RADIUS - 1, 2.2, 2.2);
  }
  context.globalAlpha = 1;
}
