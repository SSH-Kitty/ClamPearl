import { useEffect, useRef, useState } from "react";
import type { Mood } from "./api";
import { still } from "./ui";

const MOOD_LABEL: Record<Mood, string> = {
  idle: "Pearl is waiting. Click to run a Quick Scan",
  safe: "Pearl says all clear. Click to run a Quick Scan",
  scanning: "Pearl is scanning",
  updating: "Pearl is fetching new signatures",
  threat: "Pearl found threats",
};

/** An arc of the circle around the pearl, from one angle to another (degrees, clockwise from 3 o'clock). */
const arc = (r: number, from = 215, to = 325) => {
  const p = (a: number) => `${(256 + r * Math.cos(a * Math.PI / 180)).toFixed(1)} ${(250 + r * Math.sin(a * Math.PI / 180)).toFixed(1)}`;
  return `M${p(from)} A${r} ${r} 0 0 1 ${p(to)}`;
};

/**
 * Pearl, ClamPearl's mascot and logo (src/logo.svg): a glowing pearl in a crescent shell, sending scan waves up. The
 * pearl is the scan button. Waves, glow and shell follow `mood` through CSS (theme.css, .pearl-*), and the pearl's
 * shine leans toward the pointer. Drawn in the logo's 512-unit space so the two stay the same shape.
 */
export default function Pearl({ mood, onClick, size = 300 }: { mood: Mood; onClick?: () => void; size?: number }) {
  const ref = useRef<HTMLButtonElement>(null);
  const [ripples, setRipples] = useState<number[]>([]);

  useEffect(() => {
    let frame = 0;
    const move = (e: PointerEvent) => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const el = ref.current;
        if (!el) return;
        const r = el.getBoundingClientRect();
        const dx = (e.clientX - (r.left + r.width / 2)) / (window.innerWidth / 2);
        const dy = (e.clientY - (r.top + r.height * 0.6)) / (window.innerHeight / 2);
        el.style.setProperty("--lx", Math.max(-1, Math.min(1, dx)).toFixed(3));
        el.style.setProperty("--ly", Math.max(-1, Math.min(1, dy)).toFixed(3));
      });
    };
    addEventListener("pointermove", move);
    return () => { removeEventListener("pointermove", move); cancelAnimationFrame(frame); };
  }, []);

  const click = () => {
    if (!onClick) return;
    // no ripple with motion off: it would never finish animating, so it would never be removed
    if (!still()) setRipples(r => [...r, performance.now()]);
    onClick();
  };

  return (
    <button ref={ref} className={`pearl pearl-${mood}`} style={{ width: size }} onClick={click} disabled={!onClick}
      aria-label={MOOD_LABEL[mood]} title={onClick ? "Quick Scan" : undefined}>
      <svg viewBox="86 56 340 370" overflow="visible" aria-hidden>
        <defs>
          <radialGradient id="pearl-body" cx="38%" cy="34%" r="72%">
            <stop offset="0" stopColor="#fff" />
            <stop offset=".42" className="s-accent-soft" />
            <stop offset="1" className="s-accent-deep" />
          </radialGradient>
          <radialGradient id="pearl-glow">
            <stop offset="0" className="s-accent" stopOpacity=".55" />
            <stop offset="1" className="s-accent" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="pearl-edge" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" className="s-accent" />
            <stop offset="1" className="s-accent-2" />
          </linearGradient>
          <linearGradient id="pearl-shell" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" className="s-shell-1" />
            <stop offset="1" className="s-shell-2" />
          </linearGradient>
          <linearGradient id="pearl-sweep" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0" className="s-accent" stopOpacity="0" />
            <stop offset="1" stopColor="#fff" stopOpacity=".8" />
          </linearGradient>
          <clipPath id="pearl-clip"><circle cx="256" cy="250" r="62" /></clipPath>
        </defs>

        <g className="pearl-rings">
          {[0, 1, 2].map(i => <circle key={i} cx="256" cy="250" r="66" style={{ animationDelay: `${i * 0.7}s` }} />)}
        </g>
        {ripples.map(id => (
          <circle key={id} className="pearl-ripple" cx="256" cy="250" r="66"
            onAnimationEnd={() => setRipples(r => r.filter(x => x !== id))} />
        ))}

        <g className="pearl-top">
          <path className="wave w1" d={arc(112)} />
          <path className="wave w2" d={arc(166)} />
        </g>

        <circle className="pearl-halo" cx="256" cy="250" r="130" fill="url(#pearl-glow)" />
        <g className="pearl-ball">
          <circle cx="256" cy="250" r="62" fill="url(#pearl-body)" />
          <g clipPath="url(#pearl-clip)">
            <path className="pearl-sweep" d="M256 250 L318 250 A62 62 0 0 0 287 196.3 Z" fill="url(#pearl-sweep)" />
          </g>
          <ellipse className="pearl-shine" cx="236" cy="228" rx="14" ry="9" transform="rotate(-35 236 228)" />
        </g>

        <g className="pearl-bottom">
          <path className="shell" d="M110 300 C130 446 382 446 402 300 C344 362 168 362 110 300 Z" />
        </g>
      </svg>
    </button>
  );
}
