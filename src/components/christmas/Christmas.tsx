import { useEffect, useMemo, useRef, useState } from "react";
import "./christmas.css";

const STORAGE_KEY = "nv-theme";

/** Temporada: del 1 de diciembre al 6 de enero. */
function inSeason(d = new Date()) {
  const month = d.getMonth();
  const day = d.getDate();
  return month === 11 || (month === 0 && day <= 6);
}

/** Si la persona eligió algo, se respeta; si no, se activa solo en temporada. */
function readInitial(): boolean {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "on") return true;
    if (saved === "off") return false;
  } catch {
    /* localStorage no disponible */
  }
  return inSeason();
}

function Snow() {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    type Flake = { x: number; y: number; r: number; v: number; d: number; a: number };
    let w = 0;
    let h = 0;
    let raf = 0;
    let flakes: Flake[] = [];

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = window.innerWidth;
      h = window.innerHeight;
      canvas.width = w * dpr;
      canvas.height = h * dpr;
      canvas.style.width = `${w}px`;
      canvas.style.height = `${h}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const count = Math.min(90, Math.floor(w / 16));
      flakes = Array.from({ length: count }, () => ({
        x: Math.random() * w,
        y: Math.random() * h,
        r: Math.random() * 1.8 + 0.6,
        v: Math.random() * 0.5 + 0.25,
        d: Math.random() * Math.PI * 2,
        a: Math.random() * 0.5 + 0.3,
      }));
    };

    const tick = () => {
      ctx.clearRect(0, 0, w, h);
      for (const f of flakes) {
        f.y += f.v;
        f.d += 0.01;
        f.x += Math.sin(f.d) * 0.35;
        if (f.y > h + 4) {
          f.y = -4;
          f.x = Math.random() * w;
        }
        ctx.beginPath();
        ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(244,247,251,${f.a})`;
        ctx.fill();
      }
      raf = requestAnimationFrame(tick);
    };

    // Pausa la animación cuando la pestaña no está visible.
    const onVisibility = () => {
      cancelAnimationFrame(raf);
      if (!document.hidden) raf = requestAnimationFrame(tick);
    };

    resize();
    raf = requestAnimationFrame(tick);
    window.addEventListener("resize", resize);
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);

  return <canvas ref={ref} className="nv-snow" aria-hidden="true" />;
}

function Lights() {
  const calc = () => Math.ceil(window.innerWidth / 46);
  const [count, setCount] = useState(calc);

  useEffect(() => {
    const onResize = () => setCount(calc());
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  return (
    <ul className="nv-lights" aria-hidden="true">
      {Array.from({ length: count }, (_, i) => (
        <li key={i} style={{ animationDelay: `${(i % 7) * 0.35}s` }} />
      ))}
    </ul>
  );
}

export default function Christmas() {
  const [on, setOn] = useState(readInitial);
  const reducedMotion = useMemo(
    () => window.matchMedia("(prefers-reduced-motion: reduce)").matches,
    []
  );

  useEffect(() => {
    document.documentElement.classList.toggle("navidad", on);
    return () => document.documentElement.classList.remove("navidad");
  }, [on]);

  const toggle = () => {
    const next = !on;
    setOn(next);
    try {
      localStorage.setItem(STORAGE_KEY, next ? "on" : "off");
    } catch {
      /* ignorar */
    }
  };

  return (
    <>
      {on && (
        <>
          <div className="nv-glow" aria-hidden="true" />
          <Lights />
          {!reducedMotion && <Snow />}
        </>
      )}
      <button
        type="button"
        className="nv-toggle"
        onClick={toggle}
        aria-pressed={on}
      >
        <span aria-hidden="true">🎄</span>
        {on ? "Quitar modo navideño" : "Activar modo navideño"}
      </button>
    </>
  );
}
