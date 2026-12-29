"use client";

import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Check, Download, Search, X } from "lucide-react";

/**
 * 1. Tab Pill Slide — Asymmetric leading-edge spring indicator.
 * The front edge accelerates ahead; the trailing edge catches up with a stretch-and-settle.
 */
export function SlidingNav<T extends string>({
  items,
  active,
  onChange,
}: {
  items: ReadonlyArray<readonly [T, string]>;
  active: T;
  onChange: (id: T) => void;
}) {
  const navRef = useRef<HTMLElement | null>(null);
  const btnRefs = useRef<Map<T, HTMLButtonElement>>(new Map());
  const prevLeftRef = useRef<number | null>(null);
  const [pill, setPill] = useState<{ left: number; right: number; dir: 1 | -1; ready: boolean }>({
    left: 0,
    right: 0,
    dir: 1,
    ready: false,
  });

  const measure = useCallback(() => {
    const nav = navRef.current;
    const btn = btnRefs.current.get(active);
    if (!nav || !btn) return;
    const left = btn.offsetLeft;
    const right = Math.max(0, nav.scrollWidth - (btn.offsetLeft + btn.offsetWidth));
    const prevLeft = prevLeftRef.current;
    const dir: 1 | -1 = prevLeft === null || left >= prevLeft ? 1 : -1;
    prevLeftRef.current = left;
    setPill({ left, right, dir, ready: prevLeft !== null });
  }, [active]);

  useLayoutEffect(() => {
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [measure]);

  const leadEase = "210ms cubic-bezier(0.22, 1, 0.36, 1)";
  const trailEase = "360ms cubic-bezier(0.32, 0.72, 0, 1) 45ms";

  return (
    <nav
      ref={navRef}
      aria-label="Workspace views"
      className="no-scrollbar relative order-3 flex w-full flex-nowrap justify-start overflow-x-auto rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-1 sm:order-2 sm:w-auto sm:justify-center"
    >
      <span
        aria-hidden="true"
        className="pointer-events-none absolute top-1 bottom-1 rounded-lg bg-[var(--bg-subtle)]"
        style={{
          left: pill.left,
          right: pill.right,
          opacity: pill.left === 0 && pill.right === 0 ? 0 : 1,
          transition: pill.ready
            ? pill.dir === 1
              ? `right ${leadEase}, left ${trailEase}`
              : `left ${leadEase}, right ${trailEase}`
            : "none",
        }}
      />
      {items.map(([id, label]) => {
        const isActive = active === id;
        return (
          <button
            key={id}
            ref={(el) => {
              if (el) btnRefs.current.set(id, el);
              else btnRefs.current.delete(id);
            }}
            onClick={() => onChange(id)}
            className="relative z-10 shrink-0 whitespace-nowrap rounded-lg px-3.5 py-1.5 text-[13px] font-medium transition-colors duration-150"
            style={{ color: isActive ? "var(--text-primary)" : "var(--text-muted)" }}
          >
            {label}
          </button>
        );
      })}
    </nav>
  );
}

/**
 * 2. Magnetic Button — Button leans subtly toward cursor while inner label moves farther.
 */
export function MagneticWrap({ children, disabled }: { children: ReactNode; disabled?: boolean }) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [offset, setOffset] = useState({ x: 0, y: 0, active: false });

  const handleMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (disabled || !ref.current) return;
    const rect = ref.current.getBoundingClientRect();
    const dx = (e.clientX - (rect.left + rect.width / 2)) / (rect.width / 2);
    const dy = (e.clientY - (rect.top + rect.height / 2)) / (rect.height / 2);
    setOffset({ x: Math.max(-1, Math.min(1, dx)), y: Math.max(-1, Math.min(1, dy)), active: true });
  };

  const reset = () => setOffset({ x: 0, y: 0, active: false });

  return (
    <div
      ref={ref}
      onPointerMove={handleMove}
      onPointerLeave={reset}
      className="inline-flex"
      style={{
        transform: `translate3d(${offset.x * 3.5}px, ${offset.y * 2.5}px, 0)`,
        transition: offset.active ? "transform 90ms ease-out" : "transform 340ms cubic-bezier(0.34, 1.56, 0.64, 1)",
      }}
    >
      <div
        className="inline-flex"
        style={{
          transform: `translate3d(${offset.x * 2.2}px, ${offset.y * 1.4}px, 0)`,
          transition: offset.active ? "transform 90ms ease-out" : "transform 380ms cubic-bezier(0.34, 1.56, 0.64, 1)",
        }}
      >
        {children}
      </div>
    </div>
  );
}

/**
 * 3. Button Tubeness — Morphs smoothly into a slim progress tube while running, then resolves back.
 */
export function MorphActionButton({
  loading,
  disabled,
  idleLabel,
  loadingLabel,
  onClick,
  className = "",
}: {
  loading?: boolean;
  disabled?: boolean;
  idleLabel: string;
  loadingLabel: string;
  onClick: () => void;
  className?: string;
}) {
  const prevLoading = useRef(false);
  const [doneFlash, setDoneFlash] = useState(false);

  useEffect(() => {
    if (prevLoading.current && !loading) {
      setDoneFlash(true);
      const t = window.setTimeout(() => setDoneFlash(false), 1100);
      return () => window.clearTimeout(t);
    }
    prevLoading.current = Boolean(loading);
  }, [loading]);

  return (
    <button
      disabled={disabled || loading}
      onClick={onClick}
      className={`btn-primary relative overflow-hidden transition-all duration-300 ease-out ${loading ? "tube-sheen !h-2.5 !min-w-[140px] !rounded-full !px-0" : ""} ${doneFlash ? "!bg-[var(--status-ok)] !text-[#09090b]" : ""} ${className}`}
      style={{ transitionTimingFunction: "cubic-bezier(0.22, 1, 0.36, 1)" }}
      aria-label={loading ? loadingLabel : idleLabel}
      aria-busy={loading}
    >
      <span className={`inline-flex items-center gap-1.5 transition-opacity duration-150 ${loading ? "opacity-0" : "opacity-100"}`}>
        {doneFlash ? (
          <>
            <Check className="check-settle h-3.5 w-3.5" />
            <span>Done</span>
          </>
        ) : (
          idleLabel
        )}
      </span>
    </button>
  );
}

/**
 * 4. Hold to Confirm — Press and hold to confirm Reset; releasing early resets smoothly.
 */
export function HoldConfirmButton({
  label = "Reset",
  holdLabel = "Hold to reset",
  durationMs = 850,
  disabled,
  onConfirm,
}: {
  label?: string;
  holdLabel?: string;
  durationMs?: number;
  disabled?: boolean;
  onConfirm: () => void;
}) {
  const [holding, setHolding] = useState(false);
  const [progress, setProgress] = useState(0);
  const rafRef = useRef<number | null>(null);
  const startRef = useRef<number>(0);
  const firedRef = useRef(false);

  const stopHold = useCallback(() => {
    setHolding(false);
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    setProgress(0);
  }, []);

  const beginHold = () => {
    if (disabled) return;
    firedRef.current = false;
    setHolding(true);
    startRef.current = performance.now();

    const tick = (now: number) => {
      const pct = Math.min(1, (now - startRef.current) / durationMs);
      setProgress(pct);
      if (pct >= 1) {
        firedRef.current = true;
        stopHold();
        onConfirm();
        return;
      }
      rafRef.current = requestAnimationFrame(tick);
    };
    rafRef.current = requestAnimationFrame(tick);
  };

  useEffect(() => () => {
    if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
  }, []);

  return (
    <button
      type="button"
      disabled={disabled}
      onPointerDown={beginHold}
      onPointerUp={stopHold}
      onPointerLeave={stopHold}
      onPointerCancel={stopHold}
      onKeyDown={(e) => {
        if ((e.key === " " || e.key === "Enter") && !e.repeat) beginHold();
      }}
      onKeyUp={(e) => {
        if (e.key === " " || e.key === "Enter") stopHold();
      }}
      title="Press and hold to reset"
      className="btn-outline relative select-none overflow-hidden"
      style={{
        borderColor: holding ? "rgba(248,113,113,0.5)" : undefined,
        color: holding ? "var(--text-primary)" : undefined,
      }}
    >
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-y-0 left-0 origin-left"
        style={{
          width: "100%",
          background: "var(--status-alert-soft)",
          transform: `scaleX(${progress})`,
          transition: holding ? "none" : "transform 220ms cubic-bezier(0.22, 1, 0.36, 1)",
        }}
      />
      <span className="relative z-10">{holding ? holdLabel : label}</span>
    </button>
  );
}

/**
 * 5. Glossy Tilt — Subtle pointer/drag-reactive tilt + specular sheen (calibrated for dark anodized craft).
 */
export function GlossCard({
  children,
  className = "",
  maxTilt = 1.6,
}: {
  children: ReactNode;
  className?: string;
  maxTilt?: number;
}) {
  const ref = useRef<HTMLElement | null>(null);
  const [state, setState] = useState({ rx: 0, ry: 0, gx: 50, gy: 50, active: false, boost: 1 });
  const downAtRef = useRef<number | null>(null);

  const onMove = (e: React.PointerEvent<HTMLElement>) => {
    if (!ref.current) return;
    const rect = ref.current.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width;
    const py = (e.clientY - rect.top) / rect.height;
    const holdBoost = downAtRef.current ? Math.min(2.2, 1 + (performance.now() - downAtRef.current) / 900) : 1;
    setState({
      rx: (0.5 - py) * 2 * maxTilt * holdBoost,
      ry: (px - 0.5) * 2 * maxTilt * holdBoost,
      gx: px * 100,
      gy: py * 100,
      active: true,
      boost: holdBoost,
    });
  };

  const reset = () => {
    downAtRef.current = null;
    setState((s) => ({ ...s, rx: 0, ry: 0, active: false, boost: 1 }));
  };

  return (
    <section
      ref={ref}
      onPointerDown={() => { downAtRef.current = performance.now(); }}
      onPointerUp={() => { downAtRef.current = null; }}
      onPointerMove={onMove}
      onPointerLeave={reset}
      className={`card gloss-card ${className}`}
      style={{
        transform: `perspective(1200px) rotateX(${state.rx}deg) rotateY(${state.ry}deg)`,
        transition: state.active ? "transform 110ms ease-out" : "transform 460ms cubic-bezier(0.22, 1, 0.36, 1)",
      }}
    >
      <div
        aria-hidden="true"
        className="gloss-sheen"
        style={{
          opacity: state.active ? 1 : 0,
          background: `radial-gradient(520px circle at ${state.gx}% ${state.gy}%, rgba(255,255,255,0.055), transparent 65%)`,
        }}
      />
      {children}
    </section>
  );
}

/**
 * 6. Origin Menu — Export popover emerges from exact click/trigger coordinates.
 */
export function OriginExportMenu({
  scanId,
  apiBase,
}: {
  scanId: string;
  apiBase: string;
}) {
  const [open, setOpen] = useState(false);
  const [origin, setOrigin] = useState("top right");
  const wrapRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const toggle = (e: React.MouseEvent<HTMLButtonElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const ox = Math.max(0, Math.min(100, ((e.clientX - rect.left) / Math.max(1, rect.width)) * 100));
    setOrigin(`${ox.toFixed(0)}% 0%`);
    setOpen((v) => !v);
  };

  return (
    <div ref={wrapRef} className="relative inline-flex justify-end">
      <button onClick={toggle} className="btn-outline h-8 px-3 text-[12px]" aria-expanded={open} aria-haspopup="menu">
        <Download className="mr-1.5 h-3.5 w-3.5" /> Export
      </button>
      {open && (
        <div
          role="menu"
          className="origin-popover absolute right-0 top-10 z-30 min-w-[200px] rounded-xl border border-[var(--border-control)] bg-[var(--bg-elevated)] p-1.5 shadow-2xl"
          style={{ transformOrigin: origin }}
        >
          {[
            { fmt: "pdf", label: "Audit PDF" },
            { fmt: "sarif", label: "SARIF report" },
            { fmt: "md", label: "Markdown summary" },
          ].map((item) => (
            <a
              key={item.fmt}
              role="menuitem"
              href={`${apiBase}/api/scans/${scanId}/export?format=${item.fmt}`}
              onClick={() => setOpen(false)}
              className="flex items-center justify-between gap-4 whitespace-nowrap rounded-lg px-3 py-2 text-[12.5px] font-medium text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
            >
              <span>{item.label}</span>
              <Download className="h-3 w-3 opacity-60" />
            </a>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * 7. Search Expand — Icon button smoothly morphs open into a full filter input.
 */
export function ExpandableSearch({
  value,
  onChange,
  placeholder = "Filter events",
}: {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
}) {
  const [expanded, setExpanded] = useState(Boolean(value));
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (expanded) {
      const t = window.setTimeout(() => inputRef.current?.focus(), 90);
      return () => window.clearTimeout(t);
    }
  }, [expanded]);

  const collapseIfEmpty = () => {
    if (!value.trim()) setExpanded(false);
  };

  return (
    <div
      className="relative flex h-8 items-center overflow-hidden rounded-lg border border-[var(--border-control)] bg-[var(--bg-canvas)] transition-[width,border-color] duration-300"
      style={{
        width: expanded ? 204 : 32,
        transitionTimingFunction: "cubic-bezier(0.22, 1, 0.36, 1)",
        borderColor: expanded ? "rgba(255,255,255,0.22)" : "var(--border-hairline)",
      }}
    >
      <button
        type="button"
        onClick={() => setExpanded(true)}
        aria-label="Open event filter"
        className="flex h-8 w-8 shrink-0 items-center justify-center text-[var(--text-muted)] transition-colors hover:text-[var(--text-primary)]"
      >
        <Search className="h-3.5 w-3.5" />
      </button>
      <input
        ref={inputRef}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onBlur={collapseIfEmpty}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            onChange("");
            setExpanded(false);
          }
        }}
        placeholder={placeholder}
        aria-label={placeholder}
        className="h-full min-w-0 flex-1 bg-transparent pr-7 text-[12px] text-[var(--text-primary)] outline-none transition-opacity duration-200"
        style={{ opacity: expanded ? 1 : 0, pointerEvents: expanded ? "auto" : "none" }}
      />
      {expanded && value && (
        <button
          type="button"
          onClick={() => {
            onChange("");
            inputRef.current?.focus();
          }}
          aria-label="Clear filter"
          className="absolute right-1.5 flex h-5 w-5 items-center justify-center rounded text-[var(--text-muted)] hover:text-[var(--text-primary)]"
        >
          <X className="h-3 w-3" />
        </button>
      )}
    </div>
  );
}

/**
 * 8. Skeleton Handoff — Shimmer block displayed while real content loads in behind it.
 */
export function SkeletonBlock({ className = "" }: { className?: string }) {
  return <div aria-hidden="true" className={`skeleton-shimmer rounded-lg ${className}`} />;
}
