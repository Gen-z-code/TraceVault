// Shared UI primitives (shadcn-style API, Tailwind tokens from styles/index.css).
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import { AnimatePresence, motion } from "framer-motion";
import { Check, Copy, Loader2, X } from "lucide-react";
import React, { useEffect, useId, useRef, useState } from "react";
import { label as fmtLabel } from "../utils/format";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

// ------------------------------------------------------------ Button

type ButtonProps = React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger" | "outline";
  size?: "sm" | "md" | "icon";
  loading?: boolean;
  icon?: React.ReactNode;
};

export function Button({ variant = "secondary", size = "md", loading, icon, className, children, disabled, onClick, ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      // While loading the button stays focusable (aria-disabled, clicks ignored): a real `disabled`
      // drops keyboard focus to <body>, which a screen reader user then has to recover from.
      disabled={disabled}
      aria-disabled={loading || undefined}
      onClick={loading ? (e) => e.preventDefault() : onClick}
      aria-label={size === "icon" && !rest["aria-label"] ? rest.title : undefined}
      aria-busy={loading || undefined}
      className={cn(
        "inline-flex items-center justify-center gap-1.5 rounded-md font-medium whitespace-nowrap transition-colors select-none disabled:opacity-50 disabled:pointer-events-none aria-disabled:opacity-50 aria-disabled:cursor-wait",
        size === "sm" && "h-7 px-2.5 text-xs",
        size === "md" && "h-8 px-3 text-[13px]",
        size === "icon" && "h-8 w-8",
        variant === "primary" && "bg-accent text-accent-fg hover:brightness-110 shadow-sm",
        variant === "secondary" && "bg-raised text-fg hover:bg-line border border-line",
        variant === "outline" && "border border-line-strong text-fg hover:bg-raised",
        variant === "ghost" && "text-fg-2 hover:bg-raised hover:text-fg",
        variant === "danger" && "bg-danger/15 text-danger border border-danger/30 hover:bg-danger/25",
        className,
      )}
      {...rest}
    >
      {loading ? <Loader2 className="size-3.5 animate-spin" /> : icon}
      {children}
    </button>
  );
}

// ------------------------------------------------------------ Form controls

const fieldBase = "w-full rounded-md border border-line bg-panel-2 px-2.5 text-[13px] text-fg placeholder:text-muted focus:border-cyan focus:outline-none disabled:opacity-60";

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(function Input({ className, ...rest }, ref) {
  return <input ref={ref} className={cn(fieldBase, "h-8", className)} {...rest} />;
});

export const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(function Textarea({ className, ...rest }, ref) {
  return <textarea ref={ref} className={cn(fieldBase, "py-1.5 min-h-[72px] leading-relaxed", className)} {...rest} />;
});

type SelectProps = Omit<React.SelectHTMLAttributes<HTMLSelectElement>, "onChange"> & {
  options: (string | { value: string; label: string })[];
  onChange: (v: string) => void;
  placeholder?: string;
};

export function Select({ options, onChange, className, placeholder, ...rest }: SelectProps) {
  return (
    <select className={cn(fieldBase, "h-8 pr-7", className)} onChange={(e) => onChange(e.target.value)} {...rest}>
      {placeholder !== undefined && <option value="">{placeholder}</option>}
      {options.map((o) => {
        const v = typeof o === "string" ? o : o.value;
        const l = typeof o === "string" ? fmtLabel(o) : o.label;
        return (
          <option key={v} value={v}>
            {l}
          </option>
        );
      })}
    </select>
  );
}

/** A labelled form control. For a single Input/Select/Textarea child the label, hint and required state are wired with
 * `htmlFor`, `aria-describedby` and `aria-required`; other children fall back to an enclosing <label>. */
export function Field({ label, hint, children, className, required }: { label: string; hint?: React.ReactNode; children: React.ReactNode; className?: string; required?: boolean }) {
  const id = useId();
  const marker = required && (
    <>
      <span className="text-danger" aria-hidden="true">
        {" "}
        *
      </span>
    </>
  );
  const child = React.Children.only(children) as React.ReactElement<Record<string, unknown>>;
  const wireable = React.isValidElement(child) && (child.type === Input || child.type === Textarea || child.type === Select || child.type === "input" || child.type === "select" || child.type === "textarea");
  if (wireable) {
    const controlId = (child.props.id as string | undefined) ?? `${id}-control`;
    const hintId = hint ? `${id}-hint` : undefined;
    return (
      <div className={cn("flex flex-col gap-1", className)}>
        <label htmlFor={controlId} className="text-xs font-medium text-fg-2">
          {label}
          {marker}
        </label>
        {React.cloneElement(child, {
          id: controlId,
          "aria-describedby": [child.props["aria-describedby"], hintId].filter(Boolean).join(" ") || undefined,
          "aria-required": required || child.props["aria-required"] || undefined,
        })}
        {hint && (
          <span id={hintId} className="text-[11px] text-muted leading-snug">
            {hint}
          </span>
        )}
      </div>
    );
  }
  return (
    <label className={cn("flex flex-col gap-1", className)}>
      <span className="text-xs font-medium text-fg-2">
        {label}
        {marker}
      </span>
      {children}
      {hint && <span className="text-[11px] text-muted leading-snug">{hint}</span>}
    </label>
  );
}

export function Switch({ checked, onChange, label, hint }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint?: string }) {
  return (
    <label className="flex items-start gap-3 cursor-pointer py-1">
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={cn("mt-0.5 relative h-4.5 w-8 shrink-0 rounded-full transition-colors", checked ? "bg-accent" : "bg-line-strong")}
      >
        <span className={cn("absolute top-0.5 size-3.5 rounded-full bg-white transition-all", checked ? "left-4" : "left-0.5")} />
      </button>
      <span className="flex flex-col">
        <span className="text-[13px] text-fg">{label}</span>
        {hint && <span className="text-[11px] text-muted">{hint}</span>}
      </span>
    </label>
  );
}

// ------------------------------------------------------------ Surfaces

export function Card({ className, children, ...rest }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cn("rounded-lg border border-line bg-panel", className)} {...rest}>
      {children}
    </div>
  );
}

export function CardHeader({ title, description, actions, icon }: { title: React.ReactNode; description?: React.ReactNode; actions?: React.ReactNode; icon?: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 border-b border-line px-4 py-3">
      <div className="flex items-start gap-2.5 min-w-0">
        {icon && <span className="mt-0.5 text-muted">{icon}</span>}
        <div className="min-w-0">
          <h2 className="text-[13px] font-semibold text-fg">{title}</h2>
          {description && <p className="text-xs text-muted mt-0.5">{description}</p>}
        </div>
      </div>
      {actions && <div className="flex items-center gap-1.5 shrink-0">{actions}</div>}
    </div>
  );
}

export function PageHeader({ title, description, actions, icon }: { title: string; description?: React.ReactNode; actions?: React.ReactNode; icon?: React.ReactNode }) {
  useEffect(() => {
    document.title = `${title} — TraceVault`;
  }, [title]);
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 mb-5">
      <div className="flex items-center gap-3 min-w-0">
        {icon && <div className="grid size-9 place-items-center rounded-lg bg-accent-soft text-accent" aria-hidden="true">{icon}</div>}
        <div className="min-w-0">
          <h1 className="text-lg font-semibold tracking-tight text-fg">{title}</h1>
          {description && <p className="text-[13px] text-muted mt-0.5">{description}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

// ------------------------------------------------------------ Badges

type Tone = "neutral" | "ok" | "warn" | "danger" | "info" | "accent" | "cyan";

export function Badge({ tone = "neutral", children, className, title }: { tone?: Tone; children: React.ReactNode; className?: string; title?: string }) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium leading-none whitespace-nowrap border",
        tone === "neutral" && "bg-raised text-fg-2 border-line",
        tone === "ok" && "bg-ok/10 text-ok border-ok/25",
        tone === "warn" && "bg-warn/10 text-warn border-warn/25",
        tone === "danger" && "bg-danger/10 text-danger border-danger/25",
        tone === "info" && "bg-info/10 text-info border-info/25",
        tone === "accent" && "bg-accent-soft text-accent border-accent/25",
        tone === "cyan" && "bg-cyan/10 text-cyan border-cyan/25",
        className,
      )}
    >
      {children}
    </span>
  );
}

const TONES: Record<string, Tone> = {
  verified: "ok", pass: "ok", ok: "ok", completed: "ok", exact: "ok", verified_fact: "ok", high_confidence: "ok", evidence: "ok", valid: "ok", match: "ok",
  unverified: "neutral", observation: "info", info: "info", running: "cyan", queued: "neutral", approximate: "info",
  failed: "danger", fail: "danger", missing: "danger", mismatch: "danger", high: "danger", critical: "danger", conflicting: "warn", broken: "danger",
  medium: "warn", warn: "warn", uncertain: "warn", hypothesis: "warn", cancelled: "neutral", low: "neutral", not_found: "neutral",
  open: "cyan", active: "accent", on_hold: "warn", closed: "neutral", archived: "neutral",
};

export function StatusBadge({ value, title }: { value: string | null | undefined; title?: string }) {
  if (!value) return <Badge>—</Badge>;
  return (
    <Badge tone={TONES[value] ?? "neutral"} title={title}>
      {fmtLabel(value)}
    </Badge>
  );
}

// ------------------------------------------------------------ Feedback

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn("size-4 animate-spin text-muted", className)} />;
}

export function Loading({ text = "Loading…" }: { text?: string }) {
  return (
    <div className="flex items-center gap-2 p-6 text-[13px] text-muted" role="status">
      <Spinner /> {text}
    </div>
  );
}

export function EmptyState({ icon, title, description, action }: { icon?: React.ReactNode; title: string; description?: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
      {icon && <div className="mb-1 grid size-11 place-items-center rounded-xl bg-raised text-muted">{icon}</div>}
      <p className="text-[13px] font-medium text-fg">{title}</p>
      {description && <p className="max-w-md text-xs text-muted leading-relaxed">{description}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorBox({ error, onRetry }: { error: string; onRetry?: () => void }) {
  return (
    <div className="m-4 rounded-md border border-danger/30 bg-danger/10 px-3 py-2.5 text-[13px] text-danger flex items-start justify-between gap-3" role="alert">
      <span className="leading-relaxed">{error}</span>
      {onRetry && (
        <Button size="sm" variant="ghost" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function Callout({ tone = "info", title, children, icon }: { tone?: "info" | "warn" | "danger" | "ok"; title?: string; children: React.ReactNode; icon?: React.ReactNode }) {
  return (
    <div
      className={cn(
        "rounded-md border px-3 py-2.5 text-xs leading-relaxed flex gap-2.5",
        tone === "info" && "border-info/25 bg-info/5 text-fg-2",
        tone === "warn" && "border-warn/30 bg-warn/5 text-fg-2",
        tone === "danger" && "border-danger/30 bg-danger/5 text-fg-2",
        tone === "ok" && "border-ok/30 bg-ok/5 text-fg-2",
      )}
    >
      {icon && <span className={cn("mt-px shrink-0", tone === "info" && "text-info", tone === "warn" && "text-warn", tone === "danger" && "text-danger", tone === "ok" && "text-ok")}>{icon}</span>}
      <div>
        {title && <div className="font-semibold text-fg mb-0.5">{title}</div>}
        {children}
      </div>
    </div>
  );
}

export function Progress({ value, className }: { value: number; className?: string }) {
  return (
    <div className={cn("h-1.5 w-full overflow-hidden rounded-full bg-line", className)}>
      <div className="h-full rounded-full bg-gradient-to-r from-accent to-cyan transition-[width] duration-300" style={{ width: `${Math.max(2, Math.min(100, value * 100))}%` }} />
    </div>
  );
}

// ------------------------------------------------------------ Data display

export function KV({ items, className }: { items: [string, React.ReactNode][]; className?: string }) {
  return (
    <dl className={cn("grid grid-cols-[minmax(120px,max-content)_1fr] gap-x-4 gap-y-1.5 text-[13px]", className)}>
      {items.map(([k, v]) => (
        <React.Fragment key={k}>
          <dt className="text-muted">{k}</dt>
          <dd className="text-fg min-w-0 break-words">{v === "" || v == null ? <span className="text-muted">—</span> : v}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}

export function CopyButton({ value, className }: { value: string; className?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      title="Copy"
      aria-label={done ? "Copied" : "Copy to clipboard"}
      className={cn("inline-grid size-5 place-items-center rounded text-muted hover:text-fg hover:bg-raised", className)}
      onClick={(e) => {
        e.stopPropagation();
        void navigator.clipboard?.writeText(value).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1200);
        });
      }}
    >
      {done ? <Check className="size-3 text-ok" /> : <Copy className="size-3" />}
    </button>
  );
}

export function Mono({ children, copy, className, wrap = true }: { children: string; copy?: boolean; className?: string; wrap?: boolean }) {
  return (
    <span className={cn("mono inline-flex items-start gap-1 text-[12px] text-fg-2", wrap ? "break-all" : "truncate", className)}>
      <span className={wrap ? "" : "truncate"}>{children}</span>
      {copy && <CopyButton value={children} />}
    </span>
  );
}

export function Table({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("overflow-auto", className)}>
      <table className="w-full border-collapse text-[12.5px]">{children}</table>
    </div>
  );
}

export function Th({ children, className }: { children?: React.ReactNode; className?: string }) {
  return <th scope="col" className={cn("sticky top-0 z-[1] bg-panel-2 border-b border-line px-3 py-2 text-left text-[11px] font-semibold uppercase tracking-wide text-muted whitespace-nowrap", className)}>{children ?? <span className="sr-only">Actions</span>}</th>;
}

export function Td({ children, className, ...rest }: React.TdHTMLAttributes<HTMLTableCellElement>) {
  return (
    <td className={cn("border-b border-line/70 px-3 py-2 align-top text-fg", className)} {...rest}>
      {children}
    </td>
  );
}

export function Tr({ children, className, onClick, active }: { children: React.ReactNode; className?: string; onClick?: () => void; active?: boolean }) {
  const ref = useRef<HTMLTableRowElement>(null);
  // A focusable row is announced by its accessible name; without one, screen readers say only "row".
  // Use the visible cell text (refreshed after each render) as the name.
  useEffect(() => {
    const el = ref.current;
    if (!el || !onClick) return;
    const text = [...el.cells].map((c) => (c.innerText || "").replace(/\s+/g, " ").trim()).filter(Boolean).join(", ");
    if (el.getAttribute("aria-label") !== text.slice(0, 250)) el.setAttribute("aria-label", text.slice(0, 250));
  });
  return (
    <tr
      ref={ref}
      onClick={onClick}
      tabIndex={onClick ? 0 : undefined}
      aria-current={onClick && active ? "true" : undefined}
      onKeyDown={
        onClick
          ? (e) => {
              if ((e.key === "Enter" || e.key === " ") && e.target === e.currentTarget) {
                e.preventDefault();
                onClick();
              }
            }
          : undefined
      }
      className={cn(onClick && "cursor-pointer hover:bg-raised/60 focus-visible:bg-raised/60", active && "bg-accent-soft", className)}
    >
      {children}
    </tr>
  );
}

export function Stat({ label, value, sub, icon, tone }: { label: string; value: React.ReactNode; sub?: React.ReactNode; icon?: React.ReactNode; tone?: "ok" | "warn" | "danger" }) {
  return (
    <Card className="p-4">
      <div className="flex items-center justify-between text-muted">
        <span className="text-xs font-medium">{label}</span>
        {icon}
      </div>
      <div className={cn("mt-2 text-2xl font-semibold tracking-tight tabular-nums", tone === "ok" && "text-ok", tone === "warn" && "text-warn", tone === "danger" && "text-danger")}>{value}</div>
      {sub && <div className="mt-1 text-[11px] text-muted">{sub}</div>}
    </Card>
  );
}

// ------------------------------------------------------------ Charts

/** A chart exposed to assistive technology as one image with a text summary of its data. */
export function ChartFigure({ summary, className, children }: { summary: string; className?: string; children: React.ReactNode }) {
  return (
    <div role="img" aria-label={summary} className={className}>
      {children}
    </div>
  );
}

/** "Title: a 3, b 5, …" for ChartFigure; long series are cut after `max` entries. */
export function chartSummary(title: string, rows: [string | number, number][], unit = "", max = 24): string {
  if (rows.length === 0) return `${title}: no data.`;
  const shown = rows.slice(0, max).map(([k, n]) => `${k}: ${n.toLocaleString()}${unit}`);
  return `${title}. ${shown.join(", ")}${rows.length > max ? `, and ${rows.length - max} more` : ""}.`;
}

// ------------------------------------------------------------ Tabs

export function Tabs<T extends string>({ tabs, value, onChange, className }: { tabs: { id: T; label: React.ReactNode; count?: number }[]; value: T; onChange: (t: T) => void; className?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  // WAI-ARIA tabs pattern: one tab stop; arrow keys, Home and End move between tabs.
  const onKeyDown = (e: React.KeyboardEvent) => {
    const i = tabs.findIndex((t) => t.id === value);
    const next = e.key === "ArrowRight" ? (i + 1) % tabs.length : e.key === "ArrowLeft" ? (i - 1 + tabs.length) % tabs.length : e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : -1;
    if (next < 0) return;
    e.preventDefault();
    onChange(tabs[next].id);
    ref.current?.querySelectorAll<HTMLButtonElement>('[role="tab"]')[next]?.focus();
  };
  return (
    <div ref={ref} className={cn("flex items-center gap-0.5 border-b border-line overflow-x-auto overflow-y-hidden [scrollbar-width:none]", className)} role="tablist" onKeyDown={onKeyDown}>
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={value === t.id}
          tabIndex={value === t.id ? 0 : -1}
          onClick={() => onChange(t.id)}
          className={cn("relative px-3 py-2 text-[13px] whitespace-nowrap transition-colors", value === t.id ? "text-fg font-medium" : "text-muted hover:text-fg-2")}
        >
          {t.label}
          {t.count !== undefined && <span className="ml-1.5 rounded bg-raised px-1 text-[10px] text-muted">{t.count}</span>}
          {value === t.id && <motion.span layoutId={`tab-${tabs.map((x) => x.id).join("")}`} className="absolute inset-x-1 -bottom-px h-0.5 rounded bg-accent" />}
        </button>
      ))}
    </div>
  );
}

// ------------------------------------------------------------ Modal

/** Move focus to the page's h1 (or the main region): a screen reader then reads the heading, not the whole page. */
export function focusMainHeading() {
  const main = document.getElementById("main-content");
  const h1 = main?.querySelector<HTMLElement>("h1");
  if (h1) {
    h1.tabIndex = -1;
    h1.focus();
  } else main?.focus();
}

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

// Open traps, innermost last: only the top one handles Tab and Escape.
const trapStack: symbol[] = [];
// The last element focused outside any modal, so focus can return there when a dialog closes.
// (A dialog's own autofocus runs before its effects, so the element cannot be read at open time.)
let lastFocusOutside: HTMLElement | null = null;
if (typeof document !== "undefined") {
  document.addEventListener("focusin", (e) => {
    const t = e.target as HTMLElement | null;
    if (t && !t.closest('[aria-modal="true"]')) lastFocusOutside = t;
  });
}

/** Keep keyboard focus inside `container` while active; focus the first control on open and restore focus on close. */
export function useFocusTrap(active: boolean, container: React.RefObject<HTMLElement | null>, onEscape?: () => void) {
  const escRef = useRef(onEscape);
  escRef.current = onEscape;
  useEffect(() => {
    if (!active) return;
    const me = Symbol("trap");
    trapStack.push(me);
    const previous = lastFocusOutside;
    const focusFirst = () => {
      const el = container.current;
      if (!el || el.contains(document.activeElement)) return;
      const first = el.querySelector<HTMLElement>("[data-autofocus]") ?? [...el.querySelectorAll<HTMLElement>(FOCUSABLE)].find((n) => !n.hasAttribute("data-dialog-close"));
      (first ?? el).focus();
    };
    const t = setTimeout(focusFirst, 0);
    const onKey = (e: KeyboardEvent) => {
      const el = container.current;
      if (!el || trapStack[trapStack.length - 1] !== me) return;
      if (e.key === "Escape" && escRef.current) {
        e.stopPropagation();
        escRef.current();
        return;
      }
      if (e.key !== "Tab") return;
      const items = [...el.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((n) => n.tabIndex >= 0 && (n.offsetParent !== null || n === document.activeElement));
      if (items.length === 0) {
        e.preventDefault();
        el.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (!el.contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
      } else if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => {
      clearTimeout(t);
      document.removeEventListener("keydown", onKey, true);
      trapStack.splice(trapStack.indexOf(me), 1);
      if (previous && document.contains(previous)) previous.focus();
      else focusMainHeading();
    };
  }, [active, container]);
}

export function Modal({ open, onClose, title, description, children, footer, width = "max-w-lg" }: { open: boolean; onClose: () => void; title: string; description?: React.ReactNode; children: React.ReactNode; footer?: React.ReactNode; width?: string }) {
  const panel = useRef<HTMLDivElement>(null);
  const id = useId();
  useFocusTrap(open, panel, onClose);
  return (
    <AnimatePresence>
      {open && (
        <motion.div className="fixed inset-0 z-50 flex items-center justify-center p-6" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
          <div className="absolute inset-0 bg-black/60 backdrop-blur-[2px]" onClick={onClose} aria-hidden="true" />
          <motion.div
            ref={panel}
            role="dialog"
            aria-modal="true"
            aria-labelledby={`${id}-title`}
            aria-describedby={description ? `${id}-desc` : undefined}
            tabIndex={-1}
            className={cn("relative w-full rounded-xl border border-line-strong bg-panel shadow-2xl flex flex-col max-h-[88vh] focus:outline-none", width)}
            initial={{ y: 12, scale: 0.98 }}
            animate={{ y: 0, scale: 1 }}
            exit={{ y: 8, scale: 0.98 }}
            transition={{ duration: 0.16 }}
          >
            <div className="flex items-start justify-between gap-4 border-b border-line px-5 py-3.5">
              <div>
                <h2 id={`${id}-title`} className="text-sm font-semibold">
                  {title}
                </h2>
                {description && (
                  <p id={`${id}-desc`} className="mt-0.5 text-xs text-muted">
                    {description}
                  </p>
                )}
              </div>
              <button type="button" className="rounded p-1 text-muted hover:bg-raised hover:text-fg" onClick={onClose} aria-label="Close dialog" data-dialog-close>
                <X className="size-4" />
              </button>
            </div>
            <div className="overflow-y-auto px-5 py-4">{children}</div>
            {footer && <div className="flex justify-end gap-2 border-t border-line px-5 py-3">{footer}</div>}
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

export function ConfirmDialog({ open, title, message, confirmLabel = "Confirm", danger, onConfirm, onClose, busy }: { open: boolean; title: string; message: React.ReactNode; confirmLabel?: string; danger?: boolean; onConfirm: () => void; onClose: () => void; busy?: boolean }) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant={danger ? "danger" : "primary"} onClick={onConfirm} loading={busy}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="text-[13px] text-fg-2 leading-relaxed">{message}</div>
    </Modal>
  );
}

/** Render text with FTS highlight markers, without HTML. */
export function Highlighted({ parts }: { parts: { text: string; hit: boolean }[] }) {
  return (
    <>
      {parts.map((p, i) =>
        p.hit ? (
          <mark key={i} className="hl-mark">
            {p.text}
          </mark>
        ) : (
          <React.Fragment key={i}>{p.text}</React.Fragment>
        ),
      )}
    </>
  );
}

export function Toolbar({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn("flex flex-wrap items-center gap-2 px-4 py-2.5 border-b border-line", className)}>{children}</div>;
}
