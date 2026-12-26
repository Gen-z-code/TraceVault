import { AnimatePresence, motion } from "framer-motion";
import { CornerDownLeft, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ALL_NAV } from "../layouts/nav";
import { api } from "../services/api";
import { useApp } from "../stores/app";
import type { SearchHit } from "../types";
import { label, splitHighlights } from "../utils/format";
import { Highlighted, cn, useFocusTrap } from "./ui";

type Item = { key: string; title: string; sub: string; kind: "module" | "hit"; run: () => void; hit?: SearchHit };

/** Ctrl+K: jump to a module or search records (local FTS index only). */
export function CommandPalette() {
  const open = useApp((s) => s.paletteOpen);
  const setOpen = useApp((s) => s.setPaletteOpen);
  const setCaseId = useApp((s) => s.setCaseId);
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<SearchHit[]>([]);
  const [idx, setIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  useFocusTrap(open, panelRef, () => setOpen(false));

  useEffect(() => {
    if (open) {
      setQ("");
      setHits([]);
      setIdx(0);
    }
  }, [open]);

  useEffect(() => {
    if (!open || q.trim().length < 2) {
      setHits([]);
      return;
    }
    const t = setTimeout(() => {
      api.search(q, { limit: 12, include_archived: true }).then(setHits).catch(() => setHits([]));
    }, 140);
    return () => clearTimeout(t);
  }, [q, open]);

  const items: Item[] = useMemo(() => {
    const ql = q.toLowerCase();
    const mods = ALL_NAV.filter((n) => !ql || n.label.toLowerCase().includes(ql) || n.description.toLowerCase().includes(ql)).map<Item>((n) => ({
      key: n.path,
      title: n.label,
      sub: n.description,
      kind: "module",
      run: () => navigate(n.path),
    }));
    const hs = hits.map<Item>((h) => ({
      key: `${h.entity_type}:${h.entity_id}`,
      title: h.title,
      sub: `${label(h.entity_type)} · ${h.case_id}`,
      kind: "hit",
      hit: h,
      run: () => {
        if (h.case_id) setCaseId(h.case_id);
        navigate(routeFor(h));
      },
    }));
    return [...mods.slice(0, q ? 6 : 21), ...hs];
  }, [q, hits, navigate, setCaseId]);

  // Results count for screen readers, announced once typing pauses rather than on every keystroke.
  const countText = q.trim() ? (items.length ? `${items.length} result${items.length === 1 ? "" : "s"}` : "No matches") : "";
  const [status, setStatus] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setStatus(countText), 600);
    return () => clearTimeout(t);
  }, [countText]);

  const choose = (i: number) => {
    const it = items[i];
    if (!it) return;
    setOpen(false);
    it.run();
  };

  return (
    <AnimatePresence>
      {open && (
        <motion.div className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh]" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
          <div className="absolute inset-0 bg-black/50" onClick={() => setOpen(false)} aria-hidden="true" />
          <motion.div ref={panelRef} role="dialog" aria-modal="true" aria-label="Command palette" tabIndex={-1} initial={{ y: -8 }} animate={{ y: 0 }} className="relative w-full max-w-xl overflow-hidden rounded-xl border border-line-strong bg-panel shadow-2xl focus:outline-none">
            <div className="flex items-center gap-2 border-b border-line px-3">
              <Search className="size-4 text-muted" aria-hidden="true" />
              <input
                ref={inputRef}
                data-autofocus
                role="combobox"
                aria-expanded={items.length > 0}
                aria-controls="palette-results"
                aria-autocomplete="list"
                aria-activedescendant={items[idx] ? `palette-opt-${idx}` : undefined}
                value={q}
                onChange={(e) => {
                  setQ(e.target.value);
                  setIdx(0);
                }}
                onKeyDown={(e) => {
                  if (e.key === "ArrowDown") {
                    e.preventDefault();
                    setIdx((i) => Math.min(items.length - 1, i + 1));
                  }
                  if (e.key === "ArrowUp") {
                    e.preventDefault();
                    setIdx((i) => Math.max(0, i - 1));
                  }
                  if (e.key === "Enter") choose(idx);
                }}
                placeholder="Jump to a module, or search cases, evidence, findings, notes…"
                className="h-12 flex-1 bg-transparent text-sm outline-none placeholder:text-muted"
                aria-label="Jump to a module or search records"
              />
            </div>
            <div className="sr-only" role="status" aria-atomic="true">
              {status}
            </div>
            <div className="max-h-[420px] overflow-y-auto p-1.5" id="palette-results" role="listbox" aria-label="Results">
              {items.length === 0 && <div className="p-4 text-center text-xs text-muted">No matches.</div>}
              {items.map((it, i) => (
                <button
                  // Keyed by position so the element aria-activedescendant points at survives a new
                  // result list (NVDA announced "unknown" when it was replaced while typing).
                  key={i}
                  id={`palette-opt-${i}`}
                  role="option"
                  aria-selected={i === idx}
                  tabIndex={-1}
                  // Only a real pointer move selects: a resting pointer must not override the keyboard choice.
                  onMouseMove={() => i !== idx && setIdx(i)}
                  onClick={() => choose(i)}
                  className={cn("flex w-full items-start gap-3 rounded-md px-2.5 py-2 text-left", i === idx && "bg-raised")}
                >
                  <span className="sr-only">{it.kind === "module" ? "Module:" : "Record:"}</span>
                  <span aria-hidden="true" className={cn("mt-0.5 rounded px-1 text-[9px] font-semibold uppercase", it.kind === "module" ? "bg-accent-soft text-accent" : "bg-cyan/10 text-cyan")}>{it.kind === "module" ? "Go" : "Rec"}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[13px]">{it.title}</span>
                    <span className="block truncate text-[11px] text-muted">
                      {it.hit ? <Highlighted parts={splitHighlights(it.hit.snippet)} /> : it.sub}
                    </span>
                  </span>
                  {i === idx && <CornerDownLeft className="mt-1 size-3.5 text-muted" aria-hidden="true" />}
                </button>
              ))}
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

export function routeFor(h: { entity_type: string; entity_id: string; case_id: string }): string {
  switch (h.entity_type) {
    case "case":
      return `/cases/${h.entity_id}`;
    case "evidence":
      return `/evidence?id=${h.entity_id}`;
    case "metadata":
      return `/metadata?id=${h.entity_id}`;
    case "finding":
    case "source":
      return `/osint`;
    case "note":
      return `/notes?id=${h.entity_id}`;
    case "timeline":
      return `/timeline`;
    case "indicator":
      return `/ioc`;
    case "log_import":
      return `/logs?id=${h.entity_id}`;
    case "capture":
      return `/network?id=${h.entity_id}`;
    case "email":
      return `/email?id=${h.entity_id}`;
    case "document":
      return `/documents?id=${h.entity_id}`;
    case "android":
      return `/android?id=${h.entity_id}`;
    case "report":
      return `/reports`;
    default:
      return `/search`;
  }
}
