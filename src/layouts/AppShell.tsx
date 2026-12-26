import { AnimatePresence, motion } from "framer-motion";
import { Briefcase, ChevronDown, Command, FolderOpen, Loader2, Lock, Moon, Search, Sun, WifiOff, X, XCircle, CheckCircle2, AlertTriangle, Info } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { Button, ConfirmDialog, Progress, cn, focusMainHeading } from "../components/ui";
import { CommandPalette } from "../components/CommandPalette";
import { useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { useApp } from "../stores/app";
import { label } from "../utils/format";
import { NAV } from "./nav";

export function AppShell({ onThemeToggle, theme }: { onThemeToggle: () => void; theme: string }) {
  const status = useApp((s) => s.status);
  const setStatus = useApp((s) => s.setStatus);
  const setPaletteOpen = useApp((s) => s.setPaletteOpen);
  const location = useLocation();

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        // Not over another dialog: its focus trap owns the keyboard until it closes.
        if (!document.querySelector('[aria-modal="true"]')) setPaletteOpen(true);
      }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [setPaletteOpen]);

  return (
    <div className="flex h-full">
      <a href="#main-content" onClick={(e) => { e.preventDefault(); focusMainHeading(); }} className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[70] focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:text-[13px] focus:font-medium focus:text-accent-fg">
        Skip to main content
      </a>
      {/* The whole sidebar is the one "Modules" landmark, so its header and footer are not stray content. */}
      <nav className="flex w-[232px] shrink-0 flex-col border-r border-line bg-panel max-lg:w-14" aria-label="Modules">
        <div className="flex items-center gap-2.5 px-4 h-14 border-b border-line max-lg:justify-center max-lg:px-0">
          <img src="/logo.svg" alt="" className="size-7" />
          <div className="leading-tight max-lg:sr-only">
            <div className="text-[13px] font-semibold tracking-tight">TraceVault</div>
            <div className="text-[10px] text-muted truncate max-w-[150px]" title={status?.path ?? ""}>
              {status?.name || "Workspace"}
            </div>
          </div>
        </div>
        <div className="flex-1 overflow-y-auto px-2 py-3">
          {NAV.map((g) => (
            <div key={g.label} className="mb-3">
              <div id={`nav-group-${g.label}`} className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-muted max-lg:sr-only">
                {g.label}
              </div>
              <ul aria-labelledby={`nav-group-${g.label}`}>
              {g.items.map((it) => (
                <li key={it.path}>
                <NavLink
                  key={it.path}
                  to={it.path}
                  title={it.label}
                  className={({ isActive }) =>
                    cn(
                      "group relative flex items-center gap-2.5 rounded-md px-2 py-1.5 text-[13px] transition-colors max-lg:justify-center",
                      isActive || (it.path === "/cases" && location.pathname.startsWith("/cases")) ? "bg-accent-soft text-fg" : "text-fg-2 hover:bg-raised hover:text-fg",
                    )
                  }
                >
                  {({ isActive }) => (
                    <>
                      {isActive && <motion.span layoutId="nav-active" className="absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded bg-accent" />}
                      <it.icon className={cn("size-4 shrink-0", isActive ? "text-accent" : "text-muted group-hover:text-fg-2")} />
                      <span className="truncate max-lg:sr-only">{it.label}</span>
                    </>
                  )}
                </NavLink>
                </li>
              ))}
              </ul>
            </div>
          ))}
        </div>
        <div className="border-t border-line px-4 py-2.5 flex items-center gap-2 text-[11px] text-muted max-lg:flex-col max-lg:px-0">
          <span className="flex items-center gap-2" title="TraceVault makes no network requests">
            <WifiOff className="size-3.5 text-accent" aria-hidden="true" /> <span className="max-lg:sr-only">Offline · local only</span>
          </span>
          <CloseWorkspaceButton />
        </div>
      </nav>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 min-w-0 shrink-0 items-center gap-3 border-b border-line bg-panel/60 px-4">
          <CaseSwitcher />
          <button
            onClick={() => setPaletteOpen(true)}
            aria-keyshortcuts="Control+K"
            className="flex h-8 min-w-0 flex-1 max-w-sm items-center gap-2 rounded-md border border-line bg-panel-2 px-2.5 text-[13px] text-muted hover:border-line-strong"
          >
            <Search className="size-3.5" />
            <span className="flex-1 truncate text-left">Search or jump to…</span>
            <kbd className="flex items-center gap-0.5 rounded border border-line px-1 text-[10px]" aria-hidden="true">
              <Command className="size-2.5" />K
            </kbd>
          </button>
          <div className="ml-auto flex shrink-0 items-center gap-1">
            <JobsIndicator />
            <Button variant="ghost" size="icon" title={theme === "dark" ? "Light theme" : "Dark theme"} aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"} onClick={onThemeToggle}>
              {theme === "dark" ? <Sun className="size-4" /> : <Moon className="size-4" />}
            </Button>
            {status?.lock_enabled && status.has_lock_password && (
              <Button
                variant="ghost"
                size="icon"
                title="Lock now"
                aria-label="Lock now"
                onClick={async () => {
                  await api.lockNow();
                  setStatus(await api.workspaceStatus());
                }}
              >
                <Lock className="size-4" />
              </Button>
            )}
          </div>
        </header>
        <main id="main-content" tabIndex={-1} className="relative flex-1 overflow-y-auto focus:outline-none">
          <AnimatePresence mode="wait">
            <motion.div key={location.pathname} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.12 }} className="mx-auto max-w-[1480px] px-6 py-5">
              <Outlet />
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
      <CommandPalette />
      <Toasts />
      <RouteAnnouncer />
    </div>
  );
}

/** Announces the new page to screen readers after client-side navigation (the page itself does not reload). */
function RouteAnnouncer() {
  const location = useLocation();
  const [text, setText] = useState("");
  // Compare with the last announced path rather than skipping the "first" run: StrictMode runs
  // effects twice on mount, which made a first-run flag announce (and move focus) on page load.
  const lastPath = useRef(location.pathname);
  useEffect(() => {
    if (lastPath.current === location.pathname) return;
    lastPath.current = location.pathname;
    // PageHeader sets document.title once the new page has rendered.
    const t = setTimeout(() => {
      setText(document.title.replace(/ — TraceVault$/, ""));
      // If the focused control left with the old page, start keyboard users at the new page's heading.
      if (document.activeElement === document.body || !document.activeElement?.isConnected) focusMainHeading();
    }, 400);
    const clear = setTimeout(() => setText(""), 5000);
    return () => { clearTimeout(t); clearTimeout(clear); };
  }, [location.pathname]);
  return (
    <div className="sr-only" aria-live="polite" aria-atomic="true">
      {text ? `${text} page` : ""}
    </div>
  );
}

function CloseWorkspaceButton() {
  const setStatus = useApp((s) => s.setStatus);
  const setCaseId = useApp((s) => s.setCaseId);
  const running = useApp((s) => Object.values(s.jobs).filter((j) => j.status === "running" || j.status === "queued").length);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <>
      <button className="ml-auto rounded p-1 text-muted hover:bg-raised hover:text-fg max-lg:ml-0" title="Close workspace / switch workspace" aria-label="Close workspace" onClick={() => setOpen(true)}>
        <FolderOpen className="size-3.5" />
      </button>
      <ConfirmDialog
        open={open}
        title="Close workspace?"
        message={
          running > 0
            ? `${running} background job(s) are still running and will be cancelled. You can open this or another workspace from the welcome screen.`
            : "You will return to the welcome screen, where you can open this or another workspace."
        }
        confirmLabel="Close workspace"
        busy={busy}
        onClose={() => setOpen(false)}
        onConfirm={async () => {
          setBusy(true);
          try {
            const s = await api.workspaceClose();
            setCaseId(null);
            setStatus(s);
          } finally {
            setBusy(false);
            setOpen(false);
          }
        }}
      />
    </>
  );
}

function CaseSwitcher() {
  const caseId = useApp((s) => s.caseId);
  const setCaseId = useApp((s) => s.setCaseId);
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const { data: cases } = useQuery(() => api.caseList({ include_archived: true, sort: "updated" }), []);
  const current = useMemo(() => cases?.find((c) => c.id === caseId) ?? null, [cases, caseId]);
  useEffect(() => {
    if (cases && caseId && !current) setCaseId(null);
  }, [cases, caseId, current, setCaseId]);
  return (
    <div className="relative min-w-0 shrink">
      <button onClick={() => setOpen((v) => !v)} aria-haspopup="true" aria-expanded={open} className="flex h-8 max-w-[300px] min-w-0 items-center gap-2 rounded-md border border-line bg-panel-2 px-2.5 text-[13px] hover:border-line-strong">
        <Briefcase className="size-3.5 text-accent" aria-hidden="true" />
        {current ? (
          <span className="truncate">
            <span className="sr-only">Active case: </span>
            <span className="mono text-[11px] text-muted mr-1.5">{current.id}</span>
            {current.title}
          </span>
        ) : (
          <span className="text-muted">Select a case</span>
        )}
        <ChevronDown className="size-3.5 text-muted" />
      </button>
      {open && (
        <>
          <div className="fixed inset-0 z-30" onClick={() => setOpen(false)} />
          <div className="absolute left-0 top-9 z-40 w-[380px] rounded-lg border border-line-strong bg-panel p-1 shadow-xl max-h-[420px] overflow-y-auto" role="group" aria-label="Cases" onKeyDown={(e) => e.key === "Escape" && setOpen(false)}>
            {(cases ?? []).length === 0 && <div className="p-3 text-xs text-muted">No cases yet.</div>}
            {(cases ?? []).map((c) => (
              <button
                key={c.id}
                onClick={() => {
                  setCaseId(c.id);
                  setOpen(false);
                }}
                aria-current={c.id === caseId ? "true" : undefined}
                className={cn("flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[13px] hover:bg-raised", c.id === caseId && "bg-accent-soft")}
              >
                <span className="mono text-[11px] text-muted">{c.id}</span>
                <span className="truncate flex-1">{c.title}</span>
                <span className="text-[10px] text-muted">{label(c.status)}</span>
              </button>
            ))}
            <div className="border-t border-line mt-1 pt-1">
              <button
                onClick={() => {
                  setOpen(false);
                  navigate("/cases?new=1");
                }}
                className="w-full rounded-md px-2 py-1.5 text-left text-[13px] text-accent hover:bg-raised"
              >
                + New case
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

function JobsIndicator() {
  const jobs = useApp((s) => s.jobs);
  const clear = useApp((s) => s.clearFinishedJobs);
  const [open, setOpen] = useState(false);
  const list = Object.values(jobs);
  const running = list.filter((j) => j.status === "running" || j.status === "queued");
  if (list.length === 0) return null;
  return (
    <div className="relative">
      <Button variant="ghost" size="sm" onClick={() => setOpen((v) => !v)} title="Background jobs" aria-haspopup="true" aria-expanded={open}>
        {running.length > 0 ? <Loader2 className="size-3.5 animate-spin text-cyan" /> : <CheckCircle2 className="size-3.5 text-ok" />}
        <span className="text-xs">{running.length > 0 ? `${running.length} running` : "Jobs"}</span>
      </Button>
      {open && (
        <>
          <div className="fixed inset-0 z-30" onClick={() => setOpen(false)} />
          <div className="absolute right-0 top-9 z-40 w-[360px] rounded-lg border border-line-strong bg-panel shadow-xl" role="group" aria-label="Background jobs" onKeyDown={(e) => e.key === "Escape" && setOpen(false)}>
            <div className="flex items-center justify-between border-b border-line px-3 py-2">
              <span className="text-xs font-semibold">Background jobs</span>
              <Button size="sm" variant="ghost" onClick={clear}>
                Clear finished
              </Button>
            </div>
            <div className="max-h-80 overflow-y-auto p-2 space-y-2">
              {list
                .slice()
                .reverse()
                .map((j) => (
                  <div key={j.job_id} className="rounded-md border border-line p-2">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-medium">{label(j.job_type)}</span>
                      <span className={cn("text-[11px]", j.status === "failed" ? "text-danger" : j.status === "completed" ? "text-ok" : "text-muted")}>{label(j.status)}</span>
                    </div>
                    <div className="mt-1 truncate text-[11px] text-muted" title={j.message}>
                      {j.message}
                    </div>
                    {(j.status === "running" || j.status === "queued") && (
                      <div className="mt-1.5 flex items-center gap-2">
                        <Progress value={j.progress} />
                        <button className="text-muted hover:text-danger" title="Cancel" aria-label={`Cancel ${label(j.job_type)}`} onClick={() => void api.jobCancel(j.job_id)}>
                          <XCircle className="size-3.5" />
                        </button>
                      </div>
                    )}
                  </div>
                ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

function Toasts() {
  const toasts = useApp((s) => s.toasts);
  const dismiss = useApp((s) => s.dismissToast);
  return (
    <>
    {/* Screen readers get the message text from these regions; the visual stack is not a live region,
        because NVDA read only the dismiss button of each added toast. */}
    <ToastAnnouncer />
    <div className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-[380px] flex-col gap-2">
      <AnimatePresence>
        {toasts.map((t) => (
          <motion.div
            key={t.id}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, x: 20 }}
            className={cn(
              "pointer-events-auto flex items-start gap-2.5 rounded-lg border bg-panel px-3 py-2.5 text-[13px] shadow-xl",
              t.kind === "ok" && "border-ok/30",
              t.kind === "error" && "border-danger/40",
              t.kind === "warn" && "border-warn/40",
              t.kind === "info" && "border-line-strong",
            )}
          >
            {t.kind === "ok" && <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" />}
            {t.kind === "error" && <XCircle className="mt-0.5 size-4 shrink-0 text-danger" />}
            {t.kind === "warn" && <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />}
            {t.kind === "info" && <Info className="mt-0.5 size-4 shrink-0 text-info" />}
            <span className="flex-1 leading-snug break-words">{t.text}</span>
            <button className="text-muted hover:text-fg" onClick={() => dismiss(t.id)} aria-label="Dismiss notification">
              <X className="size-3.5" />
            </button>
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
    </>
  );
}

/** Announces each new toast once: errors assertively, the rest politely. */
function ToastAnnouncer() {
  const toasts = useApp((s) => s.toasts);
  const [polite, setPolite] = useState("");
  const [assertive, setAssertive] = useState("");
  const lastId = useRef(0);
  useEffect(() => {
    const fresh = toasts.filter((t) => t.id > lastId.current);
    if (!fresh.length) return;
    lastId.current = fresh[fresh.length - 1].id;
    const errors = fresh.filter((t) => t.kind === "error").map((t) => t.text).join(". ");
    const others = fresh.filter((t) => t.kind !== "error").map((t) => t.text).join(". ");
    // Clear first so a repeated identical message is announced again.
    // Cleared again after a while so stale text does not linger at the end of the browse-mode document.
    if (errors) { setAssertive(""); setTimeout(() => setAssertive(`Error: ${errors}`), 60); setTimeout(() => setAssertive(""), 10000); }
    if (others) { setPolite(""); setTimeout(() => setPolite(others), 60); setTimeout(() => setPolite(""), 6000); }
  }, [toasts]);
  return (
    <>
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">{polite}</div>
      <div className="sr-only" role="alert" aria-live="assertive" aria-atomic="true">{assertive}</div>
    </>
  );
}
