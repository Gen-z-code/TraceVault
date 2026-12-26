import { motion } from "framer-motion";
import { FolderOpen, FolderPlus, HardDrive, ShieldCheck, WifiOff, X } from "lucide-react";
import { useState } from "react";
import { Button, Callout, Card, Field, Input, Modal } from "../components/ui";
import { api, errorMessage } from "../services/api";
import { pickFolder } from "../services/dialogs";
import { useApp } from "../stores/app";
import { relTime } from "../utils/format";

export function Welcome({ onDone }: { onDone: () => void }) {
  const status = useApp((s) => s.status);
  const [creating, setCreating] = useState(false);
  const [path, setPath] = useState("");
  const [name, setName] = useState("My Investigations");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const recent = status?.recent.recent_workspaces ?? [];

  const open = async (p: string) => {
    setBusy(true);
    setError(null);
    try {
      await api.workspaceOpen(p);
      onDone();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const create = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.workspaceCreate(path, name);
      setCreating(false);
      onDone();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="relative flex h-full items-center justify-center overflow-y-auto bg-bg p-8">
      <div aria-hidden="true" className="bg-grid pointer-events-none absolute inset-0 opacity-30 [mask-image:radial-gradient(ellipse_at_top,black_10%,transparent_65%)]" />
      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="relative w-full max-w-3xl">
        <div className="mb-8 flex items-center gap-4">
          <img src="/logo.svg" alt="" className="size-14" />
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">TraceVault</h1>
            <p className="text-[13px] text-muted">OSINT & Digital Investigation Toolkit · Investigate. Correlate. Preserve.</p>
          </div>
        </div>
        <div className="grid gap-4 md:grid-cols-2">
          <Card className="p-5">
            <FolderPlus className="size-5 text-accent" />
            <h2 className="mt-3 text-sm font-semibold">Create a workspace</h2>
            <p className="mt-1 text-xs text-muted leading-relaxed">A workspace is a folder holding the case database, the protected evidence vault, reports and backups. Choose an empty folder.</p>
            <Button className="mt-4" variant="primary" onClick={() => setCreating(true)}>
              New workspace
            </Button>
          </Card>
          <Card className="p-5">
            <FolderOpen className="size-5 text-cyan" />
            <h2 className="mt-3 text-sm font-semibold">Open a workspace</h2>
            <p className="mt-1 text-xs text-muted leading-relaxed">Open an existing TraceVault workspace folder, including one restored from a backup.</p>
            <Button
              className="mt-4"
              variant="outline"
              loading={busy && !creating}
              onClick={async () => {
                const p = await pickFolder("Open TraceVault workspace");
                if (p) await open(p);
              }}
            >
              Open folder…
            </Button>
          </Card>
        </div>
        {error && !creating && (
          <div className="mt-4">
            <Callout tone="danger">{error}</Callout>
          </div>
        )}
        {recent.length > 0 && (
          <Card className="mt-4">
            <div className="border-b border-line px-4 py-2.5 text-xs font-semibold text-fg-2">Recent workspaces</div>
            {recent.map((r) => (
              <div key={r.path} className="group flex items-center gap-3 border-b border-line/60 px-4 py-2.5 last:border-0 hover:bg-raised/50">
                <HardDrive className="size-4 text-muted" />
                <button className="min-w-0 flex-1 text-left" onClick={() => void open(r.path)}>
                  <div className="text-[13px]">{r.name || "Workspace"}</div>
                  <div className="mono truncate text-[11px] text-muted">{r.path}</div>
                </button>
                <span className="text-[11px] text-muted">{relTime(r.opened_at)}</span>
                <button className="invisible rounded p-1 text-muted hover:text-fg group-hover:visible" title="Remove from list" onClick={() => void api.workspaceForgetRecent(r.path).then(onDone)}>
                  <X className="size-3.5" />
                </button>
              </div>
            ))}
          </Card>
        )}
        <div className="mt-6 flex flex-wrap gap-x-6 gap-y-2 text-[11px] text-muted">
          <span className="flex items-center gap-1.5">
            <WifiOff className="size-3.5 text-accent" /> Fully offline — no network requests, telemetry or cloud services
          </span>
          <span className="flex items-center gap-1.5">
            <ShieldCheck className="size-3.5 text-accent" /> Original evidence files are never modified
          </span>
        </div>
      </motion.div>

      <Modal
        open={creating}
        onClose={() => setCreating(false)}
        title="Create workspace"
        description="The folder must be empty (or not yet exist)."
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreating(false)}>
              Cancel
            </Button>
            <Button variant="primary" disabled={!path || !name.trim()} loading={busy} onClick={create}>
              Create
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field label="Workspace name" required>
            <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} />
          </Field>
          <Field label="Folder" required hint="Tip: place the workspace on an encrypted drive (BitLocker, LUKS). The database itself is not encrypted in this version.">
            <div className="flex gap-2">
              <Input value={path} readOnly placeholder="Choose a folder…" className="mono text-[12px]" />
              <Button
                onClick={async () => {
                  const p = await pickFolder("Choose an empty folder for the workspace");
                  if (p) setPath(p);
                }}
              >
                Browse
              </Button>
            </div>
          </Field>
          {error && <Callout tone="danger">{error}</Callout>}
        </div>
      </Modal>
    </main>
  );
}
