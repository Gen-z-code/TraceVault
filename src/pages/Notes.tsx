import { CheckSquare, History, NotebookPen, Pin, Plus, Save, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { CaseGate } from "../components/CaseGate";
import { SafeMarkdown } from "../components/SafeMarkdown";
import { routeFor } from "../components/CommandPalette";
import { Badge, Button, Card, ConfirmDialog, EmptyState, Input, Loading, Modal, PageHeader, Select, Textarea, Toolbar, cn } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api, errorMessage } from "../services/api";
import { useApp } from "../stores/app";
import type { Case, Note } from "../types";
import { NOTE_TYPES } from "../utils/constants";
import { formatTs, label, parseTags, relTime } from "../utils/format";
import { Link, useSearchParams } from "react-router-dom";

export default function NotesPage() {
  return <CaseGate>{(c) => <NotesView c={c} />}</CaseGate>;
}

function NotesView({ c }: { c: Case }) {
  const [query, setQuery] = useState("");
  const [type, setType] = useState("");
  const [params] = useSearchParams();
  const [selected, setSelected] = useState<string | null>(params.get("id"));
  const { busy, run } = useAction();
  const { data: notes, loading } = useQuery(() => api.noteList(c.id, type, query), [c.id, type, query]);
  useEffect(() => {
    if (!selected && notes?.length) setSelected(notes[0].id);
  }, [notes, selected]);
  const archived = c.status === "archived";

  return (
    <>
      <PageHeader
        icon={<NotebookPen className="size-4.5" />}
        title="Notes & Research"
        description="Markdown notes with version history. Mention IDs such as EV-…, F-… or IOC-… to create backlinks. Raw HTML is not rendered, links are not clickable and remote images are never loaded."
        actions={
          <Button
            variant="primary"
            icon={<Plus className="size-3.5" />}
            disabled={archived}
            loading={busy === "new"}
            onClick={async () => {
              const n = await run("new", () => api.noteCreate({ case_id: c.id, title: "Untitled note", body_md: "", note_type: "note", pinned: false, tags: [], explicit: true }));
              if (n) setSelected(n.id);
            }}
          >
            New note
          </Button>
        }
      />
      <div className="grid gap-4 xl:grid-cols-[280px_minmax(0,1fr)]">
        <Card className="h-fit">
          <Toolbar className="flex-col items-stretch">
            <Input placeholder="Search notes…" value={query} onChange={(e) => setQuery(e.target.value)} />
            <Select aria-label="Filter by note type" value={type} onChange={setType} options={NOTE_TYPES} placeholder="All types" />
          </Toolbar>
          <div className="max-h-[calc(100vh-320px)] overflow-y-auto">
            {loading && !notes ? (
              <Loading />
            ) : !notes?.length ? (
              <EmptyState title="No notes" />
            ) : (
              notes.map((n) => (
                <button key={n.id} type="button" onClick={() => setSelected(n.id)} className={cn("block w-full border-t border-line px-3 py-2 text-left hover:bg-raised", n.id === selected && "bg-accent-soft")}>
                  <div className="flex items-center gap-1.5">
                    {n.pinned && <Pin className="size-3 shrink-0 text-accent" />}
                    <span className="truncate text-[12.5px] font-medium">{n.title}</span>
                  </div>
                  <div className="flex items-center gap-1.5 text-[11px] text-muted">
                    {label(n.note_type)} · {relTime(n.updated_at)}
                    {n.checklist_total > 0 && (
                      <span className="flex items-center gap-0.5">
                        · <CheckSquare className="size-3" /> {n.checklist_done}/{n.checklist_total}
                      </span>
                    )}
                  </div>
                </button>
              ))
            )}
          </div>
        </Card>
        {selected ? <Editor key={selected} id={selected} c={c} archived={archived} onDeleted={() => setSelected(null)} /> : <Card><EmptyState icon={<NotebookPen className="size-5" />} title="Select or create a note" /></Card>}
      </div>
    </>
  );
}

type Draft = { title: string; body_md: string; note_type: string; pinned: boolean; tags: string };

function Editor({ id, c, archived, onDeleted }: { id: string; c: Case; archived: boolean; onDeleted: () => void }) {
  const { data: note, loading } = useQuery(() => api.noteGet(id), [id]);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [mode, setMode] = useState<"edit" | "preview" | "split">("split");
  const [status, setStatus] = useState<"saved" | "dirty" | "saving" | "error">("saved");
  const [savedAt, setSavedAt] = useState<string | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const { busy, run } = useAction();
  const bump = useApp((s) => s.bump);
  const toast = useApp((s) => s.toast);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const draftRef = useRef<Draft | null>(null);

  useEffect(() => {
    if (note && !draft) {
      const d = { title: note.title, body_md: note.body_md, note_type: note.note_type, pinned: note.pinned, tags: note.tags.join(", ") };
      setDraft(d);
      draftRef.current = d;
      setSavedAt(note.updated_at);
    }
  }, [note, draft]);

  const save = async (explicit: boolean) => {
    const d = draftRef.current;
    if (!d || archived) return;
    setStatus("saving");
    try {
      const n = await api.noteUpdate(id, { case_id: c.id, title: d.title.trim() || "Untitled note", body_md: d.body_md, note_type: d.note_type, pinned: d.pinned, tags: parseTags(d.tags), explicit });
      setSavedAt(n.updated_at);
      setStatus(draftRef.current === d ? "saved" : "dirty");
      if (explicit) toast("ok", `Saved version ${n.current_version}`);
      bump();
    } catch (e) {
      setStatus("error");
      toast("error", errorMessage(e));
    }
  };

  const update = (patch: Partial<Draft>) => {
    if (!draft) return;
    const d = { ...draft, ...patch };
    setDraft(d);
    draftRef.current = d;
    setStatus("dirty");
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => void save(false), 1500);
  };

  useEffect(
    () => () => {
      if (timer.current) {
        clearTimeout(timer.current);
        void save(false);
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );

  if ((loading && !note) || !draft || !note) return <Card><Loading /></Card>;
  return (
    <Card className="flex min-w-0 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
        <Input aria-label="Note title" value={draft.title} onChange={(e) => update({ title: e.target.value })} disabled={archived} className="h-8 max-w-md border-transparent bg-transparent text-[15px] font-semibold focus:border-line" />
        <Select aria-label="Note type" value={draft.note_type} onChange={(v) => update({ note_type: v })} options={NOTE_TYPES} disabled={archived} className="w-32" />
        <Button size="icon" variant={draft.pinned ? "primary" : "ghost"} title="Pin" aria-pressed={draft.pinned} disabled={archived} onClick={() => update({ pinned: !draft.pinned })}>
          <Pin className="size-3.5" />
        </Button>
        <div className="ml-auto flex items-center gap-2">
          <span className={cn("text-[11px]", status === "error" ? "text-danger" : "text-muted")}>
            {status === "saving" ? "Saving…" : status === "dirty" ? "Unsaved changes" : status === "error" ? "Save failed" : savedAt ? `Saved ${relTime(savedAt)} · v${note.current_version}` : ""}
          </span>
          <div className="flex rounded-md border border-line p-0.5">
            {(["edit", "split", "preview"] as const).map((m) => (
              <button key={m} type="button" onClick={() => setMode(m)} className={cn("rounded px-2 py-0.5 text-[11px]", mode === m ? "bg-raised text-fg" : "text-muted")}>
                {label(m)}
              </button>
            ))}
          </div>
          <Button size="sm" icon={<History className="size-3.5" />} onClick={() => setHistoryOpen(true)}>
            History
          </Button>
          <Button size="sm" variant="primary" icon={<Save className="size-3.5" />} disabled={archived} loading={status === "saving"} onClick={() => { if (timer.current) clearTimeout(timer.current); timer.current = null; void save(true); }}>
            Save version
          </Button>
          {!archived && (
            <Button size="icon" variant="ghost" title="Delete note" onClick={() => setDeleting(true)}>
              <Trash2 className="size-3.5" />
            </Button>
          )}
        </div>
      </div>
      <div className="px-3 py-1.5">
        <Input value={draft.tags} onChange={(e) => update({ tags: e.target.value })} disabled={archived} placeholder="Tags (comma-separated)" className="h-7 border-transparent bg-transparent text-xs focus:border-line" />
      </div>
      <div className={cn("grid min-h-[calc(100vh-330px)] flex-1 border-t border-line", mode === "split" && "lg:grid-cols-2")}>
        {mode !== "preview" && (
          <Textarea
            value={draft.body_md}
            onChange={(e) => update({ body_md: e.target.value })}
            disabled={archived}
            placeholder={"# Heading\n\nWrite in Markdown. Use - [ ] for checklist items.\nReference evidence by ID, e.g. EV-…"}
            className="mono h-full min-h-[400px] resize-none rounded-none border-0 bg-panel p-4 text-[12.5px] focus:border-0"
          />
        )}
        {mode !== "edit" && (
          <div className={cn("prose-tv overflow-y-auto p-4", mode === "split" && "border-l border-line")}>
            <SafeMarkdown text={draft.body_md} />
          </div>
        )}
      </div>
      <Backlinks note={note} />
      <HistoryModal open={historyOpen} onClose={() => setHistoryOpen(false)} id={id} onRestore={(t, b) => { update({ title: t, body_md: b }); setHistoryOpen(false); }} />
      <ConfirmDialog open={deleting} title="Delete note?" danger confirmLabel="Delete" message="The note and its version history will be removed. The deletion is recorded in the audit log." busy={busy === "del"} onClose={() => setDeleting(false)} onConfirm={async () => { if (timer.current) clearTimeout(timer.current); timer.current = null; const r = await run("del", () => api.noteDelete(id), "Note deleted"); setDeleting(false); if (r !== undefined) onDeleted(); }} />
    </Card>
  );
}

function Backlinks({ note }: { note: Note }) {
  if (!note.references.length) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5 border-t border-line px-3 py-2 text-[11px]">
      <span className="text-muted">References:</span>
      {note.references.map((r) => {
        const type = r.startsWith("EV-") ? "evidence" : r.startsWith("IOC-") ? "indicator" : r.startsWith("FND-") ? "finding" : r.startsWith("TV-") ? "case" : "";
        const to = type ? routeFor({ entity_type: type, entity_id: r, case_id: note.case_id }) : null;
        return to ? (
          <Link key={r} to={to}>
            <Badge tone="cyan">{r}</Badge>
          </Link>
        ) : (
          <Badge key={r}>{r}</Badge>
        );
      })}
    </div>
  );
}

function HistoryModal({ open, onClose, id, onRestore }: { open: boolean; onClose: () => void; id: string; onRestore: (title: string, body: string) => void }) {
  const { data, loading } = useQuery(() => api.noteVersions(id), [id], { enabled: open });
  const [sel, setSel] = useState<number | null>(null);
  const v = data?.find((x) => x.version === sel) ?? data?.[0] ?? null;
  return (
    <Modal open={open} onClose={onClose} width="max-w-4xl" title="Version history" description="Explicit saves always create a version; autosaves within a few minutes are coalesced into the latest version. Restoring loads the text into the editor — save to keep it.">
      {loading && !data ? (
        <Loading />
      ) : !data?.length ? (
        <EmptyState title="No versions" />
      ) : (
        <div className="grid gap-3 md:grid-cols-[180px_minmax(0,1fr)]">
          <div className="max-h-[60vh] overflow-y-auto rounded-md border border-line">
            {data.map((x) => (
              <button key={x.version} type="button" onClick={() => setSel(x.version)} className={cn("block w-full border-b border-line px-2 py-1.5 text-left text-[12px] last:border-0 hover:bg-raised", v?.version === x.version && "bg-accent-soft")}>
                <div className="font-medium">v{x.version}</div>
                <div className="text-[10.5px] text-muted">{formatTs(x.saved_at).slice(0, 16)}</div>
              </button>
            ))}
          </div>
          {v && (
            <div>
              <div className="mb-2 flex items-center justify-between">
                <span className="font-medium">{v.title}</span>
                <Button size="sm" onClick={() => onRestore(v.title, v.body_md)}>
                  Restore into editor
                </Button>
              </div>
              <pre className="mono max-h-[55vh] overflow-auto whitespace-pre-wrap rounded-md border border-line bg-panel-2 p-3 text-[11.5px]">{v.body_md || "(empty)"}</pre>
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}
