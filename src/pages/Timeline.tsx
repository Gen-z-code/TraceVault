import { Clock, Download, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { CaseGate } from "../components/CaseGate";
import { Badge, Button, Callout, Card, ConfirmDialog, EmptyState, ErrorBox, Field, Input, Loading, Modal, PageHeader, Select, Switch, Textarea, Toolbar } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { pickSavePath } from "../services/dialogs";
import type { Case, TimelineEvent, TimelineFilter } from "../types";
import { TIMELINE_CATEGORIES, TS_QUALITIES } from "../utils/constants";
import { cn } from "../components/ui";
import { formatTs, label } from "../utils/format";

export default function TimelinePage() {
  return <CaseGate>{(c) => <TimelineView c={c} />}</CaseGate>;
}

const qTone = (q: string) => (q === "exact" ? "ok" : q === "approximate" ? "warn" : q === "conflicting" ? "danger" : "neutral");

function TimelineView({ c }: { c: Case }) {
  const [query, setQuery] = useState("");
  const [cats, setCats] = useState<string[]>([]);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [missing, setMissing] = useState(true);
  const [tzMode, setTzMode] = useState<"utc" | "local">("utc");
  const [open, setOpen] = useState(false);
  const [deleting, setDeleting] = useState<TimelineEvent | null>(null);
  const { busy, run } = useAction();
  const filter: TimelineFilter = { case_id: c.id, query, categories: cats, from: from || null, to: to || null, include_missing: missing, limit: 5000 };
  const { data, error, loading, reload } = useQuery(() => api.timelineList(filter), [c.id, query, cats.join(","), from, to, missing]);

  const grouped = useMemo(() => {
    const m = new Map<string, TimelineEvent[]>();
    for (const e of data ?? []) {
      const day = e.occurred_at_utc ? formatTs(e.occurred_at_utc, tzMode).slice(0, 10) : "Undated";
      if (!m.has(day)) m.set(day, []);
      m.get(day)!.push(e);
    }
    return Array.from(m.entries());
  }, [data, tzMode]);

  return (
    <>
      <PageHeader
        icon={<Clock className="size-4.5" />}
        title="Timeline"
        description="Events from evidence import, metadata, logs, email, Android artifacts, network captures, OSINT and manual entries — normalized to UTC with the original value and timezone preserved."
        actions={
          <>
            <Button
              icon={<Download className="size-3.5" />}
              loading={busy === "csv"}
              disabled={!data?.length}
              onClick={async () => {
                const dest = await pickSavePath("Export timeline CSV", `${c.id}-timeline.csv`, [{ name: "CSV", extensions: ["csv"] }]);
                if (dest) await run("csv", () => api.timelineExportCsv(filter, "UTC", dest), (n) => `Exported ${n} event(s)`);
              }}
            >
              Export CSV
            </Button>
            <Button variant="primary" icon={<Plus className="size-3.5" />} disabled={c.status === "archived"} onClick={() => setOpen(true)}>
              Add event
            </Button>
          </>
        }
      />
      <Card className="mb-4">
        <Toolbar>
          <Input placeholder="Search events…" value={query} onChange={(e) => setQuery(e.target.value)} className="w-56" />
          <Input placeholder="From (2024-01-01)" value={from} onChange={(e) => setFrom(e.target.value)} className="w-40" />
          <Input placeholder="To (2024-12-31)" value={to} onChange={(e) => setTo(e.target.value)} className="w-40" />
          <Select aria-label="Display time zone" value={tzMode} onChange={(v) => setTzMode(v as "utc" | "local")} options={[{ value: "utc", label: "Display in UTC" }, { value: "local", label: "Display in local time" }]} className="w-48" />
          <div className="ml-2">
            <Switch checked={missing} onChange={setMissing} label="Include undated" />
          </div>
        </Toolbar>
        <div className="flex flex-wrap gap-1.5 px-3 pb-3">
          {TIMELINE_CATEGORIES.map((k) => {
            const on = cats.includes(k);
            return (
              <button key={k} type="button" onClick={() => setCats(on ? cats.filter((x) => x !== k) : [...cats, k])} className={cn("rounded-full border px-2.5 py-0.5 text-[11px]", on ? "border-accent bg-accent-soft text-accent" : "border-line text-fg-2 hover:bg-raised")}>
                {label(k)}
              </button>
            );
          })}
          {cats.length > 0 && (
            <button type="button" className="text-[11px] text-muted underline" onClick={() => setCats([])}>
              clear
            </button>
          )}
        </div>
      </Card>
      {loading && !data ? (
        <Loading />
      ) : error ? (
        <ErrorBox error={error} onRetry={reload} />
      ) : !data?.length ? (
        <Card>
          <EmptyState icon={<Clock className="size-5" />} title="No timeline events" description="Events appear as you import and analyze evidence, or add them manually." />
        </Card>
      ) : (
        <div className="space-y-5">
          <p className="text-[11.5px] text-muted">{data.length} event(s){data.length >= 5000 && " — showing the first 5,000; narrow the filters to see more"}.</p>
          {grouped.map(([day, evs]) => (
            <div key={day}>
              <div className="sticky top-0 z-10 mb-2 inline-block rounded-md bg-raised px-2 py-0.5 text-xs font-semibold">{day}</div>
              <ol className="relative ml-3 border-l border-line">
                {evs.map((e) => (
                  <li key={e.id} className="group mb-2.5 ml-5">
                    <span className={cn("absolute -left-[5px] mt-1.5 size-2.5 rounded-full border-2 border-bg", e.timestamp_quality === "exact" ? "bg-accent" : e.timestamp_quality === "conflicting" ? "bg-danger" : "bg-warn")} />
                    <div className="rounded-md border border-line bg-panel px-3 py-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="mono text-[11.5px] text-fg-2">{e.occurred_at_utc ? formatTs(e.occurred_at_utc, tzMode).slice(11) : "—"}</span>
                        <span className="text-[13px] font-medium">{e.title}</span>
                        <Badge>{label(e.category)}</Badge>
                        <Badge tone={qTone(e.timestamp_quality)} title="Timestamp quality">
                          {e.timestamp_quality}
                        </Badge>
                        {e.source_type === "manual" && c.status !== "archived" && (
                          <Button size="icon" variant="ghost" className="ml-auto opacity-0 group-hover:opacity-100 focus-visible:opacity-100" title="Delete manual event" onClick={() => setDeleting(e)}>
                            <Trash2 className="size-3.5" />
                          </Button>
                        )}
                      </div>
                      {e.description && <div className="mt-0.5 whitespace-pre-wrap text-[12px] text-fg-2">{e.description}</div>}
                      <div className="mt-1 text-[10.5px] text-muted">
                        Raw: <span className="mono">{e.raw_timestamp || "—"}</span> · Original TZ: {e.original_timezone || "unknown"} · Source: {label(e.source_type)}
                        {e.source_ref && <> · <span className="mono">{e.source_ref}</span></>}
                      </div>
                    </div>
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
      )}
      <AddEventModal c={c} open={open} onClose={() => setOpen(false)} />
      <ConfirmDialog
        open={!!deleting}
        title="Delete manual event?"
        message="Only manually created events can be deleted. The deletion is recorded in the audit log."
        danger
        confirmLabel="Delete"
        busy={busy === "del"}
        onClose={() => setDeleting(null)}
        onConfirm={async () => {
          if (deleting) await run("del", () => api.timelineDelete(deleting.id), "Event deleted");
          setDeleting(null);
        }}
      />
    </>
  );
}

function AddEventModal({ c, open, onClose }: { c: Case; open: boolean; onClose: () => void }) {
  const [title, setTitle] = useState("");
  const [desc, setDesc] = useState("");
  const [category, setCategory] = useState("investigator");
  const [raw, setRaw] = useState("");
  const [tz, setTz] = useState("UTC");
  const [quality, setQuality] = useState("exact");
  const [evidence, setEvidence] = useState("");
  const { busy, run } = useAction();
  const { data: ev } = useQuery(() => api.evidenceList(c.id), [c.id], { enabled: open });
  return (
    <Modal
      open={open}
      onClose={onClose}
      width="max-w-xl"
      title="Add timeline event"
      footer={
        <Button
          variant="primary"
          disabled={!title.trim() || !raw.trim()}
          loading={busy === "save"}
          onClick={async () => {
            const r = await run("save", () => api.timelineCreate({ case_id: c.id, title, description: desc, category, raw_timestamp: raw, timezone: tz, quality, evidence_id: evidence || null }), "Event added");
            if (r) {
              setTitle("");
              setDesc("");
              setRaw("");
              onClose();
            }
          }}
        >
          Add event
        </Button>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <Field label="Title" required className="col-span-2">
          <Input value={title} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <Field label="Timestamp" required hint="ISO 8601, RFC 2822, 'YYYY-MM-DD HH:MM:SS', or Unix epoch">
          <Input className="mono" value={raw} onChange={(e) => setRaw(e.target.value)} placeholder="2024-03-01 14:22:05" />
        </Field>
        <Field label="Timezone of the value" hint="Used only when the value has no offset. 'UTC' or a fixed offset such as '+05:30' (DST rules are not applied).">
          <Input value={tz} onChange={(e) => setTz(e.target.value)} />
        </Field>
        <Field label="Category">
          <Select value={category} onChange={setCategory} options={TIMELINE_CATEGORIES} />
        </Field>
        <Field label="Timestamp quality">
          <Select value={quality} onChange={setQuality} options={TS_QUALITIES} />
        </Field>
        <Field label="Related evidence" className="col-span-2">
          <Select value={evidence} onChange={setEvidence} options={(ev ?? []).map((e) => ({ value: e.id, label: e.original_filename }))} placeholder="None" />
        </Field>
        <Field label="Description" className="col-span-2">
          <Textarea value={desc} onChange={(e) => setDesc(e.target.value)} rows={3} />
        </Field>
        <div className="col-span-2">
          <Callout tone="info">Manual events are labelled as investigator-entered in reports and exports.</Callout>
        </div>
      </div>
    </Modal>
  );
}
