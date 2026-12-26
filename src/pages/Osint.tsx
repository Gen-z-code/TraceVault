import { AlertTriangle, BookOpen, FileUp, GitCompare, Globe, Info, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { CaseGate } from "../components/CaseGate";
import { Badge, Button, Callout, Card, ConfirmDialog, EmptyState, ErrorBox, Field, Input, Loading, Modal, PageHeader, Select, Table, Tabs, Td, Textarea, Th, Toolbar, Tr } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { pickFile } from "../services/dialogs";
import { useApp } from "../stores/app";
import type { Case, Finding, FindingInput } from "../types";
import { CLASSIFICATIONS, CONFIDENCE, FINDING_TYPES, RELIABILITY, SOURCE_TYPES, USERNAME_CAVEAT } from "../utils/constants";
import { formatTs, label, parseTags } from "../utils/format";

export default function OsintPage() {
  return <CaseGate>{(c) => <OsintView c={c} />}</CaseGate>;
}

const clsTone = (c: string) => (c === "verified_fact" ? "ok" : c === "hypothesis" ? "info" : c === "conflicting" ? "danger" : c === "unverified" ? "warn" : "neutral");

function OsintView({ c }: { c: Case }) {
  const [tab, setTab] = useState<"findings" | "sources" | "compare">("findings");
  const archived = c.status === "archived";
  return (
    <>
      <PageHeader
        icon={<Globe className="size-4.5" />}
        title="OSINT Workspace"
        description="Record and organize open-source findings you collected yourself. TraceVault performs no live lookups, scraping or external queries — every entry is investigator-provided or imported from your own files."
      />
      <div className="mb-4">
        <Callout tone="info" icon={<Info className="size-3.5" />}>
          Classify each finding honestly (verified fact, observation, unverified, hypothesis, conflicting) and link it to a source. {USERNAME_CAVEAT}
        </Callout>
      </div>
      <Tabs className="mb-3" value={tab} onChange={setTab} tabs={[{ id: "findings", label: "Findings" }, { id: "sources", label: "Sources" }, { id: "compare", label: "Compare & conflicts" }]} />
      {tab === "findings" && <Findings c={c} archived={archived} />}
      {tab === "sources" && <Sources c={c} archived={archived} />}
      {tab === "compare" && <CompareView c={c} />}
    </>
  );
}

function Findings({ c, archived }: { c: Case; archived: boolean }) {
  const [query, setQuery] = useState("");
  const [type, setType] = useState("");
  const [cls, setCls] = useState("");
  const [editing, setEditing] = useState<Finding | null | "new">(null);
  const [deleting, setDeleting] = useState<Finding | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const { busy, run } = useAction();
  const { data, error, loading, reload } = useQuery(() => api.osintFindings({ case_id: c.id, query, finding_type: type, classification: cls }), [c.id, query, type, cls]);
  return (
    <Card>
      <Toolbar>
        <Input placeholder="Search value, title, description…" value={query} onChange={(e) => setQuery(e.target.value)} className="w-64" />
        <Select aria-label="Filter by finding type" value={type} onChange={setType} options={FINDING_TYPES} placeholder="All types" className="w-40" />
        <Select aria-label="Filter by classification" value={cls} onChange={setCls} options={CLASSIFICATIONS} placeholder="All classifications" className="w-44" />
        <div className="ml-auto flex gap-2">
          <Button icon={<FileUp className="size-3.5" />} disabled={archived} onClick={() => setImportOpen(true)}>
            Import CSV/JSON
          </Button>
          <Button variant="primary" icon={<Plus className="size-3.5" />} disabled={archived} onClick={() => setEditing("new")}>
            Add finding
          </Button>
        </div>
      </Toolbar>
      {loading && !data ? (
        <Loading />
      ) : error ? (
        <ErrorBox error={error} onRetry={reload} />
      ) : !data?.length ? (
        <EmptyState icon={<Globe className="size-5" />} title="No findings" description="Add findings manually or import them from a CSV/JSON file you prepared." />
      ) : (
        <Table className="max-h-[calc(100vh-330px)]">
          <thead>
            <tr>
              <Th>Type</Th>
              <Th>Value</Th>
              <Th>Classification</Th>
              <Th>Confidence</Th>
              <Th>Source</Th>
              <Th>Observed</Th>
              <Th />
            </tr>
          </thead>
          <tbody>
            {data.map((f) => (
              <Tr key={f.id}>
                <Td>
                  <Badge>{label(f.finding_type)}</Badge>
                </Td>
                <Td className="max-w-[340px]">
                  <div className="mono truncate text-[12px]" title={f.value}>
                    {f.value}
                  </div>
                  {f.title && <div className="truncate text-[11.5px] text-fg-2">{f.title}</div>}
                  {f.tags.length > 0 && <div className="mt-0.5 flex flex-wrap gap-1">{f.tags.map((t) => <span key={t} className="text-[10px] text-cyan">#{t}</span>)}</div>}
                </Td>
                <Td>
                  <Badge tone={clsTone(f.classification)}>{label(f.classification)}</Badge>
                </Td>
                <Td>{label(f.confidence)}</Td>
                <Td className="max-w-[180px] truncate text-fg-2">{f.source_title ?? (f.import_batch ? `import ${f.import_batch}` : "manual")}</Td>
                <Td className="whitespace-nowrap text-fg-2">{f.observed_at ? formatTs(f.observed_at).slice(0, 16) : "—"}</Td>
                <Td className="whitespace-nowrap">
                  {!archived && (
                    <>
                      <Button size="icon" variant="ghost" title="Edit" onClick={() => setEditing(f)}>
                        <Pencil className="size-3.5" />
                      </Button>
                      <Button size="icon" variant="ghost" title="Delete" onClick={() => setDeleting(f)}>
                        <Trash2 className="size-3.5" />
                      </Button>
                    </>
                  )}
                </Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      )}
      <FindingModal c={c} editing={editing} onClose={() => setEditing(null)} />
      <ImportModal c={c} open={importOpen} onClose={() => setImportOpen(false)} />
      <ConfirmDialog
        open={!!deleting}
        title="Delete finding?"
        danger
        message={<>The finding <span className="mono">{deleting?.value}</span> will be removed. The deletion is recorded in the audit log.</>}
        confirmLabel="Delete"
        busy={busy === "del"}
        onClose={() => setDeleting(null)}
        onConfirm={async () => {
          if (deleting) await run("del", () => api.osintFindingDelete(deleting.id), "Finding deleted");
          setDeleting(null);
        }}
      />
    </Card>
  );
}

function FindingModal({ c, editing, onClose }: { c: Case; editing: Finding | null | "new"; onClose: () => void }) {
  const open = editing !== null;
  const existing = editing && editing !== "new" ? editing : null;
  const blank: FindingInput = { case_id: c.id, finding_type: "domain", value: "", title: "", description: "", classification: "unverified", confidence: "low", source_id: null, evidence_id: null, reliability_notes: "", observed_at: null, tags: [] };
  const [f, setF] = useState<FindingInput>(blank);
  const [tags, setTags] = useState("");
  const [caveats, setCaveats] = useState<string[]>([]);
  const [prev, setPrev] = useState<typeof editing>(null);
  const { busy, run } = useAction();
  const toast = useApp((s) => s.toast);
  const { data: sources } = useQuery(() => api.osintSources(c.id), [c.id], { enabled: open });
  const { data: evidence } = useQuery(() => api.evidenceList(c.id), [c.id], { enabled: open });
  if (editing !== prev) {
    setPrev(editing);
    setCaveats([]);
    if (existing) {
      setF({ case_id: c.id, finding_type: existing.finding_type, value: existing.value, title: existing.title, description: existing.description, classification: existing.classification, confidence: existing.confidence, source_id: existing.source_id, evidence_id: existing.evidence_id, reliability_notes: existing.reliability_notes, observed_at: existing.observed_at, tags: existing.tags });
      setTags(existing.tags.join(", "));
    } else {
      setF(blank);
      setTags("");
    }
  }
  const set = <K extends keyof FindingInput>(k: K, v: FindingInput[K]) => setF((x) => ({ ...x, [k]: v }));
  return (
    <Modal
      open={open}
      onClose={onClose}
      width="max-w-2xl"
      title={existing ? "Edit finding" : "Add finding"}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!f.value.trim()}
            loading={busy === "save"}
            onClick={async () => {
              const input = { ...f, tags: parseTags(tags), observed_at: f.observed_at || null };
              const r = await run("save", () => (existing ? api.osintFindingUpdate(existing.id, input) : api.osintFindingCreate(input)), existing ? "Finding updated" : "Finding added");
              if (r) {
                if (r.duplicates.length) toast("info", `This value was already recorded ${r.duplicates.length} time(s) in this case — see Compare & conflicts.`);
                if (r.caveats.length) {
                  setCaveats(r.caveats);
                  r.caveats.forEach((cv) => toast("warn", cv));
                }
                onClose();
              }
            }}
          >
            Save
          </Button>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <Field label="Type">
          <Select value={f.finding_type} onChange={(v) => set("finding_type", v)} options={FINDING_TYPES} />
        </Field>
        <Field label="Value" required hint={f.finding_type === "domain" || f.finding_type === "ip" ? "Validated and normalized on save" : undefined}>
          <Input className="mono" value={f.value} onChange={(e) => set("value", e.target.value)} />
        </Field>
        <Field label="Title" className="col-span-2">
          <Input value={f.title} onChange={(e) => set("title", e.target.value)} />
        </Field>
        <Field label="Description" className="col-span-2">
          <Textarea value={f.description} onChange={(e) => set("description", e.target.value)} rows={3} />
        </Field>
        <Field label="Classification">
          <Select value={f.classification} onChange={(v) => set("classification", v)} options={CLASSIFICATIONS} />
        </Field>
        <Field label="Confidence">
          <Select value={f.confidence} onChange={(v) => set("confidence", v)} options={CONFIDENCE} />
        </Field>
        <Field label="Source">
          <Select value={f.source_id ?? ""} onChange={(v) => set("source_id", v || null)} options={(sources ?? []).map((s) => ({ value: s.id, label: s.title }))} placeholder="No source" />
        </Field>
        <Field label="Supporting evidence">
          <Select value={f.evidence_id ?? ""} onChange={(v) => set("evidence_id", v || null)} options={(evidence ?? []).map((e) => ({ value: e.id, label: e.original_filename }))} placeholder="None" />
        </Field>
        <Field label="Observed at" hint="When you observed it (ISO 8601, e.g. 2024-03-01T10:00:00Z)">
          <Input value={f.observed_at ?? ""} onChange={(e) => set("observed_at", e.target.value)} />
        </Field>
        <Field label="Tags" hint="Comma-separated">
          <Input value={tags} onChange={(e) => setTags(e.target.value)} />
        </Field>
        <Field label="Reliability notes" className="col-span-2">
          <Textarea value={f.reliability_notes} onChange={(e) => set("reliability_notes", e.target.value)} rows={2} />
        </Field>
        {f.finding_type === "username" && (
          <div className="col-span-2">
            <Callout tone="warn" icon={<AlertTriangle className="size-3.5" />}>
              {USERNAME_CAVEAT}
            </Callout>
          </div>
        )}
        {caveats.map((cv) => (
          <div key={cv} className="col-span-2 text-xs text-warn">
            {cv}
          </div>
        ))}
      </div>
    </Modal>
  );
}

function ImportModal({ c, open, onClose }: { c: Case; open: boolean; onClose: () => void }) {
  const [format, setFormat] = useState("csv");
  const [source, setSource] = useState("");
  const [result, setResult] = useState<Awaited<ReturnType<typeof api.osintImport>> | null>(null);
  const { busy, run } = useAction();
  const { data: sources } = useQuery(() => api.osintSources(c.id), [c.id], { enabled: open });
  return (
    <Modal
      open={open}
      onClose={() => {
        setResult(null);
        onClose();
      }}
      title="Import findings"
      description="CSV with a header row, or a JSON array of objects. Recognized columns: finding_type (or type), value, title, description, classification, confidence, reliability_notes, observed_at, tags (semicolon-separated). Missing classification defaults to unverified, confidence to low."
      footer={
        <Button
          variant="primary"
          loading={busy === "import"}
          onClick={async () => {
            const p = await pickFile("Choose file to import", [{ name: format.toUpperCase(), extensions: [format] }]);
            if (!p) return;
            const r = await run("import", () => api.osintImport(c.id, p, format, source || null), (s) => `Imported ${s.imported} finding(s)`);
            if (r) setResult(r);
          }}
        >
          Choose file…
        </Button>
      }
    >
      <div className="space-y-3">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Format">
            <Select value={format} onChange={setFormat} options={["csv", "json"]} />
          </Field>
          <Field label="Attribute to source">
            <Select value={source} onChange={setSource} options={(sources ?? []).map((s) => ({ value: s.id, label: s.title }))} placeholder="None" />
          </Field>
        </div>
        {result && (
          <Callout tone={result.errors.length ? "warn" : "ok"} title={`Batch ${result.batch_id ?? ""}`}>
            {result.imported} imported · {result.duplicates} already present in the case · {result.errors.length} row error(s)
            {result.errors.length > 0 && (
              <ul className="mono mt-1 max-h-32 overflow-y-auto text-[11px]">
                {result.errors.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            )}
          </Callout>
        )}
      </div>
    </Modal>
  );
}

function Sources({ c, archived }: { c: Case; archived: boolean }) {
  const [open, setOpen] = useState(false);
  const { data, loading } = useQuery(() => api.osintSources(c.id), [c.id]);
  return (
    <Card>
      <Toolbar>
        <span className="text-xs text-muted">Sources describe where findings came from and how reliable they are.</span>
        <Button className="ml-auto" variant="primary" icon={<Plus className="size-3.5" />} disabled={archived} onClick={() => setOpen(true)}>
          Add source
        </Button>
      </Toolbar>
      {loading && !data ? (
        <Loading />
      ) : !data?.length ? (
        <EmptyState icon={<BookOpen className="size-5" />} title="No sources" description="Record websites, documents, datasets, exports and publications you consulted." />
      ) : (
        <Table>
          <thead>
            <tr>
              <Th>Title</Th>
              <Th>Type</Th>
              <Th>Reference</Th>
              <Th>Reliability</Th>
              <Th>Accessed</Th>
            </tr>
          </thead>
          <tbody>
            {data.map((s) => (
              <Tr key={s.id}>
                <Td>
                  <div className="font-medium">{s.title}</div>
                  {s.notes && <div className="text-[11px] text-fg-2">{s.notes}</div>}
                </Td>
                <Td>{label(s.source_type)}</Td>
                <Td className="mono max-w-[300px] truncate text-[11px]" title={s.reference}>
                  {s.reference}
                </Td>
                <Td>
                  <Badge tone={s.reliability === "reliable" ? "ok" : s.reliability === "unreliable" ? "danger" : "neutral"}>{label(s.reliability)}</Badge>
                </Td>
                <Td className="text-fg-2">{s.accessed_at ? formatTs(s.accessed_at).slice(0, 16) : "—"}</Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      )}
      <SourceModal c={c} open={open} onClose={() => setOpen(false)} />
    </Card>
  );
}

function SourceModal({ c, open, onClose }: { c: Case; open: boolean; onClose: () => void }) {
  const [title, setTitle] = useState("");
  const [type, setType] = useState("website");
  const [reference, setReference] = useState("");
  const [reliability, setReliability] = useState("unknown");
  const [accessed, setAccessed] = useState("");
  const [notes, setNotes] = useState("");
  const { busy, run } = useAction();
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add source"
      description="References are stored as text and never opened or fetched by TraceVault."
      footer={
        <Button
          variant="primary"
          disabled={!title.trim()}
          loading={busy === "save"}
          onClick={async () => {
            const r = await run("save", () => api.osintSourceCreate({ case_id: c.id, title, source_type: type, reference, reliability, accessed_at: accessed || null, notes, evidence_id: null }), "Source added");
            if (r) {
              setTitle("");
              setReference("");
              setNotes("");
              onClose();
            }
          }}
        >
          Save
        </Button>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <Field label="Title" required className="col-span-2">
          <Input value={title} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <Field label="Type">
          <Select value={type} onChange={setType} options={SOURCE_TYPES} />
        </Field>
        <Field label="Reliability">
          <Select value={reliability} onChange={setReliability} options={RELIABILITY} />
        </Field>
        <Field label="Reference (URL, citation, file name)" className="col-span-2">
          <Input className="mono" value={reference} onChange={(e) => setReference(e.target.value)} />
        </Field>
        <Field label="Accessed at" hint="ISO 8601">
          <Input value={accessed} onChange={(e) => setAccessed(e.target.value)} />
        </Field>
        <Field label="Notes" className="col-span-2">
          <Textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={2} />
        </Field>
      </div>
    </Modal>
  );
}

function CompareView({ c }: { c: Case }) {
  const { data, loading } = useQuery(() => api.osintCompare(c.id), [c.id]);
  if (loading && !data) return <Loading />;
  if (!data?.length)
    return (
      <Card>
        <EmptyState icon={<GitCompare className="size-5" />} title="No repeated values" description="Values recorded more than once (from different sources or imports) are grouped here, and groups with disagreeing classifications are flagged." />
      </Card>
    );
  return (
    <Card>
      <Table>
        <thead>
          <tr>
            <Th>Type</Th>
            <Th>Normalized value</Th>
            <Th>Records</Th>
            <Th>Classifications</Th>
            <Th>Sources</Th>
          </tr>
        </thead>
        <tbody>
          {data.map((g, i) => (
            <Tr key={i}>
              <Td>{label(g.finding_type)}</Td>
              <Td className="mono text-[12px]">{g.normalized_value}</Td>
              <Td>{g.count}</Td>
              <Td>
                <div className="flex flex-wrap gap-1">
                  {g.conflicting && <Badge tone="danger">conflicting</Badge>}
                  {g.classifications.map((x) => (
                    <Badge key={x} tone={clsTone(x)}>
                      {label(x)}
                    </Badge>
                  ))}
                </div>
              </Td>
              <Td className="text-[12px] text-fg-2">{g.sources.join(" · ")}</Td>
            </Tr>
          ))}
        </tbody>
      </Table>
    </Card>
  );
}
