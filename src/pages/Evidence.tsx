import { Download, FileCheck2, FolderLock, Info, RefreshCw, ShieldCheck, Upload } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CaseGate } from "../components/CaseGate";
import { importEvidence } from "../components/EvidencePicker";
import { Badge, Button, Callout, Card, CardHeader, EmptyState, ErrorBox, Field, Input, KV, Loading, Modal, Mono, PageHeader, Select, StatusBadge, Table, Tabs, Td, Textarea, Th, Toolbar, Tr } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { pickFiles, pickSavePath } from "../services/dialogs";
import type { Case, Evidence } from "../types";
import { formatBytes, formatTs, label, shortHash } from "../utils/format";

export default function EvidencePage() {
  return <CaseGate>{(c) => <EvidenceView c={c} />}</CaseGate>;
}

function EvidenceView({ c }: { c: Case }) {
  const [params] = useSearchParams();
  const [query, setQuery] = useState("");
  const [type, setType] = useState("");
  const [selected, setSelected] = useState<string | null>(params.get("id"));
  const [importOpen, setImportOpen] = useState(false);
  const { busy, run } = useAction();
  const { data, error, loading, reload } = useQuery(() => api.evidenceList(c.id, query, type), [c.id, query, type]);
  const types = useMemo(() => Array.from(new Set((data ?? []).map((e) => e.evidence_type))).sort(), [data]);
  const archived = c.status === "archived";

  return (
    <>
      <PageHeader
        icon={<FolderLock className="size-4.5" />}
        title="Evidence Vault"
        description="Files are copied into a read-only, content-addressed vault and hashed in a single pass. Originals are never modified."
        actions={
          <>
            <Button icon={<ShieldCheck className="size-3.5" />} loading={busy === "verifyall"} disabled={!data?.length} onClick={() => void run("verifyall", () => api.evidenceVerifyCase(c.id), (r) => `Verified ${r.length} item(s): ${r.filter((x) => x.result === "pass").length} pass, ${r.filter((x) => x.result !== "pass").length} fail/missing`)}>
              Verify all
            </Button>
            <Button variant="primary" icon={<Upload className="size-3.5" />} disabled={archived} onClick={() => setImportOpen(true)}>
              Import evidence
            </Button>
          </>
        }
      />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_460px]">
        <Card className="min-w-0">
          <Toolbar>
            <Input placeholder="Search name, ID, hash, notes…" value={query} onChange={(e) => setQuery(e.target.value)} className="w-72" />
            <Select aria-label="Filter by type" value={type} onChange={setType} options={types} placeholder="All types" className="w-40" />
            <span className="ml-auto text-xs text-muted">{data?.length ?? 0} item(s)</span>
          </Toolbar>
          {loading && !data ? (
            <Loading />
          ) : error ? (
            <ErrorBox error={error} onRetry={reload} />
          ) : (data ?? []).length === 0 ? (
            <EmptyState icon={<FolderLock className="size-5" />} title="No evidence in this case" description="Import files to hash them and place a protected copy in the vault." action={!archived && <Button variant="primary" onClick={() => setImportOpen(true)}>Import evidence</Button>} />
          ) : (
            <Table className="max-h-[calc(100vh-250px)]">
              <thead>
                <tr>
                  <Th>File</Th>
                  <Th>Type</Th>
                  <Th>Size</Th>
                  <Th>SHA-256</Th>
                  <Th>Integrity</Th>
                  <Th>Imported</Th>
                </tr>
              </thead>
              <tbody>
                {(data ?? []).map((e) => (
                  <Tr key={e.id} onClick={() => setSelected(e.id)} active={selected === e.id}>
                    <Td className="max-w-[280px]">
                      <div className="truncate font-medium">{e.original_filename}</div>
                      <div className="mono text-[10.5px] text-muted">{e.id}</div>
                    </Td>
                    <Td>
                      <Badge>{label(e.evidence_type)}</Badge>
                    </Td>
                    <Td className="tabular-nums whitespace-nowrap text-fg-2">{formatBytes(e.file_size)}</Td>
                    <Td>
                      <span className="mono text-[11px] text-fg-2">{shortHash(e.sha256, 16)}</span>
                    </Td>
                    <Td>
                      <StatusBadge value={e.integrity_status} />
                    </Td>
                    <Td className="whitespace-nowrap text-fg-2">{formatTs(e.imported_at).slice(0, 16)}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
        <div className="min-w-0">{selected ? <EvidenceDetail id={selected} archived={archived} /> : <Card><EmptyState icon={<Info className="size-5" />} title="Select an item" description="Details, hashes, safe preview, integrity history and custody appear here." /></Card>}</div>
      </div>
      <ImportModal open={importOpen} onClose={() => setImportOpen(false)} caseId={c.id} onImported={(id) => setSelected(id)} />
    </>
  );
}

function ImportModal({ open, onClose, caseId, onImported }: { open: boolean; onClose: () => void; caseId: string; onImported: (id: string) => void }) {
  const [paths, setPaths] = useState<string[]>([]);
  const [source, setSource] = useState("");
  const [acq, setAcq] = useState("");
  const [notes, setNotes] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (open) {
      setPaths([]);
      setSource("");
      setAcq("");
      setNotes("");
    }
  }, [open]);
  return (
    <Modal
      open={open}
      onClose={onClose}
      width="max-w-xl"
      title="Import evidence"
      description="Each file is streamed once: copied into the vault and hashed (SHA-256, plus SHA-512/MD5/SHA-1 per Settings). The vault copy is then marked read-only."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!paths.length}
            loading={busy}
            onClick={async () => {
              setBusy(true);
              const r = await importEvidence(caseId, paths, { source_description: source, acquisition_date: acq || null, notes });
              setBusy(false);
              if (r.length) {
                onImported(r[r.length - 1].evidence.id);
                onClose();
              }
            }}
          >
            Import {paths.length > 0 && `${paths.length} file(s)`}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex items-center gap-2">
          <Button
            icon={<Upload className="size-3.5" />}
            onClick={async () => {
              const p = await pickFiles("Choose evidence files");
              if (p.length) setPaths(p);
            }}
          >
            Choose files…
          </Button>
          <span className="text-xs text-muted">{paths.length ? `${paths.length} selected` : "No files selected"}</span>
        </div>
        {paths.length > 0 && (
          <div className="max-h-32 overflow-y-auto rounded-md border border-line bg-panel-2 p-2">
            {paths.map((p) => (
              <div key={p} className="mono truncate text-[11px] text-fg-2">
                {p}
              </div>
            ))}
          </div>
        )}
        <Field label="Source description" hint="Where the material came from, e.g. 'USB drive provided by client, serial ABC123'">
          <Input value={source} onChange={(e) => setSource(e.target.value)} />
        </Field>
        <Field label="Acquisition date" hint="When the material was acquired (YYYY-MM-DD or full timestamp). Used as context only.">
          <Input value={acq} onChange={(e) => setAcq(e.target.value)} placeholder="2024-03-01" />
        </Field>
        <Field label="Notes">
          <Textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={2} />
        </Field>
        <Callout tone="info" icon={<Info className="size-3.5" />}>
          Files are never opened with other programs or executed. Duplicate content within this case is rejected; identical content in other cases is reported.
        </Callout>
      </div>
    </Modal>
  );
}

function EvidenceDetail({ id, archived }: { id: string; archived: boolean }) {
  const [tab, setTab] = useState<"details" | "preview" | "integrity" | "custody">("details");
  const { busy, run } = useAction();
  const { data: e, error, loading } = useQuery(() => api.evidenceGet(id), [id]);
  const [editing, setEditing] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  if (loading && !e) return <Card><Loading /></Card>;
  if (error) return <Card><ErrorBox error={error} /></Card>;
  if (!e) return null;
  return (
    <Card>
      <CardHeader
        title={<span className="break-all">{e.original_filename}</span>}
        description={<span className="mono">{e.id}</span>}
        actions={
          <>
            <Button size="sm" icon={<RefreshCw className="size-3" />} loading={busy === "verify"} onClick={() => void run("verify", () => api.evidenceVerify(e.id), (r) => (r.result === "pass" ? "Integrity verified: SHA-256 matches" : `Integrity check ${r.result}: ${r.detail}`))}>
              Verify
            </Button>
            <Button size="sm" icon={<Download className="size-3" />} onClick={() => setExportOpen(true)}>
              Export copy
            </Button>
          </>
        }
      />
      <Tabs className="px-2" value={tab} onChange={setTab} tabs={[{ id: "details", label: "Details" }, { id: "preview", label: "Preview" }, { id: "integrity", label: "Integrity" }, { id: "custody", label: "Custody" }]} />
      <div className="p-4">
        {tab === "details" && (
          <div className="space-y-4">
            <KV
              items={[
                ["Integrity", <StatusBadge key="i" value={e.integrity_status} />],
                ["Last verified", formatTs(e.last_verified_at)],
                ["Size", `${formatBytes(e.file_size)} (${e.file_size.toLocaleString()} bytes)`],
                ["Detected type", `${e.mime_type}${e.extension ? ` · .${e.extension}` : ""}`],
                ["Evidence type", label(e.evidence_type)],
                ["Imported", `${formatTs(e.imported_at)} by ${e.imported_by}`],
                ["Acquisition date", e.acquisition_date ?? ""],
                ["Original path", e.original_path ? <Mono key="p">{e.original_path}</Mono> : "Not stored"],
              ]}
            />
            <div>
              <div className="mb-1.5 text-xs font-medium text-muted">Hashes</div>
              <div className="space-y-1.5">
                {e.hashes.map((h) => (
                  <div key={h.algorithm} className="rounded-md border border-line bg-panel-2 px-2.5 py-1.5">
                    <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase text-muted">
                      {h.algorithm}
                      {h.legacy && <Badge tone="warn">legacy · compatibility only</Badge>}
                    </div>
                    <Mono copy>{h.hash_value}</Mono>
                  </div>
                ))}
              </div>
            </div>
            <div>
              <div className="mb-1 flex items-center justify-between">
                <span className="text-xs font-medium text-muted">Source & notes</span>
                {!archived && (
                  <Button size="sm" variant="ghost" onClick={() => setEditing(true)}>
                    Edit
                  </Button>
                )}
              </div>
              <p className="whitespace-pre-wrap text-[13px] text-fg">{e.source_description || <span className="text-muted">No source description.</span>}</p>
              {e.notes && <p className="mt-2 whitespace-pre-wrap text-[13px] text-fg-2">{e.notes}</p>}
            </div>
          </div>
        )}
        {tab === "preview" && <PreviewPane id={e.id} />}
        {tab === "integrity" && <IntegrityPane id={e.id} />}
        {tab === "custody" && <CustodyPane caseId={e.case_id} evidenceId={e.id} />}
      </div>
      <NotesModal open={editing} onClose={() => setEditing(false)} e={e} />
      <ExportModal open={exportOpen} onClose={() => setExportOpen(false)} e={e} />
    </Card>
  );
}

function PreviewPane({ id }: { id: string }) {
  const { data, error, loading } = useQuery(() => api.evidencePreview(id), [id]);
  if (loading) return <Loading text="Preparing safe preview…" />;
  if (error) return <ErrorBox error={error} />;
  if (!data) return null;
  return (
    <div className="space-y-2">
      <p className="text-[11px] text-muted">{data.note}</p>
      {data.kind === "image" && data.data_url && <img src={data.data_url} alt="Evidence preview" className="max-h-[420px] w-full rounded-md border border-line object-contain bg-[repeating-conic-gradient(var(--tv-raised)_0%_25%,transparent_0%_50%)] bg-[length:16px_16px]" />}
      {(data.kind === "text" || data.kind === "hex") && <pre className="mono max-h-[460px] overflow-auto whitespace-pre-wrap break-all rounded-md border border-line bg-panel-2 p-3 text-[11px] leading-relaxed text-fg-2">{data.text}</pre>}
      {data.truncated && <p className="text-[11px] text-warn">Preview truncated.</p>}
    </div>
  );
}

function IntegrityPane({ id }: { id: string }) {
  const { data, loading } = useQuery(() => api.evidenceIntegrityHistory(id), [id]);
  if (loading && !data) return <Loading />;
  if (!data?.length) return <EmptyState icon={<FileCheck2 className="size-5" />} title="Not re-verified yet" description="Use Verify to re-hash the vault copy and compare it with the SHA-256 recorded at import." />;
  return (
    <div className="space-y-2">
      {data.map((c, i) => (
        <div key={i} className="rounded-md border border-line p-2.5">
          <div className="flex items-center justify-between">
            <StatusBadge value={c.result} />
            <span className="text-[11px] text-muted">{formatTs(c.checked_at)}</span>
          </div>
          <div className="mt-1 text-[11px] text-fg-2">
            {c.checked_by} · {c.detail}
          </div>
          {c.actual_sha256 && c.actual_sha256 !== c.expected_sha256 && <Mono className="mt-1 text-danger">{c.actual_sha256}</Mono>}
        </div>
      ))}
    </div>
  );
}

function CustodyPane({ caseId, evidenceId }: { caseId: string; evidenceId: string }) {
  const { data } = useQuery(() => api.custodyList(caseId, evidenceId), [caseId, evidenceId]);
  return (
    <ol className="relative ml-2 border-l border-line">
      {(data ?? []).map((ev) => (
        <li key={ev.id} className="mb-3 ml-4">
          <span className="absolute -left-[5px] mt-1.5 size-2.5 rounded-full border-2 border-panel bg-accent" />
          <div className="flex items-center gap-2 text-[12.5px]">
            <span className="font-medium">{label(ev.action)}</span>
            <span className="mono text-[10px] text-muted">#{ev.seq}</span>
          </div>
          <div className="text-[11px] text-muted">
            {formatTs(ev.occurred_at)} · {ev.investigator}
          </div>
          {ev.notes && <div className="mt-0.5 text-[12px] text-fg-2">{ev.notes}</div>}
        </li>
      ))}
    </ol>
  );
}

function NotesModal({ open, onClose, e }: { open: boolean; onClose: () => void; e: Evidence }) {
  const [source, setSource] = useState(e.source_description);
  const [notes, setNotes] = useState(e.notes);
  const { busy, run } = useAction();
  useEffect(() => {
    setSource(e.source_description);
    setNotes(e.notes);
  }, [e, open]);
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Edit source and notes"
      description="Descriptive fields only — file content and hashes cannot be changed."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={busy === "save"}
            onClick={async () => {
              const r = await run("save", () => api.evidenceUpdateNotes(e.id, source, notes), "Saved");
              if (r) onClose();
            }}
          >
            Save
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <Field label="Source description">
          <Textarea value={source} onChange={(x) => setSource(x.target.value)} rows={3} />
        </Field>
        <Field label="Notes">
          <Textarea value={notes} onChange={(x) => setNotes(x.target.value)} rows={4} />
        </Field>
      </div>
    </Modal>
  );
}

function ExportModal({ open, onClose, e }: { open: boolean; onClose: () => void; e: Evidence }) {
  const [reason, setReason] = useState("");
  const { busy, run } = useAction();
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Export a working copy"
      description="Copies the verified vault file to a location you choose and records an export event in the chain of custody."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!reason.trim()}
            loading={busy === "export"}
            onClick={async () => {
              const dest = await pickSavePath("Export evidence copy", e.original_filename);
              if (!dest) return;
              const r = await run("export", () => api.evidenceExportCopy(e.id, dest, reason), "Copy exported and recorded in the chain of custody");
              if (r !== undefined) onClose();
            }}
          >
            Choose destination…
          </Button>
        </>
      }
    >
      <Field label="Reason for export" required hint="Recorded in the custody log, e.g. 'Provided to analyst J. Doe for malware triage'">
        <Textarea value={reason} onChange={(x) => setReason(x.target.value)} rows={3} />
      </Field>
    </Modal>
  );
}
