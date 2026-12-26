import { AlertTriangle, FileText, GitCompare, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CaseGate } from "../components/CaseGate";
import { EvidencePicker } from "../components/EvidencePicker";
import { Badge, Button, Callout, Card, CardHeader, EmptyState, Input, KV, Loading, Mono, PageHeader, Select, Stat, Table, Tabs, Td, Th, Tr, cn } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import type { Case, DocumentRecord } from "../types";
import { formatTs, label } from "../utils/format";

export default function DocumentsPage() {
  return <CaseGate>{(c) => <DocumentsView c={c} />}</CaseGate>;
}

const DOC_EXT = ["pdf", "docx", "xlsx", "pptx", "doc", "xls", "csv", "json", "txt", "md", "log", "xml", "html", "htm", "rtf"];

function DocumentsView({ c }: { c: Case }) {
  const [evidence, setEvidence] = useState("");
  const [params] = useSearchParams();
  const [selected, setSelected] = useState<string | null>(params.get("id"));
  const [mode, setMode] = useState<"detail" | "compare">("detail");
  const { busy, run } = useAction();
  const { data: docs, loading } = useQuery(() => api.documentList(c.id), [c.id]);
  useEffect(() => {
    if (!selected && docs?.length) setSelected(docs[0].id);
  }, [docs, selected]);

  return (
    <>
      <PageHeader
        icon={<FileText className="size-4.5" />}
        title="Document Analyzer"
        description="Static inspection of PDF, Office (DOCX/XLSX/PPTX and legacy OLE), CSV, JSON and text files. Macros, scripts and embedded objects are detected and reported — never executed. Links are listed as text, never opened."
        actions={
          <Tabs value={mode} onChange={setMode} tabs={[{ id: "detail", label: "Analyze" }, { id: "compare", label: "Compare two" }]} />
        }
      />
      <Card className="mb-4">
        <div className="flex flex-wrap items-center gap-2 p-3">
          <EvidencePicker caseId={c.id} value={evidence} onChange={setEvidence} accept={(e) => ["pdf", "document", "csv", "json", "text", "log"].includes(e.evidence_type) || DOC_EXT.includes(e.extension.toLowerCase())} filters={[{ name: "Documents", extensions: DOC_EXT }]} importLabel="Import document…" />
          <Button
            variant="primary"
            disabled={!evidence || c.status === "archived"}
            loading={busy === "an"}
            onClick={async () => {
              const r = await run("an", () => api.documentAnalyze(evidence), (d) => `Analyzed ${d.filename}`);
              if (r) {
                setSelected(r.id);
                setMode("detail");
              }
            }}
          >
            Analyze document
          </Button>
        </div>
      </Card>
      {loading && !docs ? (
        <Loading />
      ) : !docs?.length ? (
        <Card>
          <EmptyState icon={<FileText className="size-5" />} title="No documents analyzed" />
        </Card>
      ) : mode === "compare" ? (
        <CompareDocs docs={docs} />
      ) : (
        <div className="grid gap-4 xl:grid-cols-[280px_minmax(0,1fr)]">
          <Card className="h-fit max-h-[calc(100vh-250px)] overflow-y-auto">
            {docs.map((d) => {
              const active = (d.analysis.active_content?.length ?? 0) > 0;
              return (
                <button key={d.id} type="button" onClick={() => setSelected(d.id)} className={cn("block w-full border-b border-line px-3 py-2 text-left last:border-0 hover:bg-raised", d.id === selected && "bg-accent-soft")}>
                  <div className="flex items-center gap-1.5">
                    {active ? <ShieldAlert className="size-3.5 shrink-0 text-warn" /> : <ShieldCheck className="size-3.5 shrink-0 text-ok" />}
                    <span className="truncate text-[12.5px] font-medium">{d.filename}</span>
                  </div>
                  <div className="text-[11px] text-muted">
                    {label(d.doc_type)} · {d.word_count.toLocaleString()} words
                  </div>
                </button>
              );
            })}
          </Card>
          {selected && <DocDetail key={selected} id={selected} />}
        </div>
      )}
    </>
  );
}

function DocDetail({ id }: { id: string }) {
  const { data: d, loading } = useQuery(() => api.documentGet(id), [id]);
  const [tab, setTab] = useState<"overview" | "text" | "links" | "search">("overview");
  if (loading && !d) return <Card><Loading /></Card>;
  if (!d) return null;
  const a = d.analysis;
  const obs = a.observables;
  return (
    <Card className="min-w-0">
      <CardHeader title={d.filename} description={<span className="mono">{d.id} · SHA-256 {d.sha256.slice(0, 16)}… · analyzed {formatTs(d.analyzed_at).slice(0, 16)}</span>} />
      <Tabs className="px-2" value={tab} onChange={setTab} tabs={[{ id: "overview", label: "Overview" }, { id: "links", label: "Links & observables", count: (a.hyperlinks?.length ?? 0) + (obs ? obs.ips.length + obs.domains.length + obs.hashes.length : 0) }, { id: "text", label: "Extracted text" }, { id: "search", label: "Keyword search" }]} />
      <div className="p-4">
        {tab === "overview" && <Overview d={d} />}
        {tab === "links" && (
          <div className="space-y-4">
            <ListBlock title="Hyperlinks (not clickable)" items={a.hyperlinks ?? []} />
            {obs && (
              <div className="grid gap-4 lg:grid-cols-2">
                <ListBlock title="IP addresses" items={obs.ips} />
                <ListBlock title="Domains" items={obs.domains} />
                <ListBlock title="URLs in text" items={obs.urls} />
                <ListBlock title="Hash-like strings" items={obs.hashes} />
              </div>
            )}
            <p className="text-[11px] text-muted">Observables are extracted by pattern matching and may include false positives (e.g. version numbers resembling IPs). Add relevant ones to the IOC Manager to match them across the case.</p>
          </div>
        )}
        {tab === "text" && <TextView id={d.id} truncated={!!a.text_truncated} />}
        {tab === "search" && <KeywordSearch id={d.id} />}
      </div>
    </Card>
  );
}

function Overview({ d }: { d: DocumentRecord }) {
  const a = d.analysis;
  const active = a.active_content ?? [];
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Type" value={label(d.doc_type)} />
        <Stat label="Pages" value={d.page_count ?? "—"} />
        <Stat label="Words" value={d.word_count.toLocaleString()} />
        <Stat label="Active content" value={active.length} tone={active.length ? "warn" : "ok"} />
      </div>
      {active.length > 0 ? (
        <div>
          <div className="mb-1.5 text-xs font-medium text-muted">Active content indicators</div>
          <Table>
            <thead>
              <tr>
                <Th>Indicator</Th>
                <Th>Count</Th>
                <Th>What it means</Th>
              </tr>
            </thead>
            <tbody>
              {active.map((x) => (
                <Tr key={x.indicator}>
                  <Td>
                    <Badge tone="warn">{x.indicator}</Badge>
                  </Td>
                  <Td>{x.count}</Td>
                  <Td className="text-[12px] text-fg-2">{x.explanation}</Td>
                </Tr>
              ))}
            </tbody>
          </Table>
          <p className="mt-1.5 text-[11px] text-muted">Presence of these features is a reason for caution, not proof of malicious intent. Many legitimate documents contain forms, links or macros.</p>
        </div>
      ) : (
        <Callout tone="ok" icon={<ShieldCheck className="size-3.5" />}>
          No macro, script, auto-action, launch or embedded-object markers were found by static inspection. This does not guarantee the file is safe.
        </Callout>
      )}
      {(a.embedded_files?.length ?? 0) > 0 && <ListBlock title="Embedded files" items={a.embedded_files!} />}
      {(a.warnings?.length ?? 0) > 0 && (
        <Callout tone="warn" icon={<AlertTriangle className="size-3.5" />} title="Parser notes">
          <ul className="list-disc pl-4">
            {a.warnings!.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </Callout>
      )}
      {a.structure && Object.keys(a.structure).length > 0 && (
        <div>
          <div className="mb-1.5 text-xs font-medium text-muted">Structure</div>
          <KV items={Object.entries(a.structure).map(([k, v]) => [label(k), typeof v === "object" ? JSON.stringify(v) : String(v)])} />
        </div>
      )}
    </div>
  );
}

function ListBlock({ title, items }: { title: string; items: string[] }) {
  return (
    <div>
      <div className="mb-1 text-xs font-medium text-muted">
        {title} ({items.length})
      </div>
      {items.length === 0 ? (
        <div className="text-[12px] text-muted">None found</div>
      ) : (
        <div className="max-h-56 space-y-0.5 overflow-y-auto rounded-md border border-line bg-panel-2 p-2">
          {items.map((x, i) => (
            <Mono key={i} copy className="text-[11px]">
              {x}
            </Mono>
          ))}
        </div>
      )}
    </div>
  );
}

function TextView({ id, truncated }: { id: string; truncated: boolean }) {
  const { data, loading } = useQuery(() => api.documentText(id, 200000), [id]);
  if (loading && data === null) return <Loading />;
  return (
    <div>
      {truncated && <p className="mb-2 text-[11px] text-warn">The stored text was truncated at the extraction limit.</p>}
      {!data ? <EmptyState title="No text extracted" description="The document contains no extractable text (it may be scanned images; OCR is not performed)." /> : <pre className="max-h-[60vh] overflow-auto whitespace-pre-wrap break-words rounded-md border border-line bg-panel-2 p-3 text-[12px] leading-relaxed text-fg-2">{data}</pre>}
    </div>
  );
}

function KeywordSearch({ id }: { id: string }) {
  const [kw, setKw] = useState("");
  const [hits, setHits] = useState<{ line: number; snippet: string }[] | null>(null);
  const { busy, run } = useAction();
  const go = async () => {
    const r = await run("s", () => api.documentSearch(id, kw));
    if (r) setHits(r);
  };
  return (
    <div className="space-y-3">
      <div className="flex gap-2">
        <Input value={kw} onChange={(e) => setKw(e.target.value)} onKeyDown={(e) => e.key === "Enter" && kw.trim() && void go()} placeholder="Case-insensitive keyword…" className="w-72" />
        <Button icon={<Search className="size-3.5" />} disabled={!kw.trim()} loading={busy === "s"} onClick={() => void go()}>
          Search
        </Button>
      </div>
      {hits && (hits.length === 0 ? <p className="text-[12px] text-muted">No occurrences.</p> : (
        <div className="space-y-1">
          <p className="text-[11.5px] text-muted">{hits.length} line(s)</p>
          {hits.map((h, i) => (
            <div key={i} className="rounded border border-line px-2 py-1 text-[12px]">
              <span className="mono mr-2 text-muted">L{h.line}</span>
              <HighlightKw text={h.snippet} kw={kw} />
            </div>
          ))}
        </div>
      ))}
    </div>
  );
}

function HighlightKw({ text, kw }: { text: string; kw: string }) {
  const k = kw.trim().toLowerCase();
  if (!k) return <>{text}</>;
  const out: React.ReactNode[] = [];
  let i = 0;
  const lower = text.toLowerCase();
  while (i < text.length) {
    const j = lower.indexOf(k, i);
    if (j < 0) {
      out.push(text.slice(i));
      break;
    }
    out.push(text.slice(i, j));
    out.push(<mark key={j} className="hl-mark">{text.slice(j, j + k.length)}</mark>);
    i = j + k.length;
  }
  return <>{out}</>;
}

function CompareDocs({ docs }: { docs: DocumentRecord[] }) {
  const [a, setA] = useState(docs[0]?.id ?? "");
  const [b, setB] = useState(docs[1]?.id ?? "");
  const [r, setR] = useState<Awaited<ReturnType<typeof api.documentCompare>> | null>(null);
  const { busy, run } = useAction();
  const opts = docs.map((d) => ({ value: d.id, label: `${d.filename} (${d.id})` }));
  return (
    <Card>
      <CardHeader title="Compare extracted text" description="Word-set similarity (Jaccard) and line-level differences. This compares extracted text only, not formatting or binary content." icon={<GitCompare className="size-4" />} />
      <div className="space-y-4 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <Select aria-label="First document" value={a} onChange={setA} options={opts} className="w-80" />
          <span className="text-muted">vs</span>
          <Select aria-label="Second document" value={b} onChange={setB} options={opts} className="w-80" />
          <Button variant="primary" disabled={!a || !b || a === b} loading={busy === "c"} onClick={async () => { const x = await run("c", () => api.documentCompare(a, b)); if (x) setR(x); }}>
            Compare
          </Button>
        </div>
        {r && (
          <>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <Stat label="Word similarity" value={`${(r.word_jaccard * 100).toFixed(1)}%`} />
              <Stat label="Lines in A" value={r.lines_a.toLocaleString()} />
              <Stat label="Lines in B" value={r.lines_b.toLocaleString()} />
              <Stat label="Common lines" value={r.common_lines.toLocaleString()} />
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <DiffList title="Only in A" lines={r.only_in_a} tone="danger" />
              <DiffList title="Only in B" lines={r.only_in_b} tone="ok" />
            </div>
          </>
        )}
      </div>
    </Card>
  );
}

function DiffList({ title, lines, tone }: { title: string; lines: string[]; tone: "ok" | "danger" }) {
  return (
    <div>
      <div className="mb-1 text-xs font-medium text-muted">
        {title} ({lines.length})
      </div>
      <pre className={cn("mono max-h-[50vh] overflow-auto whitespace-pre-wrap break-all rounded-md border border-line p-2 text-[11px]", tone === "ok" ? "bg-ok/5" : "bg-danger/5")}>{lines.map((l) => (tone === "ok" ? "+ " : "- ") + l).join("\n") || "(none)"}</pre>
    </div>
  );
}
