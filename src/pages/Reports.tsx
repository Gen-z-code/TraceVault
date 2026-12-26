import { CheckCircle2, Download, Eye, FileOutput, FileText, ShieldCheck, XCircle } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { CaseGate } from "../components/CaseGate";
import { Badge, Button, Callout, Card, CardHeader, EmptyState, Field, Input, Loading, PageHeader, Select, Switch, Table, Tabs, Td, Textarea, Th, Tr } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { pickSavePath } from "../services/dialogs";
import type { Case, RedactionSpec, ReportRecord, ReportRequest } from "../types";
import { formatTs, label, shortHash } from "../utils/format";

export default function ReportsPage() {
  return <CaseGate>{(c) => <ReportsView c={c} />}</CaseGate>;
}

const NARRATIVE = ["executive_summary", "objectives", "methodology", "limitations", "recommendations", "conclusion"];
const NARRATIVE_HINTS: Record<string, string> = {
  executive_summary: "A short, factual overview for readers who will not read the full report.",
  objectives: "What the investigation set out to establish.",
  methodology: "How the work was done. TraceVault appends the processing steps it recorded.",
  limitations: "What could not be examined or concluded. TraceVault appends recorded limitations (assumed years, truncated parses, unverified items).",
  recommendations: "Suggested next steps.",
  conclusion: "Your conclusion. If left empty, notes of type 'conclusion' are used; otherwise the section says it was not provided.",
};
/** Unsaved narrative drafts, per case, kept in memory only. */
const drafts = new Map<string, Record<string, string>>();
const EXT: Record<string, string> = { pdf: "pdf", html: "html", markdown: "md", json: "json", csv: "zip" };

function ReportsView({ c }: { c: Case }) {
  const [tab, setTab] = useState<"compose" | "history">("compose");
  return (
    <>
      <PageHeader
        icon={<FileOutput className="size-4.5" />}
        title="Investigation Reporting"
        description="Assemble a report from recorded case data plus your own narrative. Nothing is generated or invented: sections without data say so. Redaction is applied to the content before rendering and the output is checked for leaks."
      />
      <Tabs className="mb-3" value={tab} onChange={setTab} tabs={[{ id: "compose", label: "Compose" }, { id: "history", label: "Generated reports" }]} />
      {tab === "compose" ? <Compose c={c} onGenerated={() => setTab("history")} /> : <History c={c} />}
    </>
  );
}

function Compose({ c, onGenerated }: { c: Case; onGenerated: () => void }) {
  const { data: templates } = useQuery(() => api.reportTemplates(), []);
  const { data: sectionList } = useQuery(() => api.reportSections(), []);
  const [templateId, setTemplateId] = useState("");
  const [sections, setSections] = useState<string[]>([]);
  const [title, setTitle] = useState("");
  const [format, setFormat] = useState("pdf");
  const [narrative, setNarrative] = useState<Record<string, string>>(() => drafts.get(c.id) ?? {});
  const [terms, setTerms] = useState("");
  const [red, setRed] = useState<Omit<RedactionSpec, "terms">>({ emails: false, ips: false, phones: false, file_paths: true });
  const [hyp, setHyp] = useState(true);
  const [preview, setPreview] = useState<string | null>(null);
  const [alsoExport, setAlsoExport] = useState(true);
  const { busy, run } = useAction();

  useEffect(() => {
    if (templates?.length && !templateId) {
      setTemplateId(templates[0].id);
      setSections(templates[0].sections);
    }
  }, [templates, templateId]);
  useEffect(() => {
    // Drafts live in memory for this session only — never written outside the workspace.
    drafts.set(c.id, narrative);
  }, [narrative, c.id]);

  const request = useMemo<ReportRequest>(
    () => ({
      case_id: c.id,
      format,
      title: title.trim() || `${c.title} — Investigation Report`,
      template_id: templateId || null,
      sections,
      narrative,
      redaction: { ...red, terms: terms.split(/\r?\n/).map((t) => t.trim()).filter(Boolean) },
      include_hypotheses: hyp,
      export_path: null,
    }),
    [c, format, title, templateId, sections, narrative, red, terms, hyp],
  );

  const ordered = (sectionList ?? []).filter(([k]) => sections.includes(k));
  const narrativeIncluded = NARRATIVE.filter((k) => sections.includes(k));

  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,520px)_minmax(0,1fr)]">
      <div className="space-y-4">
        <Card>
          <CardHeader title="Report" />
          <div className="grid grid-cols-2 gap-3 p-4">
            <Field label="Title" className="col-span-2">
              <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder={`${c.title} — Investigation Report`} />
            </Field>
            <Field label="Template">
              <Select
                value={templateId}
                onChange={(v) => {
                  setTemplateId(v);
                  const t = templates?.find((x) => x.id === v);
                  if (t) setSections(t.sections);
                }}
                options={(templates ?? []).map((t) => ({ value: t.id, label: t.name }))}
              />
            </Field>
            <Field label="Format">
              <Select value={format} onChange={setFormat} options={[{ value: "pdf", label: "PDF" }, { value: "html", label: "HTML" }, { value: "markdown", label: "Markdown" }, { value: "json", label: "JSON" }, { value: "csv", label: "CSV (zip of tables)" }]} />
            </Field>
          </div>
        </Card>
        <Card>
          <CardHeader title="Sections" description={`${sections.length} of ${sectionList?.length ?? 19} selected`} />
          <div className="grid grid-cols-2 gap-1 p-4">
            {(sectionList ?? []).map(([k, t]) => (
              <label key={k} className="flex items-center gap-2 rounded px-1.5 py-1 text-[12.5px] hover:bg-raised">
                <input type="checkbox" checked={sections.includes(k)} onChange={(e) => setSections(e.target.checked ? (sectionList ?? []).map(([x]) => x).filter((x) => x === k || sections.includes(x)) : sections.filter((x) => x !== k))} className="accent-[var(--tv-accent)]" />
                {t}
              </label>
            ))}
          </div>
        </Card>
        {narrativeIncluded.length > 0 && (
          <Card>
            <CardHeader title="Narrative" description="Written by you. Drafts are kept in memory until the app closes; the text is stored only inside generated reports." />
            <div className="space-y-3 p-4">
              {narrativeIncluded.map((k) => (
                <Field key={k} label={label(k)} hint={NARRATIVE_HINTS[k]}>
                  <Textarea rows={4} value={narrative[k] ?? ""} onChange={(e) => setNarrative({ ...narrative, [k]: e.target.value })} />
                </Field>
              ))}
            </div>
          </Card>
        )}
        <Card>
          <CardHeader title="Redaction & content" description="Redaction replaces matches with [REDACTED] before rendering. Redaction terms themselves are not stored — only counts." />
          <div className="space-y-3 p-4">
            <div className="grid grid-cols-2 gap-2">
              <Switch checked={red.emails} onChange={(v) => setRed({ ...red, emails: v })} label="Email addresses" />
              <Switch checked={red.ips} onChange={(v) => setRed({ ...red, ips: v })} label="IP addresses" />
              <Switch checked={red.phones} onChange={(v) => setRed({ ...red, phones: v })} label="Phone numbers" />
              <Switch checked={red.file_paths} onChange={(v) => setRed({ ...red, file_paths: v })} label="Local file paths" />
            </div>
            <Field label="Custom terms" hint="One per line, case-insensitive (names, account IDs, addresses…)">
              <Textarea rows={3} value={terms} onChange={(e) => setTerms(e.target.value)} />
            </Field>
            <Switch checked={hyp} onChange={setHyp} label="Include hypotheses" hint="Hypothesis findings and relationships are always labelled as such when included." />
          </div>
        </Card>
        <Card>
          <div className="flex flex-wrap items-center gap-2 p-4">
            <Button icon={<Eye className="size-3.5" />} loading={busy === "prev"} disabled={!sections.length} onClick={async () => { const h = await run("prev", () => api.reportPreview(request)); if (h !== undefined) setPreview(h); }}>
              Preview
            </Button>
            <Switch checked={alsoExport} onChange={setAlsoExport} label="Also save a copy to a location I choose" />
            <Button
              className="ml-auto"
              variant="primary"
              icon={<FileOutput className="size-3.5" />}
              disabled={!sections.length}
              loading={busy === "gen"}
              onClick={async () => {
                let export_path: string | null = null;
                if (alsoExport) {
                  export_path = await pickSavePath("Save report copy", `${c.id}-report.${EXT[format]}`, [{ name: format.toUpperCase(), extensions: [EXT[format]] }]);
                  if (!export_path) return;
                }
                const r = await run("gen", () => api.reportGenerate({ ...request, export_path }), (x) => `Generated ${x.id} (${x.format.toUpperCase()})${x.redacted ? " with redaction" : ""}`);
                if (r) onGenerated();
              }}
            >
              Generate report
            </Button>
          </div>
        </Card>
      </div>
      <Card className="flex min-h-[600px] flex-col xl:sticky xl:top-4 xl:h-[calc(100vh-140px)]">
        <CardHeader title="Preview" description={preview ? `HTML rendering of ${ordered.length} section(s) with redaction applied. The PDF uses the same content.` : "Click Preview to render the current selection."} />
        {preview ? (
          <iframe title="Report preview" sandbox="" srcDoc={preview} className="w-full flex-1 rounded-b-lg bg-white" />
        ) : (
          <EmptyState icon={<FileText className="size-5" />} title="No preview yet" />
        )}
      </Card>
    </div>
  );
}

function History({ c }: { c: Case }) {
  const { data, loading } = useQuery(() => api.reportList(c.id), [c.id]);
  const { busy, run } = useAction();
  const [verified, setVerified] = useState<Record<string, boolean>>({});
  if (loading && !data) return <Loading />;
  if (!data?.length)
    return (
      <Card>
        <EmptyState icon={<FileOutput className="size-5" />} title="No reports generated" />
      </Card>
    );
  const exportOne = async (r: ReportRecord) => {
    const ext = r.file_path.split(".").pop() ?? "bin";
    const dest = await pickSavePath("Export report", `${r.id}.${ext}`, [{ name: ext.toUpperCase(), extensions: [ext] }]);
    if (dest) await run(`exp-${r.id}`, () => api.reportExport(r.id, dest), "Report exported (recorded in the audit log)");
  };
  return (
    <Card>
      <div className="px-4 pt-3">
        <Callout tone="info" icon={<ShieldCheck className="size-3.5" />}>
          Each report file is hashed (SHA-256) when generated. Verify re-hashes the stored file to confirm it has not changed since.
        </Callout>
      </div>
      <Table>
        <thead>
          <tr>
            <Th>Report</Th>
            <Th>Format</Th>
            <Th>Sections</Th>
            <Th>Redaction</Th>
            <Th>SHA-256</Th>
            <Th>Generated</Th>
            <Th />
          </tr>
        </thead>
        <tbody>
          {data.map((r) => (
            <Tr key={r.id}>
              <Td>
                <div className="font-medium">{r.title}</div>
                <div className="mono text-[10.5px] text-muted">{r.id}</div>
                {r.exported_to && <div className="text-[10.5px] text-muted">exported</div>}
              </Td>
              <Td>
                <Badge>{r.format.toUpperCase()}</Badge>
              </Td>
              <Td>{r.sections.length}</Td>
              <Td>{r.redacted ? <Badge tone="warn" title={JSON.stringify(r.redactions)}>redacted</Badge> : <span className="text-muted">none</span>}</Td>
              <Td className="mono text-[11px]" title={r.sha256}>
                {shortHash(r.sha256, 14)}
              </Td>
              <Td className="whitespace-nowrap text-fg-2">
                {formatTs(r.generated_at).slice(0, 16)}
                <div className="text-[10.5px] text-muted">{r.generated_by}</div>
              </Td>
              <Td className="whitespace-nowrap">
                {verified[r.id] !== undefined && (verified[r.id] ? <CheckCircle2 className="mr-1 inline size-4 text-ok" /> : <XCircle className="mr-1 inline size-4 text-danger" />)}
                <Button size="sm" variant="ghost" loading={busy === `ver-${r.id}`} onClick={async () => { const ok = await run(`ver-${r.id}`, () => api.reportVerify(r.id), (x) => (x ? "Report file matches its recorded hash" : "Report file does NOT match its recorded hash")); if (ok !== undefined) setVerified({ ...verified, [r.id]: ok }); }}>
                  Verify
                </Button>
                <Button size="sm" icon={<Download className="size-3" />} loading={busy === `exp-${r.id}`} onClick={() => void exportOne(r)}>
                  Export
                </Button>
              </Td>
            </Tr>
          ))}
        </tbody>
      </Table>
    </Card>
  );
}
