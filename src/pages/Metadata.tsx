import { AlertTriangle, Clock, ScanSearch } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CaseGate } from "../components/CaseGate";
import { EvidencePicker } from "../components/EvidencePicker";
import { Badge, Button, Callout, Card, CardHeader, EmptyState, ErrorBox, Loading, PageHeader, StatusBadge, Table, Tabs, Td, Th, Tr } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import type { Case, StoredMetadata } from "../types";
import { formatTs, label } from "../utils/format";

export default function MetadataPage() {
  return <CaseGate>{(c) => <MetadataView c={c} />}</CaseGate>;
}

function display(v: unknown): string {
  if (v === null || v === undefined || v === "") return "";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return JSON.stringify(v);
}

function MetadataView({ c }: { c: Case }) {
  const [params] = useSearchParams();
  const [evidenceId, setEvidenceId] = useState(params.get("evidence") ?? params.get("id") ?? "");
  const { busy, run } = useAction();
  const { data: fields } = useQuery(() => api.metadataStandardFields(), []);
  const { data, error, loading } = useQuery(() => (evidenceId ? api.metadataGet(evidenceId) : Promise.resolve([] as StoredMetadata[])), [evidenceId]);
  const [tab, setTab] = useState<"fields" | "timestamps" | "raw">("fields");
  const md = data?.[0] ?? null;

  return (
    <>
      <PageHeader
        icon={<ScanSearch className="size-4.5" />}
        title="Metadata Analyzer"
        description="Extracts embedded metadata (EXIF, PDF info, Office core properties, media tags) from the protected vault copy. Fields that are absent are shown as unavailable — nothing is inferred."
      />
      <Card className="mb-4">
        <div className="flex flex-wrap items-center gap-2 p-3">
          <EvidencePicker caseId={c.id} value={evidenceId} onChange={setEvidenceId} />
          <Button variant="primary" disabled={!evidenceId} loading={busy === "extract"} onClick={() => void run("extract", () => api.metadataExtract(evidenceId), (r) => `Metadata extracted (${r.extractor}, status: ${r.status})`)}>
            {md ? "Re-extract" : "Extract metadata"}
          </Button>
        </div>
      </Card>
      {!evidenceId ? (
        <Card>
          <EmptyState icon={<ScanSearch className="size-5" />} title="Choose an evidence item" description="Images, PDFs, DOCX/XLSX/PPTX, audio and video files are supported. Other files get generic file-level metadata." />
        </Card>
      ) : loading && !data ? (
        <Loading />
      ) : error ? (
        <ErrorBox error={error} />
      ) : !md ? (
        <Card>
          <EmptyState icon={<ScanSearch className="size-5" />} title="Not extracted yet" description="Run extraction to parse this item's embedded metadata. Results are stored with the case and added to the timeline and search index." />
        </Card>
      ) : (
        <Card>
          <CardHeader
            title={
              <span className="flex items-center gap-2">
                {label(md.extractor)} extractor <StatusBadge value={md.status} />
              </span>
            }
            description={`v${md.extractor_version} · extracted ${formatTs(md.extracted_at)}`}
          />
          {md.warnings.length > 0 && (
            <div className="px-4 pt-3">
              <Callout tone="warn" icon={<AlertTriangle className="size-3.5" />} title="Warnings">
                <ul className="list-disc pl-4">
                  {md.warnings.map((w, i) => (
                    <li key={i}>{w}</li>
                  ))}
                </ul>
              </Callout>
            </div>
          )}
          <Tabs className="px-2" value={tab} onChange={setTab} tabs={[{ id: "fields", label: "Standard fields" }, { id: "timestamps", label: "Timestamps", count: md.timestamps.length }, { id: "raw", label: "All extracted tags", count: Object.keys(md.raw).length }]} />
          <div className="p-4">
            {tab === "fields" && (
              <Table>
                <thead>
                  <tr>
                    <Th>Field</Th>
                    <Th>Value</Th>
                  </tr>
                </thead>
                <tbody>
                  {(fields ?? []).map((f) => {
                    const v = display(md.interpreted[f]);
                    return (
                      <Tr key={f}>
                        <Td className="w-48 text-muted">{label(f)}</Td>
                        <Td>{v ? <span className="mono text-[12px] break-all">{v}</span> : <span className="text-[12px] italic text-muted">Unavailable</span>}</Td>
                      </Tr>
                    );
                  })}
                  {Object.keys(md.interpreted)
                    .filter((k) => !(fields ?? []).includes(k))
                    .map((k) => (
                      <Tr key={k}>
                        <Td className="w-48 text-muted">{label(k)}</Td>
                        <Td className="mono text-[12px] break-all">{display(md.interpreted[k])}</Td>
                      </Tr>
                    ))}
                </tbody>
              </Table>
            )}
            {tab === "timestamps" &&
              (md.timestamps.length === 0 ? (
                <EmptyState icon={<Clock className="size-5" />} title="No embedded timestamps" description="This file carries no date fields the extractor recognizes." />
              ) : (
                <>
                  <p className="mb-2 text-[11.5px] text-muted">Embedded timestamps are as recorded by the creating device or software and can be wrong or altered. Where no timezone was recorded, the assumed timezone is shown and quality is marked approximate.</p>
                  <Table>
                    <thead>
                      <tr>
                        <Th>Label</Th>
                        <Th>Raw value</Th>
                        <Th>Normalized (UTC)</Th>
                        <Th>Assumed TZ</Th>
                        <Th>Quality</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {md.timestamps.map((t, i) => (
                        <Tr key={i}>
                          <Td>{t.label}</Td>
                          <Td className="mono text-[11.5px]">{t.raw}</Td>
                          <Td className="mono text-[11.5px]">{t.utc ? formatTs(t.utc) : <span className="text-muted">Unparseable</span>}</Td>
                          <Td>{t.assumed_tz || "—"}</Td>
                          <Td>
                            <Badge tone={t.quality === "exact" ? "ok" : t.quality === "approximate" ? "warn" : "danger"}>{t.quality}</Badge>
                          </Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </>
              ))}
            {tab === "raw" && (
              <Table className="max-h-[60vh]">
                <thead>
                  <tr>
                    <Th>Tag</Th>
                    <Th>Value</Th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(md.raw).map(([k, v]) => (
                    <Tr key={k}>
                      <Td className="mono w-64 text-[11px] text-muted">{k}</Td>
                      <Td className="mono text-[11px] break-all">{display(v)}</Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            )}
          </div>
        </Card>
      )}
    </>
  );
}
