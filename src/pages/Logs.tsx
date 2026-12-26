import { useVirtualizer } from "@tanstack/react-virtual";
import { AlertTriangle, FileSearch, Plus, ScrollText, ShieldAlert, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CaseGate } from "../components/CaseGate";
import { EvidencePicker } from "../components/EvidencePicker";
import { Badge, Button, Callout, Card, CardHeader, ConfirmDialog, EmptyState, ErrorBox, Field, Input, Loading, Modal, PageHeader, Select, Switch, Table, Tabs, Td, Textarea, Th, Toolbar, Tr, cn } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import type { Case, Rule, SecurityEvent } from "../types";
import { formatTs, label } from "../utils/format";

export default function LogsPage() {
  return <CaseGate>{(c) => <LogsView c={c} />}</CaseGate>;
}

const sevTone = (s: string) => (s === "high" || s === "critical" || s === "error" ? "danger" : s === "medium" || s === "warning" ? "warn" : s === "low" ? "info" : "neutral");

function LogsView({ c }: { c: Case }) {
  const [tab, setTab] = useState<"imports" | "rules">("imports");
  const [params] = useSearchParams();
  const [importId, setImportId] = useState<string | null>(params.get("id"));
  const [importOpen, setImportOpen] = useState(false);
  const { data: imports, loading } = useQuery(() => api.logImports(c.id), [c.id]);
  useEffect(() => {
    if (!importId && imports?.length) setImportId(imports[0].id);
  }, [imports, importId]);
  const current = imports?.find((i) => i.id === importId) ?? null;

  return (
    <>
      <PageHeader
        icon={<ScrollText className="size-4.5" />}
        title="Security Log Analyzer"
        description="Parse Linux auth/syslog, Apache/Nginx access logs, firewall logs, Windows event exports, JSON lines and CSV. Detection rules flag patterns for review — a finding is a lead, not a conclusion."
        actions={
          <Button variant="primary" icon={<Plus className="size-3.5" />} disabled={c.status === "archived"} onClick={() => setImportOpen(true)}>
            Import log
          </Button>
        }
      />
      <Tabs className="mb-3" value={tab} onChange={setTab} tabs={[{ id: "imports", label: "Imported logs", count: imports?.length }, { id: "rules", label: "Detection rules" }]} />
      {tab === "rules" ? (
        <Rules />
      ) : loading && !imports ? (
        <Loading />
      ) : !imports?.length ? (
        <Card>
          <EmptyState icon={<ScrollText className="size-5" />} title="No logs imported" description="Import a log file into the evidence vault, then parse it here." action={<Button variant="primary" onClick={() => setImportOpen(true)}>Import log</Button>} />
        </Card>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[260px_minmax(0,1fr)]">
          <Card className="h-fit">
            {imports.map((i) => (
              <button key={i.id} type="button" onClick={() => setImportId(i.id)} className={cn("block w-full border-b border-line px-3 py-2 text-left last:border-0 hover:bg-raised", i.id === importId && "bg-accent-soft")}>
                <div className="truncate text-[12.5px] font-medium">{i.filename}</div>
                <div className="text-[11px] text-muted">
                  {label(i.format)} · {i.parsed_count.toLocaleString()} events · {i.finding_count} finding(s)
                </div>
              </button>
            ))}
          </Card>
          {current && <ImportDetail key={current.id} imp={current} caseId={c.id} />}
        </div>
      )}
      <ImportModal c={c} open={importOpen} onClose={() => setImportOpen(false)} onDone={(id) => { setImportId(id); setTab("imports"); }} />
    </>
  );
}

function ImportModal({ c, open, onClose, onDone }: { c: Case; open: boolean; onClose: () => void; onDone: (id: string) => void }) {
  const [evidence, setEvidence] = useState("");
  const [format, setFormat] = useState("auto");
  const [year, setYear] = useState("");
  const [tz, setTz] = useState("UTC");
  const [rules, setRules] = useState(true);
  const { busy, run } = useAction();
  const { data: formats } = useQuery(() => api.logFormats(), [], { enabled: open });
  return (
    <Modal
      open={open}
      onClose={onClose}
      width="max-w-2xl"
      title="Parse a log file"
      description="The vault copy is streamed line by line. Lines that cannot be parsed are counted and kept as raw text; nothing is dropped silently."
      footer={
        <Button
          variant="primary"
          disabled={!evidence}
          loading={busy === "imp"}
          onClick={async () => {
            const r = await run("imp", () => api.logImport(evidence, { format, year: year ? Number(year) : null, timezone: tz, run_rules: rules }), (s) => `Parsed ${s.parsed_count.toLocaleString()} of ${s.line_count.toLocaleString()} line(s); ${s.finding_count} finding(s)`);
            if (r) {
              onDone(r.id);
              onClose();
            }
          }}
        >
          Parse
        </Button>
      }
    >
      <div className="space-y-3">
        <Field label="Log evidence">
          <EvidencePicker caseId={c.id} value={evidence} onChange={setEvidence} filters={[{ name: "Logs", extensions: ["log", "txt", "csv", "json", "jsonl", "xml"] }, { name: "All files", extensions: ["*"] }]} />
        </Field>
        <div className="grid grid-cols-3 gap-3">
          <Field label="Format">
            <Select value={format} onChange={setFormat} options={(formats ?? ["auto"]).map((f) => ({ value: f, label: f === "auto" ? "Auto-detect" : label(f) }))} />
          </Field>
          <Field label="Year (syslog)" hint="Syslog lines have no year. Defaults to the acquisition date's year, else the current year — recorded as an assumption.">
            <Input value={year} onChange={(e) => setYear(e.target.value.replace(/\D/g, "").slice(0, 4))} placeholder="auto" />
          </Field>
          <Field label="Timezone" hint="For timestamps without an offset: UTC or ±HH:MM">
            <Input value={tz} onChange={(e) => setTz(e.target.value)} />
          </Field>
        </div>
        <Switch checked={rules} onChange={setRules} label="Run enabled detection rules" />
      </div>
    </Modal>
  );
}

function ImportDetail({ imp, caseId }: { imp: NonNullable<Awaited<ReturnType<typeof api.logImports>>[number]>; caseId: string }) {
  const [tab, setTab] = useState<"events" | "findings">(imp.finding_count ? "findings" : "events");
  return (
    <Card className="min-w-0">
      <CardHeader
        title={imp.filename}
        description={
          <>
            {label(imp.format)} · {imp.line_count.toLocaleString()} lines · {imp.parsed_count.toLocaleString()} parsed · {imp.error_count.toLocaleString()} unparsed · imported {formatTs(imp.imported_at).slice(0, 16)}
          </>
        }
      />
      {(imp.assumed_year || imp.truncated) && (
        <div className="space-y-2 px-4 pt-3">
          {imp.assumed_year && (
            <Callout tone="warn" icon={<AlertTriangle className="size-3.5" />}>
              This format records no year. Year <b>{imp.assumed_year}</b> and timezone <b>{imp.assumed_tz}</b> were assumed; timestamps are marked approximate.
            </Callout>
          )}
          {imp.truncated && <Callout tone="warn">The file exceeded the event limit; only the first portion was parsed.</Callout>}
        </div>
      )}
      <Tabs className="px-2" value={tab} onChange={setTab} tabs={[{ id: "findings", label: "Findings", count: imp.finding_count }, { id: "events", label: "Events", count: imp.parsed_count }]} />
      {tab === "events" ? <Events importId={imp.id} /> : <Findings caseId={caseId} importId={imp.id} />}
    </Card>
  );
}

const PAGE = 1000;

function Events({ importId }: { importId: string }) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [eventType, setEventType] = useState("");
  const [src, setSrc] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const { data, error, loading } = useQuery(() => api.logEvents({ log_import_id: importId, query, severity, event_type: eventType, src_ip: src, offset, limit: PAGE }), [importId, query, severity, eventType, src, offset]);
  useEffect(() => setOffset(0), [query, severity, eventType, src]);
  const parentRef = useRef<HTMLDivElement>(null);
  const rows = data?.rows ?? [];
  const virt = useVirtualizer({ count: rows.length, getScrollElement: () => parentRef.current, estimateSize: () => 30, overscan: 20 });

  return (
    <div>
      <Toolbar>
        <Input placeholder="Search message / raw line…" value={query} onChange={(e) => setQuery(e.target.value)} className="w-56" />
        <Select aria-label="Filter by event type" value={eventType} onChange={setEventType} options={(data?.by_type ?? []).map(([t, n]) => ({ value: t, label: `${label(t)} (${n})` }))} placeholder="All event types" className="w-48" />
        <Select aria-label="Filter by severity" value={severity} onChange={setSeverity} options={(data?.by_severity ?? []).map(([t, n]) => ({ value: t, label: `${t} (${n})` }))} placeholder="All severities" className="w-36" />
        <Input placeholder="Source IP" value={src} onChange={(e) => setSrc(e.target.value)} className="w-36" />
        <span className="ml-auto text-xs text-muted">{data ? `${data.total.toLocaleString()} matching` : ""}</span>
      </Toolbar>
      {data && data.top_src.length > 0 && (
        <div className="flex flex-wrap gap-1.5 px-3 pb-2 text-[11px]">
          <span className="text-muted">Top sources:</span>
          {data.top_src.slice(0, 8).map(([ip, n]) => (
            <button key={ip} type="button" onClick={() => setSrc(ip)} className="mono rounded border border-line px-1.5 hover:bg-raised">
              {ip} <span className="text-muted">{n}</span>
            </button>
          ))}
        </div>
      )}
      {loading && !data ? (
        <Loading />
      ) : error ? (
        <ErrorBox error={error} />
      ) : !rows.length ? (
        <EmptyState icon={<FileSearch className="size-5" />} title="No events match" />
      ) : (
        <>
          <div aria-hidden="true" className="grid grid-cols-[64px_150px_120px_80px_120px_minmax(0,1fr)] gap-2 border-y border-line bg-panel-2 px-3 py-1.5 text-[10.5px] font-semibold uppercase tracking-wide text-muted">
            <span>Line</span>
            <span>Time (UTC)</span>
            <span>Type</span>
            <span>Severity</span>
            <span>Source</span>
            <span>Message</span>
          </div>
          <div ref={parentRef} className="h-[calc(100vh-430px)] min-h-[300px] overflow-auto" role="region" aria-label="Parsed log events">
            <div style={{ height: virt.getTotalSize(), position: "relative" }}>
              {virt.getVirtualItems().map((v) => {
                const e = rows[v.index];
                return (
                  <div
                    key={e.id}
                    onClick={() => setSelected(e)}
                    role="button"
                    tabIndex={0}
                    aria-pressed={selected?.id === e.id}
                    onKeyDown={(k) => {
                      if (k.key === "Enter" || k.key === " ") {
                        k.preventDefault();
                        setSelected(e);
                      }
                    }}
                    className={cn("absolute left-0 grid w-full cursor-pointer focus-visible:bg-raised grid-cols-[64px_150px_120px_80px_120px_minmax(0,1fr)] items-center gap-2 border-b border-line/60 px-3 text-[12px] hover:bg-raised", selected?.id === e.id && "bg-accent-soft")}
                    style={{ top: v.start, height: v.size }}
                  >
                    <span className="mono text-[11px] text-muted">{e.line_no}</span>
                    <span className="mono truncate text-[11px]">{e.ts_utc ? formatTs(e.ts_utc).slice(0, 19) : e.raw_timestamp || "—"}</span>
                    <span className="truncate">{label(e.event_type)}</span>
                    <span>
                      <Badge tone={sevTone(e.severity)}>{e.severity}</Badge>
                    </span>
                    <span className="mono truncate text-[11px]">{e.src_ip || e.host || "—"}</span>
                    <span className="truncate text-fg-2" title={e.message}>
                      {e.message}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
          <div className="flex items-center justify-between border-t border-line px-3 py-2 text-xs text-muted">
            <span>
              Rows {offset + 1}–{offset + rows.length} of {data!.total.toLocaleString()}
            </span>
            <div className="flex gap-2">
              <Button size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                Previous
              </Button>
              <Button size="sm" disabled={offset + rows.length >= data!.total} onClick={() => setOffset(offset + PAGE)}>
                Next
              </Button>
            </div>
          </div>
        </>
      )}
      <Modal open={!!selected} onClose={() => setSelected(null)} width="max-w-2xl" title={`Line ${selected?.line_no ?? ""}`}>
        {selected && (
          <div className="space-y-3 text-[12.5px]">
            <div className="grid grid-cols-2 gap-x-4 gap-y-1">
              {(
                [
                  ["Timestamp (UTC)", selected.ts_utc ? formatTs(selected.ts_utc) : "—"],
                  ["Raw timestamp", selected.raw_timestamp],
                  ["Event type", label(selected.event_type)],
                  ["Severity", selected.severity],
                  ["Host", selected.host],
                  ["Process", selected.process],
                  ["Source IP", selected.src_ip],
                  ["Destination IP", selected.dst_ip],
                  ["User", selected.user_name],
                  ["HTTP", [selected.http_method, selected.http_path, selected.http_status ?? ""].filter(Boolean).join(" ")],
                ] as [string, string][]
              )
                .filter(([, v]) => v)
                .map(([k, v]) => (
                  <div key={k}>
                    <span className="text-muted">{k}: </span>
                    <span className="mono break-all">{v}</span>
                  </div>
                ))}
            </div>
            <div>
              <div className="mb-1 text-xs text-muted">Raw line (as stored)</div>
              <pre className="mono max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md border border-line bg-panel-2 p-2 text-[11px]">{selected.raw_line}</pre>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}

function Findings({ caseId, importId }: { caseId: string; importId: string }) {
  const { data, loading } = useQuery(() => api.logFindings(caseId, importId), [caseId, importId]);
  if (loading && !data) return <Loading />;
  if (!data?.length) return <EmptyState icon={<ShieldAlert className="size-5" />} title="No rule findings" description="No enabled detection rule matched this log. That does not mean the activity in it is benign." />;
  return (
    <div className="space-y-2 p-4">
      {data.map((f) => (
        <div key={f.id} className="rounded-md border border-line p-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={sevTone(f.severity)}>{f.severity}</Badge>
            <span className="font-medium">{f.rule_name}</span>
            {f.group_key && <span className="mono text-[11.5px] text-cyan">{f.group_key}</span>}
            <span className="ml-auto text-[11px] text-muted">
              {f.event_count} event(s) · {f.first_ts ? formatTs(f.first_ts).slice(0, 19) : "?"} → {f.last_ts ? formatTs(f.last_ts).slice(11, 19) : "?"}
            </span>
          </div>
          <p className="mt-1 text-[12.5px] text-fg-2">{f.reason}</p>
          {f.sample_lines.length > 0 && (
            <details className="mt-1">
              <summary className="cursor-pointer text-[11px] text-muted">Sample lines ({f.sample_lines.length})</summary>
              <pre className="mono mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded bg-panel-2 p-2 text-[10.5px]">{f.sample_lines.join("\n")}</pre>
            </details>
          )}
        </div>
      ))}
    </div>
  );
}

const RULE_FIELDS = ["raw_line", "message", "http_path", "user_name", "src_ip", "dst_ip", "host", "process", "event_type"];
const GROUP_BY = ["src_ip", "dst_ip", "user_name", "host", "http_path"];
const SEVERITIES = ["info", "low", "medium", "high"];

function Rules() {
  const { data, loading } = useQuery(() => api.ruleList(), []);
  const { busy, run } = useAction();
  const [editing, setEditing] = useState<Rule | null>(null);
  const [deleting, setDeleting] = useState<Rule | null>(null);
  const blank: Rule = { id: "", name: "", description: "", rule_kind: "regex", field: "raw_line", pattern: "", event_type: "", group_by: "src_ip", threshold: 5, window_secs: 300, severity: "medium", enabled: true, builtin: false };
  return (
    <Card>
      <Toolbar>
        <span className="text-xs text-muted">Regex rules match a field of each event (linear-time engine). Threshold rules count events of a type per group within a time window. Rules apply to new imports.</span>
        <Button className="ml-auto" variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setEditing(blank)}>
          New rule
        </Button>
      </Toolbar>
      {loading && !data ? (
        <Loading />
      ) : (
        <Table>
          <thead>
            <tr>
              <Th>Enabled</Th>
              <Th>Name</Th>
              <Th>Kind</Th>
              <Th>Logic</Th>
              <Th>Severity</Th>
              <Th />
            </tr>
          </thead>
          <tbody>
            {(data ?? []).map((r) => (
              <Tr key={r.id}>
                <Td>
                  <input type="checkbox" checked={r.enabled} onChange={(e) => void run("toggle", () => api.ruleSave({ ...r, enabled: e.target.checked }))} className="accent-[var(--tv-accent)]" />
                </Td>
                <Td>
                  <div className="font-medium">{r.name}</div>
                  <div className="text-[11px] text-fg-2">{r.description}</div>
                </Td>
                <Td>
                  {r.rule_kind} {r.builtin && <Badge>built-in</Badge>}
                </Td>
                <Td className="mono max-w-[320px] truncate text-[11px]">{r.rule_kind === "regex" ? `${r.field} ~ /${r.pattern}/` : `≥${r.threshold} ${r.event_type} per ${r.group_by} in ${r.window_secs}s`}</Td>
                <Td>
                  <Badge tone={sevTone(r.severity)}>{r.severity}</Badge>
                </Td>
                <Td className="whitespace-nowrap">
                  {!r.builtin && (
                    <>
                      <Button size="sm" variant="ghost" onClick={() => setEditing(r)}>
                        Edit
                      </Button>
                      <Button size="icon" variant="ghost" title="Delete rule" aria-label={`Delete rule ${r.name}`} onClick={() => setDeleting(r)}>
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
      <RuleModal rule={editing} onClose={() => setEditing(null)} />
      <ConfirmDialog open={!!deleting} title="Delete rule?" danger confirmLabel="Delete" message={`Delete "${deleting?.name}"? Existing findings are kept.`} busy={busy === "del"} onClose={() => setDeleting(null)} onConfirm={async () => { if (deleting) await run("del", () => api.ruleDelete(deleting.id), "Rule deleted"); setDeleting(null); }} />
    </Card>
  );
}

function RuleModal({ rule, onClose }: { rule: Rule | null; onClose: () => void }) {
  const [r, setR] = useState<Rule | null>(rule);
  const [prev, setPrev] = useState<Rule | null>(null);
  const { busy, run } = useAction();
  if (rule !== prev) {
    setPrev(rule);
    setR(rule);
  }
  if (!r) return null;
  const set = <K extends keyof Rule>(k: K, v: Rule[K]) => setR({ ...r, [k]: v });
  return (
    <Modal
      open={!!rule}
      onClose={onClose}
      width="max-w-xl"
      title={r.id ? "Edit rule" : "New detection rule"}
      footer={
        <Button variant="primary" disabled={!r.name.trim()} loading={busy === "save"} onClick={async () => { const x = await run("save", () => api.ruleSave(r), "Rule saved"); if (x) onClose(); }}>
          Save rule
        </Button>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <Field label="Name" required className="col-span-2">
          <Input value={r.name} onChange={(e) => set("name", e.target.value)} />
        </Field>
        <Field label="Description" className="col-span-2">
          <Textarea rows={2} value={r.description} onChange={(e) => set("description", e.target.value)} />
        </Field>
        <Field label="Kind">
          <Select value={r.rule_kind} onChange={(v) => set("rule_kind", v)} options={["regex", "threshold"]} />
        </Field>
        <Field label="Severity">
          <Select value={r.severity} onChange={(v) => set("severity", v)} options={SEVERITIES} />
        </Field>
        {r.rule_kind === "regex" ? (
          <>
            <Field label="Field">
              <Select value={r.field} onChange={(v) => set("field", v)} options={RULE_FIELDS} />
            </Field>
            <Field label="Pattern" hint="Rust regex syntax; (?i) for case-insensitive">
              <Input className="mono" value={r.pattern} onChange={(e) => set("pattern", e.target.value)} />
            </Field>
          </>
        ) : (
          <>
            <Field label="Event type" hint="e.g. auth_failure, http_4xx, firewall_block">
              <Input className="mono" value={r.event_type} onChange={(e) => set("event_type", e.target.value)} />
            </Field>
            <Field label="Group by">
              <Select value={r.group_by} onChange={(v) => set("group_by", v)} options={GROUP_BY} />
            </Field>
            <Field label="Threshold (events)">
              <Input type="number" value={r.threshold} onChange={(e) => set("threshold", Number(e.target.value))} />
            </Field>
            <Field label="Window (seconds)">
              <Input type="number" value={r.window_secs} onChange={(e) => set("window_secs", Number(e.target.value))} />
            </Field>
          </>
        )}
      </div>
    </Modal>
  );
}
