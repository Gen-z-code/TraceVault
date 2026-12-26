import { AlertTriangle, Database, Info, Smartphone } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CaseGate } from "../components/CaseGate";
import { EvidencePicker } from "../components/EvidencePicker";
import { Badge, Button, Callout, Card, CardHeader, EmptyState, Input, KV, Loading, PageHeader, Stat, Table, Tabs, Td, Th, Tr, cn } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import type { AndroidRecord, Case } from "../types";
import { formatTs, label } from "../utils/format";

export default function AndroidPage() {
  return <CaseGate>{(c) => <AndroidView c={c} />}</CaseGate>;
}

function AndroidView({ c }: { c: Case }) {
  const [evidence, setEvidence] = useState("");
  const [params] = useSearchParams();
  const [selected, setSelected] = useState<string | null>(params.get("id"));
  const [tab, setTab] = useState<"artifacts" | "sqlite">("artifacts");
  const [dbEvidence, setDbEvidence] = useState("");
  const { busy, run } = useAction();
  const { data: recs, loading } = useQuery(() => api.androidList(c.id), [c.id]);
  useEffect(() => {
    if (!selected && recs?.length) setSelected(recs[0].id);
  }, [recs, selected]);
  const current = recs?.find((r) => r.id === selected) ?? null;

  return (
    <>
      <PageHeader
        icon={<Smartphone className="size-4.5" />}
        title="Android Forensics Workspace"
        description="Analyze Android artifacts you have already acquired lawfully: getprop output, package lists, dumpsys package, logcat, bugreport zips, and SQLite databases (opened read-only). TraceVault does not connect to devices or bypass any lock, encryption or security boundary."
      />
      <div className="mb-4">
        <Callout tone="info" icon={<Info className="size-3.5" />}>
          Acquisition happens outside TraceVault (e.g. <span className="mono">adb shell getprop &gt; getprop.txt</span> on a device you are authorized to examine). Import the resulting files here.
        </Callout>
      </div>
      <Tabs className="mb-3" value={tab} onChange={setTab} tabs={[{ id: "artifacts", label: "Artifacts", count: recs?.length }, { id: "sqlite", label: "SQLite browser" }]} />
      {tab === "sqlite" ? (
        <SqliteBrowser caseId={c.id} evidence={dbEvidence} setEvidence={setDbEvidence} />
      ) : (
        <>
          <Card className="mb-4">
            <div className="flex flex-wrap items-center gap-2 p-3">
              <EvidencePicker caseId={c.id} value={evidence} onChange={setEvidence} accept={(e) => ["text", "log", "archive", "android", "other"].includes(e.evidence_type) || ["txt", "log", "zip"].includes(e.extension.toLowerCase())} filters={[{ name: "Android artifacts", extensions: ["txt", "log", "zip"] }]} importLabel="Import artifact…" />
              <Button variant="primary" disabled={!evidence || c.status === "archived"} loading={busy === "an"} onClick={async () => { const r = await run("an", () => api.androidAnalyze(evidence), (x) => `Parsed as ${label(x.artifact_type)}`); if (r) setSelected(r.id); }}>
                Analyze artifact
              </Button>
            </div>
          </Card>
          {loading && !recs ? (
            <Loading />
          ) : !recs?.length ? (
            <Card>
              <EmptyState icon={<Smartphone className="size-5" />} title="No artifacts analyzed" description="The artifact type is detected from content: getprop, pm list packages, dumpsys package, logcat (threadtime) or a bugreport zip." />
            </Card>
          ) : (
            <div className="grid gap-4 xl:grid-cols-[260px_minmax(0,1fr)]">
              <Card className="h-fit">
                {recs.map((r) => (
                  <button key={r.id} type="button" onClick={() => setSelected(r.id)} className={cn("block w-full border-b border-line px-3 py-2 text-left last:border-0 hover:bg-raised", r.id === selected && "bg-accent-soft")}>
                    <div className="truncate text-[12.5px] font-medium">{r.filename}</div>
                    <div className="text-[11px] text-muted">
                      {label(r.artifact_type)} · {formatTs(r.parsed_at).slice(0, 10)}
                    </div>
                  </button>
                ))}
              </Card>
              {current && <ArtifactView key={current.id} r={current} />}
            </div>
          )}
        </>
      )}
    </>
  );
}

function ArtifactView({ r }: { r: AndroidRecord }) {
  const s = r.summary;
  const tabs = [
    s.device && Object.keys(s.device).length ? { id: "device" as const, label: "Device" } : null,
    s.packages?.length ? { id: "packages" as const, label: "Packages", count: s.packages.length } : null,
    s.permission_summary?.length ? { id: "permissions" as const, label: "Sensitive permissions" } : null,
    s.logcat ? { id: "logcat" as const, label: "Logcat" } : null,
    s.sections?.length ? { id: "sections" as const, label: "Bugreport sections" } : null,
  ].filter(Boolean) as { id: "device" | "packages" | "permissions" | "logcat" | "sections"; label: string; count?: number }[];
  const [tab, setTab] = useState(tabs[0]?.id ?? "device");
  return (
    <Card className="min-w-0">
      <CardHeader title={r.filename} description={<span className="mono">{label(r.artifact_type)} · SHA-256 {r.sha256.slice(0, 16)}…</span>} />
      {(s.notes?.length ?? 0) > 0 && (
        <div className="px-4 pt-3">
          <Callout tone="warn" icon={<AlertTriangle className="size-3.5" />}>
            <ul className="list-disc pl-4">
              {s.notes!.map((n, i) => (
                <li key={i}>{n}</li>
              ))}
            </ul>
          </Callout>
        </div>
      )}
      {tabs.length === 0 ? (
        <EmptyState title="Nothing recognized" description="No device properties, packages, logcat lines or bugreport sections were recognized in this file." />
      ) : (
        <>
          <Tabs className="px-2" value={tab} onChange={setTab} tabs={tabs} />
          <div className="p-4">
            {tab === "device" && s.device && <KV items={Object.entries(s.device).map(([k, v]) => [label(k), <span key={k} className="mono text-[12px] break-all">{v}</span>])} />}
            {tab === "packages" && <Packages r={r} />}
            {tab === "permissions" && (
              <div className="space-y-2">
                <p className="text-[11.5px] text-muted">Uses granted permissions where the artifact records them, otherwise requested permissions. Holding a permission does not show it was used.</p>
                {s.permission_summary!.map((p) => (
                  <div key={p.permission} className="rounded-md border border-line p-2.5">
                    <div className="flex items-center gap-2">
                      <span className="font-medium">{p.label}</span>
                      <span className="mono text-[10.5px] text-muted">{p.permission}</span>
                      <Badge className="ml-auto">{p.packages.length}</Badge>
                    </div>
                    <div className="mono mt-1 text-[11px] text-fg-2">{p.packages.join(", ")}</div>
                  </div>
                ))}
              </div>
            )}
            {tab === "logcat" && s.logcat && (
              <div className="space-y-4">
                <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                  <Stat label="Lines" value={s.logcat.lines.toLocaleString()} />
                  <Stat label="Parsed" value={s.logcat.parsed.toLocaleString()} />
                  <Stat label="Crashes" value={s.logcat.crashes.length} tone={s.logcat.crashes.length ? "warn" : undefined} />
                  <Stat label="Span" value={s.logcat.first_ts ? `${formatTs(s.logcat.first_ts).slice(5, 16)} → ${s.logcat.last_ts ? formatTs(s.logcat.last_ts).slice(5, 16) : "?"}` : "—"} />
                </div>
                {s.logcat.year_assumed && <Callout tone="warn">Logcat threadtime lines have no year; {s.logcat.year_assumed} was assumed.</Callout>}
                <div className="grid gap-4 lg:grid-cols-2">
                  <div>
                    <div className="mb-1 text-xs font-medium text-muted">By level</div>
                    <KV items={Object.entries(s.logcat.by_level).map(([k, v]) => [k, v.toLocaleString()])} />
                  </div>
                  <div>
                    <div className="mb-1 text-xs font-medium text-muted">Top tags</div>
                    <KV items={s.logcat.top_tags.slice(0, 10).map(([k, v]) => [k, v.toLocaleString()])} />
                  </div>
                </div>
                {s.logcat.crashes.length > 0 && <LineBlock title="Crash lines" lines={s.logcat.crashes} />}
                {s.logcat.notable.length > 0 && <LineBlock title="Notable lines" lines={s.logcat.notable} />}
              </div>
            )}
            {tab === "sections" && (
              <div className="flex flex-wrap gap-1.5">
                {s.sections!.map((x) => (
                  <Badge key={x}>{x}</Badge>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </Card>
  );
}

function LineBlock({ title, lines }: { title: string; lines: string[] }) {
  return (
    <div>
      <div className="mb-1 text-xs font-medium text-muted">{title}</div>
      <pre className="mono max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-md border border-line bg-panel-2 p-2 text-[10.5px]">{lines.join("\n")}</pre>
    </div>
  );
}

function Packages({ r }: { r: AndroidRecord }) {
  const [q, setQ] = useState("");
  const [onlyThird, setOnlyThird] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const pkgs = useMemo(() => (r.summary.packages ?? []).filter((p) => (!q || p.name.toLowerCase().includes(q.toLowerCase())) && (!onlyThird || p.system === false)), [r, q, onlyThird]);
  return (
    <div>
      <div className="mb-2 flex items-center gap-3">
        <Input placeholder="Filter package name…" value={q} onChange={(e) => setQ(e.target.value)} className="w-64" />
        <label className="flex items-center gap-1.5 text-xs">
          <input type="checkbox" checked={onlyThird} onChange={(e) => setOnlyThird(e.target.checked)} className="accent-[var(--tv-accent)]" /> Third-party only
        </label>
        <span className="ml-auto text-xs text-muted">
          {r.summary.package_count ?? pkgs.length} package(s){r.summary.third_party_count !== undefined && `, ${r.summary.third_party_count} third-party`}
        </span>
      </div>
      <Table className="max-h-[55vh]">
        <thead>
          <tr>
            <Th>Package</Th>
            <Th>Version</Th>
            <Th>Installer</Th>
            <Th>Installed</Th>
            <Th>Sensitive</Th>
          </tr>
        </thead>
        <tbody>
          {pkgs.map((p) => (
            <Tr key={p.name} onClick={() => setOpen(open === p.name ? null : p.name)} active={open === p.name}>
              <Td className="max-w-[320px]">
                <div className="mono truncate text-[11.5px]">{p.name}</div>
                {p.system === true && <span className="text-[10px] text-muted">system</span>}
                {open === p.name && (
                  <div className="mt-1 space-y-1 text-[10.5px] text-fg-2">
                    {p.path && <div className="mono break-all">path: {p.path}</div>}
                    {p.uid !== null && <div>uid: {p.uid}</div>}
                    {p.last_update && <div>last update: {p.last_update}</div>}
                    <div>requested: {p.requested_permissions.length} · granted: {p.granted_permissions.length}</div>
                    {p.sensitive_permissions.length > 0 && <div className="mono">{p.sensitive_permissions.join(", ")}</div>}
                  </div>
                )}
              </Td>
              <Td className="text-[11.5px]">{p.version_name || p.version_code || "—"}</Td>
              <Td className="mono text-[11px]">{p.installer || "—"}</Td>
              <Td className="text-[11px]">{p.first_install || "—"}</Td>
              <Td>{p.sensitive_permissions.length > 0 ? <Badge tone="warn">{p.sensitive_permissions.length}</Badge> : <span className="text-muted">0</span>}</Td>
            </Tr>
          ))}
        </tbody>
      </Table>
    </div>
  );
}

function SqliteBrowser({ caseId, evidence, setEvidence }: { caseId: string; evidence: string; setEvidence: (v: string) => void }) {
  const [table, setTable] = useState("");
  const [offset, setOffset] = useState(0);
  const LIMIT = 200;
  const { data: tables, error, loading } = useQuery(() => (evidence ? api.androidSqliteTables(evidence) : Promise.resolve([])), [evidence]);
  const { data: page, loading: pl } = useQuery(() => (evidence && table ? api.androidSqliteRows(evidence, table, offset, LIMIT) : Promise.resolve(null)), [evidence, table, offset]);
  useEffect(() => {
    setTable("");
    setOffset(0);
  }, [evidence]);
  return (
    <>
      <Card className="mb-4">
        <div className="flex flex-wrap items-center gap-2 p-3">
          <EvidencePicker caseId={caseId} value={evidence} onChange={setEvidence} accept={(e) => e.evidence_type === "database"} filters={[{ name: "SQLite", extensions: ["db", "sqlite", "sqlite3"] }]} importLabel="Import database…" />
          <span className="text-[11.5px] text-muted">Opened read-only and immutable from the vault copy; browsing cannot alter the file or its hash.</span>
        </div>
      </Card>
      {!evidence ? (
        <Card>
          <EmptyState icon={<Database className="size-5" />} title="Choose a SQLite database" description="e.g. an app database exported from a lawful acquisition." />
        </Card>
      ) : loading && !tables ? (
        <Loading />
      ) : error ? (
        <Callout tone="danger">{error}</Callout>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[240px_minmax(0,1fr)]">
          <Card className="h-fit max-h-[calc(100vh-280px)] overflow-y-auto">
            {(tables ?? []).map((t) => (
              <button key={t.name} type="button" onClick={() => { setTable(t.name); setOffset(0); }} className={cn("flex w-full items-center justify-between border-b border-line px-3 py-1.5 text-left text-[12px] last:border-0 hover:bg-raised", table === t.name && "bg-accent-soft")}>
                <span className="mono truncate">{t.name}</span>
                <span className="text-[10.5px] text-muted">{t.row_count.toLocaleString()}</span>
              </button>
            ))}
          </Card>
          <Card className="min-w-0">
            {!table ? (
              <EmptyState title="Choose a table" />
            ) : pl && !page ? (
              <Loading />
            ) : page ? (
              <>
                <Table className="max-h-[calc(100vh-330px)]">
                  <thead>
                    <tr>
                      {page.columns.map((col) => (
                        <Th key={col}>{col}</Th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {page.rows.map((row, i) => (
                      <Tr key={i}>
                        {row.map((v, j) => (
                          <Td key={j} className="mono max-w-[260px] truncate text-[11px]" title={v === null ? "NULL" : String(v)}>
                            {v === null ? <span className="text-muted">NULL</span> : String(v)}
                          </Td>
                        ))}
                      </Tr>
                    ))}
                  </tbody>
                </Table>
                <div className="flex items-center justify-between border-t border-line px-3 py-2 text-xs text-muted">
                  <span>
                    Rows {page.total ? offset + 1 : 0}–{offset + page.rows.length} of {page.total.toLocaleString()}
                  </span>
                  <div className="flex gap-2">
                    <Button size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))}>
                      Previous
                    </Button>
                    <Button size="sm" disabled={offset + page.rows.length >= page.total} onClick={() => setOffset(offset + LIMIT)}>
                      Next
                    </Button>
                  </div>
                </div>
              </>
            ) : null}
          </Card>
        </div>
      )}
    </>
  );
}
