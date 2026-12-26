import { AlertTriangle, Network, Radio } from "lucide-react";
import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useSearchParams } from "react-router-dom";
import { CaseGate } from "../components/CaseGate";
import { EvidencePicker } from "../components/EvidencePicker";
import { Badge, Button, Callout, Card, CardHeader, ChartFigure, chartSummary, EmptyState, Input, Loading, PageHeader, Stat, Table, Tabs, Td, Th, Toolbar, Tr, cn } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import type { CaptureRecord, Case } from "../types";
import { formatBytes, formatTs } from "../utils/format";

export default function NetworkPage() {
  return <CaseGate>{(c) => <NetworkView c={c} />}</CaseGate>;
}

const tooltipStyle = { background: "var(--tv-raised)", border: "1px solid var(--tv-line)", borderRadius: 6, fontSize: 12, color: "var(--tv-fg)" };

function NetworkView({ c }: { c: Case }) {
  const [evidence, setEvidence] = useState("");
  const [params] = useSearchParams();
  const [captureId, setCaptureId] = useState<string | null>(params.get("id"));
  const { busy, run } = useAction();
  const { data: captures, loading } = useQuery(() => api.pcapList(c.id), [c.id]);
  useEffect(() => {
    if (!captureId && captures?.length) setCaptureId(captures[0].id);
  }, [captures, captureId]);
  const current = captures?.find((x) => x.id === captureId) ?? null;

  return (
    <>
      <PageHeader
        icon={<Network className="size-4.5" />}
        title="Network Capture Analyzer"
        description="Offline analysis of PCAP and PCAPNG files you already have. TraceVault does not capture live traffic, decrypt TLS, or reconstruct payloads — it summarizes packet headers, conversations and DNS."
      />
      <Card className="mb-4">
        <div className="flex flex-wrap items-center gap-2 p-3">
          <EvidencePicker caseId={c.id} value={evidence} onChange={setEvidence} accept={(e) => e.evidence_type === "pcap" || ["pcap", "pcapng", "cap"].includes(e.extension.toLowerCase())} filters={[{ name: "Packet captures", extensions: ["pcap", "pcapng", "cap"] }]} importLabel="Import capture…" />
          <Button
            variant="primary"
            disabled={!evidence}
            loading={busy === "an"}
            onClick={async () => {
              const r = await run("an", () => api.pcapAnalyze(evidence), (x) => `Analyzed ${x.packet_count.toLocaleString()} packet(s)`);
              if (r) setCaptureId(r.id);
            }}
          >
            Analyze capture
          </Button>
        </div>
      </Card>
      {loading && !captures ? (
        <Loading />
      ) : !captures?.length ? (
        <Card>
          <EmptyState icon={<Radio className="size-5" />} title="No captures analyzed" description="Import a .pcap or .pcapng file and analyze it. Analysis is streamed, so large captures are supported and can be cancelled." />
        </Card>
      ) : (
        <>
          {captures.length > 1 && (
            <div className="mb-3 flex flex-wrap gap-1.5">
              {captures.map((x) => (
                <button key={x.id} type="button" onClick={() => setCaptureId(x.id)} className={cn("rounded-md border px-2.5 py-1 text-xs", x.id === captureId ? "border-accent bg-accent-soft text-accent" : "border-line text-fg-2 hover:bg-raised")}>
                  {x.filename}
                </button>
              ))}
            </div>
          )}
          {current && <CaptureView key={current.id} cap={current} />}
        </>
      )}
    </>
  );
}

function CaptureView({ cap }: { cap: CaptureRecord }) {
  const s = cap.summary;
  const [tab, setTab] = useState<"overview" | "conversations" | "dns">("overview");
  const protocols = Object.entries(s.protocols ?? {}).sort((a, b) => b[1] - a[1]).map(([name, value]) => ({ name, value }));
  return (
    <>
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Stat label="Packets" value={cap.packet_count.toLocaleString()} />
        <Stat label="Bytes" value={formatBytes(cap.total_bytes)} />
        <Stat label="Duration" value={s.duration_seconds !== undefined ? `${s.duration_seconds.toFixed(1)} s` : "—"} />
        <Stat label="Conversations" value={(s.conversation_count ?? 0).toLocaleString()} />
        <Stat label="Malformed" value={cap.malformed.toLocaleString()} tone={cap.malformed ? "warn" : undefined} />
      </div>
      {(cap.truncated || (s.notes?.length ?? 0) > 0 || (s.undecoded ?? 0) > 0) && (
        <div className="mb-4">
          <Callout tone="warn" icon={<AlertTriangle className="size-3.5" />} title="Analysis notes">
            <ul className="list-disc pl-4">
              {cap.truncated && <li>Packet limit reached; statistics cover the analyzed portion only.</li>}
              {(s.undecoded ?? 0) > 0 && <li>{s.undecoded!.toLocaleString()} packet(s) used link or network layers that were not decoded.</li>}
              {s.dns_truncated && <li>DNS record list truncated.</li>}
              {s.notes?.map((n, i) => <li key={i}>{n}</li>)}
            </ul>
          </Callout>
        </div>
      )}
      <Card>
        <CardHeader title={cap.filename} description={`${cap.format.toUpperCase()}${s.version ? ` ${s.version}` : ""} · link types: ${(s.link_types ?? []).join(", ") || "—"} · ${cap.first_ts ? formatTs(cap.first_ts) : "?"} → ${cap.last_ts ? formatTs(cap.last_ts) : "?"}`} />
        <Tabs className="px-2" value={tab} onChange={setTab} tabs={[{ id: "overview", label: "Overview" }, { id: "conversations", label: "Conversations" }, { id: "dns", label: "DNS" }]} />
        {tab === "overview" && (
          <div className="grid gap-4 p-4 lg:grid-cols-2">
            <ChartBox title="Protocols (packets)" summary={chartSummary("Packets by protocol", protocols.map((p) => [p.name, p.value]))}>
              <BarChart accessibilityLayer={false} data={protocols} layout="vertical" margin={{ left: 10 }}>
                <CartesianGrid horizontal={false} stroke="var(--tv-line)" />
                <XAxis type="number" tick={{ fontSize: 10, fill: "var(--tv-muted)" }} />
                <YAxis type="category" dataKey="name" width={70} tick={{ fontSize: 11, fill: "var(--tv-fg-2)" }} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "var(--tv-raised)" }} />
                <Bar dataKey="value" fill="var(--tv-accent)" radius={[0, 3, 3, 0]} isAnimationActive={false} />
              </BarChart>
            </ChartBox>
            <ChartBox title="Packets per minute" summary={chartSummary("Packets per minute", s.per_minute ?? [])}>
              <BarChart accessibilityLayer={false} data={(s.per_minute ?? []).map(([m, n]) => ({ m: m.slice(11, 16) || m, n }))}>
                <CartesianGrid vertical={false} stroke="var(--tv-line)" />
                <XAxis dataKey="m" tick={{ fontSize: 10, fill: "var(--tv-muted)" }} />
                <YAxis tick={{ fontSize: 10, fill: "var(--tv-muted)" }} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "var(--tv-raised)" }} />
                <Bar dataKey="n" name="packets" fill="var(--tv-cyan)" isAnimationActive={false} />
              </BarChart>
            </ChartBox>
            <TopList title="Top sources" rows={(s.top_src ?? []).map(([ip, p, b]) => [ip, `${p.toLocaleString()} pkts · ${formatBytes(b)}`])} />
            <TopList title="Top destinations" rows={(s.top_dst ?? []).map(([ip, p, b]) => [ip, `${p.toLocaleString()} pkts · ${formatBytes(b)}`])} />
            <TopList title="Top destination ports" rows={(s.top_dst_ports ?? []).map(([port, n]) => [port, `${n.toLocaleString()} pkts`])} />
            <TopList title="Packet sizes" rows={[...(s.size_histogram ?? []).map(([k, n]) => [k, n.toLocaleString()] as [string, string]), ["min / avg / max", `${s.size_min ?? "—"} / ${s.size_avg !== undefined ? s.size_avg.toFixed(0) : "—"} / ${s.size_max ?? "—"} bytes`]]} />
          </div>
        )}
        {tab === "conversations" && <Observations captureId={cap.id} kind="conversation" />}
        {tab === "dns" && <Observations captureId={cap.id} kind="dns" />}
      </Card>
    </>
  );
}

function ChartBox({ title, summary, children }: { title: string; summary: string; children: React.ReactElement }) {
  return (
    <div className="rounded-md border border-line p-3">
      <div className="mb-2 text-xs font-medium text-muted">{title}</div>
      <ChartFigure className="h-56" summary={summary}>
        <ResponsiveContainer width="100%" height="100%">
          {children}
        </ResponsiveContainer>
      </ChartFigure>
    </div>
  );
}

function TopList({ title, rows }: { title: string; rows: [string, string][] }) {
  return (
    <div className="rounded-md border border-line p-3">
      <div className="mb-2 text-xs font-medium text-muted">{title}</div>
      {rows.length === 0 ? (
        <div className="text-xs text-muted">No data</div>
      ) : (
        rows.slice(0, 10).map(([k, v]) => (
          <div key={k} className="flex justify-between border-b border-line/50 py-1 text-[12px] last:border-0">
            <span className="mono">{k}</span>
            <span className="text-fg-2">{v}</span>
          </div>
        ))
      )}
    </div>
  );
}

function Observations({ captureId, kind }: { captureId: string; kind: "conversation" | "dns" }) {
  const [q, setQ] = useState("");
  const { data, loading } = useQuery(() => api.pcapObservations(captureId, kind, q, 2000), [captureId, kind, q]);
  return (
    <div>
      <Toolbar>
        <Input placeholder={kind === "dns" ? "Filter by name, IP…" : "Filter by IP…"} value={q} onChange={(e) => setQ(e.target.value)} className="w-64" />
        <span className="ml-auto text-xs text-muted">{data?.length ?? 0} row(s){data?.length === 2000 && " (first 2,000)"}</span>
      </Toolbar>
      {loading && !data ? (
        <Loading />
      ) : !data?.length ? (
        <EmptyState title={kind === "dns" ? "No DNS traffic decoded" : "No conversations"} description={kind === "dns" ? "Only unencrypted DNS over UDP/TCP port 53 is decoded." : undefined} />
      ) : kind === "conversation" ? (
        <Table className="max-h-[55vh]">
          <thead>
            <tr>
              <Th>Proto</Th>
              <Th>Endpoint A</Th>
              <Th>Endpoint B</Th>
              <Th>Packets</Th>
              <Th>Bytes</Th>
              <Th>First</Th>
              <Th>Last</Th>
            </tr>
          </thead>
          <tbody>
            {data.map((o, i) => (
              <Tr key={i}>
                <Td>
                  <Badge>{o.protocol}</Badge>
                </Td>
                <Td className="mono text-[11.5px]">
                  {o.src_ip}
                  {o.src_port !== null && `:${o.src_port}`}
                </Td>
                <Td className="mono text-[11.5px]">
                  {o.dst_ip}
                  {o.dst_port !== null && `:${o.dst_port}`}
                </Td>
                <Td className="tabular-nums">{o.packets.toLocaleString()}</Td>
                <Td className="tabular-nums">{formatBytes(o.bytes)}</Td>
                <Td className="mono text-[11px]">{o.first_ts ? formatTs(o.first_ts).slice(11, 23) : "—"}</Td>
                <Td className="mono text-[11px]">{o.last_ts ? formatTs(o.last_ts).slice(11, 23) : "—"}</Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      ) : (
        <Table className="max-h-[55vh]">
          <thead>
            <tr>
              <Th>Kind</Th>
              <Th>Name</Th>
              <Th>Type</Th>
              <Th>Answer</Th>
              <Th>Client → Server</Th>
              <Th>Time</Th>
            </tr>
          </thead>
          <tbody>
            {data.map((o, i) => (
              <Tr key={i}>
                <Td>
                  <Badge tone={o.obs_type === "dns_answer" ? "ok" : "neutral"}>{o.obs_type === "dns_answer" ? "answer" : "query"}</Badge>
                </Td>
                <Td className="mono max-w-[300px] truncate text-[11.5px]">{o.detail?.name ?? ""}</Td>
                <Td>{o.detail?.qtype ?? ""}</Td>
                <Td className="mono max-w-[220px] truncate text-[11.5px]">{o.detail?.answer ?? ""}</Td>
                <Td className="mono text-[11px]">
                  {o.src_ip} → {o.dst_ip}
                </Td>
                <Td className="mono text-[11px]">{o.first_ts ? formatTs(o.first_ts).slice(0, 19) : "—"}</Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      )}
    </div>
  );
}
