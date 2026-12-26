import { Activity, Download, Info, ListChecks, RefreshCw, Square } from "lucide-react";
import { useState } from "react";
import { Button, Card, CardHeader, EmptyState, ErrorBox, KV, Loading, PageHeader, Progress, StatusBadge, Table, Tabs, Td, Th, Tr } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { pickSavePath } from "../services/dialogs";
import { formatBytes, formatTs, label } from "../utils/format";

export default function DiagnosticsPage() {
  const [tab, setTab] = useState<"health" | "jobs" | "about">("health");
  return (
    <>
      <PageHeader icon={<Activity className="size-4.5" />} title="Diagnostics" description="Local health checks for the database, hash chains and evidence vault, plus background job history. Diagnostic exports contain no evidence content." />
      <Tabs className="mb-3" value={tab} onChange={setTab} tabs={[{ id: "health", label: "Health checks" }, { id: "jobs", label: "Jobs" }, { id: "about", label: "About" }]} />
      {tab === "health" && <Health />}
      {tab === "jobs" && <Jobs />}
      {tab === "about" && <About />}
    </>
  );
}

function Health() {
  const { data, error, loading, reload } = useQuery(() => api.diagnostics(), []);
  const { busy, run } = useAction();
  if (loading && !data) return <Loading text="Running checks (integrity check, chain verification, vault scan)…" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;
  const failed = data.checks.filter((c) => c.status !== "pass" && c.status !== "ok").length;
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader
          title={failed ? `${failed} check(s) need attention` : "All checks passed"}
          description={`Generated ${formatTs(data.generated_at)}`}
          icon={<ListChecks className="size-4" />}
          actions={
            <>
              <Button icon={<RefreshCw className="size-3.5" />} loading={loading} onClick={reload}>
                Re-run
              </Button>
              <Button
                icon={<Download className="size-3.5" />}
                loading={busy === "exp"}
                onClick={async () => {
                  const dest = await pickSavePath("Export diagnostics", `tracevault-diagnostics-${data.generated_at.slice(0, 10)}.json`, [{ name: "JSON", extensions: ["json"] }]);
                  if (dest) await run("exp", () => api.diagnosticsExport(dest), "Diagnostics exported");
                }}
              >
                Export
              </Button>
            </>
          }
        />
        <Table>
          <thead>
            <tr>
              <Th>Check</Th>
              <Th>Status</Th>
              <Th>Detail</Th>
            </tr>
          </thead>
          <tbody>
            {data.checks.map((c) => (
              <Tr key={c.name}>
                <Td className="font-medium">{label(c.name)}</Td>
                <Td>
                  <StatusBadge value={c.status} />
                </Td>
                <Td className="text-[12px] text-fg-2">{c.detail}</Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      </Card>
      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader title="Environment" />
          <div className="p-4">
            <KV
              items={[
                ["App version", data.app_version],
                ["OS", data.os],
                ["Architecture", data.arch],
                ["SQLite", data.sqlite_version],
                ["Schema version", String(data.schema_version)],
                ["Workspace", <span key="w" className="mono text-[11px] break-all">{data.workspace_path}</span>],
              ]}
            />
          </div>
        </Card>
        <Card>
          <CardHeader title="Records" />
          <div className="p-4">
            <KV items={data.counts.map(([k, v]) => [label(k), v.toLocaleString()])} />
          </div>
        </Card>
        <Card>
          <CardHeader title="Storage" />
          <div className="p-4">
            <KV items={data.storage.map(([k, v]) => [label(k), formatBytes(v)])} />
          </div>
        </Card>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader title="Parsers" description="Built-in, offline parsers and the formats they handle." />
          <div className="p-4">
            <KV items={data.parsers.map(([k, v]) => [label(k), v])} />
          </div>
        </Card>
        <Card>
          <CardHeader title="Recent errors" description="From logs/errors.log in the workspace (no evidence content is logged)." />
          {data.recent_errors.length === 0 ? (
            <EmptyState title="No recent errors" />
          ) : (
            <pre className="mono max-h-72 overflow-auto whitespace-pre-wrap break-all p-4 text-[10.5px] text-fg-2">{data.recent_errors.join("\n")}</pre>
          )}
        </Card>
      </div>
    </div>
  );
}

function Jobs() {
  const { data, loading, reload } = useQuery(() => api.jobsList(200), []);
  const { busy, run } = useAction();
  if (loading && !data) return <Loading />;
  if (!data?.length)
    return (
      <Card>
        <EmptyState title="No jobs recorded" description="Long-running work (hashing, imports, parsing, reports, backups) runs as cancellable background jobs and is listed here." />
      </Card>
    );
  return (
    <Card>
      <CardHeader title="Background jobs" actions={<Button size="sm" icon={<RefreshCw className="size-3" />} onClick={reload}>Refresh</Button>} />
      <Table className="max-h-[calc(100vh-260px)]">
        <thead>
          <tr>
            <Th>Job</Th>
            <Th>Case</Th>
            <Th>Status</Th>
            <Th>Progress</Th>
            <Th>Message</Th>
            <Th>Started</Th>
            <Th>Finished</Th>
            <Th />
          </tr>
        </thead>
        <tbody>
          {data.map((j) => (
            <Tr key={j.id}>
              <Td>
                <div className="font-medium">{label(j.job_type)}</div>
                <div className="mono text-[10px] text-muted">{j.id}</div>
              </Td>
              <Td className="mono text-[11px]">{j.case_id ?? "—"}</Td>
              <Td>
                <StatusBadge value={j.status} />
              </Td>
              <Td className="w-32">
                <Progress value={j.progress} />
              </Td>
              <Td className="max-w-[320px] text-[12px] text-fg-2">
                {j.error ? <span className="text-danger">{j.error}</span> : j.message}
              </Td>
              <Td className="whitespace-nowrap text-[11.5px]">{j.started_at ? formatTs(j.started_at).slice(0, 19) : "—"}</Td>
              <Td className="whitespace-nowrap text-[11.5px]">{j.finished_at ? formatTs(j.finished_at).slice(0, 19) : "—"}</Td>
              <Td>
                {(j.status === "running" || j.status === "queued") && (
                  <Button size="sm" variant="ghost" icon={<Square className="size-3" />} loading={busy === j.id} onClick={() => void run(j.id, () => api.jobCancel(j.id), "Cancellation requested")}>
                    Cancel
                  </Button>
                )}
              </Td>
            </Tr>
          ))}
        </tbody>
      </Table>
    </Card>
  );
}

function About() {
  const { data } = useQuery(() => api.appInfo(), []);
  return (
    <Card className="max-w-2xl">
      <div className="flex items-center gap-4 p-5">
        <img src="/logo.svg" alt="" className="size-14" />
        <div>
          <div className="text-lg font-semibold">{data?.name ?? "TraceVault"}</div>
          <div className="text-[13px] text-fg-2">{data?.tagline ?? "Investigate. Correlate. Preserve."}</div>
        </div>
      </div>
      <div className="border-t border-line p-5">
        <KV
          items={[
            ["Version", data?.version ?? "—"],
            ["Developer", data?.developer ?? "—"],
            ["Source", <span key="r" className="mono text-[12px]">{data?.repository ?? "—"}</span>],
            ["License", data?.license ?? "—"],
            ["Platform", data?.platform ?? "—"],
            ["Network", data?.offline ? "Offline — the application makes no network requests" : "—"],
          ]}
        />
        <div className="mt-4 flex items-start gap-2 rounded-md border border-line bg-panel-2 p-3 text-[12px] text-fg-2">
          <Info className="mt-0.5 size-3.5 shrink-0" />
          TraceVault assists investigators in organizing and analyzing material they are authorized to examine. It does not establish legal admissibility on its own; follow the procedures of your jurisdiction and organization.
        </div>
      </div>
    </Card>
  );
}
