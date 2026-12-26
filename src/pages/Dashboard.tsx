import { Activity, Briefcase, FileCheck2, FolderLock, HardDrive, LayoutDashboard, ShieldAlert, Clock, FileText } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge, Button, Card, CardHeader, ChartFigure, chartSummary, EmptyState, ErrorBox, Loading, PageHeader, Stat, StatusBadge } from "../components/ui";
import { useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { useApp } from "../stores/app";
import { formatBytes, label, relTime } from "../utils/format";

const PALETTE = ["#10b981", "#22d3ee", "#60a5fa", "#a78bfa", "#fbbf24", "#f472b6", "#34d399", "#94a3b8"];

const tooltipStyle = { background: "var(--tv-panel)", border: "1px solid var(--tv-line-strong)", borderRadius: 6, fontSize: 12, color: "var(--tv-fg)" };

export default function Dashboard() {
  const { data, error, loading, reload } = useQuery(() => api.dashboard(), []);
  const setCaseId = useApp((s) => s.setCaseId);
  const navigate = useNavigate();
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;
  const d = data;
  const disk = d.storage.disk_total_bytes ? `${formatBytes(d.storage.disk_free_bytes)} free of ${formatBytes(d.storage.disk_total_bytes)}` : undefined;

  return (
    <>
      <PageHeader
        icon={<LayoutDashboard className="size-4.5" />}
        title="Dashboard"
        description="Everything shown here is computed from this workspace's local database."
        actions={
          <Link to="/cases?new=1">
            <Button variant="primary" icon={<Briefcase className="size-3.5" />}>
              New case
            </Button>
          </Link>
        }
      />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4 xl:grid-cols-6">
        <Stat label="Active cases" value={d.active_cases} sub={`${d.total_cases} total · ${d.archived_cases} archived`} icon={<Briefcase className="size-4" />} />
        <Stat label="Evidence items" value={d.total_evidence} sub={formatBytes(d.total_evidence_bytes)} icon={<FolderLock className="size-4" />} />
        <Stat label="Verified" value={d.evidence_verified} sub={`${d.evidence_unverified} not yet re-verified`} icon={<FileCheck2 className="size-4" />} tone={d.evidence_verified > 0 ? "ok" : undefined} />
        <Stat label="Integrity failures" value={d.evidence_failed + d.evidence_missing} sub={`${d.evidence_failed} mismatch · ${d.evidence_missing} missing`} icon={<ShieldAlert className="size-4" />} tone={d.evidence_failed + d.evidence_missing > 0 ? "danger" : undefined} />
        <Stat label="Indicators" value={d.indicators} sub={`${d.indicator_matches} matches`} icon={<ShieldAlert className="size-4" />} />
        <Stat label="Timeline events" value={d.timeline_events} sub={`${d.findings} OSINT findings`} icon={<Clock className="size-4" />} />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader title="Timeline activity by month" description="Events with known timestamps, all cases" />
          <ChartFigure className="h-56 px-2 py-3" summary={chartSummary("Timeline events by month", d.timeline_by_month)}>
            {d.timeline_by_month.length === 0 ? (
              <EmptyState title="No dated events yet" description="Import evidence or add timeline events to see activity." />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart accessibilityLayer={false} data={d.timeline_by_month.map(([m, n]) => ({ m, n }))} margin={{ left: 0, right: 12, top: 8 }}>
                  <defs>
                    <linearGradient id="tl" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#10b981" stopOpacity={0.35} />
                      <stop offset="100%" stopColor="#10b981" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="var(--tv-line)" vertical={false} />
                  <XAxis dataKey="m" tick={{ fill: "var(--tv-muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis allowDecimals={false} tick={{ fill: "var(--tv-muted)", fontSize: 11 }} axisLine={false} tickLine={false} width={36} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Area dataKey="n" name="Events" stroke="#10b981" strokeWidth={2} fill="url(#tl)" />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </ChartFigure>
        </Card>
        <Card>
          <CardHeader title="Evidence by type" />
          <ChartFigure className="h-56 p-2" summary={chartSummary("Evidence items by type", d.evidence_by_type.map(([t, n]) => [label(t), n]))}>
            {d.evidence_by_type.length === 0 ? (
              <EmptyState title="No evidence yet" />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart accessibilityLayer={false}>
                  <Pie rootTabIndex={-1} data={d.evidence_by_type.map(([t, n]) => ({ t: label(t), n }))} dataKey="n" nameKey="t" innerRadius={48} outerRadius={78} paddingAngle={2} stroke="none">
                    {d.evidence_by_type.map((_, i) => (
                      <Cell key={i} fill={PALETTE[i % PALETTE.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={tooltipStyle} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </ChartFigure>
          <div className="flex flex-wrap gap-x-3 gap-y-1 px-4 pb-3">
            {d.evidence_by_type.map(([t, n], i) => (
              <span key={t} className="flex items-center gap-1.5 text-[11px] text-fg-2">
                <span className="size-2 rounded-sm" style={{ background: PALETTE[i % PALETTE.length] }} />
                {label(t)} <span className="text-muted">{n}</span>
              </span>
            ))}
          </div>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader title="Recent cases" actions={<Link to="/cases" className="text-xs text-accent hover:underline">All cases</Link>} />
          {d.recent_cases.length === 0 ? (
            <EmptyState icon={<Briefcase className="size-5" />} title="No cases yet" description="Create your first case to start an investigation." />
          ) : (
            <div>
              {d.recent_cases.map((c) => (
                <button
                  key={c.id}
                  onClick={() => {
                    setCaseId(c.id);
                    navigate(`/cases/${c.id}`);
                  }}
                  className="flex w-full items-center gap-3 border-b border-line/60 px-4 py-2.5 text-left last:border-0 hover:bg-raised/50"
                >
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px]">{c.title}</div>
                    <div className="mono text-[11px] text-muted">
                      {c.id} · {c.evidence_count} evidence
                    </div>
                  </div>
                  <StatusBadge value={c.status} />
                </button>
              ))}
            </div>
          )}
        </Card>
        <Card>
          <CardHeader title="Cases by status" />
          <ChartFigure className="h-48 px-2 py-3" summary={chartSummary("Cases by status", d.cases_by_status.map(([st, n]) => [label(st), n]))}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart accessibilityLayer={false} data={d.cases_by_status.map(([s, n]) => ({ s: label(s), n }))} layout="vertical" margin={{ left: 8, right: 16 }}>
                <XAxis type="number" allowDecimals={false} hide />
                <YAxis type="category" dataKey="s" width={72} tick={{ fill: "var(--tv-muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "var(--tv-raised)" }} />
                <Bar dataKey="n" name="Cases" fill="#22d3ee" radius={[0, 4, 4, 0]} barSize={14} />
              </BarChart>
            </ResponsiveContainer>
          </ChartFigure>
          <div className="border-t border-line px-4 py-3">
            <div className="flex items-center gap-2 text-xs font-medium text-fg-2">
              <HardDrive className="size-3.5 text-muted" /> Storage
            </div>
            <div className="mt-2 grid grid-cols-2 gap-1.5 text-[11px]">
              <span className="text-muted">Evidence vault</span>
              <span className="text-right tabular-nums">{formatBytes(d.storage.vault_bytes)}</span>
              <span className="text-muted">Database</span>
              <span className="text-right tabular-nums">{formatBytes(d.storage.database_bytes)}</span>
              <span className="text-muted">Reports</span>
              <span className="text-right tabular-nums">{formatBytes(d.storage.reports_bytes)}</span>
              <span className="text-muted">Backups</span>
              <span className="text-right tabular-nums">{formatBytes(d.storage.backups_bytes)}</span>
            </div>
            {disk && <div className="mt-2 text-[11px] text-muted">{disk}</div>}
          </div>
        </Card>
        <Card>
          <CardHeader title="Recent activity" description="From the hash-chained audit log" actions={<Activity className="size-4 text-muted" />} />
          <div className="max-h-[340px] overflow-y-auto" tabIndex={0} role="region" aria-label="Recent activity">
            {d.recent_activity.length === 0 && <EmptyState title="No activity yet" />}
            {d.recent_activity.map((a) => (
              <div key={a.seq} className="flex items-start gap-3 border-b border-line/60 px-4 py-2 last:border-0">
                <span className="mono mt-0.5 text-[10px] text-muted">#{a.seq}</span>
                <div className="min-w-0 flex-1">
                  <div className="text-[12.5px]">
                    <span className="font-medium">{label(a.action.replace(".", " "))}</span>
                    {a.case_id && <span className="mono ml-1.5 text-[10px] text-muted">{a.case_id}</span>}
                  </div>
                  <div className="text-[11px] text-muted">
                    {a.actor} · {relTime(a.occurred_at)}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      {d.recent_reports.length > 0 && (
        <Card className="mt-4">
          <CardHeader title="Recent reports" icon={<FileText className="size-4" />} />
          <div className="flex flex-wrap gap-2 p-3">
            {d.recent_reports.map((r) => (
              <button
                key={r.id}
                onClick={() => {
                  setCaseId(r.case_id);
                  navigate("/reports");
                }}
                className="flex items-center gap-2 rounded-md border border-line px-3 py-2 text-left hover:bg-raised"
              >
                <Badge tone="cyan">{r.format.toUpperCase()}</Badge>
                <span className="max-w-[260px] truncate text-[12.5px]">{r.title}</span>
                {r.redacted && <Badge tone="warn">Redacted</Badge>}
                <span className="text-[11px] text-muted">{relTime(r.generated_at)}</span>
              </button>
            ))}
          </div>
        </Card>
      )}
    </>
  );
}
