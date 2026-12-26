import { Archive, ArchiveRestore, Briefcase, Clock, FileText, FolderLock, Globe2, Pencil, ShieldAlert, BookOpen } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { CaseForm } from "../components/CaseForm";
import { Badge, Button, Card, CardHeader, ConfirmDialog, ErrorBox, KV, Loading, PageHeader, StatusBadge } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { useApp } from "../stores/app";
import { formatBytes, formatTs, label, relTime } from "../utils/format";

export default function CaseDetail() {
  const { id = "" } = useParams();
  const setCaseId = useApp((s) => s.setCaseId);
  const [editing, setEditing] = useState(false);
  const [confirmArchive, setConfirmArchive] = useState(false);
  const { busy, run } = useAction();
  const { data: c, error, loading, reload } = useQuery(() => api.caseGet(id), [id]);
  const { data: evidence } = useQuery(() => api.evidenceList(id), [id]);
  const { data: findings } = useQuery(() => api.osintFindings({ case_id: id }), [id]);
  const { data: iocs } = useQuery(() => api.iocList(id), [id]);
  const { data: notes } = useQuery(() => api.noteList(id), [id]);
  const { data: reports } = useQuery(() => api.reportList(id), [id]);
  const { data: activity } = useQuery(() => api.auditList(id, 30), [id]);

  useEffect(() => {
    if (id) setCaseId(id);
  }, [id, setCaseId]);

  if (loading && !c) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!c) return null;
  const archived = c.status === "archived";
  const total = (evidence ?? []).reduce((a, e) => a + e.file_size, 0);

  const tiles = [
    { to: "/evidence", icon: FolderLock, label: "Evidence", value: evidence?.length ?? 0, sub: formatBytes(total) },
    { to: "/osint", icon: Globe2, label: "OSINT findings", value: findings?.length ?? 0 },
    { to: "/ioc", icon: ShieldAlert, label: "Indicators", value: iocs?.length ?? 0, sub: `${(iocs ?? []).reduce((a, i) => a + i.match_count, 0)} matches` },
    { to: "/notes", icon: BookOpen, label: "Notes", value: notes?.length ?? 0 },
    { to: "/reports", icon: FileText, label: "Reports", value: reports?.length ?? 0 },
    { to: "/timeline", icon: Clock, label: "Timeline", value: "View" },
  ];

  return (
    <>
      <PageHeader
        icon={<Briefcase className="size-4.5" />}
        title={c.title}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <span className="mono">{c.id}</span>
            <StatusBadge value={c.status} />
            <StatusBadge value={c.priority} />
            <Badge>{label(c.confidentiality)}</Badge>
          </span>
        }
        actions={
          <>
            {!archived && (
              <Button icon={<Pencil className="size-3.5" />} onClick={() => setEditing(true)}>
                Edit
              </Button>
            )}
            {archived ? (
              <Button icon={<ArchiveRestore className="size-3.5" />} loading={busy === "status"} onClick={() => void run("status", () => api.caseSetStatus(c.id, "open"), "Case reopened")}>
                Reopen
              </Button>
            ) : (
              <Button icon={<Archive className="size-3.5" />} onClick={() => setConfirmArchive(true)}>
                Archive
              </Button>
            )}
          </>
        }
      />
      {archived && <div className="mb-4 rounded-md border border-line bg-raised px-3 py-2 text-xs text-fg-2">This case is archived and read-only. Reopen it to make changes.</div>}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {tiles.map((t) => (
          <Link key={t.label} to={t.to}>
            <Card className="p-3.5 transition-colors hover:border-line-strong">
              <div className="flex items-center gap-2 text-xs text-muted">
                <t.icon className="size-3.5" /> {t.label}
              </div>
              <div className="mt-1.5 text-xl font-semibold tabular-nums">{t.value}</div>
              {t.sub && <div className="text-[11px] text-muted">{t.sub}</div>}
            </Card>
          </Link>
        ))}
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader title="Case information" />
          <div className="p-4">
            <KV
              items={[
                ["Category", c.category === "custom" ? c.custom_category : label(c.category)],
                ["Investigators", c.investigators],
                ["Created", formatTs(c.created_at)],
                ["Last updated", formatTs(c.updated_at)],
                ["Archived", c.archived_at ? formatTs(c.archived_at) : ""],
                ["Tags", c.tags.length ? <span className="flex flex-wrap gap-1">{c.tags.map((t) => <Badge key={t}>{t}</Badge>)}</span> : ""],
              ]}
            />
            {[
              ["Description", c.description],
              ["Scope", c.scope],
              ["Authorization basis", c.authorization_basis],
            ].map(([k, v]) => (
              <div key={k} className="mt-4">
                <div className="text-xs font-medium text-muted">{k}</div>
                <p className="mt-1 whitespace-pre-wrap text-[13px] leading-relaxed text-fg">{v || <span className="text-muted">Not recorded.</span>}</p>
              </div>
            ))}
          </div>
        </Card>
        <Card>
          <CardHeader title="Case activity" description="Audit log entries for this case" />
          <div className="max-h-[480px] overflow-y-auto" tabIndex={0} role="region" aria-label="Case activity">
            {(activity ?? []).map((a) => (
              <div key={a.seq} className="border-b border-line/60 px-4 py-2 last:border-0">
                <div className="text-[12.5px] font-medium">{label(a.action.replace(".", " "))}</div>
                <div className="text-[11px] text-muted">
                  {a.actor} · {relTime(a.occurred_at)} · <span className="mono">#{a.seq}</span>
                </div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <CaseForm open={editing} onClose={() => setEditing(false)} existing={c} onSaved={() => reload()} />
      <ConfirmDialog
        open={confirmArchive}
        onClose={() => setConfirmArchive(false)}
        title="Archive case?"
        message="Archived cases become read-only. Evidence, findings and the audit trail are kept, and you can reopen the case at any time."
        confirmLabel="Archive"
        busy={busy === "status"}
        onConfirm={async () => {
          await run("status", () => api.caseSetStatus(c.id, "archived"), "Case archived");
          setConfirmArchive(false);
        }}
      />
    </>
  );
}
