import { Briefcase, Plus } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { CaseForm } from "../components/CaseForm";
import { Badge, Button, Card, EmptyState, ErrorBox, Input, Loading, PageHeader, Select, StatusBadge, Table, Td, Th, Toolbar, Tr } from "../components/ui";
import { useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { useApp } from "../stores/app";
import { CASE_CATEGORIES, CASE_STATUSES } from "../utils/constants";
import { formatDate, label, relTime } from "../utils/format";

export default function Cases() {
  const [params, setParams] = useSearchParams();
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [category, setCategory] = useState("");
  const [tag, setTag] = useState("");
  const [archived, setArchived] = useState(false);
  const [sort, setSort] = useState("updated");
  const [formOpen, setFormOpen] = useState(params.get("new") === "1");
  const setCaseId = useApp((s) => s.setCaseId);
  const navigate = useNavigate();
  const { data, error, loading, reload } = useQuery(() => api.caseList({ query, status, category, tag, include_archived: archived, sort }), [query, status, category, tag, archived, sort]);
  const { data: tags } = useQuery(() => api.caseTags(), []);

  useEffect(() => {
    if (params.get("new") === "1") {
      setFormOpen(true);
      params.delete("new");
      setParams(params, { replace: true });
    }
  }, [params, setParams]);

  return (
    <>
      <PageHeader
        icon={<Briefcase className="size-4.5" />}
        title="Cases"
        description="Every action within a case is recorded in the audit log."
        actions={
          <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setFormOpen(true)}>
            New case
          </Button>
        }
      />
      <Card>
        <Toolbar>
          <Input placeholder="Search title, ID, description…" value={query} onChange={(e) => setQuery(e.target.value)} className="w-72" />
          <Select aria-label="Filter by status" value={status} onChange={setStatus} options={CASE_STATUSES} placeholder="Any status" className="w-36" />
          <Select aria-label="Filter by category" value={category} onChange={setCategory} options={CASE_CATEGORIES} placeholder="Any category" className="w-44" />
          <Select aria-label="Filter by tag" value={tag} onChange={setTag} options={(tags ?? []).map(([t, n]) => ({ value: t, label: `${t} (${n})` }))} placeholder="Any tag" className="w-40" />
          <Select aria-label="Sort cases" value={sort} onChange={setSort} options={[{ value: "updated", label: "Recently updated" }, { value: "created", label: "Newest" }, { value: "title", label: "Title" }, { value: "priority", label: "Priority" }]} className="w-40" />
          <label className="ml-auto flex items-center gap-2 text-xs text-fg-2">
            <input type="checkbox" checked={archived} onChange={(e) => setArchived(e.target.checked)} /> Show archived
          </label>
        </Toolbar>
        {loading && !data ? (
          <Loading />
        ) : error ? (
          <ErrorBox error={error} onRetry={reload} />
        ) : (data ?? []).length === 0 ? (
          <EmptyState icon={<Briefcase className="size-5" />} title="No cases match" description="Create a case, or adjust the filters." action={<Button variant="primary" onClick={() => setFormOpen(true)}>New case</Button>} />
        ) : (
          <Table className="max-h-[calc(100vh-240px)]">
            <thead>
              <tr>
                <Th>Case ID</Th>
                <Th>Title</Th>
                <Th>Category</Th>
                <Th>Status</Th>
                <Th>Priority</Th>
                <Th>Evidence</Th>
                <Th>Tags</Th>
                <Th>Created</Th>
                <Th>Updated</Th>
              </tr>
            </thead>
            <tbody>
              {(data ?? []).map((c) => (
                <Tr
                  key={c.id}
                  onClick={() => {
                    setCaseId(c.id);
                    navigate(`/cases/${c.id}`);
                  }}
                >
                  <Td className="mono text-[11.5px] text-fg-2 whitespace-nowrap">{c.id}</Td>
                  <Td className="font-medium max-w-[360px]">
                    <div className="truncate">{c.title}</div>
                  </Td>
                  <Td className="text-fg-2">{c.category === "custom" ? c.custom_category : label(c.category)}</Td>
                  <Td>
                    <StatusBadge value={c.status} />
                  </Td>
                  <Td>
                    <StatusBadge value={c.priority} />
                  </Td>
                  <Td className="tabular-nums">{c.evidence_count}</Td>
                  <Td>
                    <div className="flex flex-wrap gap-1">
                      {c.tags.slice(0, 3).map((t) => (
                        <Badge key={t}>{t}</Badge>
                      ))}
                    </div>
                  </Td>
                  <Td className="text-fg-2 whitespace-nowrap">{formatDate(c.created_at)}</Td>
                  <Td className="text-muted whitespace-nowrap">{relTime(c.updated_at)}</Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
      <CaseForm
        open={formOpen}
        onClose={() => setFormOpen(false)}
        onSaved={(c) => {
          setCaseId(c.id);
          navigate(`/cases/${c.id}`);
        }}
      />
    </>
  );
}
