import { Search as SearchIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { routeFor } from "../components/CommandPalette";
import { Badge, Card, EmptyState, ErrorBox, Highlighted, Input, Loading, PageHeader, Select, Switch, Toolbar, cn } from "../components/ui";
import { useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { useApp } from "../stores/app";
import { SEARCH_TYPES } from "../utils/constants";
import { label, splitHighlights } from "../utils/format";

export default function SearchPage() {
  const [params, setParams] = useSearchParams();
  const activeCase = useApp((s) => s.caseId);
  const [input, setInput] = useState(params.get("q") ?? "");
  const [q, setQ] = useState(input);
  const [types, setTypes] = useState<string[]>([]);
  const [scope, setScope] = useState<"all" | "case">("all");
  const [archived, setArchived] = useState(false);
  const [limit, setLimit] = useState(50);
  useEffect(() => {
    const t = setTimeout(() => {
      setQ(input);
      setLimit(50);
      setParams(input ? { q: input } : {}, { replace: true });
    }, 250);
    return () => clearTimeout(t);
  }, [input, setParams]);
  const enabled = q.trim().length >= 2;
  const { data, error, loading } = useQuery(() => api.search(q, { entity_types: types.length ? types : undefined, case_id: scope === "case" ? activeCase : null, include_archived: archived, limit }), [q, types.join(","), scope, activeCase, archived, limit], { enabled });

  return (
    <>
      <PageHeader icon={<SearchIcon className="size-4.5" />} title="Global Search" description="Full-text search (SQLite FTS5) across cases, evidence, findings, notes, timeline, indicators, parsed logs, captures, emails, documents, Android artifacts and metadata. The index is local to this workspace." />
      <Card className="mb-4">
        <Toolbar>
          <Input autoFocus value={input} onChange={(e) => setInput(e.target.value)} placeholder='Search… (prefix matching; use "quotes" for phrases)' className="h-9 flex-1 text-[14px]" />
          <Select aria-label="Search scope" value={scope} onChange={(v) => setScope(v as "all" | "case")} options={[{ value: "all", label: "All cases" }, { value: "case", label: "Active case only" }]} className="w-40" disabled={!activeCase} />
          <Switch checked={archived} onChange={setArchived} label="Include archived" />
        </Toolbar>
        <div className="flex flex-wrap gap-1.5 px-3 pb-3">
          {SEARCH_TYPES.map((t) => {
            const on = types.includes(t);
            return (
              <button key={t} type="button" onClick={() => setTypes(on ? types.filter((x) => x !== t) : [...types, t])} className={cn("rounded-full border px-2.5 py-0.5 text-[11px]", on ? "border-accent bg-accent-soft text-accent" : "border-line text-fg-2 hover:bg-raised")}>
                {label(t)}
              </button>
            );
          })}
        </div>
      </Card>
      {!enabled ? (
        <Card>
          <EmptyState icon={<SearchIcon className="size-5" />} title="Type at least two characters" description="Tip: press Ctrl+K anywhere for quick search." />
        </Card>
      ) : loading && !data ? (
        <Loading />
      ) : error ? (
        <ErrorBox error={error} />
      ) : !data?.length ? (
        <Card>
          <EmptyState icon={<SearchIcon className="size-5" />} title="No results" description="Try fewer words, or check the type filters." />
        </Card>
      ) : (
        <div className="space-y-2">
          {data.map((h) => (
            <Link key={`${h.entity_type}-${h.entity_id}`} to={routeFor(h)} onClick={() => h.case_id && useApp.getState().setCaseId(h.case_id)} className="block rounded-lg border border-line bg-panel px-4 py-3 hover:border-line-strong hover:bg-raised">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone="cyan">{label(h.entity_type)}</Badge>
                <span className="font-medium">{h.title}</span>
                <span className="mono text-[10.5px] text-muted">{h.entity_id}</span>
                {h.case_id && (
                  <span className="ml-auto text-[11px] text-muted">
                    {h.case_id} · {h.case_title}
                  </span>
                )}
              </div>
              {h.snippet && (
                <div className="mt-1 text-[12.5px] text-fg-2">
                  <Highlighted parts={splitHighlights(h.snippet)} />
                </div>
              )}
            </Link>
          ))}
          {data.length >= limit && (
            <button type="button" onClick={() => setLimit(limit + 50)} className="w-full rounded-md border border-line py-2 text-xs text-fg-2 hover:bg-raised">
              Load more
            </button>
          )}
        </div>
      )}
    </>
  );
}
