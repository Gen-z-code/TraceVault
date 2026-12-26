import { CheckCircle2, Crosshair, Download, FileUp, Plus, ScanLine, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { CaseGate } from "../components/CaseGate";
import { Badge, Button, Callout, Card, ConfirmDialog, EmptyState, ErrorBox, Field, Input, KV, Loading, Modal, PageHeader, Select, Table, Tabs, Td, Textarea, Th, Toolbar, Tr } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { pickFile, pickSavePath } from "../services/dialogs";
import type { Case, Indicator } from "../types";
import { CONFIDENCE, IOC_TYPES } from "../utils/constants";
import { formatTs, label, parseTags } from "../utils/format";

export default function IocPage() {
  return <CaseGate>{(c) => <IocView c={c} />}</CaseGate>;
}

function IocView({ c }: { c: Case }) {
  const [tab, setTab] = useState<"indicators" | "matches">("indicators");
  const [type, setType] = useState("");
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [deleting, setDeleting] = useState<Indicator | null>(null);
  const [matchFor, setMatchFor] = useState<string | null>(null);
  const [matchResult, setMatchResult] = useState<Awaited<ReturnType<typeof api.iocMatch>> | null>(null);
  const { busy, run } = useAction();
  const { data, error, loading, reload } = useQuery(() => api.iocList(c.id, type, query), [c.id, type, query]);
  const archived = c.status === "archived";

  const doExport = async (format: "stix" | "csv") => {
    const dest = await pickSavePath(`Export indicators (${format.toUpperCase()})`, `${c.id}-indicators.${format === "stix" ? "json" : "csv"}`, [{ name: format.toUpperCase(), extensions: [format === "stix" ? "json" : "csv"] }]);
    if (dest) await run("export", () => api.iocExport(c.id, format, dest), (n) => `Exported ${n} indicator(s)`);
  };

  return (
    <>
      <PageHeader
        icon={<Crosshair className="size-4.5" />}
        title="IOC Manager"
        description="Indicators of compromise — validated, normalized and deduplicated. Matching runs only against data already in this case (logs, captures, emails, documents, findings, evidence hashes); nothing is looked up externally."
        actions={
          <>
            <Button icon={<FileUp className="size-3.5" />} disabled={archived} onClick={() => setImportOpen(true)}>
              Import
            </Button>
            <Button icon={<Download className="size-3.5" />} disabled={!data?.length} loading={busy === "export"} onClick={() => void doExport("stix")}>
              STIX 2.1
            </Button>
            <Button icon={<Download className="size-3.5" />} disabled={!data?.length} onClick={() => void doExport("csv")}>
              CSV
            </Button>
            <Button
              icon={<ScanLine className="size-3.5" />}
              disabled={!data?.length}
              loading={busy === "match"}
              onClick={async () => {
                const r = await run("match", () => api.iocMatch(c.id), (x) => `Matched ${x.indicators} indicator(s): ${x.new_matches} new, ${x.total_matches} total`);
                if (r) setMatchResult(r);
              }}
            >
              Match against case data
            </Button>
            <Button variant="primary" icon={<Plus className="size-3.5" />} disabled={archived} onClick={() => setOpen(true)}>
              Add indicator
            </Button>
          </>
        }
      />
      {matchResult && (
        <div className="mb-4">
          <Callout tone={matchResult.total_matches ? "warn" : "ok"} icon={<CheckCircle2 className="size-4" />} title={`${matchResult.total_matches} match(es) across case data`}>
            {Object.entries(matchResult.by_source).length ? Object.entries(matchResult.by_source).map(([k, v]) => `${label(k)}: ${v}`).join(" · ") : "No indicator values were found in parsed case data."} A match means the value occurs in the data; it is not by itself proof of compromise.
          </Callout>
        </div>
      )}
      <Tabs className="mb-3" value={tab} onChange={(t) => { setTab(t); if (t === "indicators") setMatchFor(null); }} tabs={[{ id: "indicators", label: "Indicators", count: data?.length }, { id: "matches", label: "Matches" }]} />
      {tab === "indicators" ? (
        <Card>
          <Toolbar>
            <Input placeholder="Search value, description, tags…" value={query} onChange={(e) => setQuery(e.target.value)} className="w-64" />
            <Select aria-label="Filter by indicator type" value={type} onChange={setType} options={IOC_TYPES} placeholder="All types" className="w-36" />
          </Toolbar>
          {loading && !data ? (
            <Loading />
          ) : error ? (
            <ErrorBox error={error} onRetry={reload} />
          ) : !data?.length ? (
            <EmptyState icon={<Crosshair className="size-5" />} title="No indicators" description="Add indicators manually, paste a list, or import CSV / STIX 2.1 bundles." />
          ) : (
            <Table className="max-h-[calc(100vh-320px)]">
              <thead>
                <tr>
                  <Th>Type</Th>
                  <Th>Value</Th>
                  <Th>Confidence</Th>
                  <Th>Source</Th>
                  <Th>Matches</Th>
                  <Th>Added</Th>
                  <Th />
                </tr>
              </thead>
              <tbody>
                {data.map((i) => (
                  <Tr key={i.id}>
                    <Td>
                      <Badge tone="cyan">{i.ioc_type}</Badge>
                    </Td>
                    <Td className="max-w-[380px]">
                      <div className="mono truncate text-[12px]" title={i.value}>
                        {i.normalized}
                      </div>
                      {i.description && <div className="truncate text-[11px] text-fg-2">{i.description}</div>}
                      {i.tags.length > 0 && <div className="flex gap-1">{i.tags.map((t) => <span key={t} className="text-[10px] text-cyan">#{t}</span>)}</div>}
                    </Td>
                    <Td>{label(i.confidence)}</Td>
                    <Td className="max-w-[160px] truncate text-fg-2">{i.source_ref || "—"}</Td>
                    <Td>
                      {i.match_count > 0 ? (
                        <button type="button" onClick={() => { setMatchFor(i.id); setTab("matches"); }}>
                          <Badge tone="warn">{i.match_count}</Badge>
                        </button>
                      ) : (
                        <span className="text-muted">0</span>
                      )}
                    </Td>
                    <Td className="whitespace-nowrap text-fg-2">{formatTs(i.created_at).slice(0, 10)}</Td>
                    <Td>
                      {!archived && (
                        <Button size="icon" variant="ghost" title="Delete" onClick={() => setDeleting(i)}>
                          <Trash2 className="size-3.5" />
                        </Button>
                      )}
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      ) : (
        <Matches c={c} indicatorId={matchFor} onClear={() => setMatchFor(null)} />
      )}
      <AddModal c={c} open={open} onClose={() => setOpen(false)} />
      <ImportModal c={c} open={importOpen} onClose={() => setImportOpen(false)} />
      <ConfirmDialog
        open={!!deleting}
        title="Delete indicator?"
        danger
        confirmLabel="Delete"
        message={<>Removes <span className="mono">{deleting?.normalized}</span> and its recorded matches. Logged in the audit trail.</>}
        busy={busy === "del"}
        onClose={() => setDeleting(null)}
        onConfirm={async () => {
          if (deleting) await run("del", () => api.iocDelete(deleting.id), "Indicator deleted");
          setDeleting(null);
        }}
      />
    </>
  );
}

function Matches({ c, indicatorId, onClear }: { c: Case; indicatorId: string | null; onClear: () => void }) {
  const { data, loading } = useQuery(() => api.iocMatches(c.id, indicatorId), [c.id, indicatorId]);
  return (
    <Card>
      {indicatorId && (
        <Toolbar>
          <span className="text-xs">
            Showing matches for <span className="mono">{indicatorId}</span>
          </span>
          <Button size="sm" variant="ghost" onClick={onClear}>
            Show all
          </Button>
        </Toolbar>
      )}
      {loading && !data ? (
        <Loading />
      ) : !data?.length ? (
        <EmptyState icon={<ScanLine className="size-5" />} title="No matches recorded" description="Run 'Match against case data' after importing logs, captures, emails or documents." />
      ) : (
        <Table className="max-h-[calc(100vh-300px)]">
          <thead>
            <tr>
              <Th>Indicator</Th>
              <Th>Found in</Th>
              <Th>Location</Th>
              <Th>Context</Th>
              <Th>Matched</Th>
            </tr>
          </thead>
          <tbody>
            {data.map((m) => (
              <Tr key={m.id}>
                <Td>
                  <Badge tone="cyan">{m.ioc_type}</Badge> <span className="mono text-[11.5px]">{m.indicator_value}</span>
                </Td>
                <Td>
                  {label(m.source_type)}
                  <div className="mono text-[10px] text-muted">{m.source_id}</div>
                </Td>
                <Td className="text-[11.5px] text-fg-2">{m.location}</Td>
                <Td className="mono max-w-[380px] truncate text-[11px] text-fg-2" title={m.context}>
                  {m.context}
                </Td>
                <Td className="whitespace-nowrap text-fg-2">{formatTs(m.matched_at).slice(0, 16)}</Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      )}
    </Card>
  );
}

function AddModal({ c, open, onClose }: { c: Case; open: boolean; onClose: () => void }) {
  const [value, setValue] = useState("");
  const [type, setType] = useState("");
  const [detected, setDetected] = useState<string | null>(null);
  const [confidence, setConfidence] = useState("medium");
  const [description, setDescription] = useState("");
  const [source, setSource] = useState("");
  const [tags, setTags] = useState("");
  const [firstSeen, setFirstSeen] = useState("");
  const [lastSeen, setLastSeen] = useState("");
  const { busy, run } = useAction();
  useEffect(() => {
    const v = value.trim();
    if (!v) {
      setDetected(null);
      return;
    }
    const t = setTimeout(() => {
      api.iocDetectType(v).then(setDetected).catch(() => setDetected(null));
    }, 250);
    return () => clearTimeout(t);
  }, [value]);
  return (
    <Modal
      open={open}
      onClose={onClose}
      width="max-w-xl"
      title="Add indicator"
      footer={
        <Button
          variant="primary"
          disabled={!value.trim() || (!type && !detected)}
          loading={busy === "add"}
          onClick={async () => {
            const r = await run(
              "add",
              () => api.iocCreate({ case_id: c.id, ioc_type: type || detected || "", value, confidence, description, source_ref: source, tags: parseTags(tags), first_seen: firstSeen || null, last_seen: lastSeen || null }),
              (x) => (x.created ? "Indicator added" : "Indicator already exists in this case"),
            );
            if (r) {
              setValue("");
              setDescription("");
              onClose();
            }
          }}
        >
          Add
        </Button>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <Field label="Value" required className="col-span-2" hint={detected ? `Detected type: ${detected}` : value.trim() ? "Type not recognized — choose one or check the value" : "IPv4/IPv6, domain, URL, or MD5/SHA-1/SHA-256/SHA-512 hash. Defanged values (hxxp, [.]) are accepted."}>
          <Input className="mono" value={value} onChange={(e) => setValue(e.target.value)} />
        </Field>
        <Field label="Type">
          <Select value={type} onChange={setType} options={IOC_TYPES} placeholder={detected ? `Auto (${detected})` : "Auto-detect"} />
        </Field>
        <Field label="Confidence">
          <Select value={confidence} onChange={setConfidence} options={CONFIDENCE} />
        </Field>
        <Field label="Description" className="col-span-2">
          <Textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={2} />
        </Field>
        <Field label="Source / reference">
          <Input value={source} onChange={(e) => setSource(e.target.value)} />
        </Field>
        <Field label="Tags" hint="Comma-separated">
          <Input value={tags} onChange={(e) => setTags(e.target.value)} />
        </Field>
        <Field label="First seen" hint="ISO 8601">
          <Input value={firstSeen} onChange={(e) => setFirstSeen(e.target.value)} />
        </Field>
        <Field label="Last seen" hint="ISO 8601">
          <Input value={lastSeen} onChange={(e) => setLastSeen(e.target.value)} />
        </Field>
      </div>
    </Modal>
  );
}

function ImportModal({ c, open, onClose }: { c: Case; open: boolean; onClose: () => void }) {
  const [mode, setMode] = useState<"paste" | "csv" | "stix">("paste");
  const [text, setText] = useState("");
  const [result, setResult] = useState<Awaited<ReturnType<typeof api.iocImport>> | null>(null);
  const [validation, setValidation] = useState<string[] | null>(null);
  const { busy, run } = useAction();
  const close = () => {
    setResult(null);
    setValidation(null);
    onClose();
  };
  return (
    <Modal open={open} onClose={close} width="max-w-xl" title="Import indicators" description="Invalid values are rejected with a reason; duplicates of existing indicators are skipped.">
      <div className="space-y-3">
        <Tabs value={mode} onChange={(m) => { setMode(m); setResult(null); setValidation(null); }} tabs={[{ id: "paste", label: "Paste list" }, { id: "csv", label: "CSV file" }, { id: "stix", label: "STIX 2.1 bundle" }]} />
        {mode === "paste" && (
          <>
            <Textarea className="mono" rows={8} value={text} onChange={(e) => setText(e.target.value)} placeholder={"One indicator per line, type auto-detected:\n198.51.100.23\nexample.test\nhxxps://bad[.]example/path\n44d88612fea8a8f36de82e1278abb02f"} />
            <Button
              variant="primary"
              disabled={!text.trim()}
              loading={busy === "imp"}
              onClick={async () => {
                const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
                const csv = "value\n" + lines.map((l) => `"${l.replace(/"/g, '""')}"`).join("\n");
                const r = await run("imp", () => api.iocImport(c.id, "csv", null, csv), (s) => `Imported ${s.imported} indicator(s)`);
                if (r) setResult(r);
              }}
            >
              Import
            </Button>
          </>
        )}
        {mode === "csv" && (
          <>
            <p className="text-[12px] text-fg-2">Header row required with a <span className="mono">value</span> column. Optional: type, confidence, description, source, tags (semicolon-separated), first_seen, last_seen.</p>
            <Button
              variant="primary"
              loading={busy === "imp"}
              onClick={async () => {
                const p = await pickFile("Choose CSV", [{ name: "CSV", extensions: ["csv", "txt"] }]);
                if (!p) return;
                const r = await run("imp", () => api.iocImport(c.id, "csv", p), (s) => `Imported ${s.imported} indicator(s)`);
                if (r) setResult(r);
              }}
            >
              Choose CSV…
            </Button>
          </>
        )}
        {mode === "stix" && (
          <>
            <p className="text-[12px] text-fg-2">Indicator objects with simple STIX patterns (e.g. <span className="mono">[ipv4-addr:value = '…']</span>) are imported. Compound or unsupported patterns are counted and skipped.</p>
            <div className="flex gap-2">
              <Button
                loading={busy === "val"}
                onClick={async () => {
                  const p = await pickFile("Choose STIX bundle", [{ name: "JSON", extensions: ["json"] }]);
                  if (!p) return;
                  const r = await run("val", () => api.iocValidateStix(p));
                  if (r) setValidation(r);
                }}
              >
                Validate only…
              </Button>
              <Button
                variant="primary"
                loading={busy === "imp"}
                onClick={async () => {
                  const p = await pickFile("Choose STIX bundle", [{ name: "JSON", extensions: ["json"] }]);
                  if (!p) return;
                  const r = await run("imp", () => api.iocImport(c.id, "stix", p), (s) => `Imported ${s.imported} indicator(s)`);
                  if (r) setResult(r);
                }}
              >
                Import bundle…
              </Button>
            </div>
            {validation && (
              <Callout tone={validation.length ? "warn" : "ok"} title={validation.length ? `${validation.length} problem(s)` : "Bundle is structurally valid"}>
                {validation.length > 0 && (
                  <ul className="mono max-h-32 overflow-y-auto text-[11px]">
                    {validation.map((v, i) => (
                      <li key={i}>{v}</li>
                    ))}
                  </ul>
                )}
              </Callout>
            )}
          </>
        )}
        {result && (
          <Callout tone={result.errors.length ? "warn" : "ok"}>
            <KV items={[["Imported", String(result.imported)], ["Duplicates skipped", String(result.duplicates)], ["Unsupported", String(result.unsupported ?? 0)], ["Errors", String(result.errors.length)]]} />
            {result.errors.length > 0 && (
              <ul className="mono mt-2 max-h-32 overflow-y-auto text-[11px]">
                {result.errors.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            )}
          </Callout>
        )}
      </div>
    </Modal>
  );
}
