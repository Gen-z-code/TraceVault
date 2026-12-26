import { CheckCircle2, FileDigit, FileText, Hash, ListChecks, XCircle } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Callout, Card, CardHeader, EmptyState, Field, Input, KV, Mono, PageHeader, Select, StatusBadge, Table, Tabs, Td, Textarea, Th, Tr } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { pickFile, pickSavePath } from "../services/dialogs";
import { useApp } from "../stores/app";
import type { HashSet, ManifestCheck } from "../types";
import { HASH_ALGORITHMS } from "../utils/constants";
import { formatBytes } from "../utils/format";

export default function HashPage() {
  const [tab, setTab] = useState<"file" | "text" | "compare" | "manifest">("file");
  return (
    <>
      <PageHeader icon={<Hash className="size-4.5" />} title="Hash Analyzer" description="Compute and compare cryptographic hashes locally. Hashing a file here reads it without importing or modifying it." />
      <Tabs className="mb-4" value={tab} onChange={setTab} tabs={[{ id: "file", label: "File" }, { id: "text", label: "Text" }, { id: "compare", label: "Compare" }, { id: "manifest", label: "Manifest" }]} />
      {tab === "file" && <FileHash />}
      {tab === "text" && <TextHash />}
      {tab === "compare" && <Compare />}
      {tab === "manifest" && <Manifest />}
    </>
  );
}

function AlgoPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="flex flex-wrap gap-2">
      {HASH_ALGORITHMS.map((a) => (
        <label key={a} className="flex items-center gap-1.5 rounded-md border border-line bg-panel-2 px-2 py-1 text-xs">
          <input type="checkbox" checked={value.includes(a)} onChange={(e) => onChange(e.target.checked ? [...value, a] : value.filter((x) => x !== a))} className="accent-[var(--tv-accent)]" />
          <span className="uppercase">{a}</span>
          {(a === "md5" || a === "sha1") && <span className="text-[10px] text-warn">legacy</span>}
        </label>
      ))}
    </div>
  );
}

function HashResult({ r }: { r: HashSet }) {
  const rows = (["sha256", "sha512", "sha1", "md5"] as const).filter((k) => r[k]);
  return (
    <div className="space-y-2">
      <div className="text-xs text-muted">{r.bytes.toLocaleString()} bytes ({formatBytes(r.bytes)})</div>
      {rows.map((k) => (
        <div key={k} className="rounded-md border border-line bg-panel-2 px-3 py-2">
          <div className="mb-0.5 flex items-center gap-2 text-[10.5px] font-semibold uppercase text-muted">
            {k}
            {(k === "md5" || k === "sha1") && <Badge tone="warn">collision-prone · compatibility only</Badge>}
          </div>
          <Mono copy>{r[k] as string}</Mono>
        </div>
      ))}
    </div>
  );
}

function FileHash() {
  const [algos, setAlgos] = useState(["sha256", "sha512"]);
  const [path, setPath] = useState<string | null>(null);
  const [result, setResult] = useState<HashSet | null>(null);
  const { busy, run } = useAction();
  return (
    <Card>
      <CardHeader title="Hash a file" description="Streams the file in chunks; large files report progress in the jobs indicator and can be cancelled." icon={<FileDigit className="size-4" />} />
      <div className="space-y-3 p-4">
        <AlgoPicker value={algos} onChange={setAlgos} />
        <div className="flex items-center gap-2">
          <Button
            variant="primary"
            disabled={!algos.length}
            loading={busy === "hash"}
            onClick={async () => {
              const p = await pickFile("Choose a file to hash");
              if (!p) return;
              setPath(p);
              setResult(null);
              const r = await run("hash", () => api.hashFile(p, algos));
              if (r) setResult(r);
            }}
          >
            Choose file & hash…
          </Button>
          {path && <span className="mono truncate text-[11px] text-fg-2">{path}</span>}
        </div>
        {result && <HashResult r={result} />}
      </div>
    </Card>
  );
}

function TextHash() {
  const [algos, setAlgos] = useState(["sha256"]);
  const [text, setText] = useState("");
  const [result, setResult] = useState<HashSet | null>(null);
  const { busy, run } = useAction();
  return (
    <Card>
      <CardHeader title="Hash text" description="The exact UTF-8 bytes of the text are hashed. Trailing newlines and whitespace matter." icon={<FileText className="size-4" />} />
      <div className="space-y-3 p-4">
        <AlgoPicker value={algos} onChange={setAlgos} />
        <Textarea value={text} onChange={(e) => setText(e.target.value)} rows={6} className="mono" placeholder="Paste text…" />
        <Button
          variant="primary"
          disabled={!algos.length}
          loading={busy === "hash"}
          onClick={async () => {
            const r = await run("hash", () => api.hashText(text, algos));
            if (r) setResult(r);
          }}
        >
          Compute
        </Button>
        {result && <HashResult r={result} />}
      </div>
    </Card>
  );
}

function Compare() {
  const [a, setA] = useState("");
  const [b, setB] = useState("");
  const [r, setR] = useState<Awaited<ReturnType<typeof api.hashCompare>> | null>(null);
  const { busy, run } = useAction();
  return (
    <Card>
      <CardHeader title="Compare two hash values" description="Case-insensitive, whitespace-tolerant comparison. The algorithm is inferred from length only." />
      <div className="space-y-3 p-4">
        <Field label="Hash A">
          <Input className="mono" value={a} onChange={(e) => setA(e.target.value)} />
        </Field>
        <Field label="Hash B">
          <Input className="mono" value={b} onChange={(e) => setB(e.target.value)} />
        </Field>
        <Button
          variant="primary"
          disabled={!a.trim() || !b.trim()}
          loading={busy === "cmp"}
          onClick={async () => {
            const x = await run("cmp", () => api.hashCompare(a, b));
            if (x) setR(x);
          }}
        >
          Compare
        </Button>
        {r && (
          <Callout tone={r.equal ? "ok" : "danger"} icon={r.equal ? <CheckCircle2 className="size-4" /> : <XCircle className="size-4" />} title={r.equal ? "Hashes match" : "Hashes differ"}>
            <KV
              items={[
                ["Algorithm A", r.algorithm_a ?? "unrecognized length"],
                ["Algorithm B", r.algorithm_b ?? "unrecognized length"],
                ["Note", r.note],
              ]}
            />
          </Callout>
        )}
      </div>
    </Card>
  );
}

function Manifest() {
  const caseId = useApp((s) => s.caseId);
  const { data: cases } = useCaseOptions();
  const [cid, setCid] = useState(caseId ?? "");
  const [rows, setRows] = useState<ManifestCheck[] | null>(null);
  const { busy, run } = useAction();
  const counts = rows ? rows.reduce<Record<string, number>>((m, r) => ((m[r.status] = (m[r.status] ?? 0) + 1), m), {}) : {};
  return (
    <Card>
      <CardHeader
        title="Hash manifests"
        description="Check a manifest (sha256sum/md5sum format, or CSV with path,hash) against a case's evidence, or export the case's hashes as a manifest."
        icon={<ListChecks className="size-4" />}
        actions={
          <>
            <Select aria-label="Case" value={cid} onChange={setCid} options={cases} placeholder="Choose case…" className="w-64" />
            <Button
              disabled={!cid}
              loading={busy === "export"}
              onClick={async () => {
                const dest = await pickSavePath("Export SHA-256 manifest", `${cid}-sha256.txt`, [{ name: "Manifest", extensions: ["txt"] }]);
                if (dest) await run("export", () => api.hashManifestExport(cid, dest), (n) => `Exported ${n} hash line(s)`);
              }}
            >
              Export manifest…
            </Button>
            <Button
              variant="primary"
              disabled={!cid}
              loading={busy === "check"}
              onClick={async () => {
                const p = await pickFile("Choose manifest", [{ name: "Manifest", extensions: ["txt", "sha256", "md5", "sha1", "sha512", "csv"] }]);
                if (!p) return;
                const r = await run("check", () => api.hashManifestCheck(cid, p));
                if (r) setRows(r);
              }}
            >
              Check manifest…
            </Button>
          </>
        }
      />
      {!rows ? (
        <EmptyState icon={<ListChecks className="size-5" />} title="No manifest checked yet" description="Results show each manifest line as matched, mismatched, or not found in the case." />
      ) : (
        <>
          <div className="flex gap-2 px-4 pt-3">
            {Object.entries(counts).map(([k, v]) => (
              <span key={k} className="flex items-center gap-1 text-xs">
                <StatusBadge value={k} /> {v}
              </span>
            ))}
          </div>
          <Table className="max-h-[60vh]">
            <thead>
              <tr>
                <Th>Path</Th>
                <Th>Algorithm</Th>
                <Th>Expected</Th>
                <Th>Status</Th>
                <Th>Evidence</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <Tr key={i}>
                  <Td className="mono max-w-[280px] truncate text-[11px]">{r.path}</Td>
                  <Td className="uppercase">{r.algorithm}</Td>
                  <Td className="mono text-[11px]">{r.expected.slice(0, 24)}…</Td>
                  <Td>
                    <StatusBadge value={r.status} />
                  </Td>
                  <Td className="mono text-[11px]">{r.evidence_id ?? "—"}</Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </>
      )}
    </Card>
  );
}

function useCaseOptions() {
  const { data } = useQuery(() => api.caseList({ include_archived: true, sort: "updated" }), []);
  return { data: (data ?? []).map((c) => ({ value: c.id, label: `${c.id} · ${c.title}` })) };
}
