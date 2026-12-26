import { AlertTriangle, ClipboardPaste, Info, Mail, Paperclip, Route } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CaseGate } from "../components/CaseGate";
import { EvidencePicker } from "../components/EvidencePicker";
import { Badge, Button, Callout, Card, CardHeader, EmptyState, KV, Loading, Modal, Mono, PageHeader, Table, Tabs, Td, Textarea, Th, Tr, cn } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import type { Case, EmailRecord } from "../types";
import { formatBytes, formatTs, label } from "../utils/format";

export default function EmailPage() {
  return <CaseGate>{(c) => <EmailView c={c} />}</CaseGate>;
}

function EmailView({ c }: { c: Case }) {
  const [evidence, setEvidence] = useState("");
  const [params] = useSearchParams();
  const [selected, setSelected] = useState<string | null>(params.get("id"));
  const [pasteOpen, setPasteOpen] = useState(false);
  const { busy, run } = useAction();
  const { data: emails, loading } = useQuery(() => api.emailList(c.id), [c.id]);
  useEffect(() => {
    if (!selected && emails?.length) setSelected(emails[0].id);
  }, [emails, selected]);
  const archived = c.status === "archived";

  return (
    <>
      <PageHeader
        icon={<Mail className="size-4.5" />}
        title="Email & Header Analyzer"
        description="Parses .eml messages and raw headers: Received hops, authentication results as recorded by receiving servers, MIME structure, attachments (hashed, never opened) and URLs (never followed). Remote images are not loaded."
        actions={
          <Button icon={<ClipboardPaste className="size-3.5" />} disabled={archived} onClick={() => setPasteOpen(true)}>
            Paste headers
          </Button>
        }
      />
      <Card className="mb-4">
        <div className="flex flex-wrap items-center gap-2 p-3">
          <EvidencePicker caseId={c.id} value={evidence} onChange={setEvidence} accept={(e) => e.evidence_type === "email" || e.extension.toLowerCase() === "eml" || e.evidence_type === "text"} filters={[{ name: "Email", extensions: ["eml", "txt"] }]} importLabel="Import .eml…" />
          <Button
            variant="primary"
            disabled={!evidence || archived}
            loading={busy === "an"}
            onClick={async () => {
              const r = await run("an", () => api.emailAnalyze(evidence), "Message analyzed");
              if (r) setSelected(r.id);
            }}
          >
            Analyze message
          </Button>
        </div>
      </Card>
      {loading && !emails ? (
        <Loading />
      ) : !emails?.length ? (
        <Card>
          <EmptyState icon={<Mail className="size-5" />} title="No messages analyzed" description="Import an .eml file, or paste raw headers copied from a mail client's 'show original' view." />
        </Card>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[300px_minmax(0,1fr)]">
          <Card className="h-fit max-h-[calc(100vh-250px)] overflow-y-auto">
            {emails.map((e) => (
              <button key={e.id} type="button" onClick={() => setSelected(e.id)} className={cn("block w-full border-b border-line px-3 py-2 text-left last:border-0 hover:bg-raised", e.id === selected && "bg-accent-soft")}>
                <div className="truncate text-[12.5px] font-medium">{e.subject || "(no subject)"}</div>
                <div className="truncate text-[11px] text-fg-2">{e.from_addr}</div>
                <div className="text-[10.5px] text-muted">
                  {e.date_utc ? formatTs(e.date_utc).slice(0, 16) : e.date_raw || "no date"} · {e.source_kind === "headers" ? "pasted headers" : "message"}
                </div>
              </button>
            ))}
          </Card>
          {selected && <EmailDetail key={selected} id={selected} />}
        </div>
      )}
      <PasteModal c={c} open={pasteOpen} onClose={() => setPasteOpen(false)} onDone={setSelected} />
    </>
  );
}

function PasteModal({ c, open, onClose, onDone }: { c: Case; open: boolean; onClose: () => void; onDone: (id: string) => void }) {
  const [text, setText] = useState("");
  const { busy, run } = useAction();
  return (
    <Modal
      open={open}
      onClose={onClose}
      width="max-w-2xl"
      title="Analyze pasted headers"
      description="The pasted text is stored with the case as a header record (hashed). It is not sent anywhere."
      footer={
        <Button variant="primary" disabled={!text.trim()} loading={busy === "p"} onClick={async () => { const r = await run("p", () => api.emailAnalyzeHeaders(c.id, text), "Headers analyzed"); if (r) { onDone(r.id); setText(""); onClose(); } }}>
          Analyze
        </Button>
      }
    >
      <Textarea className="mono text-[11px]" rows={16} value={text} onChange={(e) => setText(e.target.value)} placeholder={"Received: from mail.example.test (mail.example.test [192.0.2.10])\n\tby mx.example.org with ESMTPS id abc123\n\tfor <user@example.org>; Tue, 5 Mar 2024 09:12:44 +0000\nFrom: Sender <sender@example.test>\nSubject: …"} />
    </Modal>
  );
}

const authTone = (r: string) => (r === "pass" ? "ok" : r === "fail" || r === "permerror" ? "danger" : r === "softfail" || r === "temperror" ? "warn" : "neutral");

function EmailDetail({ id }: { id: string }) {
  const { data: e, loading } = useQuery(() => api.emailGet(id), [id]);
  const [tab, setTab] = useState<"summary" | "hops" | "headers" | "mime" | "urls">("summary");
  if (loading && !e) return <Card><Loading /></Card>;
  if (!e) return null;
  const a = e.analysis;
  const attachments = Array.isArray(a.attachments) ? a.attachments : [];
  return (
    <Card className="min-w-0">
      <CardHeader title={e.subject || "(no subject)"} description={<span className="mono">{e.id} · SHA-256 {e.sha256.slice(0, 16)}…</span>} />
      {(a.warnings?.length ?? 0) > 0 && (
        <div className="space-y-1.5 px-4 pt-3">
          {a.warnings!.map((w, i) => (
            <Callout key={i} tone={w.severity === "high" ? "danger" : w.severity === "medium" ? "warn" : "info"} icon={<AlertTriangle className="size-3.5" />}>
              {w.message}
            </Callout>
          ))}
        </div>
      )}
      <Tabs className="px-2" value={tab} onChange={setTab} tabs={[{ id: "summary", label: "Summary" }, { id: "hops", label: "Received path", count: a.hops?.length }, { id: "headers", label: "Headers", count: a.headers?.length }, { id: "mime", label: "MIME & attachments", count: attachments.length }, { id: "urls", label: "URLs", count: a.urls?.length }]} />
      <div className="p-4">
        {tab === "summary" && <Summary e={e} />}
        {tab === "hops" && <Hops e={e} />}
        {tab === "headers" && (
          <div className="max-h-[60vh] overflow-auto rounded-md border border-line bg-panel-2 p-3">
            {(a.headers ?? []).map((h, i) => (
              <div key={i} className="mono text-[11px] leading-relaxed">
                <span className="font-semibold text-cyan">{h.name}:</span> <span className="break-all whitespace-pre-wrap text-fg-2">{h.value}</span>
              </div>
            ))}
          </div>
        )}
        {tab === "mime" && (
          <div className="space-y-4">
            {(a.mime_parts?.length ?? 0) > 0 && (
              <Table>
                <thead>
                  <tr>
                    <Th>Part</Th>
                    <Th>Content type</Th>
                    <Th>Encoding</Th>
                    <Th>Disposition</Th>
                    <Th>Size</Th>
                  </tr>
                </thead>
                <tbody>
                  {a.mime_parts!.map((p) => (
                    <Tr key={p.path}>
                      <Td className="mono text-[11px]" style={{ paddingLeft: 12 + p.depth * 14 }}>
                        {p.path}
                      </Td>
                      <Td className="mono text-[11px]">{p.content_type}</Td>
                      <Td>{p.transfer_encoding}</Td>
                      <Td>{p.disposition}{p.filename && <span className="mono text-[11px]"> · {p.filename}</span>}</Td>
                      <Td>{formatBytes(p.size)}</Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            )}
            {attachments.length === 0 ? (
              <EmptyState icon={<Paperclip className="size-5" />} title="No attachments" />
            ) : (
              attachments.map((t) => (
                <div key={t.part_path} className="rounded-md border border-line p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Paperclip className="size-3.5 text-muted" />
                    <span className="font-medium">{t.filename || "(unnamed)"}</span>
                    <span className="text-xs text-muted">{formatBytes(t.size)}</span>
                    <Badge>declared {t.declared_type}</Badge>
                    <Badge tone={t.declared_type.split(";")[0] !== t.detected_type ? "warn" : "neutral"}>detected {t.detected_type}</Badge>
                  </div>
                  <div className="mt-2 space-y-0.5">
                    <Mono copy className="text-[10.5px]">{`SHA-256 ${t.sha256}`}</Mono>
                    <Mono className="text-[10.5px] text-muted">{`SHA-1 ${t.sha1}  MD5 ${t.md5}`}</Mono>
                  </div>
                  {t.warnings.map((w, i) => (
                    <div key={i} className="mt-1 text-[11.5px] text-warn">
                      {w}
                    </div>
                  ))}
                </div>
              ))
            )}
            <p className="text-[11px] text-muted">Attachments are decoded in memory only to hash them and detect their type. They are never written out, opened, or executed.</p>
          </div>
        )}
        {tab === "urls" &&
          (!(a.urls?.length) ? (
            <EmptyState title="No URLs found" />
          ) : (
            <>
              <p className="mb-2 text-[11.5px] text-muted">URLs are shown as inert text and are not clickable. Copy one only if you intend to examine it in an isolated environment.</p>
              <Table>
                <thead>
                  <tr>
                    <Th>URL</Th>
                    <Th>Host</Th>
                    <Th>Found in</Th>
                    <Th>Observations</Th>
                  </tr>
                </thead>
                <tbody>
                  {a.urls!.map((u, i) => (
                    <Tr key={i}>
                      <Td className="max-w-[420px]">
                        <Mono copy className="text-[11px]">{u.url}</Mono>
                      </Td>
                      <Td className="mono text-[11px]">{u.host}</Td>
                      <Td>{label(u.source)}</Td>
                      <Td>
                        <div className="flex flex-wrap gap-1">
                          {u.indicators.map((x) => (
                            <Badge key={x} tone="warn">
                              {x}
                            </Badge>
                          ))}
                        </div>
                      </Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </>
          ))}
      </div>
    </Card>
  );
}

function Summary({ e }: { e: EmailRecord }) {
  const a = e.analysis;
  const addr = (xs?: { display: string; address: string }[]) => (xs ?? []).map((x) => (x.display ? `${x.display} <${x.address}>` : x.address)).join(", ");
  return (
    <div className="space-y-4">
      <KV
        items={[
          ["From", addr(a.from) || e.from_addr],
          ["To", addr(a.to) || e.to_addrs],
          ["Reply-To", addr(a.reply_to) || "—"],
          ["Return-Path", a.return_path || "—"],
          ["Date (header)", e.date_raw || "—"],
          ["Date (UTC)", e.date_utc ? formatTs(e.date_utc) : "—"],
          ["Message-ID", e.message_id ? <span key="m" className="mono text-[11px] break-all">{e.message_id}</span> : "—"],
          ["Remote images", a.remote_images ? `${a.remote_images} referenced — not loaded` : "None"],
        ]}
      />
      <div>
        <div className="mb-1.5 flex items-center gap-2 text-xs font-medium text-muted">Authentication results (as recorded)</div>
        <Callout tone="info" icon={<Info className="size-3.5" />}>
          These values were written into the headers by receiving mail servers. TraceVault reports them as recorded and does not independently verify SPF, DKIM or DMARC (that would require live DNS lookups). Headers below the first trusted hop can be forged by the sender.
        </Callout>
        {(a.auth_results?.length ?? 0) === 0 ? (
          <p className="mt-2 text-[12px] text-muted">No Authentication-Results or Received-SPF headers present.</p>
        ) : (
          <Table className="mt-2">
            <thead>
              <tr>
                <Th>Method</Th>
                <Th>Result</Th>
                <Th>Detail</Th>
                <Th>Header</Th>
              </tr>
            </thead>
            <tbody>
              {a.auth_results!.map((r, i) => (
                <Tr key={i}>
                  <Td className="uppercase">{r.method}</Td>
                  <Td>
                    <Badge tone={authTone(r.result)}>{r.result}</Badge>
                  </Td>
                  <Td className="mono max-w-[360px] truncate text-[11px]" title={r.detail}>
                    {r.detail}
                  </Td>
                  <Td className="text-[11px] text-muted">{r.source_header}</Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        )}
        {(a.dkim_signatures?.length ?? 0) > 0 && <p className="mt-2 text-[11.5px] text-fg-2">DKIM-Signature present for: {a.dkim_signatures!.join(", ")} (signature not cryptographically checked).</p>}
      </div>
      {a.body_preview && (
        <div>
          <div className="mb-1 text-xs font-medium text-muted">Body preview (plain text, inert)</div>
          <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-md border border-line bg-panel-2 p-3 text-[12px] text-fg-2">{a.body_preview}</pre>
        </div>
      )}
      {a.notes?.map((n, i) => (
        <p key={i} className="text-[11.5px] text-muted">
          {n}
        </p>
      ))}
    </div>
  );
}

function Hops({ e }: { e: EmailRecord }) {
  const hops = e.analysis.hops ?? [];
  if (!hops.length) return <EmptyState icon={<Route className="size-5" />} title="No Received headers" />;
  return (
    <div>
      <p className="mb-3 text-[11.5px] text-muted">Ordered from the originating side (top) to the final recipient server (bottom). Each hop is as recorded by the server that added it; only hops added by servers you trust are reliable. Delays come from the hosts' own clocks.</p>
      <ol className="relative ml-3 border-l border-line">
        {hops.map((h) => (
          <li key={h.index} className="mb-3 ml-5">
            <span className="absolute -left-[5px] mt-1.5 size-2.5 rounded-full border-2 border-bg bg-cyan" />
            <div className="rounded-md border border-line p-2.5">
              <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
                <span className="font-medium">Hop {h.index}</span>
                <span className="mono text-[11.5px]">{h.from_host || "?"}</span>
                {h.from_ip && <Badge tone="cyan">{h.from_ip}</Badge>}
                <span className="text-muted">→</span>
                <span className="mono text-[11.5px]">{h.by_host || "?"}</span>
                {h.with_proto && <Badge>{h.with_proto}</Badge>}
                {h.delay_seconds !== null && <span className={cn("ml-auto text-[11px]", h.delay_seconds < 0 ? "text-warn" : "text-muted")}>{h.delay_seconds < 0 ? `clock skew ${h.delay_seconds}s` : `+${h.delay_seconds}s`}</span>}
              </div>
              <div className="mt-0.5 text-[11px] text-muted">{h.utc ? formatTs(h.utc) : h.raw_date || "no date"}</div>
              <details className="mt-1">
                <summary className="cursor-pointer text-[10.5px] text-muted">Raw header</summary>
                <pre className="mono mt-1 whitespace-pre-wrap break-all text-[10.5px] text-fg-2">{h.raw}</pre>
              </details>
            </div>
          </li>
        ))}
      </ol>
    </div>
  );
}
