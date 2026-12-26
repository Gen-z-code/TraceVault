import { Link2, Plus, ShieldAlert, ShieldCheck } from "lucide-react";
import { useMemo, useState } from "react";
import { CaseGate } from "../components/CaseGate";
import { Badge, Button, Callout, Card, EmptyState, ErrorBox, Field, Input, Loading, Modal, Mono, PageHeader, Select, Table, Td, Textarea, Th, Toolbar, Tr } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import type { Case, ChainVerification, CustodyEvent } from "../types";
import { CUSTODY_MANUAL_ACTIONS } from "../utils/constants";
import { formatTs, label, shortHash } from "../utils/format";

export default function CustodyPage() {
  return <CaseGate>{(c) => <CustodyView c={c} />}</CaseGate>;
}

function CustodyView({ c }: { c: Case }) {
  const [evidence, setEvidence] = useState("");
  const [open, setOpen] = useState(false);
  const [correcting, setCorrecting] = useState<CustodyEvent | null>(null);
  const [verification, setVerification] = useState<ChainVerification | null>(null);
  const { busy, run } = useAction();
  const { data: ev } = useQuery(() => api.evidenceList(c.id), [c.id]);
  const { data, error, loading, reload } = useQuery(() => api.custodyList(c.id, evidence || null), [c.id, evidence]);
  const evName = useMemo(() => Object.fromEntries((ev ?? []).map((e) => [e.id, e.original_filename])), [ev]);

  return (
    <>
      <PageHeader
        icon={<Link2 className="size-4.5" />}
        title="Chain of Custody"
        description="An append-only, hash-chained record of every acquisition, import, verification, analysis, transfer, report and export. Events cannot be edited or deleted — mistakes are fixed by appending a correction."
        actions={
          <>
            <Button
              icon={<ShieldCheck className="size-3.5" />}
              loading={busy === "verify"}
              onClick={async () => {
                const r = await run("verify", () => api.custodyVerify());
                if (r) setVerification(r);
              }}
            >
              Verify chain
            </Button>
            <Button variant="primary" icon={<Plus className="size-3.5" />} disabled={c.status === "archived"} onClick={() => { setCorrecting(null); setOpen(true); }}>
              Record event
            </Button>
          </>
        }
      />
      {verification && (
        <div className="mb-4">
          {verification.ok ? (
            <Callout tone="ok" icon={<ShieldCheck className="size-4" />} title="Custody chain intact">
              {verification.events_checked ?? verification.entries_checked} event(s) re-hashed in sequence at {formatTs(verification.verified_at)}. Head hash <span className="mono">{shortHash(verification.head_hash, 20)}</span>.
            </Callout>
          ) : (
            <Callout tone="danger" icon={<ShieldAlert className="size-4" />} title="Custody chain broken">
              First inconsistency at sequence #{verification.first_break_seq}: {verification.problem}. The database may have been modified outside TraceVault.
            </Callout>
          )}
        </div>
      )}
      <Card>
        <Toolbar>
          <Select aria-label="Filter custody events by evidence" value={evidence} onChange={setEvidence} placeholder="All evidence & case events" options={(ev ?? []).map((e) => ({ value: e.id, label: `${e.original_filename} (${e.id})` }))} className="w-96" />
          <span className="ml-auto text-xs text-muted">{data?.length ?? 0} event(s)</span>
        </Toolbar>
        {loading && !data ? (
          <Loading />
        ) : error ? (
          <ErrorBox error={error} onRetry={reload} />
        ) : !data?.length ? (
          <EmptyState icon={<Link2 className="size-5" />} title="No custody events" description="Importing evidence records an import event automatically." />
        ) : (
          <Table className="max-h-[calc(100vh-260px)]">
            <thead>
              <tr>
                <Th>#</Th>
                <Th>When (UTC)</Th>
                <Th>Action</Th>
                <Th>Evidence</Th>
                <Th>Investigator</Th>
                <Th>Notes</Th>
                <Th>Event hash</Th>
                <Th />
              </tr>
            </thead>
            <tbody>
              {data.map((e) => {
                let details: Record<string, unknown> = {};
                try {
                  details = JSON.parse(e.details_json || "{}");
                } catch {
                  /* stored JSON is produced by the backend; ignore if unreadable */
                }
                return (
                  <Tr key={e.id}>
                    <Td className="mono text-muted">{e.seq}</Td>
                    <Td className="whitespace-nowrap">{formatTs(e.occurred_at)}</Td>
                    <Td>
                      <Badge tone={e.action === "correction" ? "warn" : e.action === "export" || e.action === "transfer" ? "info" : "neutral"}>{label(e.action)}</Badge>
                      {e.corrects_event_id && <div className="mt-0.5 text-[10.5px] text-warn">corrects {e.corrects_event_id}</div>}
                    </Td>
                    <Td className="max-w-[200px] truncate">{e.evidence_id ? evName[e.evidence_id] ?? e.evidence_id : <span className="text-muted">Case-level</span>}</Td>
                    <Td>{e.investigator}</Td>
                    <Td className="max-w-[320px]">
                      <div className="whitespace-pre-wrap text-fg-2">{e.notes}</div>
                      {typeof details.recipient === "string" && details.recipient && <div className="text-[11px] text-muted">Recipient: {details.recipient}</div>}
                      {typeof details.location === "string" && details.location && <div className="text-[11px] text-muted">Location: {details.location}</div>}
                    </Td>
                    <Td>
                      <span className="mono text-[10.5px] text-muted" title={e.event_hash}>
                        {shortHash(e.event_hash, 12)}
                      </span>
                    </Td>
                    <Td>
                      {c.status !== "archived" && (
                        <Button size="sm" variant="ghost" onClick={() => { setCorrecting(e); setOpen(true); }}>
                          Correct
                        </Button>
                      )}
                    </Td>
                  </Tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>
      <AddEventModal open={open} onClose={() => setOpen(false)} c={c} correcting={correcting} evidenceOptions={(ev ?? []).map((e) => ({ value: e.id, label: `${e.original_filename} (${e.id})` }))} defaultEvidence={evidence} />
    </>
  );
}

function AddEventModal({ open, onClose, c, correcting, evidenceOptions, defaultEvidence }: { open: boolean; onClose: () => void; c: Case; correcting: CustodyEvent | null; evidenceOptions: { value: string; label: string }[]; defaultEvidence: string }) {
  const [action, setAction] = useState("transfer");
  const [evidence, setEvidence] = useState("");
  const [notes, setNotes] = useState("");
  const [recipient, setRecipient] = useState("");
  const [location, setLocation] = useState("");
  const { busy, run } = useAction();
  const [lastOpen, setLastOpen] = useState(false);
  if (open !== lastOpen) {
    setLastOpen(open);
    if (open) {
      setAction(correcting ? "correction" : "transfer");
      setEvidence(correcting?.evidence_id ?? defaultEvidence);
      setNotes("");
      setRecipient("");
      setLocation("");
    }
  }
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={correcting ? `Correct event #${correcting.seq}` : "Record custody event"}
      description={correcting ? "The original event stays in the chain. This appends a correction that references it." : "Manual events are appended to the hash chain with your investigator profile and the current UTC time."}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!notes.trim()}
            loading={busy === "add"}
            onClick={async () => {
              const r = await run(
                "add",
                () => api.custodyAdd({ case_id: c.id, evidence_id: evidence || null, action, notes, corrects_event_id: correcting?.id ?? null, recipient, location }),
                "Custody event appended",
              );
              if (r) onClose();
            }}
          >
            Append event
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {correcting && (
          <div className="rounded-md border border-line bg-panel-2 p-2.5 text-xs">
            <div className="font-medium">{label(correcting.action)} · {formatTs(correcting.occurred_at)}</div>
            <div className="mt-1 text-fg-2">{correcting.notes}</div>
            <Mono className="mt-1 text-muted">{correcting.event_hash}</Mono>
          </div>
        )}
        <div className="grid grid-cols-2 gap-3">
          <Field label="Action">
            <Select value={action} onChange={setAction} options={CUSTODY_MANUAL_ACTIONS} disabled={!!correcting} />
          </Field>
          <Field label="Evidence">
            <Select value={evidence} onChange={setEvidence} options={evidenceOptions} placeholder="Case-level event" />
          </Field>
        </div>
        <Field label="Description" required hint="What happened, who was involved, and why.">
          <Textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} />
        </Field>
        {(action === "transfer" || action === "acquisition") && (
          <div className="grid grid-cols-2 gap-3">
            <Field label="Recipient / handler">
              <Input value={recipient} onChange={(e) => setRecipient(e.target.value)} />
            </Field>
            <Field label="Location">
              <Input value={location} onChange={(e) => setLocation(e.target.value)} />
            </Field>
          </div>
        )}
      </div>
    </Modal>
  );
}

