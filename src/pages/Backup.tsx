import { Archive, CheckCircle2, FolderInput, HardDriveDownload, KeyRound, Lock, ShieldCheck, XCircle } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Callout, Card, CardHeader, EmptyState, Field, Input, KV, Loading, Modal, PageHeader, Select, Switch, Table, Td, Th, Tr } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { pickFile, pickFolder, pickSavePath } from "../services/dialogs";
import { useApp } from "../stores/app";
import type { RestorePreview, VerifyResult } from "../types";
import { formatBytes, formatTs } from "../utils/format";

function stamp() {
  return new Date().toISOString().replace(/[:T]/g, "-").slice(0, 16);
}

export default function BackupPage() {
  const { data: settings } = useQuery(() => api.settingsGet(), []);
  const { data: backups, loading } = useQuery(() => api.backupList(), []);
  const { data: cases } = useQuery(() => api.caseList({ include_archived: true, sort: "updated" }), []);
  const status = useApp((s) => s.status);
  const [createOpen, setCreateOpen] = useState<null | "workspace" | "case">(null);
  const [inspectOpen, setInspectOpen] = useState(false);

  return (
    <>
      <PageHeader
        icon={<Archive className="size-4.5" />}
        title="Backup & Restore"
        description="Back up the whole workspace (database snapshot, evidence vault, reports) into a single archive with a SHA-256 manifest, optionally encrypted with a passphrase (Argon2id + XChaCha20-Poly1305). Restore always goes into a new, empty folder — your current workspace is never overwritten."
        actions={
          <>
            <Button icon={<ShieldCheck className="size-3.5" />} onClick={() => setInspectOpen(true)}>
              Verify / restore a backup
            </Button>
            <Button icon={<HardDriveDownload className="size-3.5" />} onClick={() => setCreateOpen("case")}>
              Export one case
            </Button>
            <Button variant="primary" icon={<Archive className="size-3.5" />} onClick={() => setCreateOpen("workspace")}>
              Back up workspace
            </Button>
          </>
        }
      />
      <div className="mb-4">
        <Callout tone="warn" icon={<KeyRound className="size-3.5" />}>
          An encrypted backup cannot be recovered without its passphrase. TraceVault does not store backup passphrases anywhere.
        </Callout>
      </div>
      <Card>
        <CardHeader title="Backups created from this workspace" description={status?.path ?? undefined} />
        {loading && !backups ? (
          <Loading />
        ) : !backups?.length ? (
          <EmptyState icon={<Archive className="size-5" />} title="No backups yet" description="Create one now and store it on separate media." />
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Backup</Th>
                <Th>Scope</Th>
                <Th>Size</Th>
                <Th>Files</Th>
                <Th>Encrypted</Th>
                <Th>Last verification</Th>
                <Th>Created</Th>
              </tr>
            </thead>
            <tbody>
              {backups.map((b) => (
                <Tr key={b.id}>
                  <Td className="max-w-[360px]">
                    <div className="mono truncate text-[11.5px]" title={b.file_path}>
                      {b.file_path}
                    </div>
                    <div className="mono text-[10px] text-muted">
                      {b.id} · SHA-256 {b.sha256.slice(0, 16)}…
                    </div>
                  </Td>
                  <Td>{b.scope === "case" ? <Badge tone="info">case {b.case_id}</Badge> : <Badge>workspace</Badge>}</Td>
                  <Td>{formatBytes(b.size_bytes)}</Td>
                  <Td>{b.file_count}</Td>
                  <Td>{b.encrypted ? <Lock className="size-3.5 text-accent" /> : <span className="text-muted">no</span>}</Td>
                  <Td>{b.verified_at ? <span className="flex items-center gap-1">{b.verify_ok ? <CheckCircle2 className="size-3.5 text-ok" /> : <XCircle className="size-3.5 text-danger" />} {formatTs(b.verified_at).slice(0, 16)}</span> : <span className="text-muted">never</span>}</Td>
                  <Td className="whitespace-nowrap text-fg-2">{formatTs(b.created_at).slice(0, 16)}</Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
      <CreateModal mode={createOpen} onClose={() => setCreateOpen(null)} encryptDefault={settings?.backup_encrypt_by_default ?? true} defaultDir={settings?.backup_directory ?? ""} cases={(cases ?? []).map((c) => ({ value: c.id, label: `${c.id} · ${c.title}` }))} activeCase={useApp.getState().caseId} />
      <InspectModal open={inspectOpen} onClose={() => setInspectOpen(false)} />
    </>
  );
}

function CreateModal({ mode, onClose, encryptDefault, defaultDir, cases, activeCase }: { mode: null | "workspace" | "case"; onClose: () => void; encryptDefault: boolean; defaultDir: string; cases: { value: string; label: string }[]; activeCase: string | null }) {
  const [encrypt, setEncrypt] = useState(encryptDefault);
  const [pass, setPass] = useState("");
  const [pass2, setPass2] = useState("");
  const [caseId, setCaseId] = useState(activeCase ?? "");
  const [prev, setPrev] = useState<typeof mode>(null);
  const { busy, run } = useAction();
  if (mode !== prev) {
    setPrev(mode);
    setEncrypt(encryptDefault);
    setPass("");
    setPass2("");
    setCaseId(activeCase ?? "");
  }
  const weak = encrypt && pass.length > 0 && pass.length < 10;
  const valid = (!encrypt || (pass.length >= 10 && pass === pass2)) && (mode !== "case" || !!caseId);
  return (
    <Modal
      open={mode !== null}
      onClose={onClose}
      title={mode === "case" ? "Export a single case" : "Back up the workspace"}
      description={mode === "case" ? "Writes the case's records (JSON), its evidence files and reports into an archive for hand-over or archiving. A case export is a portable record, not a restorable workspace." : "A consistent snapshot of the database plus every vault file and report. Large workspaces take a while; progress shows in the jobs indicator."}
      footer={
        <Button
          variant="primary"
          disabled={!valid}
          loading={busy === "go"}
          onClick={async () => {
            const ext = encrypt ? "tvbak" : "zip";
            const name = mode === "case" ? `${caseId}-export-${stamp()}.${ext}` : `tracevault-backup-${stamp()}.${ext}`;
            const dest = await pickSavePath("Save backup as", defaultDir ? `${defaultDir}/${name}` : name, [{ name: encrypt ? "Encrypted backup" : "Zip archive", extensions: [ext] }]);
            if (!dest) return;
            const p = encrypt ? pass : null;
            const r = await run("go", () => (mode === "case" ? api.backupExportCase(caseId, dest, p) : api.backupCreate(dest, p)), (b) => `Backup written: ${b.file_count} file(s), ${formatBytes(b.size_bytes)}`);
            if (r) onClose();
          }}
        >
          Choose destination…
        </Button>
      }
    >
      <div className="space-y-3">
        {mode === "case" && (
          <Field label="Case">
            <Select value={caseId} onChange={setCaseId} options={cases} placeholder="Choose case…" />
          </Field>
        )}
        <Switch checked={encrypt} onChange={setEncrypt} label="Encrypt with a passphrase" hint="Recommended whenever the backup leaves this machine." />
        {encrypt && (
          <div className="grid grid-cols-2 gap-3">
            <Field label="Passphrase" hint={weak ? "Use at least 10 characters" : "At least 10 characters; several random words work well"}>
              <Input type="password" autoComplete="new-password" value={pass} onChange={(e) => setPass(e.target.value)} />
            </Field>
            <Field label="Confirm passphrase" hint={pass2 && pass !== pass2 ? "Does not match" : undefined}>
              <Input type="password" autoComplete="new-password" value={pass2} onChange={(e) => setPass2(e.target.value)} />
            </Field>
          </div>
        )}
      </div>
    </Modal>
  );
}

function InspectModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [path, setPath] = useState<string | null>(null);
  const [pass, setPass] = useState("");
  const [verify, setVerify] = useState<VerifyResult | null>(null);
  const [preview, setPreview] = useState<RestorePreview | null>(null);
  const [restoredTo, setRestoredTo] = useState<string | null>(null);
  const { busy, run } = useAction();
  const setStatus = useApp((s) => s.setStatus);
  const encrypted = !!path && /\.tvbak$/i.test(path);
  const reset = () => {
    setVerify(null);
    setPreview(null);
    setRestoredTo(null);
  };
  const close = () => {
    reset();
    setPath(null);
    setPass("");
    onClose();
  };
  return (
    <Modal open={open} onClose={close} width="max-w-2xl" title="Verify or restore a backup" description="Verification re-hashes every file against the manifest, rejects unlisted entries, and checks the database's integrity — without touching your current workspace.">
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <Button
            icon={<FolderInput className="size-3.5" />}
            onClick={async () => {
              const p = await pickFile("Choose backup", [{ name: "TraceVault backup", extensions: ["tvbak", "zip"] }]);
              if (p) {
                setPath(p);
                reset();
              }
            }}
          >
            Choose backup…
          </Button>
          {path && <span className="mono truncate text-[11px] text-fg-2">{path}</span>}
        </div>
        {path && (
          <Field label={encrypted ? "Passphrase" : "Passphrase (only if encrypted)"}>
            <Input type="password" autoComplete="off" value={pass} onChange={(e) => setPass(e.target.value)} />
          </Field>
        )}
        {path && (
          <div className="flex gap-2">
            <Button variant="primary" loading={busy === "ver"} onClick={async () => { const r = await run("ver", () => api.backupVerify(path, pass || null), (x) => (x.ok ? `Backup verified: ${x.files_checked} file(s) match` : "Backup verification FAILED")); if (r) setVerify(r); }}>
              Verify
            </Button>
            <Button loading={busy === "prev"} onClick={async () => { const r = await run("prev", () => api.backupPreview(path, pass || null)); if (r) setPreview(r); }}>
              Preview contents
            </Button>
          </div>
        )}
        {verify && (
          <Callout tone={verify.ok ? "ok" : "danger"} icon={verify.ok ? <CheckCircle2 className="size-4" /> : <XCircle className="size-4" />} title={verify.ok ? "Backup is intact" : "Backup failed verification"}>
            <KV
              items={[
                ["Files checked", String(verify.files_checked)],
                ["Encrypted", verify.encrypted ? "yes" : "no"],
                ["Database integrity", verify.database_integrity ?? "not checked"],
                ["Created", verify.manifest ? `${formatTs(verify.manifest.created_at)} by ${verify.manifest.created_by} (v${verify.manifest.app_version})` : "—"],
              ]}
            />
            {verify.problems.length > 0 && (
              <ul className="mono mt-2 max-h-32 overflow-y-auto text-[11px]">
                {verify.problems.map((p, i) => (
                  <li key={i}>{p}</li>
                ))}
              </ul>
            )}
          </Callout>
        )}
        {preview && (
          <div className="rounded-md border border-line p-3">
            <KV
              items={[
                ["Workspace", preview.manifest.workspace_name],
                ["Scope", preview.manifest.scope],
                ["Total size", formatBytes(preview.total_bytes)],
                ["Evidence files", String(preview.evidence_files)],
                ["Reports", String(preview.report_files)],
                ["Schema version", String(preview.manifest.schema_version)],
              ]}
            />
            {preview.cases.length > 0 && (
              <div className="mt-2 max-h-40 overflow-y-auto">
                {preview.cases.map((c) => (
                  <div key={c.id} className="flex justify-between border-b border-line/50 py-1 text-[12px] last:border-0">
                    <span>
                      <span className="mono text-[10.5px] text-muted">{c.id}</span> {c.title}
                    </span>
                    <span className="text-muted">{c.evidence_count} evidence</span>
                  </div>
                ))}
              </div>
            )}
            <p className="mt-2 text-[11.5px] text-muted">{preview.note}</p>
            {preview.restorable && !restoredTo && (
              <Button
                className="mt-3"
                variant="primary"
                loading={busy === "restore"}
                onClick={async () => {
                  const target = await pickFolder("Choose an EMPTY folder for the restored workspace");
                  if (!target) return;
                  const r = await run("restore", () => api.backupRestore(path!, target, pass || null), "Backup verified and restored into a new workspace folder");
                  if (r) setRestoredTo(r);
                }}
              >
                Restore into a new folder…
              </Button>
            )}
          </div>
        )}
        {restoredTo && (
          <Callout tone="ok" title="Restore complete">
            <p className="mono break-all text-[11px]">{restoredTo}</p>
            <p className="mt-1">Your current workspace is unchanged. Open the restored workspace to work with it.</p>
            <Button
              className="mt-2"
              size="sm"
              variant="primary"
              loading={busy === "open"}
              onClick={async () => {
                const s = await run("open", () => api.workspaceOpen(restoredTo));
                if (s) {
                  useApp.getState().setCaseId(null);
                  setStatus(s);
                  close();
                }
              }}
            >
              Open restored workspace
            </Button>
          </Callout>
        )}
      </div>
    </Modal>
  );
}
