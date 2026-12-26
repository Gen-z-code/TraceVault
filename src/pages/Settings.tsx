import { KeyRound, Save, Settings as SettingsIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, Callout, Card, CardHeader, ErrorBox, Field, Input, Loading, Modal, PageHeader, Select, Switch } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { pickFolder } from "../services/dialogs";
import { useApp } from "../stores/app";
import type { Settings } from "../types";

export default function SettingsPage() {
  const { data, error, loading, reload } = useQuery(() => api.settingsGet(), []);
  const [s, setS] = useState<Settings | null>(null);
  const [lockModal, setLockModal] = useState<null | "set" | "disable">(null);
  const { busy, run } = useAction();
  const setStatus = useApp((x) => x.setStatus);
  const status = useApp((x) => x.status);
  useEffect(() => {
    if (data) setS(data);
  }, [data]);
  if (loading && !s) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!s) return null;
  const dirty = JSON.stringify(s) !== JSON.stringify(data);
  const set = <K extends keyof Settings>(k: K, v: Settings[K]) => setS({ ...s, [k]: v });

  const save = async () => {
    const r = await run("save", () => api.settingsSave(s), "Settings saved");
    if (r) {
      setS(r);
      const st = await api.workspaceStatus().catch(() => null);
      if (st) setStatus(st);
    }
  };

  return (
    <>
      <PageHeader
        icon={<SettingsIcon className="size-4.5" />}
        title="Settings"
        description="Stored inside this workspace's database. Nothing here is synced or sent anywhere."
        actions={
          <Button variant="primary" icon={<Save className="size-3.5" />} disabled={!dirty} loading={busy === "save"} onClick={() => void save()}>
            Save changes
          </Button>
        }
      />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader title="Investigator profile" description="Recorded as the actor in audit and custody entries and shown in reports." />
          <div className="grid grid-cols-2 gap-3 p-4">
            <Field label="Name">
              <Input value={s.investigator.name} onChange={(e) => set("investigator", { ...s.investigator, name: e.target.value })} />
            </Field>
            <Field label="Investigator ID">
              <Input value={s.investigator.investigator_id} onChange={(e) => set("investigator", { ...s.investigator, investigator_id: e.target.value })} />
            </Field>
            <Field label="Organization">
              <Input value={s.investigator.organization} onChange={(e) => set("investigator", { ...s.investigator, organization: e.target.value })} />
            </Field>
            <Field label="Role">
              <Input value={s.investigator.role} onChange={(e) => set("investigator", { ...s.investigator, role: e.target.value })} />
            </Field>
          </div>
        </Card>
        <Card>
          <CardHeader title="Appearance & time" />
          <div className="grid grid-cols-2 gap-3 p-4">
            <Field label="Theme">
              <Select value={s.theme} onChange={(v) => set("theme", v)} options={[{ value: "dark", label: "Dark" }, { value: "light", label: "Light" }]} />
            </Field>
            <Field label="Default timezone" hint="Used when a parsed timestamp has no offset. UTC or ±HH:MM.">
              <Input value={s.default_timezone} onChange={(e) => set("default_timezone", e.target.value)} />
            </Field>
            <div className="col-span-2">
              <Switch checked={s.reduced_motion} onChange={(v) => set("reduced_motion", v)} label="Reduce motion" hint="Disables non-essential animation." />
            </div>
          </div>
        </Card>
        <Card>
          <CardHeader title="Report branding" description="Plain text only; applied to headers, footers and the cover page." />
          <div className="grid grid-cols-2 gap-3 p-4">
            <Field label="Organization name">
              <Input value={s.branding.organization_name} onChange={(e) => set("branding", { ...s.branding, organization_name: e.target.value })} />
            </Field>
            <Field label="Confidentiality label">
              <Input value={s.branding.confidentiality_label} onChange={(e) => set("branding", { ...s.branding, confidentiality_label: e.target.value })} placeholder="CONFIDENTIAL" />
            </Field>
            <Field label="Header text">
              <Input value={s.branding.header_text} onChange={(e) => set("branding", { ...s.branding, header_text: e.target.value })} />
            </Field>
            <Field label="Footer text">
              <Input value={s.branding.footer_text} onChange={(e) => set("branding", { ...s.branding, footer_text: e.target.value })} />
            </Field>
          </div>
        </Card>
        <Card>
          <CardHeader title="Evidence & hashing" />
          <div className="space-y-3 p-4">
            <div className="grid grid-cols-2 gap-3">
              <Field label="Primary hash algorithm" hint="SHA-256 is always computed and used for integrity checks.">
                <Select value={s.default_hash_algorithm} onChange={(v) => set("default_hash_algorithm", v)} options={["sha256", "sha512"]} />
              </Field>
              <Field label="Maximum import size (MB)" hint="Files larger than this are refused (1–1,048,576)">
                <Input type="number" min={1} value={s.max_import_size_mb} onChange={(e) => set("max_import_size_mb", Math.min(1048576, Math.max(1, Number(e.target.value))))} />
              </Field>
            </div>
            <Switch checked={s.compute_sha512_on_import} onChange={(v) => set("compute_sha512_on_import", v)} label="Also compute SHA-512 on import" />
            <Switch checked={s.compute_legacy_hashes_on_import} onChange={(v) => set("compute_legacy_hashes_on_import", v)} label="Also compute MD5 and SHA-1 on import" hint="For compatibility with older hash lists only; both are collision-prone." />
            <Switch checked={s.store_original_paths} onChange={(v) => set("store_original_paths", v)} label="Record the original file path at import" hint="Paths can reveal usernames and folder names; they are redacted from reports by default." />
            <Switch checked={s.verify_evidence_on_open} onChange={(v) => set("verify_evidence_on_open", v)} label="Re-verify all evidence hashes when the workspace opens" hint="Can be slow for large vaults." />
          </div>
        </Card>
        <Card>
          <CardHeader title="Background jobs & backups" />
          <div className="space-y-3 p-4">
            <div className="grid grid-cols-2 gap-3">
              <Field label="Parallel jobs" hint="1–8">
                <Input type="number" min={1} max={8} value={s.max_parallel_jobs} onChange={(e) => set("max_parallel_jobs", Math.min(8, Math.max(1, Number(e.target.value))))} />
              </Field>
              <Field label="Default backup folder">
                <div className="flex gap-1.5">
                  <Input value={s.backup_directory} readOnly className="mono text-[11px]" />
                  <Button onClick={async () => { const p = await pickFolder("Default backup folder"); if (p) set("backup_directory", p); }}>…</Button>
                </div>
              </Field>
            </div>
            <Switch checked={s.backup_encrypt_by_default} onChange={(v) => set("backup_encrypt_by_default", v)} label="Encrypt backups by default" />
          </div>
        </Card>
        <Card>
          <CardHeader title="Security & privacy" />
          <div className="space-y-3 p-4">
            <Switch checked={s.verify_audit_on_open} onChange={(v) => set("verify_audit_on_open", v)} label="Verify the audit hash chain when the workspace opens" />
            <Switch checked={s.redact_paths_in_diagnostics} onChange={(v) => set("redact_paths_in_diagnostics", v)} label="Redact file paths in diagnostic exports" />
            <div className="rounded-md border border-line p-3">
              <div className="mb-2 flex items-center gap-2 text-[13px] font-medium">
                <KeyRound className="size-4" /> Application lock
              </div>
              {status?.has_lock_password ? (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <Switch checked={s.lock_enabled} onChange={(v) => set("lock_enabled", v)} label="Lock after inactivity" />
                    <Field label="Timeout (minutes)">
                      <Input type="number" min={1} max={1440} value={s.lock_timeout_minutes} onChange={(e) => set("lock_timeout_minutes", Math.min(1440, Math.max(1, Number(e.target.value))))} />
                    </Field>
                  </div>
                  <div className="mt-3 flex gap-2">
                    <Button size="sm" onClick={() => setLockModal("set")}>
                      Change password
                    </Button>
                    <Button size="sm" variant="danger" onClick={() => setLockModal("disable")}>
                      Remove password
                    </Button>
                  </div>
                </>
              ) : (
                <>
                  <p className="mb-2 text-[12px] text-fg-2">No lock password is set. The lock hides the interface and blocks backend commands until the password is entered; it does not encrypt the workspace files on disk.</p>
                  <Button size="sm" variant="primary" onClick={() => setLockModal("set")}>
                    Set lock password
                  </Button>
                </>
              )}
            </div>
            <Callout tone="info">TraceVault makes no network requests, collects no telemetry and has no accounts. Protect the workspace folder with full-disk encryption for confidentiality at rest.</Callout>
          </div>
        </Card>
      </div>
      <LockModal mode={lockModal} hasPassword={!!status?.has_lock_password} onClose={() => setLockModal(null)} onDone={async () => { const st = await api.workspaceStatus().catch(() => null); if (st) setStatus(st); reload(); }} />
    </>
  );
}

function LockModal({ mode, hasPassword, onClose, onDone }: { mode: null | "set" | "disable"; hasPassword: boolean; onClose: () => void; onDone: () => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [next2, setNext2] = useState("");
  const { busy, run } = useAction();
  const close = () => {
    setCurrent("");
    setNext("");
    setNext2("");
    onClose();
  };
  const valid = mode === "disable" ? !!current : (!hasPassword || !!current) && next.length >= 8 && next === next2;
  return (
    <Modal
      open={mode !== null}
      onClose={close}
      title={mode === "disable" ? "Remove lock password" : hasPassword ? "Change lock password" : "Set lock password"}
      description="The password is stored only as an Argon2id hash."
      footer={
        <Button
          variant={mode === "disable" ? "danger" : "primary"}
          disabled={!valid}
          loading={busy === "lock"}
          onClick={async () => {
            const r = await run("lock", () => (mode === "disable" ? api.lockDisable(current) : api.lockSetPassword(current, next)), mode === "disable" ? "Lock password removed" : "Lock password saved");
            if (r !== undefined) {
              onDone();
              close();
            }
          }}
        >
          {mode === "disable" ? "Remove" : "Save password"}
        </Button>
      }
    >
      <div className="space-y-3">
        {(hasPassword || mode === "disable") && (
          <Field label="Current password">
            <Input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
          </Field>
        )}
        {mode === "set" && (
          <>
            <Field label="New password" hint="At least 8 characters">
              <Input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
            </Field>
            <Field label="Confirm new password" hint={next2 && next !== next2 ? "Does not match" : undefined}>
              <Input type="password" autoComplete="new-password" value={next2} onChange={(e) => setNext2(e.target.value)} />
            </Field>
          </>
        )}
      </div>
    </Modal>
  );
}
