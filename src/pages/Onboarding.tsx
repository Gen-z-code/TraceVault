import { motion } from "framer-motion";
import { CheckCircle2, ShieldCheck, Scale, WifiOff } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, Card, Field, Input } from "../components/ui";
import { api, errorMessage } from "../services/api";
import type { Settings } from "../types";

const PRINCIPLES = [
  { icon: WifiOff, title: "Local and offline", text: "All processing happens on this computer. TraceVault never contacts external services, performs live lookups or sends telemetry." },
  { icon: ShieldCheck, title: "Evidence is preserved", text: "Imported files are copied into a read-only, content-addressed vault and hashed. Originals are never modified, opened for execution, or rendered." },
  { icon: Scale, title: "Lawful, authorised use", text: "Use TraceVault only for investigations you are authorised to conduct. It does not access private accounts, bypass device protections or perform attacks." },
  { icon: CheckCircle2, title: "Findings are yours to judge", text: "TraceVault reports what parsers and rules observed, with explanations. It never invents findings; classifications and conclusions are made by the investigator." },
];

export function Onboarding({ onDone }: { onDone: () => void }) {
  const [s, setS] = useState<Settings | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [ack, setAck] = useState(false);
  useEffect(() => {
    api.settingsGet().then(setS).catch((e) => setErr(errorMessage(e)));
  }, []);
  if (!s) return <div className="p-8 text-sm text-muted">{err ?? "Loading…"}</div>;
  const inv = s.investigator;
  const set = (k: keyof Settings["investigator"], v: string) => setS({ ...s, investigator: { ...inv, [k]: v } });
  const finish = async () => {
    setBusy(true);
    try {
      await api.settingsSave({ ...s, onboarding_complete: true });
      onDone();
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <main className="flex h-full items-center justify-center overflow-y-auto bg-bg p-8">
      <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="w-full max-w-3xl">
        <div className="mb-6 flex items-center gap-3">
          <img src="/logo.svg" alt="" className="size-10" />
          <div>
            <h1 className="text-lg font-semibold">Welcome to TraceVault</h1>
            <p className="text-xs text-muted">A few principles, then your investigator profile.</p>
          </div>
        </div>
        <div className="grid gap-3 md:grid-cols-2">
          {PRINCIPLES.map((p) => (
            <Card key={p.title} className="p-4">
              <p.icon className="size-4 text-accent" />
              <div className="mt-2 text-[13px] font-semibold">{p.title}</div>
              <p className="mt-1 text-xs text-muted leading-relaxed">{p.text}</p>
            </Card>
          ))}
        </div>
        <Card className="mt-4 p-5">
          <div className="text-[13px] font-semibold">Investigator profile</div>
          <p className="mt-0.5 text-xs text-muted">Recorded in the audit log, chain of custody and reports. You can change it later in Settings.</p>
          <div className="mt-4 grid gap-3 md:grid-cols-2">
            <Field label="Full name" required>
              <Input value={inv.name} onChange={(e) => set("name", e.target.value)} maxLength={200} autoFocus />
            </Field>
            <Field label="Investigator ID">
              <Input value={inv.investigator_id} onChange={(e) => set("investigator_id", e.target.value)} maxLength={100} />
            </Field>
            <Field label="Organization">
              <Input value={inv.organization} onChange={(e) => set("organization", e.target.value)} maxLength={200} />
            </Field>
            <Field label="Role">
              <Input value={inv.role} onChange={(e) => set("role", e.target.value)} maxLength={200} />
            </Field>
          </div>
          <label className="mt-4 flex items-start gap-2 text-xs text-fg-2">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} className="mt-0.5 accent-[var(--tv-accent)]" />
            I will use TraceVault only for lawful investigations I am authorised to perform.
          </label>
          {err && <p className="mt-3 text-xs text-danger">{err}</p>}
          <div className="mt-4 flex justify-end">
            <Button variant="primary" disabled={!inv.name.trim() || !ack} loading={busy} onClick={finish}>
              Get started
            </Button>
          </div>
        </Card>
      </motion.div>
    </main>
  );
}
