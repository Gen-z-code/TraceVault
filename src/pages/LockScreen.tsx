import { Lock } from "lucide-react";
import { useState } from "react";
import { Button, Card, Input } from "../components/ui";
import { api, errorMessage } from "../services/api";

export function LockScreen({ onUnlocked }: { onUnlocked: () => void }) {
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const submit = async () => {
    setBusy(true);
    setErr(null);
    try {
      const ok = await api.unlock(pw);
      if (ok) onUnlocked();
      else setErr("Incorrect password.");
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
      setPw("");
    }
  };
  return (
    <main className="flex h-full items-center justify-center bg-bg p-6">
      <Card className="w-full max-w-sm p-6">
        <div className="flex flex-col items-center text-center">
          <div className="grid size-12 place-items-center rounded-xl bg-accent-soft text-accent">
            <Lock className="size-5" />
          </div>
          <h1 className="mt-4 text-base font-semibold">TraceVault is locked</h1>
          <p className="mt-1 text-xs text-muted">Enter the workspace password to continue.</p>
        </div>
        <form
          className="mt-5 space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <Input type="password" autoFocus value={pw} onChange={(e) => setPw(e.target.value)} placeholder="Password" aria-label="Password" />
          {err && <p className="text-xs text-danger">{err}</p>}
          <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={!pw}>
            Unlock
          </Button>
        </form>
      </Card>
    </main>
  );
}
