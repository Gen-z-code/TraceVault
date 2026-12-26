import { useCallback, useEffect, useRef, useState } from "react";
import { errorMessage } from "../services/api";
import { useApp } from "../stores/app";

/** Load data from the backend; refetches when deps change or after any mutation (store revision). */
export function useQuery<T>(fn: () => Promise<T>, deps: unknown[], opts: { enabled?: boolean } = {}) {
  const enabled = opts.enabled ?? true;
  const revision = useApp((s) => s.revision);
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(enabled);
  const seq = useRef(0);
  const run = useCallback(() => {
    if (!enabled) {
      setLoading(false);
      return;
    }
    const my = ++seq.current;
    setLoading(true);
    fn()
      .then((d) => {
        if (my === seq.current) {
          setData(d);
          setError(null);
        }
      })
      .catch((e) => {
        if (my === seq.current) setError(errorMessage(e));
      })
      .finally(() => {
        if (my === seq.current) setLoading(false);
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, enabled, revision]);
  useEffect(() => {
    run();
  }, [run]);
  return { data, error, loading, reload: run, setData };
}

/** Run a mutation with loading state, toast on error, and a store bump on success. */
export function useAction() {
  const toast = useApp((s) => s.toast);
  const bump = useApp((s) => s.bump);
  const [busy, setBusy] = useState<string | null>(null);
  const run = useCallback(
    async <R,>(key: string, fn: () => Promise<R>, success?: string | ((r: R) => string)): Promise<R | undefined> => {
      setBusy(key);
      try {
        const r = await fn();
        if (success) toast("ok", typeof success === "function" ? success(r) : success);
        bump();
        return r;
      } catch (e) {
        const msg = errorMessage(e);
        if (msg !== "Operation cancelled") toast(msg.toLowerCase().includes("cancel") ? "info" : "error", msg);
        return undefined;
      } finally {
        setBusy(null);
      }
    },
    [toast, bump],
  );
  return { busy, run };
}
