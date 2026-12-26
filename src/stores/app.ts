import { create } from "zustand";
import type { JobProgress, WorkspaceStatus } from "../types";

export type Toast = { id: number; kind: "ok" | "error" | "info" | "warn"; text: string };

interface AppStore {
  status: WorkspaceStatus | null;
  setStatus: (s: WorkspaceStatus | null) => void;
  /** The case the investigator is currently working in (module pages scope to it). */
  caseId: string | null;
  setCaseId: (id: string | null) => void;
  jobs: Record<string, JobProgress>;
  updateJob: (p: JobProgress) => void;
  clearFinishedJobs: () => void;
  toasts: Toast[];
  toast: (kind: Toast["kind"], text: string) => void;
  dismissToast: (id: number) => void;
  paletteOpen: boolean;
  setPaletteOpen: (v: boolean) => void;
  /** Bumped after mutations so views can refetch. */
  revision: number;
  bump: () => void;
}

let toastSeq = 1;

export const useApp = create<AppStore>((set) => ({
  status: null,
  setStatus: (s) => set({ status: s }),
  caseId: localStorage.getItem("tv.caseId"),
  setCaseId: (id) => {
    if (id) localStorage.setItem("tv.caseId", id);
    else localStorage.removeItem("tv.caseId");
    set({ caseId: id });
  },
  jobs: {},
  updateJob: (p) => set((st) => ({ jobs: { ...st.jobs, [p.job_id]: p } })),
  clearFinishedJobs: () =>
    set((st) => ({ jobs: Object.fromEntries(Object.entries(st.jobs).filter(([, j]) => j.status === "running" || j.status === "queued")) })),
  toasts: [],
  toast: (kind, text) => {
    const id = toastSeq++;
    set((st) => ({ toasts: [...st.toasts.slice(-4), { id, kind, text }] }));
    setTimeout(() => set((st) => ({ toasts: st.toasts.filter((t) => t.id !== id) })), kind === "error" ? 9000 : 4500);
  },
  dismissToast: (id) => set((st) => ({ toasts: st.toasts.filter((t) => t.id !== id) })),
  paletteOpen: false,
  setPaletteOpen: (v) => set({ paletteOpen: v }),
  revision: 0,
  bump: () => set((st) => ({ revision: st.revision + 1 })),
}));
