import { Upload } from "lucide-react";
import { useState } from "react";
import { useQuery } from "../hooks/useQuery";
import { api, errorMessage } from "../services/api";
import { pickFiles, type Filter } from "../services/dialogs";
import { useApp } from "../stores/app";
import type { Evidence, ImportResult } from "../types";
import { formatBytes } from "../utils/format";
import { Button, Select } from "./ui";

/** Import files into the vault one by one; returns the successful results. */
export async function importEvidence(caseId: string, paths: string[], meta: { source_description?: string; acquisition_date?: string | null; notes?: string } = {}): Promise<ImportResult[]> {
  const { toast, bump } = useApp.getState();
  const out: ImportResult[] = [];
  for (const p of paths) {
    try {
      const r = await api.evidenceImport({ case_id: caseId, source_path: p, source_description: meta.source_description ?? "", acquisition_date: meta.acquisition_date ?? null, notes: meta.notes ?? "" });
      out.push(r);
      toast("ok", `Imported ${r.evidence.original_filename} · SHA-256 ${r.evidence.sha256.slice(0, 12)}…`);
      if (r.duplicates_elsewhere.length) toast("info", `${r.evidence.original_filename}: identical content already exists in ${r.duplicates_elsewhere.map((d) => d.case_id).join(", ")}`);
      r.warnings.forEach((w) => toast("warn", w));
    } catch (e) {
      toast("error", `${p.split(/[\\/]/).pop()}: ${errorMessage(e)}`);
    }
  }
  bump();
  return out;
}

/** Choose an evidence item of this case for analysis (optionally importing a new one). */
export function EvidencePicker({ caseId, value, onChange, accept, filters, importLabel = "Import file…" }: { caseId: string; value: string; onChange: (id: string) => void; accept?: (e: Evidence) => boolean; filters?: Filter[]; importLabel?: string }) {
  const { data } = useQuery(() => api.evidenceList(caseId), [caseId]);
  const [busy, setBusy] = useState(false);
  const items = (data ?? []).filter((e) => !accept || accept(e));
  return (
    <div className="flex items-center gap-2">
      <Select
        aria-label="Evidence item"
        value={value}
        onChange={onChange}
        placeholder={items.length ? "Choose evidence…" : "No matching evidence in this case"}
        options={items.map((e) => ({ value: e.id, label: `${e.original_filename} · ${formatBytes(e.file_size)} · ${e.id}` }))}
        className="w-[420px]"
      />
      <Button
        icon={<Upload className="size-3.5" />}
        loading={busy}
        onClick={async () => {
          const paths = await pickFiles("Import evidence", filters);
          if (!paths.length) return;
          setBusy(true);
          const r = await importEvidence(caseId, paths);
          setBusy(false);
          if (r.length) onChange(r[r.length - 1].evidence.id);
        }}
      >
        {importLabel}
      </Button>
    </div>
  );
}
