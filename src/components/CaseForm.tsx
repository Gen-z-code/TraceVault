import { useEffect, useState } from "react";
import { api, errorMessage } from "../services/api";
import type { Case, CaseInput } from "../types";
import { CASE_CATEGORIES, CASE_PRIORITIES, CASE_STATUSES, CONFIDENTIALITY } from "../utils/constants";
import { parseTags } from "../utils/format";
import { Button, Callout, Field, Input, Modal, Select, Textarea } from "./ui";

const EMPTY: CaseInput = { title: "", category: "osint", custom_category: "", status: "open", priority: "medium", description: "", scope: "", authorization_basis: "", investigators: "", confidentiality: "confidential", tags: [] };

export function CaseForm({ open, onClose, existing, onSaved }: { open: boolean; onClose: () => void; existing?: Case | null; onSaved: (c: Case) => void }) {
  const [f, setF] = useState<CaseInput>(EMPTY);
  const [tags, setTags] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (!open) return;
    setErr(null);
    if (existing) {
      const { title, category, custom_category, status, priority, description, scope, authorization_basis, investigators, confidentiality, tags } = existing;
      setF({ title, category, custom_category, status, priority, description, scope, authorization_basis, investigators, confidentiality, tags });
      setTags(tags.join(", "));
    } else {
      setF(EMPTY);
      setTags("");
    }
  }, [open, existing]);
  const set = <K extends keyof CaseInput>(k: K, v: CaseInput[K]) => setF((p) => ({ ...p, [k]: v }));
  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      const input = { ...f, tags: parseTags(tags) };
      const c = existing ? await api.caseUpdate(existing.id, input) : await api.caseCreate(input);
      onSaved(c);
      onClose();
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      width="max-w-2xl"
      title={existing ? `Edit ${existing.id}` : "New case"}
      description={existing ? undefined : "A case ID (TV-YYYY-XXXXXX) is assigned automatically."}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} disabled={!f.title.trim()} onClick={save}>
            {existing ? "Save changes" : "Create case"}
          </Button>
        </>
      }
    >
      <div className="grid gap-3 md:grid-cols-2">
        <Field label="Title" required className="md:col-span-2">
          <Input value={f.title} onChange={(e) => set("title", e.target.value)} maxLength={300} autoFocus />
        </Field>
        <Field label="Category">
          <Select value={f.category} onChange={(v) => set("category", v)} options={CASE_CATEGORIES} />
        </Field>
        {f.category === "custom" ? (
          <Field label="Custom category" required>
            <Input value={f.custom_category} onChange={(e) => set("custom_category", e.target.value)} maxLength={100} />
          </Field>
        ) : (
          <Field label="Confidentiality">
            <Select value={f.confidentiality} onChange={(v) => set("confidentiality", v)} options={CONFIDENTIALITY} />
          </Field>
        )}
        <Field label="Status">
          <Select value={f.status} onChange={(v) => set("status", v)} options={CASE_STATUSES.filter((s) => s !== "archived")} />
        </Field>
        <Field label="Priority">
          <Select value={f.priority} onChange={(v) => set("priority", v)} options={CASE_PRIORITIES} />
        </Field>
        {f.category === "custom" && (
          <Field label="Confidentiality">
            <Select value={f.confidentiality} onChange={(v) => set("confidentiality", v)} options={CONFIDENTIALITY} />
          </Field>
        )}
        <Field label="Investigators" hint="Names of people working the case">
          <Input value={f.investigators} onChange={(e) => set("investigators", e.target.value)} maxLength={1000} />
        </Field>
        <Field label="Description" className="md:col-span-2">
          <Textarea value={f.description} onChange={(e) => set("description", e.target.value)} rows={3} />
        </Field>
        <Field label="Scope" className="md:col-span-2" hint="What is and is not in scope for this investigation">
          <Textarea value={f.scope} onChange={(e) => set("scope", e.target.value)} rows={2} />
        </Field>
        <Field label="Authorization basis" className="md:col-span-2" hint="e.g. engagement letter, legal request, internal policy reference">
          <Textarea value={f.authorization_basis} onChange={(e) => set("authorization_basis", e.target.value)} rows={2} />
        </Field>
        <Field label="Tags" className="md:col-span-2" hint="Comma separated">
          <Input value={tags} onChange={(e) => setTags(e.target.value)} />
        </Field>
      </div>
      {err && (
        <div className="mt-3">
          <Callout tone="danger">{err}</Callout>
        </div>
      )}
    </Modal>
  );
}
