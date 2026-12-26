// Native file dialogs (the only filesystem access the frontend has).
import { open, save, ask } from "@tauri-apps/plugin-dialog";

export type Filter = { name: string; extensions: string[] };

export async function pickFile(title: string, filters?: Filter[]): Promise<string | null> {
  const r = await open({ title, multiple: false, directory: false, filters });
  return typeof r === "string" ? r : null;
}

export async function pickFiles(title: string, filters?: Filter[]): Promise<string[]> {
  const r = await open({ title, multiple: true, directory: false, filters });
  if (Array.isArray(r)) return r;
  return typeof r === "string" ? [r] : [];
}

export async function pickFolder(title: string): Promise<string | null> {
  const r = await open({ title, directory: true, multiple: false });
  return typeof r === "string" ? r : null;
}

export async function pickSavePath(title: string, defaultPath: string, filters?: Filter[]): Promise<string | null> {
  return (await save({ title, defaultPath, filters })) ?? null;
}

export async function confirmNative(message: string, title = "TraceVault"): Promise<boolean> {
  return ask(message, { title, kind: "warning" });
}
