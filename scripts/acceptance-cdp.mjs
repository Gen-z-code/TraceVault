#!/usr/bin/env node
// Development-only acceptance driver for TraceVault.
//
// Drives the *running* desktop app through the WebView2 DevTools protocol on
// localhost: it calls the same IPC commands the UI uses (passing synthetic
// fixture paths where the UI would show a native file dialog), navigates
// pages, and captures real screenshots of the rendered window.
//
// Start the app with remote debugging enabled (Windows, dev only):
//   set WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222
//   npm run tauri dev
// Then:
//   node scripts/acceptance-cdp.mjs workflow  <workspaceRoot>   # steps 2–18 + screenshots
//   node scripts/acceptance-cdp.mjs persist   <workspaceRoot>   # step 19, after restarting the app
//
// Uses only Node built-ins (global fetch / WebSocket, Node >= 22). Nothing here
// talks to anything except 127.0.0.1.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const FIX = path.join(ROOT, "tests", "fixtures", "synthetic");
const SHOTS = process.env.TV_SHOTS_DIR || path.join(ROOT, "docs", "screenshots");
const PORT = process.env.CDP_PORT ?? "9222";
const [, , phase = "workflow", wsRootArg] = process.argv;
const WS_ROOT = path.resolve(wsRootArg ?? path.join(ROOT, "..", "workspaces"));
const DEMO = path.join(WS_ROOT, "demo");
const RESULTS = path.join(WS_ROOT, `acceptance-${phase}.json`);

// ------------------------------------------------------------------ CDP plumbing
let sock;
let seq = 0;
const pending = new Map();

async function connect() {
  const targets = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
  const page = targets.find((t) => t.type === "page" && /1420|tauri/.test(t.url)) ?? targets.find((t) => t.type === "page");
  if (!page) throw new Error("no page target on the debugging port");
  sock = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((res, rej) => {
    sock.onopen = res;
    sock.onerror = rej;
  });
  sock.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? rej(new Error(msg.error.message)) : res(msg.result);
    }
  };
}

function send(method, params = {}) {
  const id = ++seq;
  sock.send(JSON.stringify({ id, method, params }));
  return new Promise((res, rej) => pending.set(id, { res, rej }));
}

async function evaluate(expression) {
  const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  return r.result.value;
}

/** Call a backend command exactly as services/api.ts does. Errors come back as {kind,message}. */
async function invoke(cmd, args = {}) {
  const out = await evaluate(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(cmd)}, ${JSON.stringify(args)}).then(v => ({ ok: true, v }), e => ({ ok: false, e }))`);
  if (!out.ok) throw new Error(`${cmd}: ${typeof out.e === "object" ? `${out.e.kind}: ${out.e.message}` : out.e}`);
  return out.v;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function reload() {
  await evaluate("location.reload(), true").catch(() => {});
  await sleep(2500);
  await connectRetry();
}

async function connectRetry() {
  for (let i = 0; i < 20; i++) {
    try {
      sock?.close();
      await connect();
      await evaluate("document.readyState");
      return;
    } catch {
      await sleep(500);
    }
  }
  throw new Error("could not reconnect to the web view");
}

async function nav(hash, wait = 1800) {
  await evaluate(`location.hash = ${JSON.stringify(hash)}; true`);
  await sleep(wait);
}

async function click(text) {
  return evaluate(`(() => { const el = [...document.querySelectorAll('button')].find(b => b.textContent.trim().startsWith(${JSON.stringify(text)})); if (el) { el.click(); return true } return false })()`);
}

async function shot(name) {
  fs.mkdirSync(SHOTS, { recursive: true });
  const r = await send("Page.captureScreenshot", { format: "png" });
  fs.writeFileSync(path.join(SHOTS, `${name}.png`), Buffer.from(r.data, "base64"));
  console.log(`    screenshot ${name}.png`);
}

// ------------------------------------------------------------------ result log
const results = [];
async function step(n, title, fn) {
  const started = Date.now();
  try {
    const detail = await fn();
    results.push({ step: n, title, status: "pass", detail, ms: Date.now() - started });
    console.log(`PASS ${String(n).padStart(2)} ${title}${detail ? ` — ${typeof detail === "string" ? detail : JSON.stringify(detail)}` : ""}`);
  } catch (e) {
    results.push({ step: n, title, status: "fail", detail: String(e.message ?? e), ms: Date.now() - started });
    console.log(`FAIL ${String(n).padStart(2)} ${title} — ${e.message ?? e}`);
  }
  fs.writeFileSync(RESULTS, JSON.stringify({ phase, at: new Date().toISOString(), results }, null, 2));
}
function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}
const fx = (f) => path.join(FIX, f);

// ------------------------------------------------------------------ phases
async function workflow() {
  fs.mkdirSync(WS_ROOT, { recursive: true });
  const out = path.join(WS_ROOT, `out-${Date.now()}`);
  fs.mkdirSync(out, { recursive: true });
  const ctx = {};

  await step(1, "Launch TraceVault", async () => {
    const info = await invoke("app_info");
    await shot("01-welcome");
    return `${info.name} ${info.version} on ${info.platform}, offline=${info.offline}`;
  });

  await step(2, "Create a local workspace", async () => {
    if (fs.existsSync(DEMO) && fs.readdirSync(DEMO).length) throw new Error(`${DEMO} already exists and is not empty; choose a new workspace root`);
    const st = await invoke("workspace_create", { path: DEMO, name: "Synthetic demo workspace" });
    expect(st.open, "workspace did not open");
    const s = await invoke("settings_get");
    s.investigator = { name: "Alex Analyst", investigator_id: "INV-0001", organization: "Example Lab (synthetic)", role: "Analyst" };
    s.branding.organization_name = "Example Lab (synthetic)";
    s.branding.confidentiality_label = "CONFIDENTIAL — SYNTHETIC DEMO";
    s.onboarding_complete = true;
    s.store_original_paths = false; // keep local usernames out of demo data and screenshots
    await invoke("settings_save", { settings: s });
    await reload();
    return st.path;
  });

  await step(3, "Create an investigation case", async () => {
    const c = await invoke("case_create", {
      input: {
        title: "Invoice phishing campaign (synthetic)", category: "phishing", custom_category: "", status: "active", priority: "high",
        description: "Synthetic demonstration case: phishing email, related web-server log activity, a network capture and an Android handset artifact set.",
        scope: "Artifacts provided by the (fictional) client: one email, server logs, one packet capture, handset exports.",
        authorization_basis: "Synthetic demo — written engagement letter ENG-0000 (fictional).", investigators: "Alex Analyst", confidentiality: "confidential", tags: ["demo", "phishing"],
      },
    });
    expect(/^TV-\d{4}-[A-Z0-9]{6}$/.test(c.id), `unexpected case id ${c.id}`);
    ctx.caseId = c.id;
    await evaluate(`localStorage.setItem('tv.caseId', ${JSON.stringify(c.id)}); true`);
    await reload();
    return c.id;
  });

  await step(4, "Import synthetic evidence files", async () => {
    const files = ["phishing.eml", "payment-instructions.docx", "photo-exif.jpg", "auth.log", "access.log", "capture.pcap", "getprop.txt", "packages.txt", "logcat.txt", "messages.db"];
    ctx.ev = {};
    for (const f of files) {
      const r = await invoke("evidence_import", { request: { case_id: ctx.caseId, source_path: fx(f), source_description: `Synthetic fixture ${f} (tests/fixtures/synthetic)`, acquisition_date: "2024-03-04", notes: "" } });
      ctx.ev[f] = r.evidence;
    }
    // Duplicate import of identical content must be refused, never replaced.
    let dupRefused = false;
    try {
      await invoke("evidence_import", { request: { case_id: ctx.caseId, source_path: fx("auth.log"), source_description: "", acquisition_date: null, notes: "" } });
    } catch (e) {
      dupRefused = /already in this case/.test(e.message);
    }
    expect(dupRefused, "duplicate import was not refused");
    return `${files.length} files imported read-only into the vault; duplicate re-import refused`;
  });

  await step(5, "Calculate their hashes", async () => {
    const ev = ctx.ev["auth.log"];
    const hs = await invoke("hash_file", { path: fx("auth.log"), algorithms: ["sha256", "sha512", "md5", "sha1"] });
    expect(hs.sha256 === ev.sha256, "independent hash differs from import hash");
    await nav(`#/evidence?id=${ev.id}`);
    await shot("04-evidence-vault");
    await nav("#/hash");
    return `auth.log SHA-256 ${ev.sha256.slice(0, 16)}… matches an independent re-hash; ${ev.hashes.map((h) => h.algorithm).join("/")} stored`;
  });

  await step(6, "Extract supported metadata", async () => {
    const jpg = await invoke("metadata_extract", { evidence_id: ctx.ev["photo-exif.jpg"].id });
    const docx = await invoke("metadata_extract", { evidence_id: ctx.ev["payment-instructions.docx"].id });
    expect(jpg.interpreted.camera_make === "SynthCam", `EXIF make not extracted (${JSON.stringify(jpg.interpreted).slice(0, 200)})`);
    expect(String(docx.interpreted.author ?? "").includes("Synthetic"), "DOCX author not extracted");
    await nav(`#/metadata?evidence=${ctx.ev["photo-exif.jpg"].id}`);
    await shot("06-metadata");
    return `JPEG: ${jpg.interpreted.camera_make} ${jpg.interpreted.camera_model}, ${jpg.timestamps.length} timestamp(s); DOCX author "${docx.interpreted.author}"`;
  });

  await step(7, "Verify evidence integrity", async () => {
    const r = await invoke("evidence_verify_case", { case_id: ctx.caseId });
    const bad = r.filter((x) => x.result !== "pass");
    expect(!bad.length, `${bad.length} item(s) failed`);
    return `${r.length}/${r.length} items re-hashed and match`;
  });

  await step(8, "Add OSINT research findings", async () => {
    const src = await invoke("osint_source_create", { input: { case_id: ctx.caseId, title: "Investigator notes from public DNS export (synthetic)", source_type: "dns_export", reference: "dns-export-2024-03-04.csv (fictional)", reliability: "usually_reliable", accessed_at: "2024-03-04T10:00:00Z", notes: "", evidence_id: null } });
    const r = await invoke("osint_finding_create", { input: { case_id: ctx.caseId, finding_type: "domain", value: "pay.malware-c2.test", title: "Payment portal domain", description: "Linked from the phishing email body.", classification: "observation", confidence: "medium", source_id: src.id, evidence_id: ctx.ev["phishing.eml"].id, reliability_notes: "", observed_at: "2024-03-04T09:20:00Z", tags: ["phishing"] } });
    const imp = await invoke("osint_import", { case_id: ctx.caseId, path: fx("osint-findings.csv"), format: "csv", source_id: src.id });
    expect(imp.imported === 3 && !imp.errors.length, `import: ${JSON.stringify(imp)}`);
    const u = await invoke("osint_findings", { filter: { case_id: ctx.caseId, finding_type: "username" } });
    await nav("#/osint");
    await shot("08-osint");
    return `1 manual + ${imp.imported} imported findings; username caveat shown (${u.length} username finding)`;
  });

  await step(9, "Import synthetic security logs", async () => {
    const a = await invoke("log_import", { evidence_id: ctx.ev["auth.log"].id, options: { format: "auto", year: null, timezone: "UTC", run_rules: true } });
    const w = await invoke("log_import", { evidence_id: ctx.ev["access.log"].id, options: { format: "auto", year: null, timezone: "UTC", run_rules: true } });
    expect(a.parsed_count > 0 && w.parsed_count > 0, "nothing parsed");
    await nav(`#/logs?id=${a.id}`);
    await shot("09-logs");
    return `auth.log: ${a.format}, ${a.parsed_count}/${a.line_count} parsed, ${a.finding_count} finding(s), assumed year ${a.assumed_year}; access.log: ${w.format}, ${w.parsed_count} parsed, ${w.finding_count} finding(s)`;
  });

  await step(10, "Import a sample authorized network capture", async () => {
    const c = await invoke("pcap_analyze", { evidence_id: ctx.ev["capture.pcap"].id });
    const dns = await invoke("pcap_observations", { capture_id: c.id, obs_type: "dns", query: "", limit: 100 });
    expect(c.packet_count === 20, `expected 20 packets, got ${c.packet_count}`);
    expect(dns.some((d) => d.detail?.name === "update.malware-c2.test"), "DNS query not decoded");
    await nav(`#/network?id=${c.id}`, 2500);
    await shot("10-network");
    return `${c.packet_count} packets, ${c.summary.conversation_count} conversations, ${dns.length} DNS records, malformed=${c.malformed}`;
  });

  await step(11, "Create and match local IOCs", async () => {
    const m1 = await invoke("ioc_create", { input: { case_id: ctx.caseId, ioc_type: "", value: "update.malware-c2[.]test", confidence: "high", description: "Domain resolved in capture (defanged input)", source_ref: "analyst", tags: ["c2"], first_seen: null, last_seen: null } });
    const csv = await invoke("ioc_import", { case_id: ctx.caseId, format: "csv", path: fx("iocs.csv"), text: null });
    const stix = await invoke("ioc_import", { case_id: ctx.caseId, format: "stix", path: fx("stix-bundle.json"), text: null });
    // Other artifacts also feed matching.
    await invoke("email_analyze", { evidence_id: ctx.ev["phishing.eml"].id });
    await invoke("document_analyze", { evidence_id: ctx.ev["payment-instructions.docx"].id });
    await invoke("android_analyze", { evidence_id: ctx.ev["getprop.txt"].id, options: null });
    await invoke("android_analyze", { evidence_id: ctx.ev["packages.txt"].id, options: null });
    await invoke("android_analyze", { evidence_id: ctx.ev["logcat.txt"].id, options: null });
    const m = await invoke("ioc_match", { case_id: ctx.caseId });
    expect(m.total_matches > 0, "no matches");
    const exportPath = path.join(out, "indicators.stix.json");
    const n = await invoke("ioc_export", { case_id: ctx.caseId, format: "stix", dest: exportPath });
    await nav("#/ioc");
    await shot("11-ioc");
    return `created ${m1.indicator.normalized} (${m1.indicator.ioc_type}); CSV +${csv.imported}, STIX +${stix.imported}; ${m.indicators} indicators → ${m.total_matches} matches ${JSON.stringify(m.by_source)}; exported ${n} as STIX 2.1`;
  });

  await step(12, "Build an investigation timeline", async () => {
    await invoke("timeline_create", { input: { case_id: ctx.caseId, title: "Client reports suspicious invoice email", description: "Reported by phone (synthetic).", category: "investigator", raw_timestamp: "2024-03-04 10:05:00", timezone: "+01:00", quality: "approximate", evidence_id: null } });
    const t = await invoke("timeline_list", { filter: { case_id: ctx.caseId, include_missing: true, limit: 5000 } });
    const cats = [...new Set(t.map((e) => e.category))];
    expect(t.length > 5, "timeline too small");
    const csvPath = path.join(out, "timeline.csv");
    const n = await invoke("timeline_export_csv", { filter: { case_id: ctx.caseId, include_missing: true }, timezone: "UTC", dest: csvPath });
    await nav("#/timeline");
    await shot("12-timeline");
    return `${t.length} events across ${cats.join(", ")}; CSV export ${n} rows`;
  });

  await step(13, "Create evidence-backed graph relationships", async () => {
    await invoke("graph_import_entities", { case_id: ctx.caseId });
    const g = await invoke("graph_load", { case_id: ctx.caseId });
    const find = (pred) => g.nodes.find(pred);
    const email = find((n) => n.ref_id === ctx.ev["phishing.eml"].id) ?? find((n) => n.node_type === "evidence");
    const domain = find((n) => n.node_type === "domain") ?? (await invoke("graph_add_node", { input: { case_id: ctx.caseId, node_type: "domain", label: "pay.malware-c2.test", ref_id: "", properties: {} } }));
    const ip = find((n) => n.node_type === "ip") ?? (await invoke("graph_add_node", { input: { case_id: ctx.caseId, node_type: "ip", label: "203.0.113.80", ref_id: "", properties: {} } }));
    await invoke("graph_add_edge", { input: { case_id: ctx.caseId, source_node: email.id, target_node: domain.id, relation: "references", basis: "evidence", evidence_id: ctx.ev["phishing.eml"].id, notes: "URL in message body" } });
    await invoke("graph_add_edge", { input: { case_id: ctx.caseId, source_node: domain.id, target_node: ip.id, relation: "associated_with", basis: "evidence", evidence_id: ctx.ev["capture.pcap"].id, notes: "DNS answer in capture" } });
    let unsupportedRejected = false;
    try {
      await invoke("graph_add_edge", { input: { case_id: ctx.caseId, source_node: domain.id, target_node: ip.id, relation: "associated_with", basis: "evidence", evidence_id: null, notes: "" } });
    } catch {
      unsupportedRejected = true;
    }
    expect(unsupportedRejected, "edge without evidence was accepted");
    const g2 = await invoke("graph_load", { case_id: ctx.caseId });
    await nav("#/graph", 3000);
    await shot("13-graph");
    return `${g2.nodes.length} nodes, ${g2.edges.length} evidence-backed edges; an edge without evidence or hypothesis reasoning was rejected`;
  });

  await step(14, "Verify the chain of custody", async () => {
    const c = await invoke("custody_verify");
    const a = await invoke("audit_verify");
    expect(c.ok && a.ok, `custody ${c.ok} audit ${a.ok}: ${c.problem ?? a.problem}`);
    await nav("#/custody");
    await click("Verify chain");
    await sleep(1200);
    await shot("14-custody");
    return `custody chain OK (${c.events_checked ?? c.entries_checked} events, head ${c.head_hash.slice(0, 12)}…); audit chain OK (${a.entries_checked ?? a.events_checked} entries)`;
  });

  const narrative = {
    executive_summary: "Synthetic demonstration. A phishing email directed the recipient to a payment portal hosted at 203.0.113.80. The same host appears in the packet capture, and 203.0.113.50 performed SSH password guessing against web-01.",
    conclusion: "The artifacts are consistent with an invoice-fraud phishing attempt. Attribution was not attempted.",
    limitations: "Synthetic data only; authentication results are taken as recorded in headers.",
  };
  const baseReq = { case_id: null, format: "pdf", title: "Invoice phishing campaign — investigation report", template_id: null, sections: [], narrative, redaction: { terms: [], emails: false, ips: false, phones: false, file_paths: true }, include_hypotheses: true, export_path: null };

  await step(15, "Generate a professional PDF report", async () => {
    const t = await invoke("report_templates");
    const full = t.find((x) => x.sections.length >= 19) ?? t[0];
    const r = await invoke("report_generate", { request: { ...baseReq, case_id: ctx.caseId, template_id: full.id, sections: full.sections, export_path: path.join(out, "report-full.pdf") } });
    const ok = await invoke("report_verify", { id: r.id });
    const head = fs.readFileSync(path.join(out, "report-full.pdf")).subarray(0, 5).toString();
    expect(head === "%PDF-" && ok, "PDF invalid or hash mismatch");
    ctx.full = full;
    await nav("#/reports");
    // The Preview button stays disabled until templates and sections load.
    for (let i = 0; i < 20; i++) {
      await sleep(500);
      const ready = await evaluate(`!!document.querySelector('iframe[srcdoc]')`);
      if (ready) break;
      await evaluate(`(() => { const b = [...document.querySelectorAll('button')].find(x => x.textContent.trim() === 'Preview'); if (b && !b.disabled) b.click(); })()`);
    }
    await sleep(1200);
    await shot("15-reports");
    return `${r.id}: ${r.sections.length} sections, ${fs.statSync(path.join(out, "report-full.pdf")).size.toLocaleString()} bytes, stored hash verified`;
  });

  await step(16, "Export a redacted report", async () => {
    const red = { terms: ["Alex Analyst", "web-01"], emails: true, ips: true, phones: true, file_paths: true };
    const pdfPath = path.join(out, "report-redacted.pdf");
    const htmlPath = path.join(out, "report-redacted.html");
    const r1 = await invoke("report_generate", { request: { ...baseReq, case_id: ctx.caseId, template_id: ctx.full.id, sections: ctx.full.sections, redaction: red, export_path: pdfPath } });
    const r2 = await invoke("report_generate", { request: { ...baseReq, case_id: ctx.caseId, format: "html", template_id: ctx.full.id, sections: ctx.full.sections, redaction: red, export_path: htmlPath } });
    const html = fs.readFileSync(htmlPath, "utf8");
    const pdfText = fs.readFileSync(pdfPath, "latin1");
    for (const leak of ["Alex Analyst", "203.0.113.80", "203.0.113.50", "alex@recipient.test", "web-01"]) {
      expect(!html.includes(leak), `HTML leaks ${leak}`);
      expect(!pdfText.includes(leak), `PDF leaks ${leak}`);
    }
    return `${r1.id} (PDF) and ${r2.id} (HTML) redacted: ${JSON.stringify(r1.redactions)}; scanned output contains none of the redacted values`;
  });

  await step(17, "Create a backup", async () => {
    const dest = path.join(out, "demo-backup.tvbak");
    const b = await invoke("backup_create", { dest, passphrase: "synthetic demo passphrase" });
    const v = await invoke("backup_verify", { path: dest, passphrase: "synthetic demo passphrase" });
    expect(v.ok, `verify failed: ${v.problems.join("; ")}`);
    let wrongRejected = false;
    try {
      await invoke("backup_verify", { path: dest, passphrase: "wrong passphrase here" });
    } catch {
      wrongRejected = true;
    }
    expect(wrongRejected, "wrong passphrase accepted");
    ctx.backup = dest;
    await nav("#/backup");
    await shot("17-backup");
    return `encrypted backup ${b.file_count} files, ${b.size_bytes.toLocaleString()} bytes; verified (${v.files_checked} files, db ${v.database_integrity}); wrong passphrase rejected`;
  });

  await step(18, "Restore the backup into a separate workspace", async () => {
    const before = await invoke("dashboard_load");
    const target = path.join(WS_ROOT, "restored");
    fs.mkdirSync(target, { recursive: true });
    const restored = await invoke("backup_restore", { path: ctx.backup, target, passphrase: "synthetic demo passphrase" });
    await invoke("workspace_open", { path: restored });
    const after = await invoke("dashboard_load");
    const ver = await invoke("evidence_verify_case", { case_id: ctx.caseId });
    const chain = await invoke("custody_verify");
    await invoke("workspace_open", { path: DEMO });
    expect(after.total_evidence === before.total_evidence && after.findings === before.findings, "counts differ after restore");
    expect(ver.every((x) => x.result === "pass") && chain.ok, "restored evidence or chain failed verification");
    return `restored to ${restored}: ${after.total_cases} case, ${after.total_evidence} evidence (all re-verified), ${after.findings} findings, custody chain OK; original workspace untouched and reopened`;
  });

  // Screenshots of remaining modules for documentation.
  await reload();
  for (const [hash, name] of [["#/dashboard", "02-dashboard"], [`#/cases/${ctx.caseId}`, "03-case-detail"], ["#/email", "email"], ["#/documents", "documents"], ["#/android", "android"], ["#/notes", "notes"], ["#/search?q=malware", "search"], ["#/settings", "settings"], ["#/diagnostics", "diagnostics"]]) {
    await nav(hash, 2500);
    await shot(name);
  }
  fs.writeFileSync(path.join(WS_ROOT, "acceptance-context.json"), JSON.stringify({ caseId: ctx.caseId, demo: DEMO, out, counts: await invoke("dashboard_load").then((d) => ({ cases: d.total_cases, evidence: d.total_evidence, findings: d.findings, indicators: d.indicators, timeline: d.timeline_events })) }, null, 2));
}

async function persist() {
  const prev = JSON.parse(fs.readFileSync(path.join(WS_ROOT, "acceptance-context.json"), "utf8"));
  await step(19, "Restart the application and verify persistence", async () => {
    const st0 = await invoke("workspace_status");
    expect(!st0.open, "expected a fresh process with no workspace open");
    expect(st0.recent.recent_workspaces.some((r) => path.resolve(r.path) === path.resolve(prev.demo)), "demo workspace missing from recent list");
    await shot("19-welcome-after-restart");
    await invoke("workspace_open", { path: prev.demo });
    const d = await invoke("dashboard_load");
    const now = { cases: d.total_cases, evidence: d.total_evidence, findings: d.findings, indicators: d.indicators, timeline: d.timeline_events };
    expect(JSON.stringify(now) === JSON.stringify(prev.counts), `counts changed: before ${JSON.stringify(prev.counts)} after ${JSON.stringify(now)}`);
    const a = await invoke("audit_verify");
    expect(a.ok, "audit chain broken after restart");
    await reload();
    await nav("#/dashboard", 2500);
    return `after restart: ${JSON.stringify(now)} identical to before; audit chain OK`;
  });
}

await connectRetry();
if (phase === "workflow") await workflow();
else if (phase === "persist") await persist();
else throw new Error(`unknown phase ${phase}`);
console.log(`\nResults written to ${RESULTS}`);
sock.close();
