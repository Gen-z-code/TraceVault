// Development-only accessibility audit for TraceVault.
//
// Drives the running desktop app over the WebView2 DevTools protocol on localhost
// (start the app as described in scripts/acceptance-cdp.mjs). For every page, in
// both themes, it runs axe-core (bundled from node_modules, WCAG 2.0/2.1 A and AA
// rules plus best practices). It also runs keyboard checks: Tab order, a visible
// focus indicator on every stop, focus handling in dialogs, and Escape.
//
//   node scripts/a11y-audit.mjs <workspaceWithData> <caseId> <scratchDir> [out.json]
//
// <scratchDir> receives a throwaway workspace, used to audit the onboarding and
// lock screens. Results are written as JSON; paths are not included in them.
// Uses only Node built-ins plus axe-core. Nothing here talks to anything except 127.0.0.1.
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const AXE = fs.readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
const AXE_VERSION = require("axe-core/package.json").version;
const PORT = process.env.CDP_PORT ?? "9222";
const [, , wsPath, caseId, scratch, outArg] = process.argv;
if (!wsPath || !caseId || !scratch) {
  console.error("usage: node scripts/a11y-audit.mjs <workspace> <caseId> <scratchDir> [out.json]");
  process.exit(2);
}
const OUT = outArg ?? path.join(scratch, "a11y-results.json");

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
async function invoke(cmd, args = {}) {
  const out = await evaluate(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(cmd)}, ${JSON.stringify(args)}).then(v => ({ ok: true, v }), e => ({ ok: false, e }))`);
  if (!out.ok) throw new Error(`${cmd}: ${typeof out.e === "object" ? `${out.e.kind}: ${out.e.message}` : out.e}`);
  return out.v;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function reload() {
  await evaluate("location.reload(), true").catch(() => {});
  await sleep(2500);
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
  throw new Error("could not reconnect");
}
async function nav(hash, wait = 1600) {
  await evaluate(`location.hash = ${JSON.stringify(hash)}; true`);
  await sleep(wait);
}
async function key(k, mods = 0) {
  const codes = { Tab: [9, "Tab"], Escape: [27, "Escape"], Enter: [13, "Enter"], ArrowRight: [39, "ArrowRight"], ArrowLeft: [37, "ArrowLeft"], k: [75, "KeyK"], " ": [32, "Space"] };
  const [vk, code] = codes[k];
  const base = { key: k, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: mods };
  await send("Input.dispatchKeyEvent", { type: "rawKeyDown", ...base });
  if (k === "Enter" || k === " ") await send("Input.dispatchKeyEvent", { type: "char", text: k === "Enter" ? "\r" : " ", ...base });
  await send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
  await sleep(60);
}
async function clickButton(text) {
  return evaluate(`(() => { const el = [...document.querySelectorAll('button')].find(b => (b.getAttribute('aria-label') || b.textContent).trim().startsWith(${JSON.stringify(text)})); if (el) { el.focus(); el.click(); return true } return false })()`);
}

// ------------------------------------------------------------------ checks
const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"];

// Resolves once the routed page has rendered its heading and finished its entry animation.
const WAIT_READY = `new Promise(res => { const t0 = Date.now(); const tick = () => { const c = document.getElementById('main-content')?.firstElementChild; const ready = !c || (getComputedStyle(c).opacity === '1' && (!document.getElementById('main-content') || document.querySelector('#main-content h1'))); if (ready || Date.now() - t0 > 8000) res(true); else setTimeout(tick, 100); }; tick(); })`;
const waitReady = () => evaluate(WAIT_READY);

async function axe(label) {
  const has = await evaluate("typeof window.axe === 'object'");
  if (!has) await evaluate(`${AXE}; true`);
  // Wait for page-transition animations to finish: axe skips contrast checks on transparent content.
  await waitReady();
  await sleep(250);
  const out = await evaluate(`axe.run(document, { runOnly: { type: 'tag', values: ${JSON.stringify(TAGS)} }, resultTypes: ['violations', 'incomplete'] }).then(r => ({
      incompleteContrast: (r.incomplete.find(v => v.id === 'color-contrast')?.nodes.length) || 0,
      violations: r.violations.map(v => ({
      id: v.id, impact: v.impact, help: v.help, tags: v.tags.filter(t => /^wcag\\d/.test(t)),
      nodes: v.nodes.map(n => ({ target: n.target.join(' '), html: n.html.slice(0, 160), summary: (n.failureSummary || '').slice(0, 260) })) })) }))`);
  const r = out.violations;
  const n = r.reduce((a, v) => a + v.nodes.length, 0);
  console.log(`${n ? "VIOL" : "ok  "} ${label}${n ? ` — ${r.map((v) => `${v.id}×${v.nodes.length}`).join(", ")}` : ""} (contrast not determinable: ${out.incompleteContrast})`);
  return { label, violations: r, incompleteContrast: out.incompleteContrast };
}

const FOCUS_INFO = `(() => {
  const el = document.activeElement;
  if (!el || el === document.body) return { tag: 'body' };
  const cs = getComputedStyle(el);
  const outline = cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0;
  const ring = cs.boxShadow && cs.boxShadow !== 'none';
  const name = (el.getAttribute('aria-label') || el.labels?.[0]?.textContent || el.getAttribute('placeholder') || el.textContent || el.getAttribute('title') || '').trim().replace(/\\s+/g, ' ').slice(0, 40);
  const r = el.getBoundingClientRect();
  return { tag: el.tagName.toLowerCase(), role: el.getAttribute('role'), name, visible: outline || ring, inDialog: !!el.closest('[role=dialog]'), onScreen: r.width > 0 && r.height > 0 };
})()`;

async function tabWalk(label, max = 80) {
  const stops = [];
  await evaluate("document.activeElement?.blur(), window.focus(), true");
  for (let i = 0; i < max; i++) {
    await key("Tab");
    const f = await evaluate(FOCUS_INFO);
    if (stops.length && f.tag !== "body" && stops[0].tag === f.tag && stops[0].name === f.name && stops.length > 3) break; // wrapped
    stops.push(f);
  }
  const noRing = stops.filter((s) => s.tag !== "body" && !s.visible);
  const unnamed = stops.filter((s) => s.tag !== "body" && !s.name);
  console.log(`${noRing.length || unnamed.length ? "KEYB" : "ok  "} tab order ${label}: ${stops.length} stops, ${noRing.length} without visible focus, ${unnamed.length} without a name`);
  return { label, stops: stops.length, first: stops.slice(0, 4), noVisibleFocus: noRing, unnamed };
}

async function mouseOnly(label) {
  // Elements with click handlers that a keyboard cannot reach.
  const r = await evaluate(`(() => {
    const out = [];
    for (const el of document.querySelectorAll('tr.cursor-pointer, div.cursor-pointer, li.cursor-pointer, span.cursor-pointer')) {
      if (el.tabIndex >= 0 || el.closest('button,a,label,[role=button]')) continue;
      out.push((el.tagName + ' ' + el.textContent.trim().replace(/\\s+/g, ' ')).slice(0, 70));
    }
    return out;
  })()`);
  if (r.length) console.log(`KEYB mouse-only clickables ${label}: ${r.length}`);
  return { label, count: r.length, samples: r.slice(0, 3) };
}

async function dialogCheck(label, open) {
  const trigger = await open();
  if (!trigger) return { label, error: "could not open" };
  await sleep(500);
  const first = await evaluate(FOCUS_INFO);
  let escaped = 0;
  for (let i = 0; i < 25; i++) {
    await key("Tab");
    const f = await evaluate(FOCUS_INFO);
    if (!f.inDialog) escaped++;
  }
  const ax = await axe(`dialog: ${label}`);
  await key("Escape");
  await sleep(500);
  const closed = await evaluate("!document.querySelector('[role=dialog]')");
  const after = await evaluate(FOCUS_INFO);
  const res = { label, initialFocusInside: first.inDialog, tabEscapes: escaped, escapeCloses: closed, focusAfterClose: after, axe: ax };
  console.log(`${first.inDialog && !escaped && closed && after.tag !== "body" ? "ok  " : "KEYB"} dialog ${label}: initial focus inside=${first.inDialog}, focus left dialog ${escaped}/25 tabs, Escape closes=${closed}, focus after close=${after.tag} "${after.name ?? ""}"`);
  return res;
}

// ------------------------------------------------------------------ run
const ROUTES = ["/dashboard", "/cases", `/cases/${caseId}`, "/search", "/evidence", "/custody", "/hash", "/metadata", "/osint", "/timeline", "/graph", "/ioc", "/logs", "/network", "/email", "/documents", "/android", "/notes", "/reports", "/backup", "/settings", "/diagnostics"];

const report = { axeVersion: AXE_VERSION, tags: TAGS, at: new Date().toISOString(), pages: [], keyboard: [], mouseOnly: [], dialogs: [], widgets: [], meta: {} };

await connect();

// 1. Special screens in a throwaway workspace: welcome, onboarding, lock.
await invoke("workspace_close").catch(() => {});
await evaluate("localStorage.removeItem('tv.caseId'); localStorage.setItem('tv.theme','dark'); true");
await reload();
report.pages.push(await axe("dark /welcome"));
report.keyboard.push(await tabWalk("welcome"));
const tmp = path.join(scratch, `a11y-ws-${Date.now()}`);
await invoke("workspace_create", { path: tmp, name: "A11y audit" });
await reload();
report.pages.push(await axe("dark /onboarding"));
report.keyboard.push(await tabWalk("onboarding", 30));
try {
  await invoke("lock_set_password", { current: "", new_password: "a11y-audit-passphrase-1" });
  await invoke("lock_now");
  await reload();
  report.pages.push(await axe("dark /lock"));
  report.keyboard.push(await tabWalk("lock", 15));
  await invoke("lock_unlock", { password: "a11y-audit-passphrase-1" }).catch((e) => console.log("unlock:", e.message));
} catch (e) {
  console.log("lock screen not audited:", e.message);
}
await invoke("workspace_close").catch(() => {});

// 2. All pages with real (synthetic) data, in both themes.
await invoke("workspace_open", { path: wsPath });
await evaluate(`localStorage.setItem('tv.caseId', ${JSON.stringify(caseId)}); true`);
for (const theme of ["dark", "light"]) {
  await evaluate(`localStorage.setItem('tv.theme', '${theme}'); true`);
  await reload();
  for (const r of ROUTES) {
    await nav(`#${r}`, r === "/graph" ? 3000 : 1600);
    report.pages.push(await axe(`${theme} ${r}`));
    if (theme === "dark") {
      report.meta[r] = await evaluate(`({ title: document.title, h1: [...document.querySelectorAll('h1')].map(h => h.textContent.trim()), main: !!document.querySelector('main,[role=main]') })`);
      report.mouseOnly.push(await mouseOnly(r));
    }
  }
}

// 3. Keyboard: Tab through key pages (dark theme), then dialogs.
await evaluate("localStorage.setItem('tv.theme', 'dark'); true");
await reload();
for (const r of ["/dashboard", "/cases", "/evidence", "/logs", "/settings"]) {
  await nav(`#${r}`);
  report.keyboard.push(await tabWalk(r));
}
// Skip link: the first Tab stop, and Enter moves focus to the main region.
await nav("#/dashboard");
await reload(); // a fresh document, so sequential focus starts at the top
await waitReady();
await sleep(800);
await key("Tab");
const skip = await evaluate(FOCUS_INFO);
await key("Enter");
const afterSkip = await evaluate("document.activeElement?.id || document.activeElement?.tagName");
const skipOk = /skip to main/i.test(skip.name) && skip.visible && (afterSkip === "main-content" || afterSkip === "H1");
console.log(`${skipOk ? "ok  " : "KEYB"} skip link: first stop "${skip.name}", visible=${skip.visible}, Enter → ${afterSkip}`);
report.widgets.push({ check: "skip link", ok: skipOk, first: skip, afterEnter: afterSkip });

// Tabs: arrow keys move selection and focus; only the selected tab is a Tab stop.
await nav("#/hash");
await waitReady();
const tabs = await evaluate(`(() => { const t = [...document.querySelectorAll('[role=tab]')]; t.find(x => x.getAttribute('aria-selected') === 'true')?.focus(); return { n: t.length, stops: t.filter(x => x.tabIndex === 0).length, sel: t.findIndex(x => x.getAttribute('aria-selected') === 'true') } })()`);
await key("ArrowRight");
await sleep(300);
const tabsAfter = await evaluate(`(() => { const t = [...document.querySelectorAll('[role=tab]')]; return { sel: t.findIndex(x => x.getAttribute('aria-selected') === 'true'), focus: t.indexOf(document.activeElement) } })()`);
const tabsOk = tabs.n > 1 && tabs.stops === 1 && tabsAfter.sel === (tabs.sel + 1) % tabs.n && tabsAfter.focus === tabsAfter.sel;
console.log(`${tabsOk ? "ok  " : "KEYB"} tabs (/hash): ${tabs.n} tabs, ${tabs.stops} tab stop(s), ArrowRight ${tabs.sel} → ${tabsAfter.sel}, focus on ${tabsAfter.focus}`);
report.widgets.push({ check: "tabs arrow keys", ok: tabsOk, before: tabs, after: tabsAfter });

// Clickable table rows respond to Enter.
await nav("#/evidence");
const rowOk = await evaluate(`(() => { const r = document.querySelector('tbody tr[tabindex="0"]'); if (!r) return null; r.focus(); return true })()`);
let rowRes = { ok: false, reason: "no focusable row" };
if (rowOk) {
  const before = await evaluate("location.hash + '|' + (document.querySelector('tbody tr[aria-current=true]') ? 1 : 0)");
  await key("Enter");
  await sleep(600);
  const after = await evaluate("location.hash + '|' + (document.querySelector('tbody tr[aria-current=true]') ? 1 : 0)");
  rowRes = { ok: before !== after, before, after };
}
console.log(`${rowRes.ok ? "ok  " : "KEYB"} table row Enter (/evidence): ${JSON.stringify(rowRes)}`);
report.widgets.push({ check: "row Enter", ...rowRes });

await nav("#/cases");
report.dialogs.push(await dialogCheck("New case", () => clickButton("New case")));
await nav("#/dashboard");
report.dialogs.push(
  await dialogCheck("Command palette (Ctrl+K)", async () => {
    await key("k", 2);
    return evaluate("!!document.querySelector('[role=dialog]')");
  }),
);
report.dialogs.push(await dialogCheck("Close workspace", () => clickButton("Close workspace")));

fs.writeFileSync(OUT, JSON.stringify(report, null, 2));
const total = report.pages.reduce((a, p) => a + p.violations.reduce((b, v) => b + v.nodes.length, 0), 0);
console.log(`\naxe ${AXE_VERSION}: ${report.pages.length} page/theme states, ${total} violating nodes. Results: ${path.basename(OUT)}`);
sock.close();
