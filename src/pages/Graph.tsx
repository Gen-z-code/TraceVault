import cytoscape, { type Core, type ElementDefinition } from "cytoscape";
import { Download, GitBranch, LayoutGrid, Link as LinkIcon, Plus, Save, Trash2, Wand2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { CaseGate } from "../components/CaseGate";
import { Badge, Button, Callout, Card, CardHeader, EmptyState, Field, Input, KV, Loading, Modal, PageHeader, Select, Table, Td, Textarea, Th, Tr } from "../components/ui";
import { useAction, useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { useApp } from "../stores/app";
import type { Case, GraphEdge, GraphNode } from "../types";
import { NODE_TYPES, RELATIONS } from "../utils/constants";
import { formatTs, label } from "../utils/format";

const COSE = { name: "cose", animate: false, nodeRepulsion: () => 12000, idealEdgeLength: () => 110, componentSpacing: 140, padding: 30 } as cytoscape.LayoutOptions;

function runAutoLayout(cy: cytoscape.Core) {
  // Deterministic starting positions (cose does not randomize by default).
  cy.layout({ name: "circle", animate: false, fit: false }).run();
  const layout = cy.layout(COSE);
  layout.one("layoutstop", () => packComponents(cy));
  layout.run();
}

/**
 * cose lays disconnected components out in a long strip, which forces a far
 * zoom-out. Shelf-pack the components (largest first) into rows sized to the
 * canvas aspect ratio, keeping each component's internal layout, then fit.
 */
function packComponents(cy: cytoscape.Core) {
  const comps = cy
    .elements()
    .components()
    .map((c) => ({ c, bb: c.boundingBox({ includeLabels: true }) }))
    .sort((a, b) => b.bb.w * b.bb.h - a.bb.w * a.bb.h);
  if (comps.length < 2) {
    cy.fit(undefined, 30);
    return;
  }
  const gap = 40;
  const el = cy.container();
  const aspect = el && el.clientWidth > 0 && el.clientHeight > 0 ? el.clientWidth / el.clientHeight : 1.6;
  const area = comps.reduce((s, x) => s + (x.bb.w + gap) * (x.bb.h + gap), 0);
  const rowW = Math.max(comps[0].bb.w, Math.sqrt(area * aspect));
  let x = 0;
  let y = 0;
  let rowH = 0;
  for (const { c, bb } of comps) {
    if (x > 0 && x + bb.w > rowW) {
      x = 0;
      y += rowH + gap;
      rowH = 0;
    }
    const dx = x - bb.x1;
    const dy = y - bb.y1;
    c.nodes().positions((n) => ({ x: n.position("x") + dx, y: n.position("y") + dy }));
    x += bb.w + gap;
    rowH = Math.max(rowH, bb.h);
  }
  cy.fit(undefined, 30);
}

export default function GraphPage() {
  return <CaseGate>{(c) => <GraphView c={c} />}</CaseGate>;
}

const NODE_COLORS: Record<string, string> = {
  case: "#10b981",
  evidence: "#22d3ee",
  domain: "#a78bfa",
  ip: "#f59e0b",
  url: "#818cf8",
  organization: "#f472b6",
  source: "#94a3b8",
  email: "#fb7185",
  hash: "#2dd4bf",
  event: "#fbbf24",
  note: "#cbd5e1",
};

function cssVar(name: string, fallback: string) {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}

type Selection = { kind: "node"; node: GraphNode } | { kind: "edge"; edge: GraphEdge } | null;

function GraphView({ c }: { c: Case }) {
  const { data, loading, reload } = useQuery(() => api.graphLoad(c.id), [c.id]);
  const { busy, run } = useAction();
  const theme = useApp((s) => s.status?.theme);
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const [sel, setSel] = useState<Selection>(null);
  const [nodeOpen, setNodeOpen] = useState(false);
  const [edgeOpen, setEdgeOpen] = useState(false);
  const [typeFilter, setTypeFilter] = useState("");
  const [dirty, setDirty] = useState(false);
  const archived = c.status === "archived";

  const elements = useMemo<ElementDefinition[]>(() => {
    if (!data) return [];
    const nodes = data.nodes.filter((n) => !typeFilter || n.node_type === typeFilter);
    const ids = new Set(nodes.map((n) => n.id));
    return [
      ...nodes.map((n) => ({ group: "nodes" as const, data: { id: n.id, label: n.label.length > 32 ? n.label.slice(0, 30) + "…" : n.label, type: n.node_type, color: NODE_COLORS[n.node_type] ?? "#94a3b8" }, position: n.pos_x !== null && n.pos_y !== null ? { x: n.pos_x, y: n.pos_y } : undefined })),
      ...data.edges.filter((e) => ids.has(e.source_node) && ids.has(e.target_node)).map((e) => ({ group: "edges" as const, data: { id: e.id, source: e.source_node, target: e.target_node, label: label(e.relation), hypothesis: e.basis === "hypothesis" ? 1 : 0 } })),
    ];
  }, [data, typeFilter]);

  useEffect(() => {
    if (!containerRef.current || !data) return;
    const fg = cssVar("--tv-fg-2", "#cbd5e1");
    const line = cssVar("--tv-line-strong", "#475569");
    const bg = cssVar("--tv-panel", "#0f172a");
    const allPositioned = elements.filter((e) => e.group === "nodes").every((e) => e.position);
    const cy = cytoscape({
      container: containerRef.current,
      elements,
      minZoom: 0.15,
      maxZoom: 3,
      style: [
        { selector: "node", style: { "background-color": "data(color)", label: "data(label)", color: fg, "font-size": 10, "text-valign": "bottom", "text-margin-y": 5, width: 22, height: 22, "border-width": 2, "border-color": bg, "text-outline-color": bg, "text-outline-width": 2, "text-wrap": "ellipsis", "text-max-width": "120px" } },
        { selector: "node[type = 'case']", style: { width: 34, height: 34, shape: "round-rectangle" } },
        { selector: "node[type = 'evidence']", style: { shape: "round-rectangle" } },
        { selector: "node:selected", style: { "border-color": "#22d3ee", "border-width": 3 } },
        { selector: "edge", style: { width: 1.5, "line-color": line, "target-arrow-color": line, "target-arrow-shape": "triangle", "curve-style": "bezier", label: "data(label)", "font-size": 8, color: fg, "text-rotation": "autorotate", "text-background-color": bg, "text-background-opacity": 1, "text-background-padding": "2px" } },
        { selector: "edge[hypothesis = 1]", style: { "line-style": "dashed", "line-color": "#f59e0b", "target-arrow-color": "#f59e0b" } },
        { selector: "edge:selected", style: { "line-color": "#22d3ee", "target-arrow-color": "#22d3ee", width: 2.5 } },
      ],
      layout: { name: "preset" },
    });
    if (!allPositioned) runAutoLayout(cy);
    cy.on("tap", "node", (ev) => {
      const n = data.nodes.find((x) => x.id === ev.target.id());
      if (n) setSel({ kind: "node", node: n });
    });
    cy.on("tap", "edge", (ev) => {
      const e = data.edges.find((x) => x.id === ev.target.id());
      if (e) setSel({ kind: "edge", edge: e });
    });
    cy.on("tap", (ev) => {
      if (ev.target === cy) setSel(null);
    });
    cy.on("dragfree", "node", () => setDirty(true));
    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [elements, data, theme]);

  const savePositions = async () => {
    const cy = cyRef.current;
    if (!cy) return;
    const pos: [string, number, number][] = cy.nodes().map((n) => [n.id(), Math.round(n.position("x")), Math.round(n.position("y"))]);
    const r = await run("pos", () => api.graphSavePositions(c.id, pos), "Layout saved");
    if (r !== undefined) setDirty(false);
  };

  const exportPng = () => {
    const cy = cyRef.current;
    if (!cy) return;
    const uri = cy.png({ full: true, scale: 2, bg: cssVar("--tv-panel", "#0f172a") });
    const a = document.createElement("a");
    a.href = uri;
    a.download = `${c.id}-graph.png`;
    a.click();
  };

  return (
    <>
      <PageHeader
        icon={<GitBranch className="size-4.5" />}
        title="Relationship Graph"
        description="Entities and the relationships you have established between them. TraceVault never infers relationships automatically: every link cites evidence or is marked as an analyst hypothesis (dashed)."
        actions={
          <>
            <Button icon={<Wand2 className="size-3.5" />} disabled={archived} loading={busy === "import"} onClick={() => void run("import", () => api.graphImportEntities(c.id), (n) => (n ? `Added ${n} node(s) from case entities` : "No new entities to add"))}>
              Add case entities
            </Button>
            <Button icon={<Plus className="size-3.5" />} disabled={archived} onClick={() => setNodeOpen(true)}>
              Node
            </Button>
            <Button variant="primary" icon={<LinkIcon className="size-3.5" />} disabled={archived || (data?.nodes.length ?? 0) < 2} onClick={() => setEdgeOpen(true)}>
              Relationship
            </Button>
          </>
        }
      />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
        <Card className="relative overflow-hidden">
          <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
            <Select aria-label="Filter by node type" value={typeFilter} onChange={setTypeFilter} options={NODE_TYPES} placeholder="All node types" className="w-44" />
            <Button size="sm" variant="ghost" icon={<LayoutGrid className="size-3.5" />} onClick={() => { const cy = cyRef.current; if (!cy) return; runAutoLayout(cy); setDirty(true); }}>
              Re-layout
            </Button>
            <Button size="sm" variant="ghost" onClick={() => cyRef.current?.fit(undefined, 30)}>
              Fit
            </Button>
            <Button size="sm" variant="ghost" icon={<Download className="size-3.5" />} onClick={exportPng}>
              PNG
            </Button>
            <Button size="sm" variant={dirty ? "primary" : "ghost"} icon={<Save className="size-3.5" />} disabled={!dirty || archived} loading={busy === "pos"} onClick={savePositions} className="ml-auto">
              Save layout
            </Button>
          </div>
          {loading && !data ? (
            <Loading />
          ) : !data?.nodes.length ? (
            <EmptyState icon={<GitBranch className="size-5" />} title="The graph is empty" description="Add the case's evidence, findings and indicators as nodes, then connect them with relationships you can justify." action={!archived && <Button variant="primary" onClick={() => void run("import", () => api.graphImportEntities(c.id), (n) => `Added ${n} node(s)`)}>Add case entities</Button>} />
          ) : (
            <div
              ref={containerRef}
              role="img"
              aria-label={`Relationship graph: ${data.nodes.length} node(s) and ${data.edges.length} relationship(s). A text version is in "Nodes and relationships (text view)" below the graph.`}
              className="bg-grid h-[calc(100vh-260px)] min-h-[420px] w-full"
            />
          )}
          <div className="flex flex-wrap gap-3 border-t border-line px-3 py-2 text-[10.5px] text-muted">
            {Object.entries(NODE_COLORS).map(([k, v]) => (
              <span key={k} className="flex items-center gap-1">
                <span className="size-2 rounded-full" style={{ background: v }} /> {label(k)}
              </span>
            ))}
            <span className="flex items-center gap-1">
              <span className="w-4 border-t border-dashed border-warn" /> hypothesis
            </span>
          </div>
        </Card>
        <Card aria-live="polite">
          <SelectionPanel sel={sel} data={data} archived={archived} onDeleted={() => { setSel(null); reload(); }} />
        </Card>
      </div>
      {data && data.nodes.length > 0 && <GraphTextView data={data} sel={sel} onSelect={setSel} />}
      <NodeModal c={c} open={nodeOpen} onClose={() => setNodeOpen(false)} />
      <EdgeModal c={c} open={edgeOpen} onClose={() => setEdgeOpen(false)} nodes={data?.nodes ?? []} defaultSource={sel?.kind === "node" ? sel.node.id : ""} />
    </>
  );
}

/** Keyboard and screen-reader alternative to the canvas: the same nodes and relationships as tables. */
function GraphTextView({ data, sel, onSelect }: { data: { nodes: GraphNode[]; edges: GraphEdge[] }; sel: Selection; onSelect: (s: Selection) => void }) {
  const name = (id: string) => data.nodes.find((x) => x.id === id)?.label ?? id;
  return (
    <details className="mt-4 rounded-lg border border-line bg-panel">
      <summary className="cursor-pointer px-4 py-3 text-[13px] font-semibold">
        Nodes and relationships (text view) · {data.nodes.length} node(s), {data.edges.length} relationship(s)
      </summary>
      <p className="px-4 pb-2 text-xs text-muted">Select a row with Enter to show its details in the panel next to the graph.</p>
      <div className="grid gap-4 p-4 pt-0 lg:grid-cols-2">
        <Table className="max-h-80 rounded-md border border-line">
          <caption className="sr-only">Graph nodes</caption>
          <thead>
            <tr>
              <Th>Node</Th>
              <Th>Type</Th>
              <Th>Relationships</Th>
            </tr>
          </thead>
          <tbody>
            {data.nodes.map((n) => (
              <Tr key={n.id} onClick={() => onSelect({ kind: "node", node: n })} active={sel?.kind === "node" && sel.node.id === n.id}>
                <Td className="break-all">{n.label}</Td>
                <Td>{label(n.node_type)}</Td>
                <Td>{data.edges.filter((e) => e.source_node === n.id || e.target_node === n.id).length}</Td>
              </Tr>
            ))}
          </tbody>
        </Table>
        <Table className="max-h-80 rounded-md border border-line">
          <caption className="sr-only">Graph relationships</caption>
          <thead>
            <tr>
              <Th>From</Th>
              <Th>Relation</Th>
              <Th>To</Th>
              <Th>Basis</Th>
            </tr>
          </thead>
          <tbody>
            {data.edges.length === 0 && (
              <tr>
                <Td colSpan={4} className="text-muted">No relationships yet.</Td>
              </tr>
            )}
            {data.edges.map((e) => (
              <Tr key={e.id} onClick={() => onSelect({ kind: "edge", edge: e })} active={sel?.kind === "edge" && sel.edge.id === e.id}>
                <Td className="break-all">{name(e.source_node)}</Td>
                <Td>{label(e.relation)}</Td>
                <Td className="break-all">{name(e.target_node)}</Td>
                <Td>{e.basis === "hypothesis" ? <Badge tone="warn">hypothesis</Badge> : "evidence-backed"}</Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      </div>
    </details>
  );
}

function SelectionPanel({ sel, data, archived, onDeleted }: { sel: Selection; data: { nodes: GraphNode[]; edges: GraphEdge[] } | null; archived: boolean; onDeleted: () => void }) {
  const { busy, run } = useAction();
  if (!sel || !data) return <EmptyState title="Nothing selected" description="Click a node or relationship, or choose one in the text view below, to see its details. Drag nodes to arrange them, then save the layout." />;
  if (sel.kind === "node") {
    const n = sel.node;
    const edges = data.edges.filter((e) => e.source_node === n.id || e.target_node === n.id);
    const name = (id: string) => data.nodes.find((x) => x.id === id)?.label ?? id;
    return (
      <>
        <CardHeader title={<span className="break-all">{n.label}</span>} description={<Badge>{label(n.node_type)}</Badge>} />
        <div className="space-y-3 p-4">
          <KV items={[["Node ID", <span key="i" className="mono text-[11px]">{n.id}</span>], ["References", n.ref_id ? <span key="r" className="mono text-[11px]">{n.ref_id}</span> : "—"], ["Added", formatTs(n.created_at)]]} />
          <div>
            <div className="mb-1 text-xs font-medium text-muted">Relationships ({edges.length})</div>
            {edges.map((e) => (
              <div key={e.id} className="mb-1 rounded border border-line px-2 py-1 text-[11.5px]">
                {e.source_node === n.id ? "→" : "←"} {label(e.relation)} {e.source_node === n.id ? name(e.target_node) : name(e.source_node)}
                {e.basis === "hypothesis" && <Badge tone="warn" className="ml-1">hypothesis</Badge>}
              </div>
            ))}
          </div>
          {!archived && (
            <Button size="sm" variant="danger" icon={<Trash2 className="size-3" />} loading={busy === "del"} onClick={async () => { const r = await run("del", () => api.graphDeleteNode(n.id), "Node removed from graph"); if (r !== undefined) onDeleted(); }}>
              Remove node
            </Button>
          )}
          <p className="text-[11px] text-muted">Removing a node only removes it from this graph; the underlying evidence or finding is not affected.</p>
        </div>
      </>
    );
  }
  const e = sel.edge;
  const name = (id: string) => data.nodes.find((x) => x.id === id)?.label ?? id;
  return (
    <>
      <CardHeader title={label(e.relation)} description={e.basis === "hypothesis" ? <Badge tone="warn">Analyst hypothesis</Badge> : <Badge tone="ok">Evidence-backed</Badge>} />
      <div className="space-y-3 p-4">
        <KV items={[["From", name(e.source_node)], ["To", name(e.target_node)], ["Evidence", e.evidence_id ? <span key="e" className="mono text-[11px]">{e.evidence_id}</span> : "—"], ["Added", formatTs(e.created_at)]]} />
        {e.notes && <p className="whitespace-pre-wrap text-[12.5px] text-fg-2">{e.notes}</p>}
        {!archived && (
          <Button size="sm" variant="danger" icon={<Trash2 className="size-3" />} loading={busy === "del"} onClick={async () => { const r = await run("del", () => api.graphDeleteEdge(e.id), "Relationship removed"); if (r !== undefined) onDeleted(); }}>
            Remove relationship
          </Button>
        )}
      </div>
    </>
  );
}

function NodeModal({ c, open, onClose }: { c: Case; open: boolean; onClose: () => void }) {
  const [type, setType] = useState("organization");
  const [lbl, setLbl] = useState("");
  const [ref, setRef] = useState("");
  const { busy, run } = useAction();
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add node"
      footer={
        <Button variant="primary" disabled={!lbl.trim()} loading={busy === "add"} onClick={async () => { const r = await run("add", () => api.graphAddNode({ case_id: c.id, node_type: type, label: lbl, ref_id: ref, properties: {} }), "Node added"); if (r) { setLbl(""); setRef(""); onClose(); } }}>
          Add
        </Button>
      }
    >
      <div className="space-y-3">
        <Field label="Type">
          <Select value={type} onChange={setType} options={NODE_TYPES.filter((t) => t !== "case")} />
        </Field>
        <Field label="Label" required>
          <Input value={lbl} onChange={(e) => setLbl(e.target.value)} />
        </Field>
        <Field label="Reference ID" hint="Optional: an evidence, finding or indicator ID this node represents">
          <Input className="mono" value={ref} onChange={(e) => setRef(e.target.value)} />
        </Field>
      </div>
    </Modal>
  );
}

function EdgeModal({ c, open, onClose, nodes, defaultSource }: { c: Case; open: boolean; onClose: () => void; nodes: GraphNode[]; defaultSource: string }) {
  const [src, setSrc] = useState("");
  const [dst, setDst] = useState("");
  const [relation, setRelation] = useState("associated_with");
  const [basis, setBasis] = useState("evidence");
  const [evidence, setEvidence] = useState("");
  const [notes, setNotes] = useState("");
  const [prevOpen, setPrevOpen] = useState(false);
  const { busy, run } = useAction();
  const { data: ev } = useQuery(() => api.evidenceList(c.id), [c.id], { enabled: open });
  if (open !== prevOpen) {
    setPrevOpen(open);
    if (open) {
      setSrc(defaultSource);
      setDst("");
      setNotes("");
      setEvidence("");
    }
  }
  const effBasis = relation === "analyst_hypothesis" ? "hypothesis" : basis;
  const opts = nodes.map((n) => ({ value: n.id, label: `${label(n.node_type)} · ${n.label}` }));
  const valid = src && dst && src !== dst && (effBasis === "evidence" ? !!evidence : notes.trim().length > 0);
  return (
    <Modal
      open={open}
      onClose={onClose}
      width="max-w-xl"
      title="Add relationship"
      description="State the basis for the link. Evidence-backed links must cite an evidence item in this case; hypotheses must explain the reasoning and are shown dashed and labelled in reports."
      footer={
        <Button variant="primary" disabled={!valid} loading={busy === "add"} onClick={async () => { const r = await run("add", () => api.graphAddEdge({ case_id: c.id, source_node: src, target_node: dst, relation, basis: effBasis, evidence_id: effBasis === "evidence" ? evidence : null, notes }), "Relationship added"); if (r) onClose(); }}>
          Add relationship
        </Button>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <Field label="From" required>
          <Select value={src} onChange={setSrc} options={opts} placeholder="Choose…" />
        </Field>
        <Field label="To" required>
          <Select value={dst} onChange={setDst} options={opts} placeholder="Choose…" />
        </Field>
        <Field label="Relation">
          <Select value={relation} onChange={setRelation} options={RELATIONS} />
        </Field>
        <Field label="Basis">
          <Select value={effBasis} onChange={setBasis} options={[{ value: "evidence", label: "Evidence-backed" }, { value: "hypothesis", label: "Analyst hypothesis" }]} disabled={relation === "analyst_hypothesis"} />
        </Field>
        {effBasis === "evidence" && (
          <Field label="Supporting evidence" required className="col-span-2">
            <Select value={evidence} onChange={setEvidence} options={(ev ?? []).map((e) => ({ value: e.id, label: `${e.original_filename} (${e.id})` }))} placeholder="Choose evidence…" />
          </Field>
        )}
        <Field label={effBasis === "hypothesis" ? "Reasoning" : "Notes"} required={effBasis === "hypothesis"} className="col-span-2">
          <Textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} />
        </Field>
        {src && src === dst && (
          <div className="col-span-2">
            <Callout tone="warn">A relationship needs two different nodes.</Callout>
          </div>
        )}
      </div>
    </Modal>
  );
}
