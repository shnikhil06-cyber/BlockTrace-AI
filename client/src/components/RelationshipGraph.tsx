import { GitBranch, Maximize2, Minimize2, Network, RotateCcw, Route, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { formatHash, formatPattern, TIER_COLORS, tierBadgeClasses } from "@/lib/forensics";
import type { CaseRecord, GraphEdge, GraphNode, PeelingChain, RiskTier, ScoredTransaction } from "@/lib/types";

interface SimNode extends GraphNode {
  x: number;
  y: number;
  vx: number;
  vy: number;
}

function runForceLayout(rawNodes: GraphNode[], rawEdges: GraphEdge[], width: number, height: number): SimNode[] {
  if (rawNodes.length === 0) return [];

  // Deterministic initial positions grouped by node type so layout settles quickly
  const nodes: SimNode[] = rawNodes.map((n, i) => {
    const angle = (i / Math.max(rawNodes.length, 1)) * Math.PI * 2;
    const radius =
      n.type === "network_ip" ? 210 : n.type === "transaction" ? 95 : 155;
    return {
      ...n,
      x: width / 2 + Math.cos(angle) * radius + ((i % 7) - 3) * 8,
      y: height / 2 + Math.sin(angle) * radius + ((i % 5) - 2) * 8,
      vx: 0,
      vy: 0,
    };
  });

  const idxById = new Map(nodes.map((n, i) => [n.id, i]));
  const iterations = nodes.length > 180 ? 55 : 95;
  const kRepel = 1450;
  const kSpring = 0.045;
  const idealDist = 72;

  for (let step = 0; step < iterations; step++) {
    const cooling = 1 - step / iterations;
    // Repulsion (capped neighborhood window for large graphs)
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[i].x - nodes[j].x;
        const dy = nodes[i].y - nodes[j].y;
        const distSq = dx * dx + dy * dy + 0.1;
        if (distSq > 45000) continue;
        const dist = Math.sqrt(distSq);
        const force = (kRepel / distSq) * cooling;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        nodes[i].vx += fx;
        nodes[i].vy += fy;
        nodes[j].vx -= fx;
        nodes[j].vy -= fy;
      }
    }

    // Spring attraction along edges
    for (const e of rawEdges) {
      const si = idxById.get(e.source);
      const ti = idxById.get(e.target);
      if (si === undefined || ti === undefined) continue;
      const dx = nodes[ti].x - nodes[si].x;
      const dy = nodes[ti].y - nodes[si].y;
      const dist = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = (dist - idealDist) * kSpring * cooling;
      const fx = (dx / dist) * f;
      const fy = (dy / dist) * f;
      nodes[si].vx += fx;
      nodes[si].vy += fy;
      nodes[ti].vx -= fx;
      nodes[ti].vy -= fy;
    }

    // Center gravity & integration
    for (const n of nodes) {
      n.vx += (width / 2 - n.x) * 0.012 * cooling;
      n.vy += (height / 2 - n.y) * 0.012 * cooling;
      n.x += Math.max(-18, Math.min(18, n.vx));
      n.y += Math.max(-18, Math.min(18, n.vy));
      n.vx *= 0.65;
      n.vy *= 0.65;
    }
  }

  return nodes;
}

function bfsShortestPath(edges: GraphEdge[], source: string, target: string): string[] | null {
  if (!source || !target) return null;
  if (source === target) return [source];
  const adj = new Map<string, string[]>();
  for (const e of edges) {
    const list = adj.get(e.source) ?? [];
    list.push(e.target);
    adj.set(e.source, list);
  }
  const queue: string[][] = [[source]];
  const visited = new Set<string>([source]);
  while (queue.length > 0) {
    const path = queue.shift()!;
    const last = path[path.length - 1];
    for (const nxt of adj.get(last) ?? []) {
      if (nxt === target) return [...path, nxt];
      if (!visited.has(nxt)) {
        visited.add(nxt);
        queue.push([...path, nxt]);
      }
    }
  }
  return null;
}

export function RelationshipGraph({
  caseData,
  onInspectTx,
}: {
  caseData: CaseRecord;
  onInspectTx: (tx: ScoredTransaction) => void;
}) {
  const analysis = caseData.analysis;
  const graph = analysis?.graph;
  const [tierFilter, setTierFilter] = useState<RiskTier | "ALL">("ALL");
  const [showIps, setShowIps] = useState(true);
  const [search, setSearch] = useState("");
  const [selectedNode, setSelectedNode] = useState<SimNode | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [sourceNodeId, setSourceNodeId] = useState("");
  const [targetNodeId, setTargetNodeId] = useState("");
  const [activeChain, setActiveChain] = useState<PeelingChain | null>(null);
  const dragRef = useRef<{ active: boolean; x: number; y: number }>({ active: false, x: 0, y: 0 });

  const txMap = useMemo(() => {
    const m = new Map<string, ScoredTransaction>();
    for (const tx of analysis?.transactions ?? []) m.set(tx.txId, tx);
    return m;
  }, [analysis]);

  const filteredGraph = useMemo(() => {
    if (!graph) return { nodes: [] as GraphNode[], edges: [] as GraphEdge[] };

    const q = search.trim().toLowerCase();
    const keepIds = new Set<string>();

    // Select matching transaction nodes first
    for (const n of graph.nodes) {
      if (n.type === "transaction") {
        if (tierFilter !== "ALL" && n.riskTier !== tierFilter) continue;
        if (q && !n.fullId.toLowerCase().includes(q) && !(n.pattern ?? "").toLowerCase().includes(q)) continue;
        keepIds.add(n.id);
      } else if (q && n.fullId.toLowerCase().includes(q)) {
        keepIds.add(n.id);
      }
    }

    // Include neighbors connected to kept transactions or searched nodes
    const edges: GraphEdge[] = [];
    for (const e of graph.edges) {
      const sKeep = keepIds.has(e.source);
      const tKeep = keepIds.has(e.target);
      if (sKeep || tKeep) {
        edges.push(e);
      }
    }

    const finalIds = new Set<string>(keepIds);
    for (const e of edges) {
      finalIds.add(e.source);
      finalIds.add(e.target);
    }

    const nodes = graph.nodes.filter((n) => {
      if (!finalIds.has(n.id)) return false;
      if (!showIps && n.type === "network_ip") return false;
      return true;
    });
    const nodeSet = new Set(nodes.map((n) => n.id));
    const finalEdges = edges.filter((e) => nodeSet.has(e.source) && nodeSet.has(e.target));
    return { nodes, edges: finalEdges };
  }, [graph, tierFilter, showIps, search]);

  const layoutNodes = useMemo(
    () => runForceLayout(filteredGraph.nodes, filteredGraph.edges, 880, 520),
    [filteredGraph],
  );

  const nodeById = useMemo(() => new Map(layoutNodes.map((n) => [n.id, n])), [layoutNodes]);

  const pathResult = useMemo(() => {
    if (!sourceNodeId || !targetNodeId) return null;
    return bfsShortestPath(filteredGraph.edges, sourceNodeId, targetNodeId);
  }, [filteredGraph.edges, sourceNodeId, targetNodeId]);

  const highlightedNodes = useMemo(() => {
    const s = new Set<string>();
    if (pathResult) {
      for (const id of pathResult) s.add(id);
    }
    if (activeChain) {
      for (const step of activeChain.steps) {
        s.add(step.sender);
        s.add(step.txId);
        for (const r of step.receivers) s.add(r);
      }
    }
    return s;
  }, [pathResult, activeChain]);

  useEffect(() => {
    setSelectedNode(null);
  }, [caseData.id, tierFilter]);

  if (!analysis || !graph) return null;

  const selectableNodes = layoutNodes.slice(0, 120);

  return (
    <div className="space-y-5">
      {/* Topology Metrics */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <div className="panel p-3.5">
          <div className="eyebrow">Graph Nodes</div>
          <div className="font-data mt-1 text-xl font-bold">{graph.metrics.totalNodes}</div>
        </div>
        <div className="panel p-3.5">
          <div className="eyebrow">Directed Edges</div>
          <div className="font-data mt-1 text-xl font-bold">{graph.metrics.totalEdges}</div>
        </div>
        <div className="panel p-3.5">
          <div className="eyebrow">Addresses</div>
          <div className="font-data mt-1 text-xl font-bold">{graph.metrics.addressNodes}</div>
        </div>
        <div className="panel p-3.5">
          <div className="eyebrow">Transactions</div>
          <div className="font-data mt-1 text-xl font-bold">{graph.metrics.txNodes}</div>
        </div>
        <div className="panel p-3.5">
          <div className="eyebrow">Origin IPs</div>
          <div className="font-data mt-1 text-xl font-bold">{graph.metrics.networkIpNodes}</div>
        </div>
        <div className="panel p-3.5">
          <div className="eyebrow">Components / Density</div>
          <div className="font-data mt-1 text-xl font-bold">
            {graph.metrics.connectedComponents} <span className="text-xs font-normal text-[hsl(var(--ink-muted))]">({graph.metrics.density})</span>
          </div>
        </div>
      </div>

      {/* Controls */}
      <div className="panel flex flex-wrap items-center gap-3 p-4">
        <div className="relative min-w-[210px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[hsl(var(--ink-muted))]" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter graph by tx hash, wallet address, or IP…"
            className="w-full rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] py-1.5 pl-8 pr-3 text-xs"
          />
        </div>
        <select
          value={tierFilter}
          onChange={(e) => setTierFilter(e.target.value as RiskTier | "ALL")}
          className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-2.5 py-1.5 text-xs"
        >
          <option value="ALL">All Risk Tiers</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
          <option value="NORMAL">NORMAL</option>
        </select>
        <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs">
          <input
            type="checkbox"
            checked={showIps}
            onChange={(e) => setShowIps(e.target.checked)}
            className="accent-[hsl(var(--accent))]"
          />
          Show P2P Origin IP nodes
        </label>
        <div className="ml-auto flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(2.6, +(z + 0.25).toFixed(2)))}
            className="rounded border border-[hsl(var(--border))] p-1.5 hover:bg-[hsl(var(--surface-muted))]"
            title="Zoom in"
          >
            <Maximize2 className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.45, +(z - 0.25).toFixed(2)))}
            className="rounded border border-[hsl(var(--border))] p-1.5 hover:bg-[hsl(var(--surface-muted))]"
            title="Zoom out"
          >
            <Minimize2 className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => {
              setZoom(1);
              setPan({ x: 0, y: 0 });
              setActiveChain(null);
              setSourceNodeId("");
              setTargetNodeId("");
            }}
            className="inline-flex items-center gap-1 rounded border border-[hsl(var(--border))] px-2.5 py-1.5 text-xs hover:bg-[hsl(var(--surface-muted))]"
          >
            <RotateCcw className="h-3 w-3" /> Reset
          </button>
        </div>
      </div>

      {/* Interactive SVG Canvas + Sidebar */}
      <div className="grid gap-5 lg:grid-cols-[1fr_340px]">
        <div className="panel relative overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[hsl(var(--border))] px-4 py-2.5 text-[11px] text-[hsl(var(--ink-muted))]">
            <div className="flex flex-wrap items-center gap-3">
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-red-600" /> Critical/High TX
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-emerald-600" /> Normal TX
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-xs bg-sky-500" /> Wallet Address
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rotate-45 bg-purple-500" /> First-Seen IP
              </span>
            </div>
            <span className="font-data">
              Showing {layoutNodes.length} nodes · {filteredGraph.edges.length} edges
            </span>
          </div>

          <svg
            viewBox="0 0 880 520"
            className="h-[520px] w-full cursor-grab select-none bg-[hsl(var(--bg)/0.65)] active:cursor-grabbing"
            onMouseDown={(e) => {
              dragRef.current = { active: true, x: e.clientX - pan.x, y: e.clientY - pan.y };
            }}
            onMouseMove={(e) => {
              if (!dragRef.current.active) return;
              setPan({ x: e.clientX - dragRef.current.x, y: e.clientY - dragRef.current.y });
            }}
            onMouseUp={() => {
              dragRef.current.active = false;
            }}
            onMouseLeave={() => {
              dragRef.current.active = false;
            }}
          >
            <defs>
              <marker id="arrow" viewBox="0 0 10 10" refX="12" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="hsl(var(--ink-muted) / 0.45)" />
              </marker>
              <marker id="arrow-hi" viewBox="0 0 10 10" refX="12" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="hsl(var(--accent))" />
              </marker>
            </defs>

            <g transform={`translate(${pan.x + 440 * (1 - zoom)}, ${pan.y + 260 * (1 - zoom)}) scale(${zoom})`}>
              {filteredGraph.edges.map((e, idx) => {
                const s = nodeById.get(e.source);
                const t = nodeById.get(e.target);
                if (!s || !t) return null;
                const isHi = highlightedNodes.has(e.source) && highlightedNodes.has(e.target);
                return (
                  <line
                    key={idx}
                    x1={s.x}
                    y1={s.y}
                    x2={t.x}
                    y2={t.y}
                    stroke={
                      isHi
                        ? "hsl(var(--accent))"
                        : e.type === "broadcast_origin"
                          ? "rgba(168, 85, 247, 0.38)"
                          : "hsl(var(--ink-muted) / 0.25)"
                    }
                    strokeWidth={isHi ? 2.4 : 1.1}
                    strokeDasharray={e.type === "broadcast_origin" && !isHi ? "3 3" : undefined}
                    markerEnd={isHi ? "url(#arrow-hi)" : "url(#arrow)"}
                  />
                );
              })}

              {layoutNodes.map((n) => {
                const isSel = selectedNode?.id === n.id;
                const isHi = highlightedNodes.has(n.id);
                const fill =
                  n.type === "transaction"
                    ? TIER_COLORS[n.riskTier ?? "NORMAL"]
                    : n.type === "network_ip"
                      ? n.isTor || n.isBulletproof
                        ? "#dc2626"
                        : "#9333ea"
                      : "#0284c7";
                const r = n.type === "transaction" ? (n.isAnomaly ? 8.5 : 6.5) : 5.5;

                return (
                  <g
                    key={n.id}
                    transform={`translate(${n.x}, ${n.y})`}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      setSelectedNode(n);
                    }}
                    className="cursor-pointer"
                  >
                    {isHi || isSel ? (
                      <circle r={r + 5} fill="none" stroke="hsl(var(--accent))" strokeWidth="2" />
                    ) : null}
                    {n.type === "address" ? (
                      <rect x={-r} y={-r} width={r * 2} height={r * 2} rx="2" fill={fill} stroke="#fff" strokeWidth="1" />
                    ) : n.type === "network_ip" ? (
                      <polygon
                        points={`0,${-r - 1.5} ${r + 1.5},0 0,${r + 1.5} ${-r - 1.5},0`}
                        fill={fill}
                        stroke="#fff"
                        strokeWidth="1"
                      />
                    ) : (
                      <circle r={r} fill={fill} stroke="#fff" strokeWidth="1.2" />
                    )}
                    {(isSel || isHi || n.isAnomaly || n.degree >= 4) ? (
                      <text
                        y={r + 11}
                        textAnchor="middle"
                        className="font-data pointer-events-none text-[8.5px]"
                        fill="hsl(var(--ink))"
                      >
                        {n.label}
                      </text>
                    ) : null}
                  </g>
                );
              })}
            </g>
          </svg>
        </div>

        {/* Right Forensic Graph Tools Sidebar */}
        <div className="space-y-4">
          {/* Selected Node Inspector */}
          <div className="panel p-4">
            <div className="eyebrow mb-2 flex items-center gap-1.5">
              <Network className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
              Node Inspector
            </div>
            {selectedNode ? (
              <div className="space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="rounded bg-[hsl(var(--surface-muted))] px-2 py-0.5 text-[10px] font-bold uppercase">
                    {selectedNode.type.replace("_", " ")}
                  </span>
                  {selectedNode.riskTier ? (
                    <span className={`rounded px-2 py-0.5 text-[10px] font-bold ${tierBadgeClasses(selectedNode.riskTier)}`}>
                      {selectedNode.riskTier} ({selectedNode.riskScore?.toFixed(1)})
                    </span>
                  ) : null}
                </div>
                <div className="font-data break-all text-[11px] font-semibold">{selectedNode.fullId}</div>
                <div className="text-[hsl(var(--ink-muted))]">Connected edges: {selectedNode.degree}</div>
                {selectedNode.amountBtc !== undefined ? (
                  <div>Volume: {selectedNode.amountBtc.toFixed(4)} BTC · {formatPattern(selectedNode.pattern ?? "")}</div>
                ) : null}
                {selectedNode.asn ? (
                  <div>
                    ASN: <span className="font-data">{selectedNode.asn}</span> ({selectedNode.country})
                    {selectedNode.isTor ? " · TOR EXIT" : ""}
                  </div>
                ) : null}
                {selectedNode.type === "transaction" && txMap.get(selectedNode.id) ? (
                  <button
                    type="button"
                    onClick={() => onInspectTx(txMap.get(selectedNode.id)!)}
                    className="mt-2 w-full rounded-md bg-[hsl(var(--accent))] px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90"
                  >
                    Open SHAP &amp; Origin Drawer
                  </button>
                ) : null}
              </div>
            ) : (
              <p className="text-xs text-[hsl(var(--ink-muted))]">
                Click any transaction, wallet address, or P2P origin IP node in the graph to inspect attributes.
              </p>
            )}
          </div>

          {/* BFS Shortest Path Finder */}
          <div className="panel p-4">
            <div className="eyebrow mb-2 flex items-center gap-1.5">
              <Route className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
              Shortest Directed Flow Path (BFS)
            </div>
            <div className="space-y-2 text-xs">
              <select
                value={sourceNodeId}
                onChange={(e) => setSourceNodeId(e.target.value)}
                className="w-full rounded border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-2 py-1.5 text-xs"
              >
                <option value="">Select source node…</option>
                {selectableNodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    [{n.type}] {n.label}
                  </option>
                ))}
              </select>
              <select
                value={targetNodeId}
                onChange={(e) => setTargetNodeId(e.target.value)}
                className="w-full rounded border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-2 py-1.5 text-xs"
              >
                <option value="">Select target node…</option>
                {selectableNodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    [{n.type}] {n.label}
                  </option>
                ))}
              </select>
              {sourceNodeId && targetNodeId ? (
                pathResult ? (
                  <div className="panel-muted p-2.5 text-[11px]">
                    <div className="font-semibold text-emerald-700 dark:text-emerald-400">
                      Path found ({pathResult.length - 1} hops)
                    </div>
                    <div className="font-data mt-1 space-y-0.5 break-all">
                      {pathResult.map((id, i) => (
                        <div key={i}>
                          {i > 0 ? "→ " : ""}
                          {formatHash(id, 10, 6)}
                        </div>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div className="text-[11px] text-[hsl(var(--ink-muted))]">No directed path between selected nodes.</div>
                )
              ) : null}
            </div>
          </div>

          {/* Peeling Chain Auto-Tracer */}
          <div className="panel p-4">
            <div className="eyebrow mb-2 flex items-center gap-1.5">
              <GitBranch className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
              Peeling Chain Auto-Tracer ({graph.peelingChains.length})
            </div>
            {graph.peelingChains.length ? (
              <div className="max-h-52 space-y-2 overflow-y-auto">
                {graph.peelingChains.map((c) => {
                  const isActive = activeChain?.startAddress === c.startAddress;
                  return (
                    <button
                      key={c.startAddress}
                      type="button"
                      onClick={() => setActiveChain(isActive ? null : c)}
                      className={`w-full rounded-md border p-2.5 text-left text-xs transition-colors ${
                        isActive
                          ? "border-[hsl(var(--accent))] bg-[hsl(var(--accent)/0.1)]"
                          : "border-[hsl(var(--border))] bg-[hsl(var(--surface-muted)/0.45)] hover:bg-[hsl(var(--surface-muted))]"
                      }`}
                    >
                      <div className="flex items-center justify-between font-semibold">
                        <span>{c.hopCount}-hop chain</span>
                        <span className="font-data text-[11px] text-[hsl(var(--accent))]">
                          {c.totalBtc.toFixed(2)} BTC · Max {c.maxScore.toFixed(0)}
                        </span>
                      </div>
                      <div className="font-data mt-0.5 truncate text-[10px] text-[hsl(var(--ink-muted))]">
                        Start: {c.startAddress}
                      </div>
                    </button>
                  );
                })}
              </div>
            ) : (
              <p className="text-xs text-[hsl(var(--ink-muted))]">No multi-hop sequential peeling chains detected in the top slice.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
