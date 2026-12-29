import { Activity, GitCompare, Globe2, ShieldAlert, Wallet } from "lucide-react";
import { useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from "recharts";
import { formatHash, formatPattern, TIER_COLORS, tierBadgeClasses } from "@/lib/forensics";
import type { CaseRecord, RiskTier, ScoredTransaction } from "@/lib/types";

const COMPARE_FEATURES: Array<{ key: string; label: string }> = [
  { key: "amount_btc", label: "Volume (BTC)" },
  { key: "fee_rate_sat_vb", label: "Fee (sat/vB)" },
  { key: "fee_to_amount_ratio", label: "Fee/Amount" },
  { key: "input_count", label: "Inputs" },
  { key: "output_count", label: "Outputs" },
  { key: "io_ratio", label: "IO Ratio" },
  { key: "observed_node_count", label: "P2P Nodes" },
  { key: "propagation_spread_ms", label: "Spread (ms)" },
  { key: "mean_latency_ms", label: "Latency (ms)" },
  { key: "burst_velocity", label: "Burst (tx/s)" },
];

export function DeepAnalytics({
  caseData,
  onSelectTx,
}: {
  caseData: CaseRecord;
  onSelectTx: (tx: ScoredTransaction) => void;
}) {
  const analysis = caseData.analysis;
  const analytics = analysis?.analytics;
  const txs = analysis?.transactions ?? [];

  const [txAId, setTxAId] = useState(txs[0]?.txId ?? "");
  const [txBId, setTxBId] = useState(txs[txs.length - 1]?.txId ?? "");

  const txA = useMemo(() => txs.find((t) => t.txId === txAId) ?? txs[0], [txs, txAId]);
  const txB = useMemo(() => txs.find((t) => t.txId === txBId) ?? txs[txs.length - 1], [txs, txBId]);

  const compareData = useMemo(() => {
    if (!txA || !txB) return [];
    return COMPARE_FEATURES.map(({ key, label }) => {
      const va = Number(txA.featureVector?.[key] ?? 0);
      const vb = Number(txB.featureVector?.[key] ?? 0);
      const scale = Math.max(Math.abs(va), Math.abs(vb), 0.001);
      return {
        feature: label,
        txANorm: +(va / scale).toFixed(3),
        txBNorm: +(vb / scale).toFixed(3),
        txARaw: va,
        txBRaw: vb,
      };
    });
  }, [txA, txB]);

  if (!analysis || !analytics) return null;

  const heatmapMax = Math.max(
    1,
    ...analytics.temporalHeatmap.matrix.flatMap((row) => row),
  );

  // Sankey column layout
  const sankey = analytics.sankeyFlow;
  const sankeySenders = sankey.nodes.filter((n) => n.kind === "sender");
  const sankeyTxs = sankey.nodes.filter((n) => n.kind === "transaction");
  const sankeyReceivers = sankey.nodes.filter((n) => n.kind === "receiver");
  const sankeyHeight = Math.max(260, Math.max(sankeySenders.length, sankeyTxs.length, sankeyReceivers.length) * 24 + 40);

  const sankeyPos = new Map<number, { x: number; y: number }>();
  const placeColumn = (items: typeof sankey.nodes, x: number) => {
    const gap = (sankeyHeight - 30) / Math.max(items.length, 1);
    items.forEach((node, idx) => {
      const globalIdx = sankey.nodes.findIndex((n) => n.id === node.id);
      sankeyPos.set(globalIdx, { x, y: 20 + idx * gap + gap / 2 });
    });
  };
  placeColumn(sankeySenders, 120);
  placeColumn(sankeyTxs, 440);
  placeColumn(sankeyReceivers, 760);

  return (
    <div className="space-y-6">
      {/* Row 1: Behavioral Radar + Fee Rate Distribution */}
      <div className="grid gap-5 lg:grid-cols-2">
        <div className="panel p-5">
          <div className="eyebrow mb-1">Behavioral Fingerprint Radar</div>
          <h3 className="font-display text-base font-bold">CRITICAL/HIGH vs Baseline Normalized Profile</h3>
          {analytics.radarComparison.length ? (
            <div className="mt-3 h-72">
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart data={analytics.radarComparison}>
                  <PolarGrid stroke="hsl(var(--border))" />
                  <PolarAngleAxis dataKey="metric" tick={{ fill: "hsl(var(--ink-muted))", fontSize: 11 }} />
                  <PolarRadiusAxis domain={[0, 1]} tick={false} axisLine={false} />
                  <Radar name="CRITICAL / HIGH" dataKey="suspiciousNorm" stroke="#dc2626" fill="#dc2626" fillOpacity={0.22} />
                  <Radar name="NORMAL Baseline" dataKey="normalNorm" stroke="#16a34a" fill="#16a34a" fillOpacity={0.16} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Tooltip />
                </RadarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="mt-8 text-xs text-[hsl(var(--ink-muted))]">Requires both flagged and normal transactions for radar comparison.</p>
          )}
        </div>

        <div className="panel p-5">
          <div className="eyebrow mb-1">Fee Density Distribution</div>
          <h3 className="font-display text-base font-bold">Suspicious vs Normal Fee Share (sat/vB)</h3>
          <div className="mt-3 h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={analytics.feeDistribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
                <XAxis dataKey="binLabel" tick={{ fontSize: 10, fill: "hsl(var(--ink-muted))" }} />
                <YAxis tick={{ fontSize: 10, fill: "hsl(var(--ink-muted))" }} unit="%" />
                <Tooltip />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="suspiciousPct" name="Suspicious (%)" fill="#dc2626" radius={[3, 3, 0, 0]} />
                <Bar dataKey="normalPct" name="Normal (%)" fill="#16a34a" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Row 2: Temporal Activity Heatmap */}
      <div className="panel p-5">
        <div className="eyebrow mb-1">Temporal Activity Matrix</div>
        <h3 className="font-display text-base font-bold">Risk Tier × UTC Hour of Day</h3>
        <div className="mt-4 overflow-x-auto">
          <div className="min-w-[680px] space-y-1.5">
            <div className="grid grid-cols-[90px_repeat(24,minmax(0,1fr))] gap-1 text-center font-data text-[10px] text-[hsl(var(--ink-muted))]">
              <div />
              {analytics.temporalHeatmap.hours.map((h) => (
                <div key={h}>{String(h).padStart(2, "0")}</div>
              ))}
            </div>
            {analytics.temporalHeatmap.tiers.map((tier, rIdx) => (
              <div key={tier} className="grid grid-cols-[90px_repeat(24,minmax(0,1fr))] items-center gap-1">
                <div className="text-[11px] font-semibold text-[hsl(var(--ink))]">{tier}</div>
                {analytics.temporalHeatmap.matrix[rIdx].map((cnt, hIdx) => {
                  const alpha = cnt === 0 ? 0.08 : 0.2 + (cnt / heatmapMax) * 0.8;
                  const baseColor = TIER_COLORS[tier];
                  return (
                    <div
                      key={hIdx}
                      title={`${tier} @ ${String(hIdx).padStart(2, "0")}:00 UTC — ${cnt} txs`}
                      className="flex h-7 items-center justify-center rounded-xs font-data text-[10px]"
                      style={{
                        backgroundColor: cnt === 0 ? "hsl(var(--surface-muted))" : baseColor,
                        opacity: cnt === 0 ? 0.55 : alpha,
                        color: cnt > 0 ? "#ffffff" : "hsl(var(--ink-muted))",
                      }}
                    >
                      {cnt > 0 ? cnt : ""}
                    </div>
                  );
                })}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Row 3: Attack Patterns + Propagation Scatter */}
      <div className="grid gap-5 lg:grid-cols-2">
        <div className="panel p-5">
          <div className="eyebrow mb-1 flex items-center gap-1.5">
            <ShieldAlert className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
            Forensic Pattern Breakdown
          </div>
          <h3 className="font-display text-base font-bold">Tier → Signature Distribution</h3>
          <div className="mt-4 space-y-3">
            {analytics.patternDistribution.map((tierGrp) => (
              <div key={tierGrp.tier} className="panel-muted p-3">
                <div className="flex items-center justify-between text-xs">
                  <span className={`rounded px-2 py-0.5 text-[10px] font-bold ${tierBadgeClasses(tierGrp.tier)}`}>
                    {tierGrp.tier} ({tierGrp.count})
                  </span>
                  <span className="font-data text-[hsl(var(--ink-muted))]">{tierGrp.totalBtc.toFixed(2)} BTC</span>
                </div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {tierGrp.patterns.map((p) => (
                    <span
                      key={p.pattern}
                      className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-2 py-0.5 text-[11px]"
                    >
                      {formatPattern(p.pattern)}: <strong className="font-data">{p.count}</strong>
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="panel p-5">
          <div className="eyebrow mb-1 flex items-center gap-1.5">
            <Activity className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
            P2P Propagation Spread vs Risk
          </div>
          <h3 className="font-display text-base font-bold">Relay Burst Latency vs Anomaly Score</h3>
          <div className="mt-3 h-72">
            <ResponsiveContainer width="100%" height="100%">
              <ScatterChart>
                <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
                <XAxis
                  type="number"
                  dataKey="spreadMs"
                  name="Spread (ms)"
                  tick={{ fontSize: 10, fill: "hsl(var(--ink-muted))" }}
                />
                <YAxis
                  type="number"
                  dataKey="riskScore"
                  name="Risk Score"
                  domain={[0, 100]}
                  tick={{ fontSize: 10, fill: "hsl(var(--ink-muted))" }}
                />
                <ZAxis type="number" dataKey="amountBtc" range={[35, 240]} name="BTC" />
                <Tooltip cursor={{ strokeDasharray: "3 3" }} />
                <Scatter data={analytics.propagationScatter} name="Transactions">
                  {analytics.propagationScatter.map((pt, idx) => (
                    <Cell key={idx} fill={TIER_COLORS[pt.riskTier]} fillOpacity={0.8} />
                  ))}
                </Scatter>
              </ScatterChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Row 4: Global Geo Broadcast Origins + IP & ASN Threat Clusters */}
      <div className="grid gap-5 lg:grid-cols-2">
        <div className="panel p-5">
          <div className="eyebrow mb-1 flex items-center gap-1.5">
            <Globe2 className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
            Global First-Seen Broadcast Origins
          </div>
          <h3 className="font-display text-base font-bold">Country-Level P2P Telemetry Map</h3>
          {analytics.geoOrigins.length ? (
            <>
              <svg viewBox="0 0 720 340" className="mt-3 w-full rounded-lg border border-[hsl(var(--border))] bg-[#0b1324]">
                {/* Latitude / Longitude grid */}
                {[-60, -30, 0, 30, 60].map((lat) => {
                  const y = ((90 - lat) / 180) * 340;
                  return <line key={lat} x1={0} y1={y} x2={720} y2={y} stroke="#1e293b" strokeWidth="0.8" />;
                })}
                {[-120, -60, 0, 60, 120].map((lon) => {
                  const x = ((lon + 180) / 360) * 720;
                  return <line key={lon} x1={x} y1={0} x2={x} y2={340} stroke="#1e293b" strokeWidth="0.8" />;
                })}
                {analytics.geoOrigins.map((g) => {
                  const x = ((g.lon + 180) / 360) * 720;
                  const y = ((90 - g.lat) / 180) * 340;
                  const r = Math.min(24, Math.sqrt(g.txCount) * 2.5 + 5);
                  const col = g.avgScore >= 65 ? "#ef4444" : g.avgScore >= 40 ? "#f59e0b" : "#10b981";
                  return (
                    <g key={g.countryCode} transform={`translate(${x}, ${y})`}>
                      <circle r={r + 5} fill={col} opacity={0.18} />
                      <circle r={r} fill={col} opacity={0.85} stroke="#ffffff" strokeWidth="1.2">
                        <title>{`${g.countryName} (${g.countryCode}): ${g.txCount} txs, avg risk ${g.avgScore}, ${g.totalBtc} BTC`}</title>
                      </circle>
                      <text y={-r - 5} textAnchor="middle" fill="#e2e8f0" fontSize="10" fontFamily="monospace">
                        {g.countryCode} ({g.txCount})
                      </text>
                    </g>
                  );
                })}
              </svg>
              <div className="mt-3 max-h-40 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[hsl(var(--border))] text-[11px] text-[hsl(var(--ink-muted))]">
                      <th className="py-1">Country</th>
                      <th className="py-1">Txs</th>
                      <th className="py-1">Avg / Max Risk</th>
                      <th className="py-1">Volume</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analytics.geoOrigins.map((g) => (
                      <tr key={g.countryCode} className="border-b border-[hsl(var(--border)/0.5)]">
                        <td className="py-1.5 font-medium">
                          {g.countryName} ({g.countryCode}) {g.hasCritical ? "★" : ""}
                        </td>
                        <td className="font-data py-1.5">{g.txCount}</td>
                        <td className="font-data py-1.5">
                          {g.avgScore} / {g.maxScore}
                        </td>
                        <td className="font-data py-1.5">{g.totalBtc.toFixed(2)} BTC</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <p className="mt-8 text-xs text-[hsl(var(--ink-muted))]">No country-tagged network logs present.</p>
          )}
        </div>

        <div className="panel p-5">
          <div className="eyebrow mb-1">ASN &amp; Origin IP Clusters</div>
          <h3 className="font-display text-base font-bold">Shared Broadcast Infrastructure</h3>
          <div className="mt-3 space-y-4">
            <div>
              <div className="mb-1.5 text-xs font-semibold">Top Autonomous Systems (ASNs)</div>
              <div className="max-h-44 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[hsl(var(--border))] text-[11px] text-[hsl(var(--ink-muted))]">
                      <th className="py-1">ASN</th>
                      <th className="py-1">Txs</th>
                      <th className="py-1">Unique IPs</th>
                      <th className="py-1">Max Risk</th>
                      <th className="py-1">Volume</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analytics.asnClusters.slice(0, 12).map((c) => (
                      <tr key={c.clusterKey} className="border-b border-[hsl(var(--border)/0.5)]">
                        <td className="font-data py-1.5 font-semibold">{c.clusterKey}</td>
                        <td className="font-data py-1.5">{c.txCount}</td>
                        <td className="font-data py-1.5">{c.uniqueIps}</td>
                        <td className="font-data py-1.5">{c.maxRiskScore}</td>
                        <td className="font-data py-1.5">{c.totalAmountBtc.toFixed(2)} BTC</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div>
              <div className="mb-1.5 text-xs font-semibold">Flagged First-Seen IP Clusters</div>
              <div className="max-h-44 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[hsl(var(--border))] text-[11px] text-[hsl(var(--ink-muted))]">
                      <th className="py-1">Origin IP</th>
                      <th className="py-1">ASN · Geo</th>
                      <th className="py-1">Txs</th>
                      <th className="py-1">Flag</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analytics.ipClusters.slice(0, 12).map((c) => (
                      <tr key={c.clusterKey} className="border-b border-[hsl(var(--border)/0.5)]">
                        <td className="font-data py-1.5">{c.clusterKey}</td>
                        <td className="font-data py-1.5">
                          {c.asn} · {c.country}
                        </td>
                        <td className="font-data py-1.5">{c.txCount}</td>
                        <td className="py-1.5">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                              c.isAnonymizer ? "bg-red-600/15 text-red-600 dark:text-red-400" : "bg-[hsl(var(--surface-muted))]"
                            }`}
                          >
                            {c.isAnonymizer ? "TOR/ANON" : c.riskFlag}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Row 5: Acyclic BTC Flow Sankey */}
      {sankey.links.length ? (
        <div className="panel p-5">
          <div className="eyebrow mb-1">Acyclic BTC Flow Sankey (Top Suspicious Alerts)</div>
          <h3 className="font-display text-base font-bold">Sender → Transaction → Receiver Flow Ribbons</h3>
          <div className="mt-3 overflow-x-auto">
            <svg viewBox={`0 0 880 ${sankeyHeight}`} className="min-w-[740px] w-full">
              {sankey.links.map((lk, idx) => {
                const s = sankeyPos.get(lk.source);
                const t = sankeyPos.get(lk.target);
                if (!s || !t) return null;
                const midX = (s.x + t.x) / 2;
                const strokeW = Math.max(1.5, Math.min(10, Math.log1p(lk.value) * 2.2));
                return (
                  <path
                    key={idx}
                    d={`M ${s.x + 8} ${s.y} C ${midX} ${s.y}, ${midX} ${t.y}, ${t.x - 8} ${t.y}`}
                    fill="none"
                    stroke={TIER_COLORS[lk.tier]}
                    strokeOpacity={0.35}
                    strokeWidth={strokeW}
                  >
                    <title>{`${lk.value.toFixed(4)} BTC (${lk.tier})`}</title>
                  </path>
                );
              })}
              {sankey.nodes.map((node, idx) => {
                const p = sankeyPos.get(idx);
                if (!p) return null;
                const fill =
                  node.kind === "transaction"
                    ? TIER_COLORS[node.tier ?? "NORMAL"]
                    : node.kind === "sender"
                      ? "#0284c7"
                      : "#7c3aed";
                const alignRight = node.kind === "receiver";
                return (
                  <g key={node.id} transform={`translate(${p.x}, ${p.y})`}>
                    <rect x={-6} y={-7} width={12} height={14} rx={2} fill={fill} />
                    <text
                      x={alignRight ? 12 : node.kind === "sender" ? -12 : 12}
                      y={3}
                      textAnchor={node.kind === "sender" ? "end" : "start"}
                      className="font-data text-[10px]"
                      fill="hsl(var(--ink))"
                    >
                      {node.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      ) : null}

      {/* Row 6: Wallet / Address Risk Profiler */}
      <div className="panel p-5">
        <div className="eyebrow mb-1 flex items-center gap-1.5">
          <Wallet className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
          Address / Wallet Risk Profiler
        </div>
        <h3 className="font-display text-base font-bold">Highest-Risk Bitcoin Addresses Across Case</h3>
        <div className="mt-3 max-h-72 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[hsl(var(--border))] text-[11px] uppercase text-[hsl(var(--ink-muted))]">
                <th className="py-2 pr-3">Rank</th>
                <th className="py-2 pr-3">Address</th>
                <th className="py-2 pr-3">Max / Mean Score</th>
                <th className="py-2 pr-3">Txs (Flagged)</th>
                <th className="py-2 pr-3">Total BTC</th>
                <th className="py-2">Dominant Signature</th>
              </tr>
            </thead>
            <tbody>
              {analytics.walletProfiles.slice(0, 30).map((w) => (
                <tr key={w.address} className="border-b border-[hsl(var(--border)/0.5)]">
                  <td className="font-data py-2 pr-3">#{w.riskRank}</td>
                  <td className="font-data py-2 pr-3">{w.address}</td>
                  <td className="py-2 pr-3">
                    <span className={`mr-2 rounded px-1.5 py-0.5 text-[10px] font-bold ${tierBadgeClasses(w.dominantTier)}`}>
                      {w.dominantTier}
                    </span>
                    <span className="font-data">
                      {w.maxRiskScore.toFixed(1)} / {w.meanRiskScore.toFixed(1)}
                    </span>
                  </td>
                  <td className="font-data py-2 pr-3">
                    {w.txCount} ({w.flaggedTxs} flagged)
                  </td>
                  <td className="font-data py-2 pr-3">{w.totalBtc.toFixed(4)}</td>
                  <td className="py-2">{formatPattern(w.dominantPattern)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Row 7: Side-by-Side Transaction Comparison */}
      {txA && txB ? (
        <div className="panel p-5">
          <div className="eyebrow mb-1 flex items-center gap-1.5">
            <GitCompare className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
            Side-by-Side Transaction Comparison
          </div>
          <h3 className="font-display text-base font-bold">Compare True Feature Profiles &amp; SHAP Drivers</h3>

          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <div>
              <label className="eyebrow mb-1 block">Transaction A</label>
              <select
                value={txA.txId}
                onChange={(e) => setTxAId(e.target.value)}
                className="font-data w-full rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-3 py-2 text-xs"
              >
                {txs.slice(0, 150).map((t) => (
                  <option key={t.txId} value={t.txId}>
                    #{t.rank} [{t.riskTier} {t.riskScore.toFixed(0)}] {formatHash(t.txId)}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="eyebrow mb-1 block">Transaction B</label>
              <select
                value={txB.txId}
                onChange={(e) => setTxBId(e.target.value)}
                className="font-data w-full rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-3 py-2 text-xs"
              >
                {txs.slice(0, 150).map((t) => (
                  <option key={t.txId} value={t.txId}>
                    #{t.rank} [{t.riskTier} {t.riskScore.toFixed(0)}] {formatHash(t.txId)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="mt-4 h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={compareData}>
                <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
                <XAxis dataKey="feature" tick={{ fontSize: 10, fill: "hsl(var(--ink-muted))" }} />
                <YAxis domain={[0, 1]} tick={{ fontSize: 10, fill: "hsl(var(--ink-muted))" }} />
                <Tooltip />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="txANorm" name={`TX A (${formatHash(txA.txId, 6, 4)})`} fill="#0284c7" radius={[3, 3, 0, 0]} />
                <Bar dataKey="txBNorm" name={`TX B (${formatHash(txB.txId, 6, 4)})`} fill="#ea580c" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            {[
              { label: "Transaction A", tx: txA },
              { label: "Transaction B", tx: txB },
            ].map(({ label, tx }) => (
              <div key={label} className="panel-muted p-4 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold">{label}</span>
                  <button
                    type="button"
                    onClick={() => onSelectTx(tx)}
                    className="text-[11px] font-semibold text-[hsl(var(--accent))] hover:underline"
                  >
                    Inspect full trace →
                  </button>
                </div>
                <div className="mt-2 space-y-1">
                  {tx.factors.map((f) => (
                    <div key={f.feature} className="flex items-center justify-between">
                      <span>{f.label}</span>
                      <span
                        className={`font-data font-semibold ${
                          f.contribution < 0 ? "text-red-600 dark:text-red-400" : "text-emerald-600 dark:text-emerald-400"
                        }`}
                      >
                        {f.contribution >= 0 ? "+" : ""}
                        {f.contribution.toFixed(4)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  );
}
