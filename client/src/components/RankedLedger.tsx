import { useMutation } from "@tanstack/react-query";
import { Bookmark, ChevronLeft, ChevronRight, Microscope, Search, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "@/lib/api";
import {
  formatHash,
  formatPattern,
  reviewBadgeClasses,
  TIER_ORDER,
  tierBadgeClasses,
} from "@/lib/forensics";
import type { CaseRecord, CaseReview, ReviewStatus, RiskTier, ScoredTransaction } from "@/lib/types";

const PAGE_SIZE = 25;

export function RankedLedger({
  caseData,
  onSelectTx,
  onCaseUpdated,
}: {
  caseData: CaseRecord;
  onSelectTx: (tx: ScoredTransaction) => void;
  onCaseUpdated: (updated: CaseRecord) => void;
}) {
  const analysis = caseData.analysis;
  const [search, setSearch] = useState("");
  const [tierFilter, setTierFilter] = useState<RiskTier | "ALL">("ALL");
  const [patternFilter, setPatternFilter] = useState<string>("ALL");
  const [reviewFilter, setReviewFilter] = useState<ReviewStatus | "ALL">("ALL");
  const [anomaliesOnly, setAnomaliesOnly] = useState(false);
  const [bookmarkedOnly, setBookmarkedOnly] = useState(false);
  const [page, setPage] = useState(1);

  const reviewMap = useMemo(() => {
    const map = new Map<string, CaseReview>();
    for (const r of caseData.reviews) map.set(r.txId, r);
    return map;
  }, [caseData.reviews]);

  const toggleBookmarkMut = useMutation({
    mutationFn: (tx: ScoredTransaction) => {
      const cur = reviewMap.get(tx.txId);
      return api.reviewTransaction(caseData.id, {
        txId: tx.txId,
        status: cur?.status ?? "unreviewed",
        note: cur?.note ?? "",
        bookmarked: !(cur?.bookmarked ?? false),
      });
    },
    onSuccess: onCaseUpdated,
  });

  const patterns = useMemo(() => {
    if (!analysis) return [];
    return Array.from(new Set(analysis.transactions.map((t) => t.pattern))).sort();
  }, [analysis]);

  const filtered = useMemo(() => {
    if (!analysis) return [];
    const q = search.trim().toLowerCase();
    return analysis.transactions.filter((tx) => {
      if (tierFilter !== "ALL" && tx.riskTier !== tierFilter) return false;
      if (patternFilter !== "ALL" && tx.pattern !== patternFilter) return false;
      if (anomaliesOnly && !tx.anomalous) return false;
      const rev = reviewMap.get(tx.txId);
      if (bookmarkedOnly && !rev?.bookmarked) return false;
      if (reviewFilter !== "ALL" && (rev?.status ?? "unreviewed") !== reviewFilter) return false;
      if (q) {
        const hay = `${tx.txId} ${tx.senderAddresses.join(" ")} ${tx.receiverAddresses.join(" ")} ${tx.earliestIp} ${tx.earliestAsn} ${tx.pattern}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [analysis, search, tierFilter, patternFilter, reviewFilter, anomaliesOnly, bookmarkedOnly, reviewMap]);

  if (!analysis) return null;

  const t = analysis.telemetry;
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageItems = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  return (
    <div className="space-y-5">
      {/* Executive Telemetry KPIs */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <div className="panel p-4">
          <div className="eyebrow">Total Transactions</div>
          <div className="font-data mt-1 text-2xl font-bold">{t.totalTxs.toLocaleString()}</div>
          <div className="mt-1 text-xs text-[hsl(var(--ink-muted))]">
            {t.totalVolumeBtc.toLocaleString(undefined, { maximumFractionDigits: 2 })} BTC total
          </div>
        </div>
        <div className="panel p-4">
          <div className="eyebrow">P2P Correlated</div>
          <div className="font-data mt-1 text-2xl font-bold">{t.correlationRatePct.toFixed(1)}%</div>
          <div className="mt-1 text-xs text-[hsl(var(--ink-muted))]">
            {t.matchedTxs.toLocaleString()} matched · {t.totalNetworkLogs.toLocaleString()} logs
          </div>
        </div>
        <div className="panel p-4">
          <div className="eyebrow">Critical / High</div>
          <div className="font-data mt-1 text-2xl font-bold text-red-600 dark:text-red-400">
            {t.criticalCount} / {t.highCount}
          </div>
          <div className="mt-1 text-xs text-[hsl(var(--ink-muted))]">
            {t.anomaliesCount} Isolation Forest outliers
          </div>
        </div>
        <div className="panel p-4">
          <div className="eyebrow">Tor / Bulletproof</div>
          <div className="font-data mt-1 text-2xl font-bold text-orange-600 dark:text-orange-400">
            {t.torProxyBroadcasts} / {t.bulletproofBroadcasts}
          </div>
          <div className="mt-1 text-xs text-[hsl(var(--ink-muted))]">
            {t.uniqueOriginIps.toLocaleString()} unique origin IPs
          </div>
        </div>
        <div className="panel p-4 col-span-2 lg:col-span-1">
          <div className="eyebrow">Flagged Volume</div>
          <div className="font-data mt-1 text-2xl font-bold text-[hsl(var(--accent))]">
            {t.suspiciousVolumeBtc.toFixed(2)} ₿
          </div>
          <div className="mt-1 text-xs text-[hsl(var(--ink-muted))]">
            Avg P2P spread {t.avgPropagationSpreadMs.toFixed(0)} ms
          </div>
        </div>
      </div>

      {/* Filters */}
      <div className="panel p-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[hsl(var(--ink-muted))]" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search tx hash, wallet address, IP, ASN, or pattern…"
              className="w-full rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] py-2 pl-9 pr-3 text-xs text-[hsl(var(--ink))] focus:border-[hsl(var(--accent))] focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={tierFilter}
              onChange={(e) => {
                setTierFilter(e.target.value as RiskTier | "ALL");
                setPage(1);
              }}
              className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-2.5 py-2 text-xs"
            >
              <option value="ALL">All Tiers</option>
              {TIER_ORDER.map((tier) => (
                <option key={tier} value={tier}>
                  {tier}
                </option>
              ))}
            </select>

            <select
              value={patternFilter}
              onChange={(e) => {
                setPatternFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-2.5 py-2 text-xs"
            >
              <option value="ALL">All Patterns</option>
              {patterns.map((p) => (
                <option key={p} value={p}>
                  {formatPattern(p)}
                </option>
              ))}
            </select>

            <select
              value={reviewFilter}
              onChange={(e) => {
                setReviewFilter(e.target.value as ReviewStatus | "ALL");
                setPage(1);
              }}
              className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-2.5 py-2 text-xs"
            >
              <option value="ALL">All Reviews</option>
              <option value="unreviewed">Unreviewed</option>
              <option value="investigating">Investigating</option>
              <option value="escalated">Escalated</option>
              <option value="dismissed">Dismissed</option>
            </select>

            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[hsl(var(--border))] px-2.5 py-2 text-xs">
              <input
                type="checkbox"
                checked={anomaliesOnly}
                onChange={(e) => {
                  setAnomaliesOnly(e.target.checked);
                  setPage(1);
                }}
                className="accent-[hsl(var(--accent))]"
              />
              Outliers only
            </label>

            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[hsl(var(--border))] px-2.5 py-2 text-xs">
              <input
                type="checkbox"
                checked={bookmarkedOnly}
                onChange={(e) => {
                  setBookmarkedOnly(e.target.checked);
                  setPage(1);
                }}
                className="accent-[hsl(var(--accent))]"
              />
              Bookmarked
            </label>
          </div>
        </div>
      </div>

      {/* Ranked Table */}
      <div className="panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[hsl(var(--border))] bg-[hsl(var(--surface-muted)/0.6)] text-[11px] uppercase tracking-wide text-[hsl(var(--ink-muted))]">
                <th className="px-3.5 py-2.5">Rank</th>
                <th className="px-3.5 py-2.5">Transaction</th>
                <th className="px-3.5 py-2.5">Risk Index</th>
                <th className="px-3.5 py-2.5">Signature Pattern</th>
                <th className="px-3.5 py-2.5">Amount / Fee</th>
                <th className="px-3.5 py-2.5">First-Seen P2P</th>
                <th className="px-3.5 py-2.5">Review</th>
                <th className="px-3.5 py-2.5 text-right">Inspect</th>
              </tr>
            </thead>
            <tbody>
              {pageItems.map((tx) => {
                const rev = reviewMap.get(tx.txId);
                return (
                  <tr
                    key={tx.txId}
                    onClick={() => onSelectTx(tx)}
                    className="cursor-pointer border-b border-[hsl(var(--border)/0.6)] transition-colors hover:bg-[hsl(var(--surface-muted)/0.45)]"
                  >
                    <td className="font-data px-3.5 py-3 font-semibold text-[hsl(var(--ink-muted))]">#{tx.rank}</td>
                    <td className="px-3.5 py-3">
                      <div className="font-data font-medium text-[hsl(var(--ink))]">{formatHash(tx.txId)}</div>
                      <div className="font-data text-[10px] text-[hsl(var(--ink-muted))]">
                        {formatHash(tx.sender, 6, 4)} → {formatHash(tx.receiver, 6, 4)} ({tx.inputCount}/{tx.outputCount})
                      </div>
                    </td>
                    <td className="px-3.5 py-3">
                      <div className="flex items-center gap-2">
                        <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${tierBadgeClasses(tx.riskTier)}`}>
                          {tx.riskTier}
                        </span>
                        <span className="font-data font-semibold">{tx.riskScore.toFixed(1)}</span>
                      </div>
                      <div className="mt-1 h-1.5 w-24 overflow-hidden rounded-full bg-[hsl(var(--surface-muted))]">
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: `${tx.riskScore}%`,
                            backgroundColor:
                              tx.riskScore >= 80
                                ? "#dc2626"
                                : tx.riskScore >= 65
                                  ? "#ea580c"
                                  : tx.riskScore >= 50
                                    ? "#d97706"
                                    : "#16a34a",
                          }}
                        />
                      </div>
                    </td>
                    <td className="px-3.5 py-3">
                      <span className="inline-flex items-center gap-1 rounded border border-[hsl(var(--border))] bg-[hsl(var(--surface-muted)/0.6)] px-2 py-0.5 text-[11px] font-medium">
                        {tx.anomalous ? <ShieldAlert className="h-3 w-3 text-[hsl(var(--accent))]" /> : null}
                        {formatPattern(tx.pattern)}
                      </span>
                    </td>
                    <td className="font-data px-3.5 py-3">
                      <div className="font-semibold">{tx.amountBtc.toFixed(4)} BTC</div>
                      <div className="text-[10px] text-[hsl(var(--ink-muted))]">{tx.feeRateSatVb.toFixed(1)} sat/vB</div>
                    </td>
                    <td className="px-3.5 py-3">
                      {tx.networkCorrelated ? (
                        <div>
                          <div className="font-data flex items-center gap-1.5">
                            {tx.earliestIp}
                            {tx.isTorProxy ? (
                              <span className="rounded bg-red-600/15 px-1 text-[9px] font-bold text-red-600 dark:text-red-400">
                                TOR
                              </span>
                            ) : null}
                          </div>
                          <div className="text-[10px] text-[hsl(var(--ink-muted))]">
                            {tx.earliestAsn} · {tx.earliestCountry} · {tx.observedNodeCount} nodes
                          </div>
                        </div>
                      ) : (
                        <span className="text-[hsl(var(--ink-muted))]">No P2P match</span>
                      )}
                    </td>
                    <td className="px-3.5 py-3" onClick={(e) => e.stopPropagation()}>
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`rounded px-2 py-0.5 text-[10px] font-medium capitalize ${reviewBadgeClasses(
                            rev?.status ?? "unreviewed",
                          )}`}
                        >
                          {rev?.status ?? "unreviewed"}
                        </span>
                        <button
                          type="button"
                          onClick={() => toggleBookmarkMut.mutate(tx)}
                          title={rev?.bookmarked ? "Remove bookmark" : "Bookmark evidence"}
                          className={`rounded p-1 hover:bg-[hsl(var(--surface-muted))] ${
                            rev?.bookmarked ? "text-[hsl(var(--accent))]" : "text-[hsl(var(--ink-muted))]"
                          }`}
                        >
                          <Bookmark className={`h-3.5 w-3.5 ${rev?.bookmarked ? "fill-current" : ""}`} />
                        </button>
                      </div>
                    </td>
                    <td className="px-3.5 py-3 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectTx(tx);
                        }}
                        className="inline-flex items-center gap-1 rounded border border-[hsl(var(--border))] px-2 py-1 text-[11px] font-medium hover:bg-[hsl(var(--surface-muted))]"
                      >
                        <Microscope className="h-3 w-3 text-[hsl(var(--accent))]" />
                        SHAP
                      </button>
                    </td>
                  </tr>
                );
              })}
              {pageItems.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-xs text-[hsl(var(--ink-muted))]">
                    No transactions match the current filter criteria.
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[hsl(var(--border))] px-4 py-3 text-xs text-[hsl(var(--ink-muted))]">
          <span>
            Showing {filtered.length === 0 ? 0 : (safePage - 1) * PAGE_SIZE + 1}–
            {Math.min(safePage * PAGE_SIZE, filtered.length)} of {filtered.length.toLocaleString()} transactions
          </span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded border border-[hsl(var(--border))] p-1 disabled:opacity-40"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
            <span className="font-data px-2">
              Page {safePage} / {totalPages}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="rounded border border-[hsl(var(--border))] p-1 disabled:opacity-40"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Honest Methodology Notice */}
      <div className="panel-muted px-4 py-3 text-[11px] text-[hsl(var(--ink-muted))]">
        {analysis.warnings.slice(0, 3).join(" • ")}
      </div>
    </div>
  );
}
