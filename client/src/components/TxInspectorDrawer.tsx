import { useMutation } from "@tanstack/react-query";
import { Bookmark, Check, Clock, Globe, Loader2, ShieldAlert, X } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { formatDateTime, formatHash, formatPattern, reviewBadgeClasses, tierBadgeClasses } from "@/lib/forensics";
import type { CaseRecord, CaseReview, ReviewStatus, ScoredTransaction } from "@/lib/types";

export function TxInspectorDrawer({
  caseId,
  tx,
  review,
  onClose,
  onSaved,
}: {
  caseId: string;
  tx: ScoredTransaction;
  review?: CaseReview;
  onClose: () => void;
  onSaved: (updated: CaseRecord) => void;
}) {
  const [status, setStatus] = useState<ReviewStatus>(review?.status ?? "unreviewed");
  const [note, setNote] = useState(review?.note ?? "");
  const [bookmarked, setBookmarked] = useState(review?.bookmarked ?? false);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    setStatus(review?.status ?? "unreviewed");
    setNote(review?.note ?? "");
    setBookmarked(review?.bookmarked ?? false);
    setSavedNotice(false);
  }, [tx.txId, review]);

  const reviewMut = useMutation({
    mutationFn: () =>
      api.reviewTransaction(caseId, {
        txId: tx.txId,
        status,
        note,
        bookmarked,
      }),
    onSuccess: (updated) => {
      setSavedNotice(true);
      onSaved(updated);
    },
  });

  const maxAbsShap = Math.max(...(tx.factors?.map((f) => Math.abs(f.contribution)) ?? [0.001]), 0.001);

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-[2px]" onClick={onClose}>
      <div
        className="flex h-full w-full max-w-2xl flex-col overflow-y-auto border-l border-[hsl(var(--border))] bg-[hsl(var(--surface))] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="sticky top-0 z-10 flex items-start justify-between gap-3 border-b border-[hsl(var(--border))] bg-[hsl(var(--surface)/0.95)] px-6 py-4 backdrop-blur-sm">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-data text-xs font-semibold text-[hsl(var(--ink-muted))]">Rank #{tx.rank}</span>
              <span className={`rounded px-2 py-0.5 text-[11px] font-bold ${tierBadgeClasses(tx.riskTier)}`}>
                {tx.riskTier} · {tx.riskScore.toFixed(1)}/100
              </span>
              <span className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--surface-muted))] px-2 py-0.5 text-[11px] font-medium">
                {formatPattern(tx.pattern)}
              </span>
              {review?.status && review.status !== "unreviewed" ? (
                <span className={`rounded px-2 py-0.5 text-[11px] font-medium ${reviewBadgeClasses(review.status)}`}>
                  {review.status}
                </span>
              ) : null}
            </div>
            <h2 className="font-data mt-1.5 break-all text-sm font-semibold text-[hsl(var(--ink))]">{tx.txId}</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-[hsl(var(--ink-muted))] hover:bg-[hsl(var(--surface-muted))] hover:text-[hsl(var(--ink))]"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="space-y-6 p-6">
          {/* Telemetry strip */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="panel-muted p-3">
              <div className="text-[11px] text-[hsl(var(--ink-muted))]">Volume</div>
              <div className="font-data mt-0.5 text-sm font-bold">{tx.amountBtc.toFixed(4)} BTC</div>
            </div>
            <div className="panel-muted p-3">
              <div className="text-[11px] text-[hsl(var(--ink-muted))]">Fee Density</div>
              <div className="font-data mt-0.5 text-sm font-bold">{tx.feeRateSatVb.toFixed(1)} sat/vB</div>
            </div>
            <div className="panel-muted p-3">
              <div className="text-[11px] text-[hsl(var(--ink-muted))]">Inputs / Outputs</div>
              <div className="font-data mt-0.5 text-sm font-bold">
                {tx.inputCount} → {tx.outputCount}
              </div>
            </div>
            <div className="panel-muted p-3">
              <div className="text-[11px] text-[hsl(var(--ink-muted))]">First-Seen IP</div>
              <div className="font-data mt-0.5 truncate text-sm font-bold">{tx.earliestIp}</div>
            </div>
          </div>

          {/* Forensic narrative */}
          <div className="panel p-4">
            <div className="eyebrow mb-2 flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
              Explainable AI Forensic Rationale
            </div>
            <p className="text-xs leading-relaxed text-[hsl(var(--ink))]">{tx.summaryText}</p>
            {tx.narrativeBullets?.length ? (
              <ul className="mt-2.5 space-y-1 text-xs text-[hsl(var(--ink-muted))]">
                {tx.narrativeBullets.map((b, i) => (
                  <li key={i}>• {b}</li>
                ))}
              </ul>
            ) : null}
          </div>

          {/* SHAP diverging waterfall */}
          <div className="panel p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="eyebrow">SHAP Feature Attributions (Top 5 Drivers)</span>
              <div className="flex items-center gap-3 text-[11px] text-[hsl(var(--ink-muted))]">
                <span className="flex items-center gap-1">
                  <span className="inline-block h-2.5 w-2.5 rounded-xs bg-red-500" /> Pushes Risk ↑
                </span>
                <span className="flex items-center gap-1">
                  <span className="inline-block h-2.5 w-2.5 rounded-xs bg-emerald-500" /> Supports Baseline ↓
                </span>
              </div>
            </div>
            <div className="mt-3 space-y-2.5">
              {(tx.factors ?? []).map((f) => {
                const isRisk = f.contribution < 0;
                const widthPct = Math.max((Math.abs(f.contribution) / maxAbsShap) * 100, 4);
                return (
                  <div key={f.feature} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-[hsl(var(--ink))]">
                        {f.label}{" "}
                        <span className="font-data text-[11px] text-[hsl(var(--ink-muted))]">
                          ({Number.isInteger(f.value) ? f.value : f.value.toFixed(3)})
                        </span>
                      </span>
                      <span
                        className={`font-data text-xs font-semibold ${
                          isRisk ? "text-red-600 dark:text-red-400" : "text-emerald-600 dark:text-emerald-400"
                        }`}
                      >
                        {f.contribution >= 0 ? "+" : ""}
                        {f.contribution.toFixed(4)} {isRisk ? "↑ Risk" : "↓ Base"}
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-[hsl(var(--surface-muted))]">
                      <div
                        className={`h-full rounded-full ${isRisk ? "bg-red-500" : "bg-emerald-500"}`}
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Addresses */}
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="panel p-4">
              <div className="eyebrow mb-2">Sender Addresses ({tx.senderAddresses.length})</div>
              <div className="max-h-28 space-y-1 overflow-y-auto font-data text-[11px]">
                {tx.senderAddresses.map((addr, i) => (
                  <div key={i} className="truncate rounded bg-[hsl(var(--surface-muted))] px-2 py-1" title={addr}>
                    {addr}
                  </div>
                ))}
              </div>
            </div>
            <div className="panel p-4">
              <div className="eyebrow mb-2">Receiver Addresses ({tx.receiverAddresses.length})</div>
              <div className="max-h-28 space-y-1 overflow-y-auto font-data text-[11px]">
                {tx.receiverAddresses.map((addr, i) => (
                  <div key={i} className="truncate rounded bg-[hsl(var(--surface-muted))] px-2 py-1" title={addr}>
                    {addr}
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* P2P Origin Propagation Timeline */}
          <div className="panel p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="eyebrow flex items-center gap-1.5">
                <Globe className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
                P2P Origin Propagation Timeline
              </span>
              {tx.originTrace ? (
                <span className="font-data text-xs font-semibold text-[hsl(var(--ink))]">
                  Origin Confidence: {tx.originTrace.originConfidencePct}% · Spread:{" "}
                  {tx.originTrace.totalPropagationDurationMs.toFixed(1)} ms
                </span>
              ) : null}
            </div>

            {tx.originTrace?.timeline?.length ? (
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[hsl(var(--border))] text-[11px] text-[hsl(var(--ink-muted))]">
                      <th className="py-1.5 pr-3">Hop</th>
                      <th className="py-1.5 pr-3">Delta</th>
                      <th className="py-1.5 pr-3">IP / Node</th>
                      <th className="py-1.5 pr-3">ASN · Geo</th>
                      <th className="py-1.5">Event · Latency</th>
                    </tr>
                  </thead>
                  <tbody>
                    {tx.originTrace.timeline.map((hop) => (
                      <tr key={hop.hopOrder} className="border-b border-[hsl(var(--border)/0.5)]">
                        <td className="py-2 pr-3 font-medium">
                          {hop.hopOrder === 1 ? (
                            <span className="rounded bg-[hsl(var(--accent)/0.14)] px-1.5 py-0.5 text-[10px] font-bold text-[hsl(var(--accent))]">
                              Hop 1 · Origin
                            </span>
                          ) : (
                            <span className="font-data text-[hsl(var(--ink-muted))]">Hop {hop.hopOrder}</span>
                          )}
                        </td>
                        <td className="font-data py-2 pr-3">+{hop.deltaMs.toFixed(1)} ms</td>
                        <td className="font-data py-2 pr-3">
                          <div>{hop.ipAddress}</div>
                          <div className="text-[10px] text-[hsl(var(--ink-muted))]">{hop.nodeId}</div>
                        </td>
                        <td className="py-2 pr-3">
                          <span className="font-data">{hop.asn}</span> ({hop.country})
                        </td>
                        <td className="py-2">
                          <span className="font-data">{hop.eventType}</span> · {hop.latencyMs} ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <div className="mt-2 flex items-center gap-1.5 text-[11px] text-[hsl(var(--ink-muted))]">
                  <Clock className="h-3 w-3" />
                  First observed {formatDateTime(tx.originTrace.firstObservedUtc)} · Confirm delay{" "}
                  {tx.confirmationDelaySec.toFixed(0)}s
                </div>
              </div>
            ) : (
              <p className="mt-2 text-xs text-[hsl(var(--ink-muted))]">
                No matched P2P network observations were linked to {formatHash(tx.txId)}.
              </p>
            )}
          </div>

          {/* Analyst Review */}
          <div className="panel p-4">
            <div className="eyebrow mb-3">Analyst Review &amp; Triage Decision</div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              {(["unreviewed", "investigating", "escalated", "dismissed"] as ReviewStatus[]).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatus(st)}
                  className={`rounded-md px-3 py-1.5 text-xs font-semibold capitalize transition-colors ${
                    status === st
                      ? "bg-[hsl(var(--ink))] text-[hsl(var(--surface))]"
                      : "border border-[hsl(var(--border))] bg-[hsl(var(--surface-muted)/0.5)] text-[hsl(var(--ink-muted))] hover:text-[hsl(var(--ink))]"
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>

            <textarea
              rows={3}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Record investigator findings, attribution hypotheses, or escalation justification…"
              className="mt-3 w-full rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-3 py-2 text-xs text-[hsl(var(--ink))] focus:border-[hsl(var(--accent))] focus:outline-none"
            />

            <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
              <button
                type="button"
                onClick={() => setBookmarked((b) => !b)}
                className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                  bookmarked
                    ? "border-[hsl(var(--accent))] bg-[hsl(var(--accent)/0.12)] text-[hsl(var(--accent))]"
                    : "border-[hsl(var(--border))] text-[hsl(var(--ink-muted))] hover:text-[hsl(var(--ink))]"
                }`}
              >
                <Bookmark className={`h-3.5 w-3.5 ${bookmarked ? "fill-current" : ""}`} />
                {bookmarked ? "Bookmarked to dossier" : "Bookmark evidence"}
              </button>

              <button
                type="button"
                disabled={reviewMut.isPending}
                onClick={() => reviewMut.mutate()}
                className="inline-flex items-center gap-1.5 rounded-md bg-[hsl(var(--accent))] px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
              >
                {reviewMut.isPending ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : savedNotice ? (
                  <Check className="h-3.5 w-3.5" />
                ) : null}
                {savedNotice ? "Review saved" : "Save review"}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
