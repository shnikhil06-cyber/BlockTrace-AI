import { useMutation } from "@tanstack/react-query";
import { Bookmark, Download, FileCode, FileText, Loader2, MessageSquarePlus, Trash2 } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { formatDateTime, formatHash, reviewBadgeClasses } from "@/lib/forensics";
import type { CaseRecord, ScoredTransaction } from "@/lib/types";

export function CaseDossier({
  caseData,
  onCaseUpdated,
  onSelectTx,
}: {
  caseData: CaseRecord;
  onCaseUpdated: (updated: CaseRecord) => void;
  onSelectTx: (tx: ScoredTransaction) => void;
}) {
  const [noteInput, setNoteInput] = useState("");

  const addNoteMut = useMutation({
    mutationFn: () => api.updateCase(caseData.id, { note: noteInput }),
    onSuccess: (updated) => {
      setNoteInput("");
      onCaseUpdated(updated);
    },
  });

  const removeBookmarkMut = useMutation({
    mutationFn: (txId: string) => {
      const existing = caseData.reviews.find((r) => r.txId === txId);
      return api.reviewTransaction(caseData.id, {
        txId,
        status: existing?.status ?? "unreviewed",
        note: existing?.note ?? "",
        bookmarked: false,
      });
    },
    onSuccess: onCaseUpdated,
  });

  const bookmarkedReviews = caseData.reviews.filter((r) => r.bookmarked);
  const txMap = new Map((caseData.analysis?.transactions ?? []).map((t) => [t.txId, t]));

  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_360px]">
      <div className="space-y-6">
        {/* Add Note */}
        <div className="panel p-5">
          <div className="eyebrow mb-2 flex items-center gap-1.5">
            <MessageSquarePlus className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
            Investigator Case Notes
          </div>
          <div className="flex flex-col gap-2.5 sm:flex-row">
            <input
              type="text"
              value={noteInput}
              onChange={(e) => setNoteInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && noteInput.trim()) addNoteMut.mutate();
              }}
              placeholder="Add an investigative note, hypothesis, or chain-of-custody observation…"
              className="flex-1 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-3 py-2 text-xs focus:border-[hsl(var(--accent))] focus:outline-none"
            />
            <button
              type="button"
              disabled={!noteInput.trim() || addNoteMut.isPending}
              onClick={() => addNoteMut.mutate()}
              className="inline-flex items-center justify-center gap-1.5 rounded-md bg-[hsl(var(--ink))] px-4 py-2 text-xs font-semibold text-[hsl(var(--surface))] disabled:opacity-45"
            >
              {addNoteMut.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
              Add note
            </button>
          </div>

          <div className="mt-4 space-y-2">
            {caseData.notes.length ? (
              caseData.notes.map((n, i) => (
                <div key={i} className="panel-muted px-3.5 py-2.5 text-xs">
                  <div className="font-data text-[10px] text-[hsl(var(--ink-muted))]">{formatDateTime(n.at)}</div>
                  <div className="mt-0.5 text-[hsl(var(--ink))]">{n.text}</div>
                </div>
              ))
            ) : (
              <p className="text-xs text-[hsl(var(--ink-muted))]">No notes recorded yet.</p>
            )}
          </div>
        </div>

        {/* Bookmarked Evidence */}
        <div className="panel p-5">
          <div className="eyebrow mb-3 flex items-center gap-1.5">
            <Bookmark className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
            Bookmarked Evidence ({bookmarkedReviews.length})
          </div>
          {bookmarkedReviews.length ? (
            <div className="space-y-2.5">
              {bookmarkedReviews.map((rev) => {
                const tx = txMap.get(rev.txId);
                return (
                  <div key={rev.txId} className="panel-muted flex items-start justify-between gap-3 p-3 text-xs">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => tx && onSelectTx(tx)}
                          className="font-data font-semibold text-[hsl(var(--accent))] hover:underline"
                        >
                          {formatHash(rev.txId, 12, 8)}
                        </button>
                        <span className={`rounded px-2 py-0.5 text-[10px] font-medium capitalize ${reviewBadgeClasses(rev.status)}`}>
                          {rev.status}
                        </span>
                        {tx ? (
                          <span className="font-data text-[11px] text-[hsl(var(--ink-muted))]">
                            Score {tx.riskScore.toFixed(1)} · {tx.amountBtc.toFixed(4)} BTC
                          </span>
                        ) : null}
                      </div>
                      {rev.note ? <p className="mt-1 text-[hsl(var(--ink))]">{rev.note}</p> : null}
                      <div className="font-data mt-1 text-[10px] text-[hsl(var(--ink-muted))]">
                        Updated {formatDateTime(rev.updatedAt)}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => removeBookmarkMut.mutate(rev.txId)}
                      title="Remove bookmark"
                      className="rounded p-1 text-[hsl(var(--ink-muted))] hover:bg-[hsl(var(--surface))] hover:text-red-600"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="text-xs text-[hsl(var(--ink-muted))]">
              Bookmark suspicious transactions from the Ranked Ledger or SHAP Inspector to include them here.
            </p>
          )}
        </div>
      </div>

      {/* Right sidebar: Exports + Chain-of-custody activity */}
      <div className="space-y-5">
        <div className="panel p-5">
          <div className="eyebrow mb-2">Export Forensic Dossier</div>
          <p className="text-xs text-[hsl(var(--ink-muted))]">
            Generate signed-timestamp reports with ranked alerts, SHAP attributions, bookmarks, and notes.
          </p>
          <div className="mt-3 space-y-2">
            <a
              href={api.exportUrl(caseData.id, "html")}
              download
              className="flex items-center justify-between rounded-md bg-[hsl(var(--accent))] px-3.5 py-2 text-xs font-semibold text-white hover:opacity-90"
            >
              <span className="flex items-center gap-2">
                <FileCode className="h-4 w-4" /> Standalone HTML Dossier
              </span>
              <Download className="h-3.5 w-3.5" />
            </a>
            <a
              href={api.exportUrl(caseData.id, "markdown")}
              download
              className="flex items-center justify-between rounded-md border border-[hsl(var(--border))] px-3.5 py-2 text-xs font-medium hover:bg-[hsl(var(--surface-muted))]"
            >
              <span className="flex items-center gap-2">
                <FileText className="h-4 w-4" /> Markdown Audit Report (.md)
              </span>
              <Download className="h-3.5 w-3.5" />
            </a>
            <a
              href={api.exportUrl(caseData.id, "json")}
              download
              className="flex items-center justify-between rounded-md border border-[hsl(var(--border))] px-3.5 py-2 text-xs font-medium hover:bg-[hsl(var(--surface-muted))]"
            >
              <span className="flex items-center gap-2">
                <FileCode className="h-4 w-4" /> Full Machine-Readable JSON
              </span>
              <Download className="h-3.5 w-3.5" />
            </a>
          </div>
          {caseData.evidenceFingerprint ? (
            <div className="panel-muted mt-3 p-2.5 text-[10px]">
              <div className="eyebrow">Evidence SHA-256</div>
              <div className="font-data mt-0.5 break-all text-[hsl(var(--ink-muted))]">
                {caseData.evidenceFingerprint}
              </div>
            </div>
          ) : null}
        </div>

        <div className="panel p-5">
          <div className="eyebrow mb-3">Chain-of-Custody Activity ({caseData.activity.length})</div>
          <div className="max-h-96 space-y-2.5 overflow-y-auto pr-1">
            {caseData.activity.map((act, idx) => (
              <div key={idx} className="border-l-2 border-[hsl(var(--border))] pl-3 text-xs">
                <div className="font-data text-[10px] text-[hsl(var(--ink-muted))]">{formatDateTime(act.at)}</div>
                <div className="mt-0.5 text-[hsl(var(--ink))]">{act.text}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
