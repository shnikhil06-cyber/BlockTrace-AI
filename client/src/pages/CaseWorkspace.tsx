import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  BarChart3,
  Download,
  Edit3,
  FileCode,
  FileText,
  FolderOpen,
  ListChecks,
  Loader2,
  Lock,
  Network,
  Trash2,
  Unlock,
  UploadCloud,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useLocation, useRoute } from "wouter";
import { TopNav } from "@/components/Brand";
import { CaseDossier } from "@/components/CaseDossier";
import { DeepAnalytics } from "@/components/DeepAnalytics";
import { EvidenceIntake } from "@/components/EvidenceIntake";
import { RankedLedger } from "@/components/RankedLedger";
import { RelationshipGraph } from "@/components/RelationshipGraph";
import { TxInspectorDrawer } from "@/components/TxInspectorDrawer";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/forensics";
import type { CaseRecord, ScoredTransaction } from "@/lib/types";

type WorkspaceTab = "ledger" | "graph" | "analytics" | "intake" | "notes";

export default function CaseWorkspace({ isDemo = false }: { isDemo?: boolean }) {
  const [, params] = useRoute("/cases/:id");
  const [, setLocation] = useLocation();
  const queryClient = useQueryClient();
  const caseId = isDemo ? "demo" : (params?.id ?? "");

  const { data: caseData, isLoading, error } = useQuery({
    queryKey: ["case", caseId],
    queryFn: () => api.getCase(caseId),
    enabled: Boolean(caseId),
  });

  const [tab, setTab] = useState<WorkspaceTab>("intake");
  const [selectedTx, setSelectedTx] = useState<ScoredTransaction | null>(null);
  const [editing, setEditing] = useState(false);
  const [editTitle, setEditTitle] = useState("");
  const [editDesc, setEditDesc] = useState("");

  useEffect(() => {
    if (!caseData) return;
    setEditTitle(caseData.title);
    setEditDesc(caseData.description);
    if (caseData.analysis && tab === "intake" && !caseData.analysis.transactions.length) {
      return;
    }
  }, [caseData]);

  // Default to Ranked Ledger as soon as analysis exists on initial load
  useEffect(() => {
    if (caseData?.analysis) {
      setTab((prev) => (prev === "intake" ? "ledger" : prev));
    } else if (caseData && !caseData.analysis) {
      setTab("intake");
    }
  }, [caseData?.id, Boolean(caseData?.analysis)]);

  const setUpdatedCase = (updated: CaseRecord) => {
    queryClient.setQueryData(["case", caseId], updated);
    if (selectedTx && updated.analysis) {
      const refreshed = updated.analysis.transactions.find((t) => t.txId === selectedTx.txId);
      if (refreshed) setSelectedTx(refreshed);
    }
    queryClient.invalidateQueries({ queryKey: ["cases"] });
    queryClient.invalidateQueries({ queryKey: ["overview"] });
  };

  const updateMut = useMutation({
    mutationFn: (payload: { title?: string; description?: string; status?: "open" | "closed" }) =>
      api.updateCase(caseId, payload),
    onSuccess: (updated) => {
      setEditing(false);
      setUpdatedCase(updated);
    },
  });

  const deleteMut = useMutation({
    mutationFn: () => api.deleteCase(caseId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["cases"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
      setLocation("/cases");
    },
  });

  if (isLoading) {
    return (
      <div className="min-h-[100dvh]">
        <TopNav />
        <div className="mx-auto flex max-w-[1380px] items-center justify-center py-24 text-sm text-[hsl(var(--ink-muted))]">
          <Loader2 className="mr-2 h-5 w-5 animate-spin text-[hsl(var(--accent))]" />
          Loading forensic workbench…
        </div>
      </div>
    );
  }

  if (error || !caseData) {
    return (
      <div className="min-h-[100dvh]">
        <TopNav />
        <div className="mx-auto max-w-xl px-4 py-20 text-center">
          <h2 className="font-display text-xl font-bold">Case unavailable</h2>
          <p className="mt-2 text-xs text-[hsl(var(--ink-muted))]">
            {error instanceof Error ? error.message : "Could not load case record."}
          </p>
          <Link href="/cases" className="mt-4 inline-block rounded-md bg-[hsl(var(--accent))] px-4 py-2 text-xs font-semibold text-white">
            Back to Cases
          </Link>
        </div>
      </div>
    );
  }

  const hasAnalysis = Boolean(caseData.analysis);

  const tabs: Array<{ id: WorkspaceTab; label: string; icon: typeof ListChecks; disabled?: boolean; badge?: number }> = [
    {
      id: "ledger",
      label: "Ranked Ledger",
      icon: ListChecks,
      disabled: !hasAnalysis,
      badge: caseData.analysis?.anomalyCount,
    },
    {
      id: "graph",
      label: "Relationship Graph",
      icon: Network,
      disabled: !hasAnalysis,
    },
    {
      id: "analytics",
      label: "Deep Analytics",
      icon: BarChart3,
      disabled: !hasAnalysis,
    },
    {
      id: "intake",
      label: "Evidence Intake",
      icon: UploadCloud,
    },
    {
      id: "notes",
      label: "Notes & Activity",
      icon: FolderOpen,
      badge: caseData.notes.length + caseData.activity.length,
    },
  ];

  return (
    <div className="min-h-[100dvh] pb-16">
      <TopNav breadcrumb={caseData.title} />

      <div className="mx-auto max-w-[1380px] space-y-6 px-4 py-6 md:px-8">
        {/* Back + Case Header */}
        <div className="space-y-3">
          <Link
            href="/cases"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-[hsl(var(--ink-muted))] hover:text-[hsl(var(--ink))]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            All cases
          </Link>

          <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2.5 text-xs">
                <span
                  className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${
                    caseData.status === "open"
                      ? "bg-[hsl(var(--accent)/0.14)] text-[hsl(var(--accent))]"
                      : "bg-[hsl(var(--surface-muted))] text-[hsl(var(--ink-muted))]"
                  }`}
                >
                  {caseData.status}
                </span>
                <span className="font-data text-[hsl(var(--ink-muted))]">
                  opened {formatDateTime(caseData.createdAt)}
                </span>
                {caseData.evidenceSourceLabel ? (
                  <span className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-2 py-0.5 text-[11px] text-[hsl(var(--ink-muted))]">
                    Source: {caseData.evidenceSourceLabel}
                  </span>
                ) : null}
              </div>

              {editing ? (
                <div className="panel mt-3 space-y-2 p-4">
                  <input
                    type="text"
                    value={editTitle}
                    onChange={(e) => setEditTitle(e.target.value)}
                    className="w-full rounded border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-3 py-1.5 text-sm font-bold"
                  />
                  <textarea
                    rows={2}
                    value={editDesc}
                    onChange={(e) => setEditDesc(e.target.value)}
                    className="w-full rounded border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-3 py-1.5 text-xs"
                  />
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => updateMut.mutate({ title: editTitle, description: editDesc })}
                      className="rounded bg-[hsl(var(--accent))] px-3 py-1 text-xs font-semibold text-white"
                    >
                      Save
                    </button>
                    <button
                      type="button"
                      onClick={() => setEditing(false)}
                      className="rounded border border-[hsl(var(--border))] px-3 py-1 text-xs"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              ) : (
                <>
                  <h1 className="font-display mt-1.5 text-2xl font-bold tracking-tight sm:text-3xl">
                    {caseData.title}
                  </h1>
                  {caseData.description ? (
                    <p className="mt-1 max-w-3xl text-xs leading-relaxed text-[hsl(var(--ink-muted))] sm:text-sm">
                      {caseData.description}
                    </p>
                  ) : null}
                </>
              )}
            </div>

            {/* Action bar matching screenshot */}
            <div className="flex flex-wrap items-center gap-2">
              <a
                href={api.exportUrl(caseData.id, "markdown")}
                download
                className="inline-flex items-center gap-1.5 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-3 py-1.5 text-xs font-medium hover:bg-[hsl(var(--surface-muted))]"
              >
                <FileText className="h-3.5 w-3.5" /> Markdown
              </a>
              <a
                href={api.exportUrl(caseData.id, "json")}
                download
                className="inline-flex items-center gap-1.5 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-3 py-1.5 text-xs font-medium hover:bg-[hsl(var(--surface-muted))]"
              >
                <Download className="h-3.5 w-3.5" /> JSON
              </a>
              <a
                href={api.exportUrl(caseData.id, "html")}
                download
                className="inline-flex items-center gap-1.5 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-3 py-1.5 text-xs font-medium hover:bg-[hsl(var(--surface-muted))]"
              >
                <FileCode className="h-3.5 w-3.5" /> HTML Dossier
              </a>
              {!isDemo ? (
                <>
                  <button
                    type="button"
                    onClick={() => setEditing((e) => !e)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-3 py-1.5 text-xs font-medium hover:bg-[hsl(var(--surface-muted))]"
                  >
                    <Edit3 className="h-3.5 w-3.5" /> Edit
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      updateMut.mutate({ status: caseData.status === "open" ? "closed" : "open" })
                    }
                    className="inline-flex items-center gap-1.5 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-3 py-1.5 text-xs font-medium hover:bg-[hsl(var(--surface-muted))]"
                  >
                    {caseData.status === "open" ? (
                      <>
                        <Lock className="h-3.5 w-3.5" /> Close
                      </>
                    ) : (
                      <>
                        <Unlock className="h-3.5 w-3.5" /> Reopen
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      if (confirm(`Delete case "${caseData.title}"?`)) deleteMut.mutate();
                    }}
                    className="inline-flex items-center gap-1.5 rounded-md border border-red-600/30 bg-[hsl(var(--surface))] px-3 py-1.5 text-xs font-medium text-red-600 hover:bg-red-600/10 dark:text-red-400"
                  >
                    <Trash2 className="h-3.5 w-3.5" /> Delete
                  </button>
                </>
              ) : null}
            </div>
          </div>
        </div>

        {/* Sub-navigation Tabs */}
        <div className="flex flex-wrap gap-1 border-b border-[hsl(var(--border))]">
          {tabs.map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                disabled={t.disabled}
                onClick={() => setTab(t.id)}
                className={`inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-xs font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${
                  active
                    ? "border-[hsl(var(--accent))] text-[hsl(var(--ink))]"
                    : "border-transparent text-[hsl(var(--ink-muted))] hover:text-[hsl(var(--ink))]"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {t.label}
                {t.badge !== undefined ? (
                  <span className="font-data rounded-full bg-[hsl(var(--surface-muted))] px-1.5 py-0.5 text-[10px]">
                    {t.badge}
                  </span>
                ) : null}
              </button>
            );
          })}
        </div>

        {/* Active View */}
        {tab === "intake" ? (
          <EvidenceIntake
            caseData={caseData}
            onAnalysisComplete={(updated) => {
              setUpdatedCase(updated);
              setTab("ledger");
            }}
          />
        ) : null}

        {tab === "ledger" && hasAnalysis ? (
          <RankedLedger
            caseData={caseData}
            onSelectTx={(tx) => setSelectedTx(tx)}
            onCaseUpdated={setUpdatedCase}
          />
        ) : null}

        {tab === "graph" && hasAnalysis ? (
          <RelationshipGraph
            caseData={caseData}
            onInspectTx={(tx) => setSelectedTx(tx)}
          />
        ) : null}

        {tab === "analytics" && hasAnalysis ? (
          <DeepAnalytics
            caseData={caseData}
            onSelectTx={(tx) => setSelectedTx(tx)}
          />
        ) : null}

        {tab === "notes" ? (
          <CaseDossier
            caseData={caseData}
            onCaseUpdated={setUpdatedCase}
            onSelectTx={(tx) => setSelectedTx(tx)}
          />
        ) : null}
      </div>

      {/* SHAP + Origin + Analyst Review Drawer */}
      {selectedTx ? (
        <TxInspectorDrawer
          caseId={caseData.id}
          tx={selectedTx}
          review={caseData.reviews.find((r) => r.txId === selectedTx.txId)}
          onClose={() => setSelectedTx(null)}
          onSaved={setUpdatedCase}
        />
      ) : null}
    </div>
  );
}
