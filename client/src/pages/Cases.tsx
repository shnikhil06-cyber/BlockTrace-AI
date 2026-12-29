import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  ArrowRight,
  Database,
  FolderPlus,
  Loader2,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { useState } from "react";
import { Link, useLocation } from "wouter";
import { TopNav } from "@/components/Brand";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/forensics";

export default function Cases() {
  const [, setLocation] = useLocation();
  const queryClient = useQueryClient();
  const [showForm, setShowForm] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [investigator, setInvestigator] = useState("Lead Forensic Analyst");
  const [organization, setOrganization] = useState("Tech Titans Cybercrime Lab");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const { data: overview } = useQuery({
    queryKey: ["overview"],
    queryFn: api.getOverview,
  });

  const { data: cases = [], isLoading } = useQuery({
    queryKey: ["cases"],
    queryFn: api.listCases,
  });

  const createMut = useMutation({
    mutationFn: () => api.createCase({ title, description, investigator, organization }),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ["cases"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
      setShowForm(false);
      setTitle("");
      setDescription("");
      setLocation(`/cases/${created.id}`);
    },
    onError: (e: Error) => setErrorMsg(e.message),
  });

  const benchmarkMut = useMutation({
    mutationFn: async () => {
      const c = await api.createCase({
        title: `1,000-Tx Forensic Benchmark (${new Date().toLocaleTimeString()})`,
        description:
          "1,000 Bitcoin transactions correlated with 3,094 multi-hop P2P network observations across benign, CoinJoin, UTXO sweep, peeling chain, dusting, and Tor relay archetypes.",
        investigator,
        organization,
      });
      await api.analyzeCase(c.id, { mode: "benchmark", contamination: 0.08 });
      return c;
    },
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ["cases"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
      setLocation(`/cases/${created.id}`);
    },
    onError: (e: Error) => setErrorMsg(e.message),
  });

  const deleteMut = useMutation({
    mutationFn: api.deleteCase,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["cases"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  return (
    <div className="min-h-[100dvh]">
      <TopNav />

      <main className="mx-auto max-w-[1380px] space-y-6 px-4 py-8 md:px-8">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="eyebrow">Investigation Workspace</div>
            <h1 className="font-display mt-1 text-2xl font-bold sm:text-3xl">Forensic Cases</h1>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={benchmarkMut.isPending}
              onClick={() => benchmarkMut.mutate()}
              className="inline-flex items-center gap-2 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-3.5 py-2 text-xs font-semibold hover:bg-[hsl(var(--surface-muted))] disabled:opacity-50"
            >
              {benchmarkMut.isPending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Database className="h-4 w-4 text-[hsl(var(--accent))]" />
              )}
              Quick 1,000-Tx Benchmark Case
            </button>
            <button
              type="button"
              onClick={() => setShowForm((s) => !s)}
              className="inline-flex items-center gap-2 rounded-md bg-[hsl(var(--accent))] px-4 py-2 text-xs font-semibold text-white shadow-xs hover:opacity-90"
            >
              <FolderPlus className="h-4 w-4" />
              New investigation case
            </button>
          </div>
        </div>

        {errorMsg ? (
          <div className="rounded-lg border border-red-600/35 bg-red-600/10 px-4 py-3 text-xs text-red-700 dark:text-red-300">
            {errorMsg}
          </div>
        ) : null}

        {/* Create Case Panel */}
        {showForm ? (
          <div className="panel p-5 sm:p-6">
            <h2 className="font-display text-base font-bold">Open New Investigation Case</h2>
            <div className="mt-4 grid gap-4 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <label className="eyebrow mb-1 block">Case Title</label>
                <input
                  type="text"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="e.g. Ransomware Exit Cluster — Apr 2026"
                  className="w-full rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-3 py-2 text-sm focus:border-[hsl(var(--accent))] focus:outline-none"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="eyebrow mb-1 block">Scope &amp; Hypothesis</label>
                <textarea
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Describe the target addresses, timeframe, or evidence datasets…"
                  className="w-full rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-3 py-2 text-sm focus:border-[hsl(var(--accent))] focus:outline-none"
                />
              </div>
              <div>
                <label className="eyebrow mb-1 block">Lead Investigator</label>
                <input
                  type="text"
                  value={investigator}
                  onChange={(e) => setInvestigator(e.target.value)}
                  className="w-full rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="eyebrow mb-1 block">Organization</label>
                <input
                  type="text"
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  className="w-full rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--bg))] px-3 py-2 text-sm"
                />
              </div>
            </div>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowForm(false)}
                className="rounded-md border border-[hsl(var(--border))] px-4 py-2 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!title.trim() || createMut.isPending}
                onClick={() => createMut.mutate()}
                className="inline-flex items-center gap-1.5 rounded-md bg-[hsl(var(--accent))] px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
              >
                {createMut.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
                Create Case
              </button>
            </div>
          </div>
        ) : null}

        {/* KPIs */}
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
          <div className="panel p-4">
            <div className="eyebrow">Total Cases</div>
            <div className="font-data mt-1 text-2xl font-bold">{overview?.cases ?? 0}</div>
            <div className="mt-0.5 text-xs text-[hsl(var(--ink-muted))]">{overview?.openCases ?? 0} open</div>
          </div>
          <div className="panel p-4">
            <div className="eyebrow">Analyzed Txs</div>
            <div className="font-data mt-1 text-2xl font-bold">{(overview?.transactions ?? 0).toLocaleString()}</div>
          </div>
          <div className="panel p-4">
            <div className="eyebrow">Flagged Anomalies</div>
            <div className="font-data mt-1 text-2xl font-bold text-red-600 dark:text-red-400">
              {(overview?.anomalies ?? 0).toLocaleString()}
            </div>
          </div>
          <div className="panel p-4">
            <div className="eyebrow">Reviewed Alerts</div>
            <div className="font-data mt-1 text-2xl font-bold">{overview?.reviewed ?? 0}</div>
          </div>
          <div className="panel p-4 col-span-2 lg:col-span-1">
            <div className="eyebrow">Bookmarked Evidence</div>
            <div className="font-data mt-1 text-2xl font-bold text-[hsl(var(--accent))]">
              {overview?.bookmarked ?? 0}
            </div>
          </div>
        </div>

        <div className="grid gap-6 lg:grid-cols-[1fr_340px]">
          {/* Cases List */}
          <div className="space-y-3">
            {isLoading ? (
              <div className="panel flex items-center justify-center py-12 text-xs text-[hsl(var(--ink-muted))]">
                <Loader2 className="mr-2 h-4 w-4 animate-spin" /> Loading cases…
              </div>
            ) : cases.length === 0 ? (
              <div className="panel p-10 text-center">
                <ShieldAlert className="mx-auto h-8 w-8 text-[hsl(var(--accent))]" />
                <h3 className="font-display mt-3 text-lg font-bold">No saved cases yet</h3>
                <p className="mx-auto mt-1 max-w-md text-xs text-[hsl(var(--ink-muted))]">
                  Create a new investigation case to upload Bitcoin CSV/JSON datasets, launch the 1,000-Tx benchmark, or explore the public Demo workbench.
                </p>
                <div className="mt-5 flex flex-wrap justify-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => setShowForm(true)}
                    className="rounded-md bg-[hsl(var(--accent))] px-4 py-2 text-xs font-semibold text-white"
                  >
                    Create First Case
                  </button>
                  <Link
                    href="/demo"
                    className="rounded-md border border-[hsl(var(--border))] px-4 py-2 text-xs font-semibold"
                  >
                    Open Interactive Demo
                  </Link>
                </div>
              </div>
            ) : (
              cases.map((c) => (
                <div
                  key={c.id}
                  className="panel flex flex-col justify-between gap-4 p-5 transition-colors hover:border-[hsl(var(--ink-muted)/0.6)] sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${
                          c.status === "open"
                            ? "bg-[hsl(var(--accent)/0.14)] text-[hsl(var(--accent))]"
                            : "bg-[hsl(var(--surface-muted))] text-[hsl(var(--ink-muted))]"
                        }`}
                      >
                        {c.status}
                      </span>
                      <span className="font-data text-[11px] text-[hsl(var(--ink-muted))]">
                        updated {formatDateTime(c.updatedAt)}
                      </span>
                    </div>
                    <Link
                      href={`/cases/${c.id}`}
                      className="font-display mt-1.5 block truncate text-lg font-bold text-[hsl(var(--ink))] hover:text-[hsl(var(--accent))]"
                    >
                      {c.title}
                    </Link>
                    {c.description ? (
                      <p className="mt-0.5 line-clamp-2 text-xs text-[hsl(var(--ink-muted))]">{c.description}</p>
                    ) : null}
                    <div className="font-data mt-2.5 flex flex-wrap gap-3 text-[11px] text-[hsl(var(--ink-muted))]">
                      <span>{c.transactionCount.toLocaleString()} txs</span>
                      <span>{c.anomalyCount} anomalies</span>
                      <span>{c.correlationRatePct.toFixed(0)}% P2P match</span>
                      <span>{c.reviewedCount} reviewed</span>
                      <span>{c.bookmarkedCount} bookmarked</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        if (confirm(`Delete case "${c.title}"?`)) {
                          deleteMut.mutate(c.id);
                        }
                      }}
                      title="Delete case"
                      className="rounded-md border border-[hsl(var(--border))] p-2 text-[hsl(var(--ink-muted))] hover:border-red-600/40 hover:text-red-600"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                    <Link
                      href={`/cases/${c.id}`}
                      className="inline-flex items-center gap-1.5 rounded-md bg-[hsl(var(--ink))] px-3.5 py-2 text-xs font-semibold text-[hsl(var(--surface))] hover:opacity-90"
                    >
                      Open
                      <ArrowRight className="h-3.5 w-3.5" />
                    </Link>
                  </div>
                </div>
              ))
            )}
          </div>

          {/* Recent Activity */}
          <aside className="panel h-fit p-5">
            <div className="eyebrow mb-3 flex items-center gap-1.5">
              <Activity className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
              Recent Case Activity
            </div>
            {overview?.activity?.length ? (
              <div className="max-h-[460px] space-y-3 overflow-y-auto pr-1">
                {overview.activity.map((a, idx) => (
                  <div key={idx} className="border-l-2 border-[hsl(var(--border))] pl-3 text-xs">
                    <div className="font-data text-[10px] text-[hsl(var(--ink-muted))]">{formatDateTime(a.at)}</div>
                    {a.caseTitle ? (
                      <Link href={`/cases/${a.caseId}`} className="font-semibold text-[hsl(var(--accent))] hover:underline">
                        {a.caseTitle}
                      </Link>
                    ) : null}
                    <div className="text-[hsl(var(--ink))]">{a.text}</div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-[hsl(var(--ink-muted))]">No recorded case events yet.</p>
            )}
          </aside>
        </div>
      </main>
    </div>
  );
}
