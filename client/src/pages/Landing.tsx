import { ArrowRight, FlaskConical, FolderKanban, GitBranch, Microscope, ShieldCheck } from "lucide-react";
import { Link } from "wouter";
import { TopNav } from "@/components/Brand";

const STEPS = [
  [
    "01",
    "Open a case",
    "Define title, scope, and investigator notes. Cases persist locally in SQLite across sessions.",
  ],
  [
    "02",
    "Submit evidence",
    "Upload Bitcoin transactions (CSV or JSON) with optional P2P network telemetry logs. Any row count supported.",
  ],
  [
    "03",
    "Work the ranking",
    "Isolation Forest scores multivariate anomalies 0–100. Filter by tier, signature pattern, review state, or IP/ASN.",
  ],
  [
    "04",
    "Explain with SHAP",
    "Inspect signed TreeExplainer attributions, forensic rationale bullets, and hop-by-hop P2P relay timelines.",
  ],
  [
    "05",
    "Trace relationships",
    "Explore the NetworkX graph, auto-trace sequential peeling chains, and find shortest directed flow paths.",
  ],
  [
    "06",
    "Hand off a dossier",
    "Export a complete audit dossier as Standalone HTML, escaped Markdown, or machine-readable JSON.",
  ],
];

export default function Landing() {
  return (
    <div className="min-h-[100dvh] overflow-x-hidden">
      <TopNav />

      {/* Hero */}
      <section className="ledger-grid border-b border-[hsl(var(--border))]">
        <div className="mx-auto max-w-[1380px] px-4 py-16 md:px-8 md:py-24">
          <div className="max-w-3xl">
            <div className="inline-flex items-center gap-2 rounded-full border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-3 py-1 text-xs font-medium text-[hsl(var(--ink-muted))]">
              <ShieldCheck className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
              Cross-Source Bitcoin &amp; P2P Forensic Investigation Platform
            </div>
            <h1 className="font-display mt-5 text-4xl font-bold tracking-tight text-[hsl(var(--ink))] sm:text-5xl">
              Correlate on-chain Bitcoin flows with P2P network telemetry.
            </h1>
            <p className="mt-4 text-base leading-relaxed text-[hsl(var(--ink-muted))] sm:text-lg">
              BlockTrace AI links blockchain transaction datasets with peer-to-peer mempool observations, scores multivariate anomalies with Isolation Forest, explains every alert with SHAP attributions, and maps multi-modal graphs inside private local investigation cases.
            </p>

            <div className="mt-7 flex flex-wrap items-center gap-3">
              <Link
                href="/cases"
                className="inline-flex items-center gap-2 rounded-md bg-[hsl(var(--accent))] px-5 py-2.5 text-sm font-semibold text-white shadow-xs transition-opacity hover:opacity-90"
              >
                <FolderKanban className="h-4 w-4" />
                Open Case Workbench
                <ArrowRight className="h-4 w-4" />
              </Link>
              <Link
                href="/demo"
                className="inline-flex items-center gap-2 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-5 py-2.5 text-sm font-semibold text-[hsl(var(--ink))] transition-colors hover:bg-[hsl(var(--surface-muted))]"
              >
                <FlaskConical className="h-4 w-4 text-[hsl(var(--accent))]" />
                Explore Live Synthetic Demo
              </Link>
            </div>
          </div>

          <div className="mt-12 grid gap-4 sm:grid-cols-3">
            <div className="panel p-5">
              <Microscope className="h-5 w-5 text-[hsl(var(--accent))]" />
              <h3 className="font-display mt-3 text-base font-bold">Explainable AI (SHAP + Isolation Forest)</h3>
              <p className="mt-1.5 text-xs leading-relaxed text-[hsl(var(--ink-muted))]">
                20 joint on-chain and P2P features detect Peeling Chains, CoinJoin Mixers, Ransomware Fan-Outs, Dusting Attacks, and UTXO Sweeps with per-transaction SHAP waterfall drivers.
              </p>
            </div>
            <div className="panel p-5">
              <GitBranch className="h-5 w-5 text-[hsl(var(--accent))]" />
              <h3 className="font-display mt-3 text-base font-bold">NetworkX Graph &amp; Origin Tracing</h3>
              <p className="mt-1.5 text-xs leading-relaxed text-[hsl(var(--ink-muted))]">
                Interactive address–transaction–IP graphs with BFS shortest flow path discovery, automatic peeling chain tracing, and hop-by-hop mempool propagation timelines.
              </p>
            </div>
            <div className="panel p-5">
              <ShieldCheck className="h-5 w-5 text-[hsl(var(--accent))]" />
              <h3 className="font-display mt-3 text-base font-bold">Honest Forensic Guardrails</h3>
              <p className="mt-1.5 text-xs leading-relaxed text-[hsl(var(--ink-muted))]">
                Anomaly scores rank relative statistical deviation—not proof of crime. First-seen P2P relays reflect observation telemetry rather than definitive originator attribution.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* 6-step workflow */}
      <section className="mx-auto max-w-[1380px] px-4 py-16 md:px-8">
        <div className="eyebrow">Investigation workflow</div>
        <h2 className="font-display mt-1 text-2xl font-bold">From raw CSV/JSON exports to an auditable dossier.</h2>

        <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {STEPS.map(([num, title, desc]) => (
            <div key={num} className="panel p-5">
              <div className="font-data text-xs font-bold text-[hsl(var(--accent))]">{num}</div>
              <h3 className="font-display mt-1.5 text-base font-bold">{title}</h3>
              <p className="mt-1.5 text-xs leading-relaxed text-[hsl(var(--ink-muted))]">{desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Format specification */}
      <section className="mx-auto max-w-[1380px] px-4 pb-20 md:px-8">
        <div className="panel grid overflow-hidden md:grid-cols-2">
          <div className="p-7 sm:p-8">
            <div className="eyebrow">Evidence formats</div>
            <h3 className="font-display mt-2 text-2xl font-bold">Bring what your forensic tools already export.</h3>
            <p className="mt-3 text-sm leading-relaxed text-[hsl(var(--ink-muted))]">
              Upload CSV with headers or JSON/NDJSON arrays of any size. Network observations link to transactions via normalized <code className="font-data text-[hsl(var(--ink))]">tx_id</code> (supporting <code className="font-data">0x</code> prefixes and truncated prefix remapping).
            </p>
          </div>
          <div className="space-y-4 bg-[hsl(var(--surface-muted)/0.65)] p-7 sm:p-8">
            <div>
              <div className="eyebrow mb-1">Transactions CSV / JSON</div>
              <code className="font-data block break-all text-xs">
                tx_id,timestamp,amount_btc,fee_sats,size_bytes,input_count,output_count,sender,receiver
              </code>
            </div>
            <div>
              <div className="eyebrow mb-1">P2P Network Logs CSV / JSON</div>
              <code className="font-data block break-all text-xs">
                tx_id,peer_ip,seen_ts,asn,country,latency_ms,event_type,is_tor,is_vpn
              </code>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
