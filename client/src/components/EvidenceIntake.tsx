import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Download,
  FileUp,
  FlaskConical,
  Loader2,
  ShieldCheck,
  X,
} from "lucide-react";
import { useState, type DragEvent } from "react";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/forensics";
import type { CaseRecord } from "@/lib/types";

interface FileSlot {
  name: string;
  size: number;
  text: string;
  format: "csv" | "json";
}

function FileDropZone({
  label,
  hint,
  slot,
  onPick,
  onClear,
  onError,
}: {
  label: string;
  hint: string;
  slot: FileSlot | null;
  onPick: (s: FileSlot) => void;
  onClear: () => void;
  onError: (msg: string) => void;
}) {
  const [dragging, setDragging] = useState(false);

  const handleFile = async (f: File | undefined) => {
    if (!f) return;
    const lower = f.name.toLowerCase();
    if (!lower.endsWith(".csv") && !lower.endsWith(".json") && !lower.endsWith(".ndjson") && !lower.endsWith(".txt")) {
      onError(`"${f.name}" is not a CSV or JSON file. Upload .csv or .json evidence exports.`);
      return;
    }
    const text = await f.text();
    if (text.startsWith("PK\x03\x04") || text.slice(0, 1024).includes("\x00")) {
      onError(`"${f.name}" appears to be binary/compressed rather than UTF-8 CSV or JSON.`);
      return;
    }
    const trimmed = text.trim();
    const format: "csv" | "json" =
      lower.endsWith(".json") || lower.endsWith(".ndjson") || trimmed.startsWith("[") || trimmed.startsWith("{")
        ? "json"
        : "csv";
    onPick({ name: f.name, size: f.size, text, format });
  };

  const onDrop = (e: DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    setDragging(false);
    void handleFile(e.dataTransfer.files?.[0]);
  };

  return (
    <div className="flex-1">
      <div className="eyebrow mb-1.5">{label}</div>
      {slot ? (
        <div className="flex items-center gap-3 rounded-lg border border-emerald-600/35 bg-emerald-600/8 px-3.5 py-3 text-sm">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
          <div className="min-w-0 flex-1">
            <div className="truncate font-medium text-[hsl(var(--ink))]">{slot.name}</div>
            <div className="font-data text-xs text-[hsl(var(--ink-muted))]">
              {slot.format.toUpperCase()} · {formatBytes(slot.size)} · ready for analysis
            </div>
          </div>
          <button
            type="button"
            onClick={onClear}
            className="rounded p-1 text-[hsl(var(--ink-muted))] hover:bg-[hsl(var(--surface-muted))] hover:text-[hsl(var(--ink))]"
            title="Remove file"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      ) : (
        <label
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={onDrop}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-4 py-5 text-center transition-colors ${
            dragging
              ? "border-[hsl(var(--accent))] bg-[hsl(var(--accent)/0.07)]"
              : "border-[hsl(var(--border))] bg-[hsl(var(--surface-muted)/0.45)] hover:border-[hsl(var(--ink-muted))]"
          }`}
        >
          <FileUp className="mb-1.5 h-5 w-5 text-[hsl(var(--ink-muted))]" />
          <span className="text-sm font-medium text-[hsl(var(--ink))]">Drop or choose .csv / .json</span>
          <span className="mt-0.5 text-xs text-[hsl(var(--ink-muted))]">{hint}</span>
          <input
            type="file"
            accept=".csv,.json,.ndjson,.txt"
            className="hidden"
            onChange={(e) => {
              void handleFile(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
        </label>
      )}
    </div>
  );
}

export function EvidenceIntake({
  caseData,
  onAnalysisComplete,
}: {
  caseData: CaseRecord;
  onAnalysisComplete: (updated: CaseRecord) => void;
}) {
  const queryClient = useQueryClient();
  const [txSlot, setTxSlot] = useState<FileSlot | null>(null);
  const [netSlot, setNetSlot] = useState<FileSlot | null>(null);
  const [contamination, setContamination] = useState(0.08);
  const [confirmed, setConfirmed] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [confirmReplace, setConfirmReplace] = useState<{
    mode: "upload" | "demo" | "benchmark";
  } | null>(null);

  const { data: samplesData } = useQuery({
    queryKey: ["samples"],
    queryFn: api.listSamples,
  });

  const analyzeMut = useMutation({
    mutationFn: (vars: { mode: "upload" | "demo" | "benchmark" }) => {
      if (vars.mode === "upload") {
        return api.analyzeCase(caseData.id, {
          mode: "upload",
          transactions: txSlot?.text,
          networkLogs: netSlot?.text,
          format: txSlot?.format ?? "auto",
          networkFormat: netSlot?.format ?? "auto",
          contamination,
          sourceLabel: netSlot ? `${txSlot?.name} + ${netSlot.name}` : txSlot?.name,
        });
      }
      return api.analyzeCase(caseData.id, {
        mode: vars.mode,
        contamination,
      });
    },
    onSuccess: (updated) => {
      setErrorMsg(null);
      setTxSlot(null);
      setNetSlot(null);
      setConfirmReplace(null);
      queryClient.invalidateQueries({ queryKey: ["cases"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
      onAnalysisComplete(updated);
    },
    onError: (err: Error) => {
      setErrorMsg(err.message);
      setConfirmReplace(null);
    },
  });

  const triggerRun = (mode: "upload" | "demo" | "benchmark") => {
    setErrorMsg(null);
    if (mode === "upload" && !txSlot) {
      setErrorMsg("Please attach a Bitcoin transactions CSV or JSON file first.");
      return;
    }
    if (!confirmed) {
      setErrorMsg("Please confirm local evidence processing before running the pipeline.");
      return;
    }
    if (caseData.analysis) {
      setConfirmReplace({ mode });
      return;
    }
    analyzeMut.mutate({ mode });
  };

  const validation = caseData.analysis?.validation;

  return (
    <div className="space-y-6">
      {errorMsg ? (
        <div className="flex items-start gap-3 rounded-lg border border-red-600/35 bg-red-600/10 px-4 py-3 text-sm text-red-700 dark:text-red-300">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <div className="flex-1">
            <div className="font-semibold">Analysis rejected</div>
            <div className="mt-0.5 text-xs opacity-90">{errorMsg}</div>
          </div>
          <button type="button" onClick={() => setErrorMsg(null)} className="opacity-70 hover:opacity-100">
            <X className="h-4 w-4" />
          </button>
        </div>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-[1fr_340px]">
        <div className="panel p-5 sm:p-6">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div>
              <h3 className="font-display text-lg font-bold">Evidence intake</h3>
              <p className="mt-0.5 text-xs text-[hsl(var(--ink-muted))]">
                Correlate on-chain transactions with P2P network observations via Isolation Forest + SHAP.
              </p>
            </div>
            {caseData.analysis ? (
              <span className="text-xs font-medium text-orange-600 dark:text-orange-400">
                Re-analysis replaces current scores &amp; alert reviews
              </span>
            ) : null}
          </div>

          <div className="mt-5 flex flex-col gap-4 md:flex-row">
            <FileDropZone
              label="Transactions (required)"
              hint="CSV or JSON (any row count)"
              slot={txSlot}
              onPick={(s) => {
                setErrorMsg(null);
                setTxSlot(s);
              }}
              onClear={() => setTxSlot(null)}
              onError={setErrorMsg}
            />
            <FileDropZone
              label="Network observations (optional)"
              hint="CSV or JSON (links by tx_id)"
              slot={netSlot}
              onPick={(s) => {
                setErrorMsg(null);
                setNetSlot(s);
              }}
              onClear={() => setNetSlot(null)}
              onError={setErrorMsg}
            />
          </div>

          <div className="mt-5">
            <div className="flex items-center justify-between">
              <span className="eyebrow">Expected anomaly share (contamination)</span>
              <span className="font-data text-sm font-semibold">{(contamination * 100).toFixed(0)}%</span>
            </div>
            <input
              type="range"
              min={0.01}
              max={0.3}
              step={0.01}
              value={contamination}
              onChange={(e) => setContamination(Number(e.target.value))}
              className="mt-2 w-full accent-[hsl(var(--accent))]"
            />
            <p className="mt-1 text-xs text-[hsl(var(--ink-muted))]">
              Isolation Forest contamination threshold. Higher values flag a broader share of tail deviations; feature rankings remain consistent.
            </p>
          </div>

          <label className="panel-muted mt-4 flex cursor-pointer items-start gap-2.5 px-3.5 py-2.5 text-xs text-[hsl(var(--ink-muted))]">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              className="mt-0.5 accent-[hsl(var(--accent))]"
            />
            <span>
              I confirm processing this evidence locally in the BlockTrace Python ML node. Raw upload payloads are parsed transiently; scored results, SHA-256 fingerprint, and analyst reviews are saved to this case.
            </span>
          </label>

          <div className="mt-5 flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={analyzeMut.isPending}
              onClick={() => triggerRun("upload")}
              className="inline-flex items-center gap-2 rounded-md bg-[hsl(var(--accent))] px-4 py-2 text-sm font-semibold text-[hsl(var(--accent-ink))] shadow-xs transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              {analyzeMut.isPending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ShieldCheck className="h-4 w-4" />
              )}
              Analyze evidence
            </button>

            <button
              type="button"
              disabled={analyzeMut.isPending}
              onClick={() => triggerRun("benchmark")}
              className="inline-flex items-center gap-2 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-3.5 py-2 text-sm font-medium text-[hsl(var(--ink))] transition-colors hover:bg-[hsl(var(--surface-muted))] disabled:opacity-50"
            >
              <Database className="h-4 w-4 text-[hsl(var(--accent))]" />
              Load 1,000-tx benchmark
            </button>

            <button
              type="button"
              disabled={analyzeMut.isPending}
              onClick={() => triggerRun("demo")}
              className="inline-flex items-center gap-2 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-3.5 py-2 text-sm font-medium text-[hsl(var(--ink))] transition-colors hover:bg-[hsl(var(--surface-muted))] disabled:opacity-50"
            >
              <FlaskConical className="h-4 w-4 text-[hsl(var(--ink-muted))]" />
              Load synthetic dataset
            </button>
          </div>

          {confirmReplace ? (
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-orange-600/35 bg-orange-600/10 px-4 py-3 text-xs">
              <span>
                Replace current case analysis and clear existing transaction reviews?
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmReplace(null)}
                  className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-2.5 py-1 font-medium"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={analyzeMut.isPending}
                  onClick={() => analyzeMut.mutate(confirmReplace)}
                  className="rounded bg-[hsl(var(--accent))] px-2.5 py-1 font-semibold text-white"
                >
                  {analyzeMut.isPending ? "Running…" : "Confirm re-analysis"}
                </button>
              </div>
            </div>
          ) : null}

          {validation ? (
            <div className="mt-6 border-t border-[hsl(var(--border))] pt-5">
              <div className="eyebrow mb-3">Latest ingestion &amp; linkage validation</div>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="panel-muted p-3">
                  <div className="text-[11px] text-[hsl(var(--ink-muted))]">Transactions</div>
                  <div className="font-data mt-0.5 text-lg font-bold">{validation.txCount.toLocaleString()}</div>
                </div>
                <div className="panel-muted p-3">
                  <div className="text-[11px] text-[hsl(var(--ink-muted))]">P2P Logs</div>
                  <div className="font-data mt-0.5 text-lg font-bold">{validation.netLogCount.toLocaleString()}</div>
                </div>
                <div className="panel-muted p-3">
                  <div className="text-[11px] text-[hsl(var(--ink-muted))]">Correlation Match</div>
                  <div className="font-data mt-0.5 text-lg font-bold text-emerald-600 dark:text-emerald-400">
                    {validation.coveragePercentage.toFixed(1)}%
                  </div>
                </div>
                <div className="panel-muted p-3">
                  <div className="text-[11px] text-[hsl(var(--ink-muted))]">Time Span</div>
                  <div className="font-data mt-0.5 text-lg font-bold">{validation.temporalSpanHours.toFixed(1)}h</div>
                </div>
              </div>
              {validation.warnings.length > 0 ? (
                <ul className="mt-3 space-y-1 text-xs text-amber-700 dark:text-amber-300">
                  {validation.warnings.map((w, i) => (
                    <li key={i}>• {w}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : null}
        </div>

        <aside className="space-y-4">
          <div className="panel p-5">
            <h3 className="font-display text-base font-bold">Format guide</h3>
            <div className="mt-3 space-y-3 text-xs">
              <div>
                <div className="eyebrow mb-1">Transactions CSV header</div>
                <code className="font-data block break-all rounded bg-[hsl(var(--surface-muted))] p-2 text-[11px]">
                  tx_id,timestamp,amount_btc,fee_sats,size_bytes,input_count,output_count,sender,receiver
                </code>
                <p className="mt-1 text-[11px] text-[hsl(var(--ink-muted))]">
                  Also accepts <code className="font-data">fee_btc</code>, <code className="font-data">size_vbytes</code>,{" "}
                  <code className="font-data">sender_addresses</code>, <code className="font-data">receiver_addresses</code>,{" "}
                  <code className="font-data">fee_rate_sat_vb</code>, and pipe-delimited multi-address cells.
                </p>
              </div>
              <div>
                <div className="eyebrow mb-1">Network CSV header</div>
                <code className="font-data block break-all rounded bg-[hsl(var(--surface-muted))] p-2 text-[11px]">
                  tx_id,peer_ip,seen_ts,asn,country,latency_ms,event_type,is_tor,is_vpn
                </code>
                <p className="mt-1 text-[11px] text-[hsl(var(--ink-muted))]">
                  Also accepts <code className="font-data">ip_address</code>,{" "}
                  <code className="font-data">timestamp_observed</code>, <code className="font-data">as_number</code>, and{" "}
                  <code className="font-data">0x</code>/truncated hash prefixes.
                </p>
              </div>
              <div>
                <div className="eyebrow mb-1">JSON format</div>
                <code className="font-data block break-all rounded bg-[hsl(var(--surface-muted))] p-2 text-[11px]">
                  {`[{"tx_id":"a1f…","amount_btc":0.42,…}]`}
                </code>
              </div>
            </div>
          </div>

          {samplesData?.files?.length ? (
            <div className="panel p-5">
              <div className="eyebrow mb-2">Downloadable test datasets</div>
              <div className="space-y-2">
                {samplesData.files.map((f) => (
                  <a
                    key={f.filename}
                    href={f.downloadUrl}
                    download={f.filename}
                    className="flex items-center justify-between gap-2 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface-muted)/0.5)] px-3 py-2 text-xs transition-colors hover:bg-[hsl(var(--surface-muted))]"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-semibold text-[hsl(var(--ink))]">{f.filename}</div>
                      <div className="text-[11px] text-[hsl(var(--ink-muted))]">
                        {f.rows} · {formatBytes(f.sizeBytes)}
                      </div>
                    </div>
                    <Download className="h-3.5 w-3.5 shrink-0 text-[hsl(var(--accent))]" />
                  </a>
                ))}
              </div>
            </div>
          ) : null}
        </aside>
      </div>
    </div>
  );
}
