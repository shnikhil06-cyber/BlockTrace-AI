import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Router, type Request, type Response } from "express";
import { z } from "zod";
import { InputError, runPythonAnalysis } from "../analysis.js";
import {
  PROJECT_ROOT,
  deleteCaseById,
  getCaseById,
  listCases,
  saveCase,
} from "../db.js";
import { buildHtmlReport, buildMarkdownReport } from "../exporter.js";
import type { CaseRecord, CaseReview } from "../types.js";

const router = Router();

const nowIso = () => new Date().toISOString();

const CreateCaseSchema = z.object({
  title: z.string().trim().min(1, "Title is required").max(160),
  description: z.string().max(4000).optional().default(""),
  investigator: z.string().trim().max(120).optional().default("Lead Forensic Analyst"),
  organization: z.string().trim().max(120).optional().default("BlockTrace Lab"),
});

const UpdateCaseSchema = z.object({
  title: z.string().trim().min(1).max(160).optional(),
  description: z.string().max(4000).optional(),
  status: z.enum(["open", "closed"]).optional(),
  investigator: z.string().trim().min(1).max(120).optional(),
  organization: z.string().trim().min(1).max(120).optional(),
  note: z.string().trim().min(1).max(4000).optional(),
});

const AnalyzeSchema = z.object({
  mode: z.enum(["upload", "demo", "benchmark"]).optional().default("upload"),
  demo: z.boolean().optional(),
  transactions: z.string().optional(),
  networkLogs: z.string().optional(),
  format: z.enum(["csv", "json", "auto"]).optional().default("auto"),
  networkFormat: z.enum(["csv", "json", "auto"]).optional().default("auto"),
  contamination: z.number().min(0.01).max(0.3).optional().default(0.08),
  sourceLabel: z.string().max(240).optional(),
});

const ReviewSchema = z.object({
  txId: z.string().min(1),
  status: z.enum(["unreviewed", "investigating", "dismissed", "escalated"]),
  note: z.string().max(4000).optional().default(""),
  bookmarked: z.boolean().optional().default(false),
});

const asyncHandler =
  (fn: (req: Request, res: Response) => Promise<void>) =>
  (req: Request, res: Response, next: (err?: unknown) => void) => {
    Promise.resolve(fn(req, res)).catch(next);
  };

function addActivity(rec: CaseRecord, text: string): void {
  const ts = nowIso();
  rec.updatedAt = ts;
  rec.activity.unshift({ text, at: ts });
  if (rec.activity.length > 200) rec.activity.length = 200;
}

function summarizeCase(c: CaseRecord) {
  return {
    id: c.id,
    title: c.title,
    description: c.description,
    status: c.status,
    investigator: c.investigator,
    organization: c.organization,
    createdAt: c.createdAt,
    updatedAt: c.updatedAt,
    evidenceFingerprint: c.evidenceFingerprint,
    evidenceSourceLabel: c.evidenceSourceLabel,
    transactionCount: c.analysis?.transactionCount ?? 0,
    anomalyCount: c.analysis?.anomalyCount ?? 0,
    criticalCount: c.analysis?.telemetry?.criticalCount ?? 0,
    correlationRatePct: c.analysis?.telemetry?.correlationRatePct ?? 0,
    reviewedCount: c.reviews.filter((r) => r.status !== "unreviewed").length,
    bookmarkedCount: c.reviews.filter((r) => r.bookmarked).length,
    noteCount: c.notes.length,
  };
}

let demoCaseCache: CaseRecord | null = null;
let demoLoading: Promise<CaseRecord> | null = null;

async function getOrCreateDemoCase(): Promise<CaseRecord> {
  if (demoCaseCache) return demoCaseCache;
  if (!demoLoading) {
    demoLoading = (async () => {
      const analysis = await runPythonAnalysis({ mode: "demo", contamination: 0.08 });
      const ts = nowIso();
      demoCaseCache = {
        id: "demo",
        title: "Synthetic Bitcoin Investigation (Demo)",
        description:
          "Public synthetic benchmark featuring peeling chains, ransomware fan-out, CoinJoin mixing, dusting attacks, and Tor P2P telemetry.",
        status: "open",
        investigator: "Demo Forensic Analyst",
        organization: "BlockTrace AI Sandbox",
        createdAt: ts,
        updatedAt: ts,
        evidenceSourceLabel: "Synthetic 120-tx + 360-log benchmark",
        evidenceFingerprint: crypto.createHash("sha256").update("blocktrace-synthetic-demo-v2").digest("hex"),
        reviews: [],
        notes: [
          {
            text: "Synthetic benchmark loaded. Inspect top CRITICAL alerts, SHAP attributions, and peeling chain paths.",
            at: ts,
          },
        ],
        activity: [{ text: "Synthetic investigation initialized", at: ts }],
        analysis,
      };
      return demoCaseCache;
    })().finally(() => {
      demoLoading = null;
    });
  }
  return demoLoading;
}

const SAMPLE_FILES: Record<string, { label: string; description: string; rows: string }> = {
  "transactions_1000.csv": {
    label: "1,000 Bitcoin Transactions",
    description: "Realistic dataset with benign baseline, CoinJoin, UTXO sweeps, peeling chains, dusting, and darknet transfers.",
    rows: "1,000 rows",
  },
  "network_logs_1000.csv": {
    label: "3,094 P2P Network Logs",
    description: "Multi-hop mempool propagation telemetry aligned to transactions_1000.csv.",
    rows: "3,094 rows",
  },
  "sample_transactions_120.csv": {
    label: "120 Sample Transactions",
    description: "Lightweight transaction CSV for fast upload verification.",
    rows: "120 rows",
  },
  "sample_network_logs_120.csv": {
    label: "Sample Network Logs",
    description: "Matching P2P relay telemetry for sample_transactions_120.csv.",
    rows: "~370 rows",
  },
};

router.get("/healthz", (_req, res) => {
  res.json({ status: "ok", timestamp: nowIso() });
});

router.get("/samples", (_req, res) => {
  const sampleDir = path.join(PROJECT_ROOT, "data", "samples");
  const files = Object.entries(SAMPLE_FILES)
    .filter(([name]) => fs.existsSync(path.join(sampleDir, name)))
    .map(([name, meta]) => {
      const stat = fs.statSync(path.join(sampleDir, name));
      return {
        filename: name,
        ...meta,
        sizeBytes: stat.size,
        downloadUrl: `/api/samples/${name}`,
      };
    });
  res.json({ files });
});

router.get("/samples/:filename", (req, res) => {
  const filename = req.params.filename;
  if (!Object.prototype.hasOwnProperty.call(SAMPLE_FILES, filename)) {
    res.status(404).json({ error: "Sample file not found." });
    return;
  }
  const filePath = path.join(PROJECT_ROOT, "data", "samples", filename);
  if (!fs.existsSync(filePath)) {
    res.status(404).json({ error: "Sample file not generated yet." });
    return;
  }
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
  fs.createReadStream(filePath).pipe(res);
});

router.get(
  "/demo",
  asyncHandler(async (_req, res) => {
    const demo = await getOrCreateDemoCase();
    res.json(demo);
  }),
);

router.get(
  "/overview",
  asyncHandler(async (_req, res) => {
    const cases = listCases();
    const overview = {
      cases: cases.length,
      openCases: cases.filter((c) => c.status === "open").length,
      transactions: cases.reduce((n, c) => n + (c.analysis?.transactionCount ?? 0), 0),
      anomalies: cases.reduce((n, c) => n + (c.analysis?.anomalyCount ?? 0), 0),
      reviewed: cases.reduce((n, c) => n + c.reviews.filter((r) => r.status !== "unreviewed").length, 0),
      bookmarked: cases.reduce((n, c) => n + c.reviews.filter((r) => r.bookmarked).length, 0),
      activity: cases
        .flatMap((c) => c.activity.map((a) => ({ ...a, caseId: c.id, caseTitle: c.title })))
        .sort((a, b) => b.at.localeCompare(a.at))
        .slice(0, 20),
    };
    res.json(overview);
  }),
);

router.get(
  "/cases",
  asyncHandler(async (_req, res) => {
    const cases = listCases().map(summarizeCase);
    res.json(cases);
  }),
);

router.post(
  "/cases",
  asyncHandler(async (req, res) => {
    const input = CreateCaseSchema.parse(req.body);
    const ts = nowIso();
    const record: CaseRecord = {
      id: crypto.randomUUID(),
      title: input.title,
      description: input.description,
      status: "open",
      investigator: input.investigator,
      organization: input.organization,
      createdAt: ts,
      updatedAt: ts,
      reviews: [],
      notes: [],
      activity: [{ text: "Investigation case opened", at: ts }],
    };
    saveCase(record);
    res.status(201).json(record);
  }),
);

async function resolveCaseOrDemo(id: string): Promise<CaseRecord | null> {
  if (id === "demo") {
    return getOrCreateDemoCase();
  }
  return getCaseById(id);
}

function persistCaseOrDemo(rec: CaseRecord): CaseRecord {
  if (rec.id === "demo") {
    demoCaseCache = rec;
    return rec;
  }
  return saveCase(rec);
}

router.get(
  "/cases/:id",
  asyncHandler(async (req, res) => {
    const rec = await resolveCaseOrDemo(req.params.id);
    if (!rec) {
      res.status(404).json({ error: "Case not found." });
      return;
    }
    res.json(rec);
  }),
);

router.patch(
  "/cases/:id",
  asyncHandler(async (req, res) => {
    const rec = await resolveCaseOrDemo(req.params.id);
    if (!rec) {
      res.status(404).json({ error: "Case not found." });
      return;
    }
    const patch = UpdateCaseSchema.parse(req.body);
    if (patch.title !== undefined) {
      rec.title = patch.title;
      addActivity(rec, `Case renamed to "${patch.title}"`);
    }
    if (patch.description !== undefined) {
      rec.description = patch.description;
      addActivity(rec, "Case description updated");
    }
    if (patch.investigator !== undefined) rec.investigator = patch.investigator;
    if (patch.organization !== undefined) rec.organization = patch.organization;
    if (patch.status !== undefined && patch.status !== rec.status) {
      rec.status = patch.status;
      addActivity(rec, `Case marked ${patch.status.toUpperCase()}`);
    }
    if (patch.note) {
      const ts = nowIso();
      rec.notes.unshift({ text: patch.note, at: ts });
      addActivity(rec, `Note added: ${patch.note.slice(0, 80)}${patch.note.length > 80 ? "…" : ""}`);
    }
    res.json(persistCaseOrDemo(rec));
  }),
);

router.delete(
  "/cases/:id",
  asyncHandler(async (req, res) => {
    if (req.params.id === "demo") {
      throw new InputError("The public synthetic demo case cannot be deleted.", 400);
    }
    const deleted = deleteCaseById(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: "Case not found." });
      return;
    }
    res.status(204).end();
  }),
);

router.post(
  "/cases/:id/analyze",
  asyncHandler(async (req, res) => {
    const rec = await resolveCaseOrDemo(req.params.id);
    if (!rec) {
      res.status(404).json({ error: "Case not found." });
      return;
    }

    const body = AnalyzeSchema.parse(req.body);
    const effectiveMode = body.demo ? "demo" : body.mode;

    if (effectiveMode === "upload" && (!body.transactions || !body.transactions.trim())) {
      throw new InputError("Transactions CSV or JSON payload is required.", 400);
    }

    const analysis = await runPythonAnalysis({
      mode: effectiveMode,
      demo: effectiveMode === "demo",
      transactions: body.transactions,
      networkLogs: body.networkLogs,
      format: body.format,
      networkFormat: body.networkFormat,
      contamination: body.contamination,
    });

    const fingerprintInput =
      effectiveMode === "upload"
        ? `${body.transactions ?? ""}\n---\n${body.networkLogs ?? ""}`
        : `blocktrace-${effectiveMode}-${body.contamination}`;

    rec.evidenceFingerprint = crypto.createHash("sha256").update(fingerprintInput).digest("hex");
    rec.evidenceSourceLabel =
      body.sourceLabel ||
      (effectiveMode === "benchmark"
        ? "1,000-Tx + 3,094-Log Forensic Benchmark"
        : effectiveMode === "demo"
          ? "Synthetic 120-Tx Demo"
          : "Uploaded Evidence Files");
    rec.analysis = analysis;
    rec.reviews = [];

    addActivity(
      rec,
      `Analyzed ${analysis.transactionCount} transactions (${analysis.anomalyCount} anomalous, ${analysis.telemetry?.correlationRatePct ?? 0}% P2P matched, contamination ${(body.contamination * 100).toFixed(0)}%)`,
    );

    res.json(persistCaseOrDemo(rec));
  }),
);

router.post(
  "/cases/:id/review",
  asyncHandler(async (req, res) => {
    const rec = await resolveCaseOrDemo(req.params.id);
    if (!rec) {
      res.status(404).json({ error: "Case not found." });
      return;
    }

    const input = ReviewSchema.parse(req.body);
    const ts = nowIso();
    const review: CaseReview = {
      txId: input.txId,
      status: input.status,
      note: input.note.trim(),
      bookmarked: input.bookmarked,
      updatedAt: ts,
    };

    const existingIdx = rec.reviews.findIndex((r) => r.txId === input.txId);
    if (existingIdx >= 0) {
      rec.reviews[existingIdx] = review;
    } else {
      rec.reviews.unshift(review);
    }

    addActivity(
      rec,
      `Reviewed ${input.txId.slice(0, 12)}… as ${input.status.toUpperCase()}${input.bookmarked ? " (bookmarked)" : ""}`,
    );

    res.json(persistCaseOrDemo(rec));
  }),
);

router.get(
  "/cases/:id/export",
  asyncHandler(async (req, res) => {
    const rec = await resolveCaseOrDemo(req.params.id);
    if (!rec) {
      res.status(404).json({ error: "Case not found." });
      return;
    }
    const format = String(req.query.format || "markdown").toLowerCase();
    const safeSlug = rec.title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || rec.id;

    if (format === "json") {
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="${safeSlug}-dossier.json"`);
      res.send(JSON.stringify(rec, null, 2));
      return;
    }
    if (format === "html") {
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="${safeSlug}-dossier.html"`);
      res.send(buildHtmlReport(rec));
      return;
    }

    res.setHeader("Content-Type", "text/markdown; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="${safeSlug}-dossier.md"`);
    res.send(buildMarkdownReport(rec));
  }),
);

export default router;
