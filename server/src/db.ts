import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import type { CaseRecord } from "./types.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(__dirname, "../..");
const DATA_DIR = path.join(PROJECT_ROOT, "data");
fs.mkdirSync(DATA_DIR, { recursive: true });

const dbPath = process.env.BLOCKTRACE_DB_PATH || path.join(DATA_DIR, "blocktrace.db");
const db = new DatabaseSync(dbPath);

db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_cases_updated_at ON cases(updated_at DESC);
`);

const stmtList = db.prepare("SELECT data FROM cases ORDER BY updated_at DESC");
const stmtGet = db.prepare("SELECT data FROM cases WHERE id = ?");
const stmtUpsert = db.prepare(`
  INSERT INTO cases (id, title, status, created_at, updated_at, data)
  VALUES (?, ?, ?, ?, ?, ?)
  ON CONFLICT(id) DO UPDATE SET
    title = excluded.title,
    status = excluded.status,
    updated_at = excluded.updated_at,
    data = excluded.data
`);
const stmtDelete = db.prepare("DELETE FROM cases WHERE id = ?");

export function listCases(): CaseRecord[] {
  const rows = stmtList.all() as Array<{ data: string }>;
  return rows.map((row) => JSON.parse(row.data) as CaseRecord);
}

export function getCaseById(id: string): CaseRecord | null {
  const row = stmtGet.get(id) as { data: string } | undefined;
  return row ? (JSON.parse(row.data) as CaseRecord) : null;
}

export function saveCase(record: CaseRecord): CaseRecord {
  stmtUpsert.run(
    record.id,
    record.title,
    record.status,
    record.createdAt,
    record.updatedAt,
    JSON.stringify(record),
  );
  return record;
}

export function deleteCaseById(id: string): boolean {
  const info = stmtDelete.run(id);
  return Number(info.changes) > 0;
}
