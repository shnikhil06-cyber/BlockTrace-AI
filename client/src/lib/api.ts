import type { CaseRecord, CaseSummary, OverviewResponse, ReviewStatus, SampleFileInfo } from "./types";

async function apiFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = typeof data?.error === "string" ? data.error : `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return data as T;
}

export const api = {
  getOverview: () => apiFetch<OverviewResponse>("/api/overview"),
  listCases: () => apiFetch<CaseSummary[]>("/api/cases"),
  getCase: (id: string) => apiFetch<CaseRecord>(id === "demo" ? "/api/demo" : `/api/cases/${id}`),
  getDemo: () => apiFetch<CaseRecord>("/api/demo"),
  listSamples: () => apiFetch<{ files: SampleFileInfo[] }>("/api/samples"),
  createCase: (payload: {
    title: string;
    description?: string;
    investigator?: string;
    organization?: string;
  }) =>
    apiFetch<CaseRecord>("/api/cases", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateCase: (
    id: string,
    payload: {
      title?: string;
      description?: string;
      status?: "open" | "closed";
      investigator?: string;
      organization?: string;
      note?: string;
    },
  ) =>
    apiFetch<CaseRecord>(`/api/cases/${id}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteCase: (id: string) =>
    apiFetch<void>(`/api/cases/${id}`, {
      method: "DELETE",
    }),
  analyzeCase: (
    id: string,
    payload: {
      mode?: "upload" | "demo" | "benchmark";
      demo?: boolean;
      transactions?: string;
      networkLogs?: string;
      format?: "csv" | "json" | "auto";
      networkFormat?: "csv" | "json" | "auto";
      contamination?: number;
      sourceLabel?: string;
    },
  ) =>
    apiFetch<CaseRecord>(`/api/cases/${id}/analyze`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  reviewTransaction: (
    id: string,
    payload: {
      txId: string;
      status: ReviewStatus;
      note: string;
      bookmarked: boolean;
    },
  ) =>
    apiFetch<CaseRecord>(`/api/cases/${id}/review`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  exportUrl: (id: string, format: "markdown" | "json" | "html") =>
    `/api/cases/${id}/export?format=${format}`,
};
