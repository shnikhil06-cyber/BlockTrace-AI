import type { ReviewStatus, RiskTier } from "./types";

export const TIER_ORDER: RiskTier[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NORMAL"];

export const TIER_COLORS: Record<RiskTier, string> = {
  CRITICAL: "#dc2626",
  HIGH: "#ea580c",
  MEDIUM: "#d97706",
  LOW: "#2563eb",
  NORMAL: "#16a34a",
};

export function tierBadgeClasses(tier: RiskTier): string {
  switch (tier) {
    case "CRITICAL":
      return "bg-red-600/12 text-red-700 dark:text-red-400 border border-red-600/30";
    case "HIGH":
      return "bg-orange-600/12 text-orange-700 dark:text-orange-400 border border-orange-600/30";
    case "MEDIUM":
      return "bg-amber-600/12 text-amber-800 dark:text-amber-300 border border-amber-600/30";
    case "LOW":
      return "bg-blue-600/12 text-blue-700 dark:text-blue-400 border border-blue-600/30";
    default:
      return "bg-emerald-600/12 text-emerald-700 dark:text-emerald-400 border border-emerald-600/30";
  }
}

export function reviewBadgeClasses(status: ReviewStatus): string {
  switch (status) {
    case "escalated":
      return "bg-red-600/15 text-red-700 dark:text-red-400 border border-red-600/30";
    case "investigating":
      return "bg-amber-600/15 text-amber-800 dark:text-amber-300 border border-amber-600/30";
    case "dismissed":
      return "bg-slate-500/15 text-slate-600 dark:text-slate-400 border border-slate-500/30";
    default:
      return "bg-transparent text-[hsl(var(--ink-muted))] border border-[hsl(var(--border))]";
  }
}

export function formatHash(hash: string, head = 8, tail = 6): string {
  if (!hash) return "—";
  if (hash.length <= head + tail + 2) return hash;
  return `${hash.slice(0, head)}…${hash.slice(-tail)}`;
}

export function formatDateTime(iso: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatPattern(pattern: string): string {
  return (pattern || "BENIGN_PROFILE").replace(/_/g, " ");
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
