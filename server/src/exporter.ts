import type { CaseRecord, CaseReview, ScoredTransaction } from "./types.js";

function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeMdCell(value: unknown): string {
  return String(value ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ");
}

export function buildMarkdownReport(caseRec: CaseRecord): string {
  const analysis = caseRec.analysis;
  const telemetry = analysis?.telemetry ?? {};
  const reviewMap = new Map<string, CaseReview>(
    caseRec.reviews.map((r) => [r.txId, r]),
  );

  const lines: string[] = [
    `# FORENSIC AUDIT DOSSIER: ${caseRec.title}`,
    `**Case Reference**: \`${caseRec.id}\`  `,
    `**Status**: ${caseRec.status.toUpperCase()}  `,
    `**Investigator**: ${caseRec.investigator}  `,
    `**Organization**: ${caseRec.organization}  `,
    `**Created**: ${caseRec.createdAt}  `,
    `**Updated**: ${caseRec.updatedAt}  `,
  ];

  if (caseRec.evidenceFingerprint) {
    lines.push(`**Evidence SHA-256 Fingerprint**: \`${caseRec.evidenceFingerprint}\`  `);
  }
  if (caseRec.description) {
    lines.push("", `> ${caseRec.description}`);
  }

  lines.push(
    "",
    "---",
    "",
    "## 1. Executive Telemetry Summary",
    `- **Total Transactions Analyzed**: ${telemetry.totalTxs ?? 0}`,
    `- **Network Correlated Transactions**: ${telemetry.matchedTxs ?? 0} (${telemetry.correlationRatePct ?? 0}%)`,
    `- **Critical Anomalies Flagged**: ${telemetry.criticalCount ?? 0}`,
    `- **High-Risk Anomalies Flagged**: ${telemetry.highCount ?? 0}`,
    `- **Tor / Anonymizer Broadcasts**: ${telemetry.torProxyBroadcasts ?? 0}`,
    `- **Bulletproof / VPN ASN Relays**: ${telemetry.bulletproofBroadcasts ?? 0}`,
    `- **Suspicious Bitcoin Volume (CRITICAL/HIGH)**: ${Number(telemetry.suspiciousVolumeBtc ?? 0).toFixed(4)} BTC`,
  );

  const bookmarked = caseRec.reviews.filter((r) => r.bookmarked);
  if (bookmarked.length > 0) {
    lines.push("", "---", "", `## 2. Bookmarked & Reviewed Evidence (${bookmarked.length})`);
    for (const r of bookmarked) {
      lines.push(`- \`${r.txId}\` — **${r.status.toUpperCase()}**${r.note ? ` — ${r.note}` : ""} *(${r.updatedAt})*`);
    }
  }

  if (caseRec.notes.length > 0) {
    lines.push("", "---", "", `## 3. Investigator Case Notes (${caseRec.notes.length})`);
    for (const n of caseRec.notes) {
      lines.push(`- [${n.at}] ${n.text}`);
    }
  }

  const topTxs: ScoredTransaction[] = (analysis?.transactions ?? []).slice(0, 30);
  if (topTxs.length > 0) {
    lines.push(
      "",
      "---",
      "",
      "## 4. Top Ranked Forensic Alerts",
      "",
      "| Rank | Tx Hash | Volume (BTC) | Fee (sat/vB) | First-Seen IP | ASN | Tier | Score | Pattern | Review |",
      "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    );
    for (const tx of topTxs) {
      const rev = reviewMap.get(tx.txId);
      const shortTx = tx.txId.length > 18 ? `\`${tx.txId.slice(0, 8)}...${tx.txId.slice(-6)}\`` : `\`${tx.txId}\``;
      lines.push(
        `| ${tx.rank} | ${shortTx} | ${tx.amountBtc.toFixed(4)} | ${tx.feeRateSatVb.toFixed(1)} | \`${escapeMdCell(tx.earliestIp)}\` | \`${escapeMdCell(tx.earliestAsn)}\` | **${tx.riskTier}** | ${tx.riskScore.toFixed(1)} | ${escapeMdCell(tx.pattern.replace(/_/g, " "))} | ${rev?.status ?? "unreviewed"} |`,
      );
    }

    lines.push("", "---", "", "## 5. Explainable AI Rationale (Top 5 Priority Alerts)", "");
    for (const tx of topTxs.slice(0, 5)) {
      lines.push(`### Alert #${tx.rank}: \`${tx.txId}\``);
      lines.push(`- **Risk Classification**: **${tx.riskTier}** (${tx.riskScore.toFixed(1)}/100)`);
      lines.push(`- **Pattern**: \`${tx.pattern}\``);
      lines.push(`- **First-Seen P2P Observation**: \`${tx.earliestIp}\` (${tx.earliestCountry}) via \`${tx.earliestAsn}\``);
      lines.push(`- **Summary**: ${tx.summaryText}`);
      if (tx.factors?.length) {
        lines.push("- **Top SHAP Feature Attributions**:");
        for (const f of tx.factors) {
          lines.push(`  - **${f.label}**: observed \`${f.value.toFixed(3)}\` (SHAP \`${f.contribution >= 0 ? "+" : ""}${f.contribution.toFixed(4)}\`)`);
        }
      }
      lines.push("");
    }
  }

  lines.push(
    "---",
    "",
    "## 6. Forensic Methodology & Chain of Custody Notice",
    "> Anomaly scores are relative statistical indicators from Isolation Forest and do not constitute proof of crime. First-seen peer observations indicate P2P network telemetry and do not prove transaction authorship.",
  );

  return lines.join("\n");
}

export function buildHtmlReport(caseRec: CaseRecord): string {
  const analysis = caseRec.analysis;
  const telemetry = analysis?.telemetry ?? {};
  const reviewMap = new Map<string, CaseReview>(caseRec.reviews.map((r) => [r.txId, r]));
  const topTxs: ScoredTransaction[] = (analysis?.transactions ?? []).slice(0, 35);

  const badgeStyle = (tier: string) => {
    if (tier === "CRITICAL") return "background:#dc2626;color:#fff;";
    if (tier === "HIGH") return "background:#ea580c;color:#fff;";
    if (tier === "MEDIUM") return "background:#d97706;color:#fff;";
    if (tier === "LOW") return "background:#2563eb;color:#fff;";
    return "background:#16a34a;color:#fff;";
  };

  const rowsHtml = topTxs
    .map((tx) => {
      const rev = reviewMap.get(tx.txId);
      const shortTx = tx.txId.length > 22 ? `${tx.txId.slice(0, 12)}…${tx.txId.slice(-6)}` : tx.txId;
      return `<tr>
        <td>#${escapeHtml(tx.rank)}</td>
        <td style="font-family:monospace;font-size:12px;">${escapeHtml(shortTx)}</td>
        <td><strong>${tx.amountBtc.toFixed(4)} BTC</strong></td>
        <td>${tx.feeRateSatVb.toFixed(1)}</td>
        <td style="font-family:monospace;">${escapeHtml(tx.earliestIp)}</td>
        <td>${escapeHtml(tx.earliestAsn)} (${escapeHtml(tx.earliestCountry)})</td>
        <td><span style="${badgeStyle(tx.riskTier)}padding:2px 8px;border-radius:4px;font-weight:700;font-size:11px;">${escapeHtml(tx.riskTier)}</span></td>
        <td><strong>${tx.riskScore.toFixed(1)}</strong></td>
        <td>${escapeHtml(tx.pattern.replace(/_/g, " "))}</td>
        <td>${escapeHtml(rev?.status ?? "unreviewed")}</td>
      </tr>`;
    })
    .join("");

  const reviewedRows = caseRec.reviews
    .filter((r) => r.bookmarked || r.status !== "unreviewed" || r.note)
    .map(
      (r) => `<tr>
        <td style="font-family:monospace;font-size:12px;">${escapeHtml(r.txId)}</td>
        <td>${escapeHtml(r.status.toUpperCase())}</td>
        <td>${r.bookmarked ? "Bookmarked" : "—"}</td>
        <td>${escapeHtml(r.note || "—")}</td>
        <td>${escapeHtml(r.updatedAt)}</td>
      </tr>`,
    )
    .join("");

  const notesHtml = caseRec.notes.length
    ? `<h3>Investigator Case Notes (${caseRec.notes.length})</h3><ul>${caseRec.notes
        .map((n) => `<li><strong>[${escapeHtml(n.at)}]</strong> ${escapeHtml(n.text)}</li>`)
        .join("")}</ul>`
    : "";

  const activityHtml = caseRec.activity.length
    ? `<h3>Audit Activity Log</h3><ul>${caseRec.activity
        .slice(0, 30)
        .map((a) => `<li><strong>[${escapeHtml(a.at)}]</strong> ${escapeHtml(a.text)}</li>`)
        .join("")}</ul>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>BlockTrace AI Dossier — ${escapeHtml(caseRec.title)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#faf7f2; color:#1a2330; margin:0; padding:32px; line-height:1.55; }
  .sheet { max-width:1160px; margin:0 auto; background:#fff; border:1px solid #e4ddd3; border-radius:10px; padding:32px; }
  .hdr { border-bottom:2px solid #df4c26; padding-bottom:16px; margin-bottom:24px; }
  .hdr h1 { margin:0 0 6px 0; font-size:24px; color:#1a2330; }
  .meta { font-size:13px; color:#526071; }
  .kpis { display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:24px; }
  .kpi { background:#faf7f2; border:1px solid #e4ddd3; border-radius:8px; padding:14px; }
  .kpi .lbl { font-size:11px; text-transform:uppercase; letter-spacing:.05em; color:#64748b; font-weight:600; }
  .kpi .val { font-size:22px; font-weight:700; margin-top:4px; }
  table { width:100%; border-collapse:collapse; margin:12px 0 24px 0; font-size:13px; }
  th, td { padding:9px 10px; border:1px solid #e4ddd3; text-align:left; }
  th { background:#f5efe6; font-size:11px; text-transform:uppercase; letter-spacing:.04em; color:#334155; }
  .notice { background:#fff7ed; border-left:4px solid #df4c26; padding:12px 16px; font-size:12px; color:#7c2d12; margin-top:24px; }
  @media print { body { background:#fff; padding:0; } .sheet { border:none; } }
</style>
</head>
<body>
  <div class="sheet">
    <div class="hdr">
      <h1>BlockTrace AI — Forensic Investigation Dossier</h1>
      <div class="meta">
        <strong>Case:</strong> ${escapeHtml(caseRec.title)} &nbsp;|&nbsp;
        <strong>ID:</strong> <code>${escapeHtml(caseRec.id)}</code> &nbsp;|&nbsp;
        <strong>Status:</strong> ${escapeHtml(caseRec.status.toUpperCase())}<br/>
        <strong>Investigator:</strong> ${escapeHtml(caseRec.investigator)} (${escapeHtml(caseRec.organization)}) &nbsp;|&nbsp;
        <strong>Updated:</strong> ${escapeHtml(caseRec.updatedAt)}
        ${caseRec.evidenceFingerprint ? `<br/><strong>Evidence SHA-256:</strong> <code>${escapeHtml(caseRec.evidenceFingerprint)}</code>` : ""}
      </div>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="lbl">Transactions</div><div class="val">${escapeHtml(telemetry.totalTxs ?? 0)}</div></div>
      <div class="kpi"><div class="lbl">Network Match Rate</div><div class="val">${escapeHtml(telemetry.correlationRatePct ?? 0)}%</div></div>
      <div class="kpi"><div class="lbl">Critical Alerts</div><div class="val" style="color:#dc2626;">${escapeHtml(telemetry.criticalCount ?? 0)}</div></div>
      <div class="kpi"><div class="lbl">High-Risk BTC Volume</div><div class="val" style="color:#df4c26;">${Number(telemetry.suspiciousVolumeBtc ?? 0).toFixed(2)} BTC</div></div>
    </div>

    <h3>Ranked Forensic Alerts (Top ${topTxs.length})</h3>
    <table>
      <thead>
        <tr><th>Rank</th><th>Tx Hash</th><th>Amount</th><th>sat/vB</th><th>Origin IP</th><th>ASN (Country)</th><th>Tier</th><th>Score</th><th>Pattern</th><th>Review</th></tr>
      </thead>
      <tbody>${rowsHtml || '<tr><td colspan="10">No analyzed transactions.</td></tr>'}</tbody>
    </table>

    ${reviewedRows ? `<h3>Analyst Reviews & Bookmarked Evidence</h3><table><thead><tr><th>Tx Hash</th><th>Status</th><th>Bookmark</th><th>Note</th><th>Updated</th></tr></thead><tbody>${reviewedRows}</tbody></table>` : ""}
    ${notesHtml}
    ${activityHtml}

    <div class="notice">
      <strong>Chain of Custody & Methodology Notice:</strong> Scores reflect multivariate Isolation Forest deviations relative to the analyzed dataset and are triage indicators, not proof of illicit intent. First-seen P2P relays reflect network observation order, not proven originators.
    </div>
  </div>
</body>
</html>`;
}
